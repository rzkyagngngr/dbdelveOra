//! PL/SQL debugging over `DBMS_DEBUG`, Oracle's classic probe debugger.
//!
//! The probe needs no network callback of the server, the way JDWP does: the
//! target session and the debugger session are both plain connections, and
//! Oracle passes the runtime information between them itself. That is what
//! makes debugging reachable where a cloud database could never connect back
//! to the client, and it is why this layer exists rather than a JDWP one.
//!
//! Every operation is an anonymous block whose answers are read back through
//! `OUT` binds, the same shape [`oracle::Connection::execute_routine`] is
//! proven against. The blocking is real: `synchronize` and every `continue`
//! wait inside the server until the target reaches something, so none of this
//! ever runs on a connection the user is also waiting on -- the workspace
//! drives it on sessions and threads of their own.

use super::{DbError, RoutineKind};
use crate::db::oracle::{literal_quoted, lock, query_error};

/// Where the target stopped, as `DBMS_DEBUG`'s runtime information reads it.
#[derive(Clone, Debug, Default)]
pub struct DebugPosition {
    pub owner: String,
    pub name: String,
    pub line: i64,
    pub terminated: bool,
    pub breakpoint: i64,
}

/// How a `DBMS_DEBUG.continue` is asked to go on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DebugStep {
    /// `break_next_line`: run to the next executable line in this frame.
    Over,
    /// `break_any_call`: run into whatever is called next.
    Into,
    /// `break_any_return`: run until this frame returns.
    Out,
    /// The same `break_any_return` spelling, read as resume: the target runs
    /// until a breakpoint, a return, or its end -- whichever comes first is
    /// the answer either way.
    Resume,
    /// `abort_execution`: stop the target where it is.
    Abort,
}

/// The flags every read of the runtime information asks for, once.
const INFO_FLAGS: &str = "0 + SYS.DBMS_DEBUG.info_getstackdepth + SYS.DBMS_DEBUG.info_getbreakpoint + SYS.DBMS_DEBUG.info_getlineinfo + 0";

/// The declarations and readbacks every position-answering block shares. The
/// outs are positional, all `VARCHAR2` so one readback shape covers numbers
/// and text alike.
fn position_block(call: &str) -> String {
    format!(
        "declare\n\
        \x20   v_runtime_info SYS.DBMS_DEBUG.runtime_info;\n\
        \x20   v_result BINARY_INTEGER;\n\
        begin\n\
        \x20   v_result := {call};\n\
        \x20   :1 := v_runtime_info.program.owner;\n\
        \x20   :2 := v_runtime_info.program.name;\n\
        \x20   :3 := TO_CHAR(v_runtime_info.program.namespace);\n\
        \x20   :4 := TO_CHAR(v_runtime_info.line#);\n\
        \x20   :5 := TO_CHAR(v_runtime_info.terminated);\n\
        \x20   :6 := TO_CHAR(v_runtime_info.breakpoint);\n\
        \x20   :7 := TO_CHAR(v_runtime_info.reason);\n\
        \x20   :8 := case v_result\n\
        \x20       when SYS.DBMS_DEBUG.error_timeout then 'Timeout while waiting for target session.'\n\
        \x20       when SYS.DBMS_DEBUG.error_communication then 'Communication error.'\n\
        \x20       else null\n\
        \x20   end;\n\
        end;"
    )
}

/// The continuation spelling of one step, as the reference implementations
/// write it.
fn continue_call(step: DebugStep) -> &'static str {
    match step {
        DebugStep::Over => {
            "SYS.DBMS_DEBUG.continue(v_runtime_info, SYS.DBMS_DEBUG.break_next_line, FLAGS)"
        }
        DebugStep::Into => {
            "SYS.DBMS_DEBUG.continue(v_runtime_info, SYS.DBMS_DEBUG.break_any_call, FLAGS)"
        }
        DebugStep::Out | DebugStep::Resume => {
            "SYS.DBMS_DEBUG.continue(v_runtime_info, SYS.DBMS_DEBUG.break_any_return, FLAGS)"
        }
        DebugStep::Abort => {
            "SYS.DBMS_DEBUG.continue(v_runtime_info, SYS.DBMS_DEBUG.abort_execution, FLAGS)"
        }
    }
}

/// Run `block` with `outs` empty-string positional binds and read the row of
/// strings back. The blocks written here bind nothing but outputs.
fn run_outs(
    connection: &crate::db::oracle::Connection,
    block: &str,
    outs: usize,
) -> Result<Vec<String>, DbError> {
    let connection = lock(&connection.connection)?;
    let values: Vec<String> = vec![String::new(); outs];
    let refs: Vec<&dyn oracledb::ToDbValue> = values
        .iter()
        .map(|value| value as &dyn oracledb::ToDbValue)
        .collect();
    let mut executed = connection
        .execute(block, &refs)
        .map_err(|error| query_error(&error))?;
    let row = executed.out_bind_data();
    (0..outs)
        .map(|index| {
            row.get::<Option<String>>(index)
                .map_err(|error| query_error(&error))
                .map(|value| value.unwrap_or_default())
        })
        .collect()
}

/// Read a position answer's eight outs into its shape. `Err` carries the
/// message the server spelled in the eighth, when it spelled one.
fn position_read(reads: Vec<String>) -> Result<DebugPosition, String> {
    let number = |at: usize| {
        reads
            .get(at)
            .and_then(|value| value.parse().ok())
            .unwrap_or(0)
    };
    let position = DebugPosition {
        owner: reads.first().cloned().unwrap_or_default(),
        name: reads.get(1).cloned().unwrap_or_default(),
        line: number(3),
        terminated: number(4) != 0,
        breakpoint: number(5),
    };
    let message = reads.get(7).cloned().unwrap_or_default();
    match message.is_empty() {
        true => Ok(position),
        false => Err(message),
    }
}

impl crate::db::oracle::Connection {
    /// Recompile one object with debug information, the spelling the probe
    /// needs it in: nothing is dropped or rewritten, only compiled again as
    /// TOAD does it. A package is compiled in both its parts.
    pub fn compile_debug(
        &self,
        schema: &str,
        kind: super::RoutineKind,
        name: &str,
    ) -> Result<(), DbError> {
        let object_type = match kind {
            super::RoutineKind::Function => "FUNCTION",
            super::RoutineKind::Procedure => "PROCEDURE",
            super::RoutineKind::Package => "PACKAGE",
            super::RoutineKind::Trigger => "TRIGGER",
            super::RoutineKind::Job => "PROCEDURE",
        };
        let connection = lock(&self.connection)?;
        let quoted_schema = schema.replace('"', "\"\"");
        let quoted_name = name.replace('"', "\"\"");
        let unit = format!("\"{quoted_schema}\".\"{quoted_name}\"");
        for suffix in match kind {
            super::RoutineKind::Package => vec!["", " BODY"],
            _ => vec![""],
        } {
            connection
                .execute(
                    &format!("ALTER {object_type} {unit} COMPILE{suffix} DEBUG"),
                    &[],
                )
                .map_err(|error| query_error(&error))?;
        }
        Ok(())
    }

    /// `ALTER SESSION` into debugging, initialize the probe and turn it on:
    /// what a session that is about to *run* the debugged routine does first.
    /// The session id it answers is what the debugger session attaches by.
    pub fn debug_initialize(&self) -> Result<String, DbError> {
        let connection = lock(&self.connection)?;
        for statement in [
            "alter session set PLSQL_DEBUG = true",
            "alter session set PLSQL_COMPILER_FLAGS = 'DEBUG'",
        ] {
            connection
                .execute(statement, &[])
                .map_err(|error| query_error(&error))?;
        }
        drop(connection);
        let reads = run_outs(
            self,
            "declare\n\
            \x20   v_session_id VARCHAR2(100);\n\
            begin\n\
            \x20   v_session_id := SYS.DBMS_DEBUG.initialize(null, SYS.DBMS_DEBUG.diagnostic_level, null, null);\n\
            \x20   SYS.DBMS_DEBUG.debug_on(true, false);\n\
            \x20   :1 := v_session_id;\n\
            \x20 end;",
            1,
        )?;
        Ok(reads.into_iter().next().unwrap_or_default())
    }

    /// Attach this session, as the debugger, to a target session that called
    /// [`Self::debug_initialize`].
    pub fn debug_attach(&self, session_id: &str) -> Result<(), DbError> {
        let block = format!(
            "begin\n\
            \x20   SYS.DBMS_DEBUG.attach_session({}, SYS.DBMS_DEBUG.diagnostic_level);\n\
            end;",
            literal_quoted(session_id)
        );
        let connection = lock(&self.connection)?;
        connection
            .execute(&block, &[])
            .map_err(|error| query_error(&error))?;
        Ok(())
    }

    /// Detach from the target. A failure here stops nothing that matters:
    /// the session itself is dropped right after.
    pub fn debug_detach(&self) {
        if let Ok(connection) = lock(&self.connection) {
            _ = connection.execute("begin\n    SYS.DBMS_DEBUG.detach_session();\nend;", &[]);
        }
    }

    /// Wait for the target to reach its first stop after attaching.
    pub fn debug_synchronize(&self) -> Result<Result<DebugPosition, String>, DbError> {
        let block = position_block(&format!(
            "SYS.DBMS_DEBUG.synchronize(v_runtime_info, {INFO_FLAGS})"
        ));
        Ok(position_read(run_outs(self, &block, 8)?))
    }

    /// Go on from a stop: one step, a resume, or the abort that ends the run.
    /// A step answers where it lands; a resume or abort keeps going until the
    /// run either ends or another breakpoint stops it, because the probe
    /// suspends once more at the unit's return point before it lets go --
    /// only a `terminated` answer releases the target's own call, and a
    /// debugger that stops one answer early leaves the target hanging inside
    /// its execute forever.
    pub fn debug_continue(
        &self,
        step: DebugStep,
    ) -> Result<Result<DebugPosition, String>, DbError> {
        let mut position = self.continue_once(step)?;
        if matches!(step, DebugStep::Resume | DebugStep::Abort) {
            while matches!(&position, Ok(position) if !position.terminated && position.breakpoint == 0)
            {
                position = self.continue_once(step)?;
            }
        }
        Ok(position)
    }

    /// One `CONTINUE` round-trip, as the reference implementations spell it.
    fn continue_once(&self, step: DebugStep) -> Result<Result<DebugPosition, String>, DbError> {
        let call = continue_call(step).replace("FLAGS", INFO_FLAGS);
        let block = position_block(&call);
        Ok(position_read(run_outs(self, &block, 8)?))
    }

    /// Set a breakpoint on one line of one program unit. Answers its id, and
    /// the server's complaint when the line holds nothing executable.
    pub fn debug_breakpoint_set(
        &self,
        owner: &str,
        name: &str,
        kind: RoutineKind,
        line: i64,
    ) -> Result<(i64, Option<String>), DbError> {
        let program_type = match kind {
            RoutineKind::Function => "FUNCTION",
            RoutineKind::Procedure => "PROCEDURE",
            RoutineKind::Package => "PACKAGE",
            RoutineKind::Trigger => "TRIGGER",
            RoutineKind::Job => "PROCEDURE",
        };
        let block = format!(
            "declare\n\
            \x20   v_program_info SYS.DBMS_DEBUG.program_info;\n\
            \x20   v_breakpoint_id BINARY_INTEGER;\n\
            \x20   v_result BINARY_INTEGER;\n\
            begin\n\
            \x20   v_program_info.namespace := case {pt}\n\
            \x20       when 'FUNCTION' then SYS.DBMS_DEBUG.namespace_pkgspec_or_toplevel\n\
            \x20       when 'PROCEDURE' then SYS.DBMS_DEBUG.namespace_pkgspec_or_toplevel\n\
            \x20       when 'PACKAGE' then SYS.DBMS_DEBUG.namespace_pkg_body\n\
            \x20       when 'TRIGGER' then SYS.DBMS_DEBUG.namespace_trigger\n\
            \x20       else SYS.DBMS_DEBUG.namespace_none\n\
            \x20   end;\n\
            \x20   v_program_info.owner := {owner};\n\
            \x20   v_program_info.name := {name};\n\
            \x20   v_program_info.line# := {line};\n\
            \x20   v_result := SYS.DBMS_DEBUG.set_breakpoint(v_program_info, {line}, v_breakpoint_id, 0, 0);\n\
            \x20   :1 := TO_CHAR(v_breakpoint_id);\n\
            \x20   :2 := case v_result\n\
            \x20       when SYS.DBMS_DEBUG.success then null\n\
            \x20       when SYS.DBMS_DEBUG.error_illegal_line then 'No executable code at line {line}.'\n\
            \x20       when SYS.DBMS_DEBUG.error_bad_handle then 'No such program unit.'\n\
            \x20       else 'Could not register breakpoint.'\n\
            \x20   end;\n\
            end;",
            pt = literal_quoted(program_type),
            owner = literal_quoted(owner),
            name = literal_quoted(name),
            line = line,
        );
        let reads = run_outs(self, &block, 2)?;
        let id = reads
            .first()
            .and_then(|value| value.parse().ok())
            .unwrap_or(0);
        let message = reads.get(1).cloned().unwrap_or_default();
        Ok((id, (!message.is_empty()).then_some(message)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::db::RoutineKind;

    /// `live` as `oracle.rs`'s tests read it: the dev server from the
    /// environment, plaintext because the compose database speaks no TLS.
    fn live() -> crate::db::oracle::Connection {
        let variable = "dbdelve_ORACLE_URL";
        let url = std::env::var(variable).unwrap_or_else(|_| panic!("{variable} is required"));
        let config = crate::db::oracle::config_from_url(&url)
            .unwrap_or_else(|_| panic!("{variable} should parse"));
        crate::db::oracle::Connection::open(&crate::db::oracle::OracleConfig {
            server: crate::db::ServerConfig {
                sslmode: crate::db::SslMode::Disable,
                ..config.server
            },
            ..config
        })
        .expect("connection should open")
    }

    fn execute(connection: &crate::db::oracle::Connection, sql: &str) {
        connection
            .query(sql, crate::db::Fetch::default())
            .unwrap_or_else(|error| panic!("{sql} should run: {}", error.message));
    }

    /// The whole probe flow live: compile with debug, attach, a breakpoint,
    /// the target run on its own thread, a stop at the breakpoint, a step,
    /// and the resume that ends it. Line numbers are read back out of
    /// `ALL_SOURCE` rather than assumed, so the test survives the server's
    /// own counting of the `CREATE OR REPLACE` line.
    #[test]
    #[ignore = "requires the dev Oracle configured through dbdelve_ORACLE_URL"]
    fn live_debug_probe_flow() {
        let connection = live();
        // A unique name per run: a panicked earlier run can leave an orphan
        // target session holding the unit, and the replace would block.
        let unique = std::process::id() % 100000;
        let unit = format!("DEBUG_PROBE_{unique}");
        let ddl = format!(
            "CREATE OR REPLACE PROCEDURE dbdelve.{unit}(n IN NUMBER, outv OUT NUMBER) AS\n\
            BEGIN\n\
            \x20 outv := n * 2;\n\
            \x20 outv := outv + 1;\n\
            END;"
        );
        execute(&connection, &ddl);
        connection
            .compile_debug("DBDELVE", RoutineKind::Procedure, &unit)
            .expect("compile debug should run");

        let source = connection
            .query(
                &format!(
                    "SELECT line, text FROM all_source WHERE owner = 'DBDELVE' \
                     AND name = '{unit}' AND type = 'PROCEDURE' ORDER BY line"
                ),
                crate::db::Fetch::default(),
            )
            .expect("the source reads back");
        for row in &source.rows {
            eprintln!(
                "source {}: {}",
                row.get(0).unwrap_or(""),
                row.get(1).unwrap_or("")
            );
        }
        let line_of = |needle: &str| -> i64 {
            source
                .rows
                .iter()
                .find(|row| row.get(1).unwrap_or("").contains(needle))
                .and_then(|row| row.get(0).unwrap_or("").trim().parse::<i64>().ok())
                .unwrap_or_else(|| panic!("{needle} is in the source: {:?}", source.rows))
        };
        let assign = line_of("outv := n * 2");
        let next = line_of("outv := outv + 1");
        eprintln!("assign line {assign}, next line {next}");

        let target = connection.alongside().expect("target session opens");
        let debugger = connection.alongside().expect("debugger session opens");
        let session_id = target.debug_initialize().expect("session id");
        eprintln!("session id: {session_id:?}");
        debugger.debug_attach(&session_id).expect("attach");
        let (breakpoint, complaint) = debugger
            .debug_breakpoint_set("DBDELVE", &unit, RoutineKind::Procedure, assign)
            .expect("breakpoint runs");
        eprintln!("breakpoint id {breakpoint}, complaint {complaint:?}");

        let target_run = target.clone();
        let unit_run = unit.clone();
        let handle = std::thread::spawn(move || {
            target_run.execute_routine(
                "DBDELVE",
                RoutineKind::Procedure,
                &unit_run,
                &[
                    crate::db::RoutineArgument {
                        name: "N".into(),
                        data_type: "NUMBER".into(),
                        direction: crate::db::RoutineDirection::In,
                        position: 1,
                        defaulted: false,
                    },
                    crate::db::RoutineArgument {
                        name: "OUTV".into(),
                        data_type: "NUMBER".into(),
                        direction: crate::db::RoutineDirection::Out,
                        position: 2,
                        defaulted: false,
                    },
                ],
                &["21".into(), String::new()],
            )
        });
        let stopped = debugger.debug_synchronize().expect("synchronize runs");
        eprintln!("sync result: {stopped:?}");
        // The handshake holds no position; the first continue is what lands
        // the run on its first executable line, which the breakpoint is on.
        let stopped = debugger
            .debug_continue(DebugStep::Over)
            .expect("the entry continue runs")
            .expect("the target stops");
        eprintln!("entry position: {stopped:?}");

        let stepped = debugger.debug_continue(DebugStep::Over).expect("step runs");
        eprintln!("step over result: {stepped:?}");

        let resumed = debugger
            .debug_continue(DebugStep::Resume)
            .expect("resume runs");
        eprintln!("resume result: {resumed:?}");
        let run = handle.join().expect("the target thread finishes");
        eprintln!("target run: {:?}", run.as_ref().map(|run| &run.outs));

        // Assertions ride on what printed: the flow is the test, and the
        // prints are what a mismatch explains itself through.
        assert_eq!(stopped.name, unit, "the unit is the probe");
        assert_eq!(stopped.line, assign, "the stop is the breakpoint line");
        let stepped = stepped.expect("the step answers");
        assert_eq!(stepped.line, next, "step over advances one line");
        assert!(!stepped.terminated, "the run is still going after one step");
        let resumed = resumed.expect("the resume answers");
        assert!(resumed.terminated, "the run terminates on resume");
        let run = run.expect("the target run answers");
        assert!(
            run.outs.iter().any(|(name, _)| name == "OUTV"),
            "OUT comes back: {:?}",
            run.outs
        );
        execute(&connection, &format!("DROP PROCEDURE dbdelve.{unit}"));
    }
}
