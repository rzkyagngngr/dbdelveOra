//! Oracle, through Oracle Corporation's own pure-Rust thin driver (the
//! `oracledb` crate): no Instant Client, blocking, so it is driven the way the
//! MySQL driver is rather than on a tokio runtime.
//!
//! What the beta driver does not have decides the shape of what is here:
//!
//! - **No cancel API.** The driver sends the wire-protocol interrupt only
//!   while recovering from a call timeout of its own, and exposes nothing for
//!   a statement already running. [`Connection::cancel`] says so rather than
//!   pretending: a Cancel that reaches an Oracle statement fails with
//!   [`CANCEL_UNSUPPORTED`], and the statement runs on. Upgrade path when the
//!   driver exposes the interrupt: send it the way `KILL QUERY` is sent for
//!   MySQL, over nothing but the live session.
//! - **No TLS configuration surface** a profile can mean. `sslmode` is
//!   honoured the only way hard rule 6 allows: `disable` and `prefer` connect
//!   plaintext (Oracle's native network encryption, which the driver always
//!   applies to authentication, is not TLS and is not claimed as one), and
//!   `require`, `verify-ca` and `verify-full` are refused by name rather than
//!   weakened quietly.
//! - **`EXPLAIN PLAN` writes to a plan table** rather than returning rows, so
//!   there is no prefix form to put on a copy of the user's statement; the
//!   spec carries no Explain until one is built from `DBMS_XPLAN`.
//!
//! The connect string's database is the service name. Oracle has no
//! session-level read-only switch (`SET TRANSACTION READ ONLY` ends with the
//! transaction it names), so the Read-only hold is the gate's alone here, as
//! `read_only_session: ReadOnlySession::None` says.

use std::sync::{Arc, Mutex};

use super::include::Shown;
use super::tunnel::{self, Tunnel};
use super::{
    Catalog, Column, ColumnDefinition, Databases, DbError, Fetch, ForeignKey, IncomingKey, Index,
    IndexKind, NamedDefinition, QueryResult, Relation, RelationKind, Routine, RoutineArgument,
    RoutineDirection, RoutineKind, RoutineRun, Row, Schema, ServerConfig, Sizes, Statistics,
    Structure, nullable_cell, plain_error, required_cell,
};
use crate::tls::SslMode;

pub(super) const DEFAULT_PORT: u16 = 1521;

/// What a Cancel answered with reaches the user as: the driver cannot stop a
/// statement once it is running, and nothing here pretends otherwise.
const CANCEL_UNSUPPORTED: &str = "This Oracle driver cannot cancel a running statement.";

pub fn config_from_url(url: &str) -> Result<OracleConfig, String> {
    Ok(OracleConfig {
        server: super::server_from_url(url, "Oracle")?,
        // A URL carries no SID spelling of its own: the path reads as the
        // service name, and the form's toggle is where a SID is named.
        sid: false,
    })
}

/// What an Oracle profile connects with: a server engine's fields, plus how
/// the database field is read. serde and the form both spell it through
/// [`crate::store`]'s flat profile table, as MongoDB's `srv` is.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OracleConfig {
    /// `database` is the service name, or the SID when `sid` is set.
    pub server: ServerConfig,
    /// The connect string's separator decides how Oracle resolves the
    /// database: `host:port/service` names a service, `host:port:sid` the
    /// instance's SID, the spelling from before services existed that older
    /// deployments still answer to.
    pub sid: bool,
}

/// oracledb's error as DBDelve's own: the message, with whatever position the
/// server reported left in its text (the driver carries no structured one).
pub(super) fn query_error(error: &oracledb::Error) -> DbError {
    plain_error(error.to_string())
}

pub(super) fn lock(
    connection: &Mutex<oracledb::Connection>,
) -> Result<std::sync::MutexGuard<'_, oracledb::Connection>, DbError> {
    connection.lock().map_err(|_| {
        plain_error("The connection is unavailable after an earlier internal failure.".into())
    })
}

/// `text` as a SQL string literal on Oracle: single quotes, with the ones in
/// the text doubled. Oracle reads no backslash escape in a literal, so nothing
/// else is spelled out.
pub(super) fn literal_quoted(text: &str) -> String {
    format!("'{}'", text.replace('\'', "''"))
}

#[derive(Clone)]
pub struct Connection {
    pub(super) connection: Arc<Mutex<oracledb::Connection>>,
    /// The resolved server config, kept for the sessions opened beside this
    /// one, as MySQL's is (hard rule 4: nothing above `src/db/` may learn why).
    server: ServerConfig,
    /// How `server.database` is named in the connect string, as the profile
    /// asked: a SID spells `host:port:sid`, a service `host:port/service`.
    sid: bool,
    /// Held so the tunnel outlives every clone, as MySQL's does.
    tunnel: Option<Arc<Tunnel>>,
    /// The statements the profile's startup script came to, replayed on every
    /// session opened for the user.
    startup: Arc<[String]>,
}

impl Connection {
    pub fn open(oracle: &OracleConfig) -> Result<Self, DbError> {
        // Hard rule 6: a mode the driver cannot honour is refused by name
        // rather than weakened quietly. The beta driver exposes no way to ask
        // for TLS, so plaintext is all `disable` and `prefer` can honestly mean.
        let server = &oracle.server;
        match server.sslmode {
            SslMode::Disable | SslMode::Prefer => {}
            other => {
                return Err(plain_error(format!(
                    "sslmode={} cannot be honoured: this Oracle driver has no TLS configuration \
                     surface yet. Use sslmode=disable or prefer for a plaintext connection.",
                    other.as_str()
                )));
            }
        }
        tunnel::tunnelled(server, DEFAULT_PORT, |tunnel| {
            let connection = connect(server, oracle.sid, tunnel.as_deref())?;
            Ok(Self {
                connection: Arc::new(Mutex::new(connection)),
                server: server.clone(),
                sid: oracle.sid,
                tunnel,
                startup: Arc::default(),
            })
        })
    }

    /// The connect string as the thin driver spells it: `host:port/service`,
    /// or `host:port:sid` when the profile connects by SID. Where a tunnel
    /// forwards the port, the tunnel's own loopback address is dialled in the
    /// host's place -- the same rewrite every tunnelled engine does.
    fn connect_string(
        server: &ServerConfig,
        sid: bool,
        tunnel: Option<&Tunnel>,
    ) -> Result<String, DbError> {
        let (host, port) = match tunnel {
            Some(tunnel) => {
                let dial = tunnel.dial()?;
                (dial.ip().to_string(), dial.port())
            }
            None => (server.host.clone(), server.port.unwrap_or(DEFAULT_PORT)),
        };
        let separator = if sid { ':' } else { '/' };
        Ok(format!("{host}:{port}{separator}{}", server.database))
    }

    /// Runs `statements` now on this session and keeps them for every session
    /// opened beside it, as MySQL's does. The first error stops the rest.
    pub fn with_startup(mut self, statements: Vec<String>) -> Result<Self, DbError> {
        {
            let connection = lock(&self.connection)?;
            for statement in &statements {
                connection
                    .execute(statement, &[])
                    .map_err(|error| query_error(&error))?;
            }
        }
        self.startup = statements.into();
        Ok(self)
    }

    /// A second session, for a statement to run beside this one's; see
    /// [`super::Connection::query_alongside`]. It shares nothing mutable with
    /// this one: Oracle sessions have no state a sibling may borrow.
    pub fn alongside(&self) -> Result<Self, DbError> {
        let connection = connect(&self.server, self.sid, self.tunnel.as_deref())?;
        for statement in self.startup.iter() {
            connection
                .execute(statement, &[])
                .map_err(|error| query_error(&error))?;
        }
        Ok(Self {
            connection: Arc::new(Mutex::new(connection)),
            server: self.server.clone(),
            sid: self.sid,
            tunnel: self.tunnel.clone(),
            startup: self.startup.clone(),
        })
    }

    pub fn is_lost(&self) -> bool {
        self.connection
            .lock()
            .map_or(true, |connection| connection.ping().is_err())
    }

    /// One round trip, as MySQL's is: a statement holding the connection is
    /// the session in use, so the ping is skipped rather than queued behind it.
    pub fn ping(&self) -> Result<(), DbError> {
        let connection = match self.connection.try_lock() {
            Ok(connection) => connection,
            Err(std::sync::TryLockError::WouldBlock) => return Ok(()),
            Err(std::sync::TryLockError::Poisoned(_)) => {
                return Err(plain_error("The connection is closed.".into()));
            }
        };
        connection.ping().map_err(|error| query_error(&error))
    }

    /// Nothing the beta driver exposes can stop a statement once it is
    /// running: the wire-protocol interrupt is internal to the driver's own
    /// call-timeout recovery. Said rather than hidden, since a Cancel that
    /// silently does nothing would read as a stopped statement that is still
    /// running.
    pub fn cancel(&self) -> Result<(), DbError> {
        Err(plain_error(CANCEL_UNSUPPORTED.into()))
    }

    /// Run one statement verbatim, keeping what `fetch` asks for of its rows;
    /// see [`super::Connection::query`]. The SQL is never rewritten.
    pub fn query(&self, sql: &str, fetch: Fetch) -> Result<QueryResult, DbError> {
        let mut result = self.run(sql, fetch)?;
        result.edit = self.edit_target(sql, &result.columns);
        Ok(result)
    }

    /// Where the rows of one plain table read write back to: Oracle's answer
    /// is the `ROWID` the read projected, which names a row exactly -- no
    /// primary key is looked up, no value is ever compared, and the
    /// empty-string-is-NULL collapse never applies. Anything else stays
    /// read-only: there is no provenance in the driver's metadata, so a read
    /// that is not one table's rows cannot name one row of anything.
    fn edit_target(&self, sql: &str, columns: &[Column]) -> Option<super::EditTarget> {
        let (read, _shadows) = crate::sql::table_read_or_why(super::Engine::Oracle, sql).ok()?;
        let rowid_at = columns
            .iter()
            .position(|column| column.name.eq_ignore_ascii_case("ROWID"))?;
        // The table the read names, qualified as written: one dotted part
        // reads the session user's schema, two read schema.table.
        let (schema, table) = match read.table.as_slice() {
            [table] => (self.server.user.to_uppercase(), table.clone()),
            [schema, table] => (schema.clone(), table.clone()),
            _ => return None,
        };
        // The result columns walk the select list in order: a column or a
        // wildcard names the table's own column the cursor says it is, and
        // anything computed names nothing a write could land on. The cursor
        // rather than the written name is trusted because Oracle answers the
        // real column's name for a plain projection, quoted case included.
        let every_count = read
            .columns
            .iter()
            .filter(|projected| matches!(projected, crate::sql::Projected::Every))
            .count();
        if every_count > 1 {
            return None;
        }
        let fixed = read.columns.len() - every_count;
        let expanded = match every_count {
            1 => columns.len().checked_sub(fixed)?,
            0 if fixed == columns.len() => 0,
            _ => return None,
        };
        let mut mapped: Vec<Option<String>> = Vec::with_capacity(columns.len());
        let mut at = 0usize;
        for projected in &read.columns {
            match projected {
                crate::sql::Projected::Column(_) => {
                    mapped.push(Some(columns[at].name.clone()));
                    at += 1;
                }
                crate::sql::Projected::Computed => {
                    mapped.push(None);
                    at += 1;
                }
                crate::sql::Projected::Every => {
                    for _ in 0..expanded {
                        mapped.push(Some(columns[at].name.clone()));
                        at += 1;
                    }
                }
            }
        }
        if mapped.len() != columns.len() {
            return None;
        }
        // The rowid names no writable column, but it is not a duplicate for
        // naming the row either; every other name may appear only once, or a
        // write to it could land on either of two columns.
        let mut seen: Vec<&str> = Vec::new();
        for (index, name) in mapped.iter().enumerate() {
            let Some(name) = name.as_deref() else {
                continue;
            };
            if index == rowid_at {
                continue;
            }
            if seen.contains(&name) {
                return None;
            }
            seen.push(name);
        }
        Some(super::EditTarget {
            schema,
            table,
            columns: mapped,
            keys: vec![rowid_at],
            row_match: super::RowMatch::Key,
            update: super::UpdateSpelling::Update,
        })
    }

    /// The verified apply: the shared machine driven over Oracle's own
    /// transaction. `BEGIN` needs no sending -- an Oracle transaction opens
    /// itself at the first statement, so the bracket is a no-op here -- while
    /// `COMMIT` and `ROLLBACK` are Oracle's own spellings and go as they are.
    /// ponytail: a transaction of the user's already open is not detected
    /// (the driver answers no state for it), so an apply sent inside one
    /// would join it rather than refuse; the draft path is the reviewed one.
    pub fn apply_verified(
        &self,
        steps: &[super::VerifiedStep],
        proceed: &dyn Fn() -> bool,
    ) -> super::ApplyOutcome {
        let mut send = |sql: &str, sending: super::Sending| {
            if sending == super::Sending::Open && sql == "BEGIN" {
                return Ok(QueryResult::default());
            }
            if sending == super::Sending::Abandon {
                return Ok(QueryResult::default());
            }
            // A read is gated in the `LIMIT` spelling the grammar reads, and
            // sent in Oracle's, as a preview is: Oracle answers `LIMIT` with
            // ORA-00933 rather than rows.
            let sql = match sending {
                super::Sending::Read => crate::sql::paged(super::Engine::Oracle, sql, &[])
                    .map(std::borrow::Cow::Owned)
                    .unwrap_or(std::borrow::Cow::Borrowed(sql)),
                _ => std::borrow::Cow::Borrowed(sql),
            };
            self.run(&sql, Fetch::default())
        };
        super::run_verified(
            super::Engine::Oracle,
            steps,
            &mut send,
            proceed,
            &|_| false,
            &|_| false,
        )
    }

    fn run(&self, sql: &str, fetch: Fetch) -> Result<QueryResult, DbError> {
        let started = std::time::Instant::now();
        let connection = lock(&self.connection)?;
        let hold = fetch.hold()?;
        let result = run_on(&connection, sql, fetch);
        drop(hold);
        drop(connection);
        result.map(|mut result| {
            result.elapsed = started.elapsed();
            result
        })
    }

    /// Oracle's catalog: schemas the instance's users make, minus the ones
    /// Oracle itself maintains, each with its tables, views and materialized
    /// views. `shown` narrows nothing here -- the narrowing is applied to the
    /// assembled catalog, as it is for the engines whose read is one pass.
    pub fn catalog(&self, _shown: &Shown) -> Result<Catalog, DbError> {
        let result = self.run(
            "SELECT owner, object_name, object_type \
             FROM all_objects \
             WHERE object_type IN ('TABLE', 'VIEW', 'MATERIALIZED VIEW') \
             AND owner IN (SELECT username FROM all_users WHERE oracle_maintained = 'N') \
             ORDER BY owner, object_name",
            Fetch::default(),
        )?;
        let mut schemas: Vec<Schema> = Vec::new();
        for row in &result.rows {
            let owner = cell_req(&result, row, "owner")?;
            let name = cell_req(&result, row, "object_name")?;
            let kind = match cell_req(&result, row, "object_type")? {
                "TABLE" => RelationKind::Table,
                "VIEW" => RelationKind::View,
                "MATERIALIZED VIEW" => RelationKind::MaterializedView,
                other => return Err(super::unexpected_catalog_value("object type", other)),
            };
            let schema = match schemas.iter_mut().find(|schema| schema.name == owner) {
                Some(schema) => schema,
                None => {
                    schemas.push(Schema {
                        name: owner.to_string(),
                        relations: Vec::new(),
                        routines: Vec::new(),
                        sequences: Vec::new(),
                    });
                    schemas.last_mut().expect("just pushed")
                }
            };
            schema.relations.push(Relation {
                name: name.to_string(),
                kind,
                partition_of: None,
                size: None,
                rows: None,
            });
        }
        Ok(Catalog {
            schemas,
            ..Catalog::default()
        })
    }

    /// The second half of the catalog: the PL/SQL objects and the sequences.
    /// A package lists once, its definition the spec's DDL and the body's
    /// joined by the `/` line the object's editing surface compiles them
    /// through; the members inside are never objects of their own here.
    /// ponytail: one round trip per object for the DDL, where the objects of
    /// a schema could be one query of `GET_DDL` calls keyed the same way and
    /// matched back in memory; that batch is the upgrade path when a schema
    /// of a thousand objects hurts.
    pub fn routines(&self, _shown: &Shown) -> Result<Catalog, DbError> {
        let mut catalog = self.routine_list()?;
        self.job_list(&mut catalog)?;
        self.sequence_list(&mut catalog)?;
        Ok(catalog)
    }

    fn routine_list(&self) -> Result<Catalog, DbError> {
        let list = self.run(
            "SELECT owner, object_name, object_type \
             FROM all_objects \
             WHERE object_type IN ('PROCEDURE', 'FUNCTION', 'PACKAGE', 'PACKAGE BODY', 'TRIGGER') \
             AND owner IN (SELECT username FROM all_users WHERE oracle_maintained = 'N') \
             ORDER BY owner, object_name",
            Fetch::default(),
        )?;
        // A package body is not an object of its own in the tree: it joins
        // its spec's definition when the tab opens. The definition itself is
        // not read here — one `DBMS_METADATA` round trip per object would
        // keep a schema of a thousand procedures loading for minutes, so the
        // catalog carries names only and `routine_ddl` answers the rest.
        let mut schemas: Vec<Schema> = Vec::new();
        for row in &list.rows {
            let owner = cell_req(&list, row, "owner")?.to_string();
            let name = cell_req(&list, row, "object_name")?.to_string();
            let object_type = cell_req(&list, row, "object_type")?;
            let kind = match object_type {
                "PROCEDURE" => RoutineKind::Procedure,
                "FUNCTION" => RoutineKind::Function,
                "PACKAGE" => RoutineKind::Package,
                "TRIGGER" => RoutineKind::Trigger,
                "PACKAGE BODY" => continue,
                other => return Err(super::unexpected_catalog_value("object type", other)),
            };
            let schema = match schemas.iter_mut().find(|schema| schema.name == owner) {
                Some(schema) => schema,
                None => {
                    schemas.push(Schema {
                        name: owner.clone(),
                        relations: Vec::new(),
                        routines: Vec::new(),
                        sequences: Vec::new(),
                    });
                    schemas.last_mut().expect("just pushed")
                }
            };
            schema.routines.push(Routine {
                name,
                kind,
                identity_arguments: String::new(),
                result_type: String::new(),
                language: "PL/SQL".into(),
                definition: String::new(),
            });
        }
        Ok(Catalog {
            schemas,
            ..Catalog::default()
        })
    }

    /// The object's own source as the server stores it, read when its tab
    /// opens rather than in the catalog's pass. A package answers spec and
    /// body together, the body compiling as a unit of its own after the
    /// spec with `/` the boundary the splitter reads; `DBMS_METADATA`'s
    /// spelling of a unit is not `ALL_OBJECTS`': the spec is
    /// `PACKAGE_SPEC`, and `PACKAGE` would answer spec and body in one text
    /// the boundary could not be counted in. A job's is the
    /// `DBMS_SCHEDULER.CREATE_JOB` block the editing surface shows and runs
    /// as the anonymous block it is.
    pub fn routine_ddl(
        &self,
        schema: &str,
        kind: RoutineKind,
        name: &str,
    ) -> Result<String, DbError> {
        if kind == RoutineKind::Job {
            return self.object_ddl("PROCOBJ", schema, name);
        }
        let ddl_type = match kind {
            RoutineKind::Package => "PACKAGE_SPEC",
            RoutineKind::Procedure => "PROCEDURE",
            RoutineKind::Function => "FUNCTION",
            RoutineKind::Trigger => "TRIGGER",
            RoutineKind::Job => unreachable!("answered above"),
        };
        let mut definition = self
            .object_ddl(ddl_type, schema, name)
            .or_else(|_| self.source_text(schema, name, ddl_type))?;
        if kind == RoutineKind::Package {
            // A body that is not there (invalid or dropped) answers as an
            // error, which is the body's absence rather than the read's
            // failure.
            let body = self
                .object_ddl("PACKAGE_BODY", schema, name)
                .or_else(|_| self.source_text(schema, name, "PACKAGE BODY"))
                .unwrap_or_default();
            if !body.is_empty() {
                definition.push_str("\n/\n\n");
                definition.push_str(&body);
            }
        }
        Ok(definition)
    }

    /// The object's source lines as `ALL_SOURCE` stores them, with the
    /// `CREATE OR REPLACE` the dictionary never keeps put back in front, so
    /// the text compiles back as it reads. This is the read for an object
    /// the user may see but not read metadata for: `DBMS_METADATA` refuses
    /// another schema's objects where `ALL_SOURCE` answers whatever the user
    /// can reach, which is how a developer reads the schema their
    /// application deploys into. A trigger's lines are its body only, the
    /// firing clause lives in `ALL_TRIGGERS` and is not rebuilt here, so a
    /// trigger `DBMS_METADATA` may not read stays empty rather than
    /// compiling back wrong.
    fn source_text(&self, schema: &str, name: &str, object_type: &str) -> Result<String, DbError> {
        if object_type == "TRIGGER" {
            return Ok(String::new());
        }
        let source_type = if object_type == "PACKAGE_SPEC" {
            "PACKAGE"
        } else {
            object_type
        };
        let result = self.run(
            &format!(
                "SELECT text FROM all_source \
                 WHERE owner = {} AND name = {} AND type = {} \
                 ORDER BY line",
                literal_quoted(schema),
                literal_quoted(name),
                literal_quoted(source_type)
            ),
            Fetch::default(),
        )?;
        let mut body = String::new();
        for row in &result.rows {
            body.push_str(cell_req(&result, row, "text")?);
        }
        if body.is_empty() {
            return Ok(String::new());
        }
        Ok(format!("CREATE OR REPLACE {body}"))
    }

    /// The procedure or function's parameters as `ALL_ARGUMENTS` describes
    /// them, in call order. Only standalone routines run here; a package's
    /// members answer with it empty, since the catalog does not break a
    /// package into them. Overloads share one object name: the first one's
    /// parameters answer, which is what the run form offers.
    pub fn routine_arguments(
        &self,
        schema: &str,
        kind: RoutineKind,
        name: &str,
    ) -> Result<Vec<RoutineArgument>, DbError> {
        if !matches!(kind, RoutineKind::Procedure | RoutineKind::Function) {
            return Ok(Vec::new());
        }
        let result = self.run(
            &format!(
                "SELECT argument_name, position, in_out, data_type, defaulted, overload \
                 FROM all_arguments \
                 WHERE owner = {} AND object_name = {} AND package_name IS NULL \
                 ORDER BY sequence",
                literal_quoted(schema),
                literal_quoted(name)
            ),
            Fetch::default(),
        )?;
        let mut arguments = Vec::new();
        let mut overload: Option<String> = None;
        for row in &result.rows {
            let this_overload = cell_opt(&result, row, "overload")
                .ok()
                .flatten()
                .unwrap_or_default()
                .to_string();
            match &overload {
                Some(chosen) if *chosen != this_overload => continue,
                None => overload = Some(this_overload),
                _ => {}
            }
            let position: usize = cell_req(&result, row, "position")?.parse().unwrap_or(0);
            let in_out = cell_req(&result, row, "in_out")?;
            let direction = if position == 0 {
                RoutineDirection::Return
            } else {
                match in_out {
                    "IN" => RoutineDirection::In,
                    "OUT" => RoutineDirection::Out,
                    "IN/OUT" | "IN OUT" => RoutineDirection::InOut,
                    _ => RoutineDirection::In,
                }
            };
            arguments.push(RoutineArgument {
                name: cell_opt(&result, row, "argument_name")
                    .ok()
                    .flatten()
                    .unwrap_or_default()
                    .to_string(),
                position,
                direction,
                data_type: cell_opt(&result, row, "data_type")
                    .ok()
                    .flatten()
                    .unwrap_or_default()
                    .to_string(),
                defaulted: cell_opt(&result, row, "defaulted")
                    .ok()
                    .flatten()
                    .unwrap_or_default()
                    == "Y",
            });
        }
        Ok(arguments)
    }

    /// Run the procedure or function and read back what there is to read:
    /// every `OUT` and `IN OUT` argument, the function's return, and the
    /// run's `DBMS_OUTPUT` lines. The call is one anonymous block, so the
    /// output capture and the readbacks cost no round trips of their own.
    /// Every argument goes in and comes out as text: inputs convert in the
    /// assignments the block opens with, outputs through `TO_CHAR`, since
    /// the run's answers are for showing.
    ///
    /// The binds are positional and the driver ties them to the placeholders
    /// in the order the placeholders first appear, so the block is written
    /// with the input assignments first, the call next and the readbacks
    /// last, all in argument order, and the values line up the same way.
    pub fn execute_routine(
        &self,
        schema: &str,
        kind: RoutineKind,
        name: &str,
        arguments: &[RoutineArgument],
        inputs: &[String],
    ) -> Result<RoutineRun, DbError> {
        let started = std::time::Instant::now();
        let scalar = |data_type: &str| {
            matches!(
                data_type,
                "VARCHAR2"
                    | "VARCHAR"
                    | "CHAR"
                    | "NVARCHAR2"
                    | "NCHAR"
                    | "NUMBER"
                    | "INTEGER"
                    | "INT"
                    | "SMALLINT"
                    | "DECIMAL"
                    | "NUMERIC"
                    | "BINARY_INTEGER"
                    | "PLS_INTEGER"
                    | "NATURAL"
                    | "POSITIVE"
                    | "FLOAT"
                    | "BINARY_FLOAT"
                    | "BINARY_DOUBLE"
                    | "DATE"
                    | "TIMESTAMP"
                    | "TIMESTAMP WITH TIME ZONE"
                    | "TIMESTAMP WITH LOCAL TIME ZONE"
                    | "BOOLEAN"
            )
        };
        let mut declare = String::new();
        let mut assign_in = String::new();
        let mut call_args = String::new();
        let mut readback = String::new();
        let mut values: Vec<String> = Vec::new();
        let mut outs: Vec<(String, usize)> = Vec::new();
        let mut bind = 0usize;
        // The run refuses an argument it cannot spell rather than guess at a
        // conversion: object types, records and cursor references have no
        // text spelling a form could offer.
        for argument in arguments {
            if !scalar(&argument.data_type) {
                return Err(super::plain_error(format!(
                    "Parameter {} is a {}, which the run form cannot take.",
                    argument.name, argument.data_type
                )));
            }
        }
        let declaration_type = |data_type: &str| {
            if matches!(
                data_type,
                "VARCHAR2" | "VARCHAR" | "CHAR" | "NVARCHAR2" | "NCHAR"
            ) {
                "VARCHAR2(32767)".to_string()
            } else {
                data_type.to_string()
            }
        };
        // The inputs are parallel to the arguments that take one, not to the
        // whole list: a pure `OUT` has no field in the form.
        let mut input_at = 0usize;
        let mut return_argument: Option<&RoutineArgument> = None;
        for argument in arguments {
            let takes_input = matches!(
                argument.direction,
                RoutineDirection::In | RoutineDirection::InOut
            );
            let input = if takes_input {
                let held = inputs
                    .get(input_at)
                    .map(|input| input.as_str())
                    .unwrap_or("");
                input_at += 1;
                held
            } else {
                ""
            };
            if argument.direction == RoutineDirection::Return {
                return_argument = Some(argument);
                declare.push_str(&format!(
                    "  v0 {};
",
                    declaration_type(&argument.data_type)
                ));
                continue;
            }
            declare.push_str(&format!(
                "  v{} {};
",
                argument.position,
                declaration_type(&argument.data_type)
            ));
            let omitted = input.is_empty() && argument.defaulted && takes_input;
            if !omitted {
                if !call_args.is_empty() {
                    call_args.push_str(", ");
                }
                call_args.push_str(&format!("{} => v{}", argument.name, argument.position));
            }
            if takes_input && !omitted {
                bind += 1;
                assign_in.push_str(&format!(
                    "  v{} := :{};
",
                    argument.position, bind
                ));
                values.push(input.to_string());
            }
        }
        for argument in arguments.iter() {
            let reads_back = matches!(
                argument.direction,
                RoutineDirection::Out | RoutineDirection::InOut
            );
            if !reads_back {
                continue;
            }
            bind += 1;
            readback.push_str(&format!(
                "  :{} := TO_CHAR(v{});
",
                bind, argument.position
            ));
            values.push(" ".repeat(32767));
            outs.push((argument.name.clone(), values.len() - 1));
        }
        if let Some(argument) = return_argument {
            bind += 1;
            readback.push_str(&format!(
                "  :{} := TO_CHAR(v0);
",
                bind
            ));
            values.push(" ".repeat(32767));
            outs.push(("RETURN".to_string(), values.len() - 1));
            let _ = argument;
        }
        bind += 1;
        let output_bind = bind;
        values.push(" ".repeat(32767));
        let call = if matches!(kind, RoutineKind::Function) {
            "v0 := ".to_string()
        } else {
            String::new()
        };
        // Oracle spells a call without arguments with no parentheses at all:
        // `name()` is a syntax error there, and every argument left out for
        // its default lands here too.
        let parens = if call_args.is_empty() {
            String::new()
        } else {
            format!("({call_args})")
        };
        let quoted_schema = schema.replace('"', "\"\"");
        let quoted_name = name.replace('"', "\"\"");
        let block = format!(
            "DECLARE\n{declare}  v_dbo VARCHAR2(32767);\n  v_line VARCHAR2(32767);\n  v_status INTEGER;\n\
             BEGIN\n{assign_in}  DBMS_OUTPUT.ENABLE(1000000);\n  \
             {call}\"{quoted_schema}\".\"{quoted_name}\"{parens};\n{readback}  \
             LOOP\n    DBMS_OUTPUT.GET_LINE(v_line, v_status);\n    EXIT WHEN v_status != 0;\n    \
             v_dbo := v_dbo || v_line || CHR(10);\n  END LOOP;\n  :{output_bind} := v_dbo;\nEND;",
        );
        let connection = lock(&self.connection)?;
        let refs: Vec<&dyn oracledb::ToDbValue> = values
            .iter()
            .map(|value| value as &dyn oracledb::ToDbValue)
            .collect();
        let mut executed = connection
            .execute(&block, &refs)
            .map_err(|error| query_error(&error))?;
        drop(connection);
        let row = executed.out_bind_data();
        // The readback row carries the binds the block wrote, in the order
        // the write placeholders appear: the arguments first, the output
        // capture last.
        let total_outs = outs.len();
        let outs = outs
            .into_iter()
            .enumerate()
            .map(|(out_index, (name, _))| {
                let value: Option<String> = row.get(out_index).unwrap_or_default();
                (name, value)
            })
            .collect();
        let output: String = row.get(total_outs).unwrap_or_default();
        Ok(RoutineRun {
            outs,
            output,
            elapsed: started.elapsed(),
        })
    }

    /// The scheduler jobs, read as routines of their own kind. A job is not
    /// in `ALL_OBJECTS`; its DDL is a `DBMS_SCHEDULER.CREATE_JOB` call the
    /// editing surface shows and runs as the anonymous block it is.
    fn job_list(&self, catalog: &mut Catalog) -> Result<(), DbError> {
        let list = self.run(
            "SELECT owner, job_name \
             FROM all_scheduler_jobs \
             WHERE owner IN (SELECT username FROM all_users WHERE oracle_maintained = 'N') \
             ORDER BY owner, job_name",
            Fetch::default(),
        )?;
        for row in &list.rows {
            let owner = cell_req(&list, row, "owner")?.to_string();
            let name = cell_req(&list, row, "job_name")?.to_string();
            let schema = match catalog
                .schemas
                .iter_mut()
                .find(|schema| schema.name == owner)
            {
                Some(schema) => schema,
                None => {
                    catalog.schemas.push(Schema {
                        name: owner.clone(),
                        relations: Vec::new(),
                        routines: Vec::new(),
                        sequences: Vec::new(),
                    });
                    catalog.schemas.last_mut().expect("just pushed")
                }
            };
            schema.routines.push(Routine {
                name,
                kind: RoutineKind::Job,
                identity_arguments: String::new(),
                result_type: String::new(),
                language: "PL/SQL".into(),
                definition: String::new(),
            });
        }
        Ok(())
    }

    /// An object's DDL as `DBMS_METADATA` renders it: the full
    /// `CREATE OR REPLACE` for a PL/SQL object, the scheduler block for a
    /// job, so the text an object tab opens on is the text a compile sends
    /// back. An object the user may not read metadata for is an error the
    /// caller drops to an empty definition, as an unreadable source was.
    fn object_ddl(&self, object_type: &str, owner: &str, name: &str) -> Result<String, DbError> {
        let result = self.run(
            &format!(
                "SELECT DBMS_METADATA.GET_DDL('{}', {}, {}) AS ddl FROM dual",
                object_type,
                literal_quoted(name),
                literal_quoted(owner)
            ),
            Fetch::default(),
        )?;
        Ok(result
            .rows
            .first()
            .and_then(|row| cell_opt(&result, row, "ddl").ok().flatten())
            .unwrap_or_default()
            .to_string())
    }

    fn sequence_list(&self, catalog: &mut Catalog) -> Result<(), DbError> {
        let result = self.run(
            "SELECT sequence_owner, sequence_name \
             FROM all_sequences \
             WHERE sequence_owner IN (SELECT username FROM all_users WHERE oracle_maintained = 'N') \
             ORDER BY sequence_owner, sequence_name",
            Fetch::default(),
        )?;
        for row in &result.rows {
            let owner = cell_req(&result, row, "sequence_owner")?;
            let name = cell_req(&result, row, "sequence_name")?;
            match catalog
                .schemas
                .iter_mut()
                .find(|schema| schema.name == owner)
            {
                Some(schema) => schema.sequences.push(name.to_string()),
                None => catalog.schemas.push(Schema {
                    name: owner.to_string(),
                    relations: Vec::new(),
                    routines: Vec::new(),
                    sequences: vec![name.to_string()],
                }),
            }
        }
        Ok(())
    }

    /// On-disk bytes and row estimates, from the segment sizes and the
    /// statistics Oracle's own planner uses, which is what "estimate" means here.
    pub fn sizes(&self, _shown: &Shown) -> Result<Sizes, DbError> {
        let result = self.run(
            "SELECT t.owner, t.table_name, t.num_rows, \
             (SELECT SUM(s.bytes) FROM all_segments s \
              WHERE s.owner = t.owner AND s.segment_name = t.table_name) AS segment_bytes \
             FROM all_tables t \
             WHERE t.owner IN (SELECT username FROM all_users WHERE oracle_maintained = 'N')",
            Fetch::default(),
        )?;
        let mut sizes = Sizes::default();
        for row in &result.rows {
            let owner = cell_req(&result, row, "owner")?;
            let table = cell_req(&result, row, "table_name")?;
            let rows = cell_opt(&result, row, "num_rows")?.and_then(|n| n.parse().ok());
            let size = cell_opt(&result, row, "segment_bytes")?.and_then(|n| n.parse().ok());
            sizes
                .entry(owner.to_string())
                .or_default()
                .insert(table.to_string(), Statistics { size, rows });
        }
        Ok(sizes)
    }

    pub fn sizes_of(&self, schemas: &[String]) -> Result<Sizes, DbError> {
        // The one-pass read is small enough on Oracle that narrowing it is not
        // worth a second spelling: same answer, filtered.
        let sizes = self.sizes(&Shown::default())?;
        Ok(sizes
            .into_iter()
            .filter(|(schema, _)| schemas.contains(schema))
            .collect())
    }

    /// The single-column foreign keys of other relations pointing at this one.
    pub fn references(&self, schema: &str, relation: &str) -> Result<Vec<IncomingKey>, DbError> {
        let result = self.run(
            &format!(
                "SELECT c.owner, c.table_name, c.constraint_name, cc.column_name, pc.column_name AS referenced_column \
                 FROM all_constraints c \
                 JOIN all_cons_columns cc ON cc.owner = c.owner AND cc.constraint_name = c.constraint_name \
                 JOIN all_constraints r ON r.owner = c.r_owner AND r.constraint_name = c.r_constraint_name \
                 JOIN all_cons_columns pc ON pc.owner = r.owner AND pc.constraint_name = r.constraint_name \
                     AND pc.position = cc.position \
                 WHERE c.constraint_type = 'R' AND r.owner = {} AND r.table_name = {} \
                 AND c.owner IN (SELECT username FROM all_users WHERE oracle_maintained = 'N')",
                literal_quoted(schema),
                literal_quoted(relation)
            ),
            Fetch::default(),
        )?;
        // Rows arrive one per key column, position by position; a key is its
        // constraint, so the columns of one constraint gather into one key.
        let mut keys: Vec<(String, IncomingKey)> = Vec::new();
        for row in &result.rows {
            let schema = cell_req(&result, row, "owner")?.to_string();
            let table = cell_req(&result, row, "table_name")?.to_string();
            let constraint = cell_req(&result, row, "constraint_name")?.to_string();
            let column = cell_req(&result, row, "column_name")?.to_string();
            let referenced_column = cell_req(&result, row, "referenced_column")?.to_string();
            match keys.iter_mut().find(|(name, _)| *name == constraint) {
                Some((_, key)) => {
                    key.columns.push(column);
                    key.referenced_columns.push(referenced_column);
                }
                None => keys.push((
                    constraint,
                    IncomingKey {
                        schema,
                        table,
                        columns: vec![column],
                        referenced_columns: vec![referenced_column],
                    },
                )),
            }
        }
        Ok(keys.into_iter().map(|(_, key)| key).collect())
    }

    /// One relation's columns, indexes, constraints and foreign keys, read
    /// from the data dictionary in three passes.
    pub fn structure(&self, schema: &str, relation: &str) -> Result<Structure, DbError> {
        let owner = literal_quoted(schema);
        let table = literal_quoted(relation);
        let columns_result = self.run(
            &format!(
                "SELECT column_name, data_type, data_length, data_precision, data_scale, \
                 nullable, data_default, char_length \
                 FROM all_tab_columns \
                 WHERE owner = {owner} AND table_name = {table} \
                 ORDER BY column_id"
            ),
            Fetch::default(),
        )?;
        let mut columns = Vec::new();
        for row in &columns_result.rows {
            let name = cell_req(&columns_result, row, "column_name")?.to_string();
            let data_type = oracle_type_rendered(&columns_result, row)?;
            let nullable = cell_req(&columns_result, row, "nullable")? == "Y";
            let default = cell_opt(&columns_result, row, "data_default")?
                .map(|text| text.trim().to_string())
                .filter(|text| !text.is_empty());
            columns.push(ColumnDefinition {
                name,
                data_type,
                nullable,
                default,
                comment: None,
            });
        }
        let constraints_result = self.run(
            &format!(
                "SELECT constraint_name, constraint_type, search_condition \
                 FROM all_constraints \
                 WHERE owner = {owner} AND table_name = {table} \
                 ORDER BY constraint_name"
            ),
            Fetch::default(),
        )?;
        let mut constraints = Vec::new();
        let mut foreign_keys = Vec::new();
        for row in &constraints_result.rows {
            let name = cell_req(&constraints_result, row, "constraint_name")?.to_string();
            let kind = cell_req(&constraints_result, row, "constraint_type")?;
            match kind {
                "P" | "U" => {
                    let columns_text = self.constraint_columns(schema, relation, &name)?.join(", ");
                    let prefix = if kind == "P" { "PRIMARY KEY" } else { "UNIQUE" };
                    constraints.push(NamedDefinition {
                        name,
                        definition: format!("{prefix} ({columns_text})"),
                    });
                }
                "C" => {
                    let condition = cell_opt(&constraints_result, row, "search_condition")?
                        .unwrap_or("")
                        .trim()
                        .to_string();
                    // A NOT NULL check is what every nullable = 'N' already
                    // says beside its column; listing it again as a constraint
                    // is noise the structure tab does not need.
                    if !condition.ends_with("IS NOT NULL") {
                        constraints.push(NamedDefinition {
                            name,
                            definition: format!("CHECK ({condition})"),
                        });
                    }
                }
                "R" => {
                    let columns_list = self.constraint_columns(schema, relation, &name)?;
                    if let Some((r_schema, r_table, r_columns)) =
                        self.referenced_constraint(schema, &name)?
                    {
                        for (index, column) in columns_list.iter().enumerate() {
                            if let Some(r_column) = r_columns.get(index) {
                                foreign_keys.push(ForeignKey {
                                    column: column.clone(),
                                    referenced_schema: r_schema.clone(),
                                    referenced_table: r_table.clone(),
                                    referenced_column: r_column.clone(),
                                });
                            }
                        }
                        constraints.push(NamedDefinition {
                            name,
                            definition: format!(
                                "FOREIGN KEY ({}) REFERENCES {}",
                                columns_list.join(", "),
                                r_table
                            ),
                        });
                    }
                }
                _ => {}
            }
        }
        let indexes_result = self.run(
            &format!(
                "SELECT i.index_name, i.uniqueness, \
                 (SELECT LISTAGG(c.column_name, ', ') WITHIN GROUP (ORDER BY c.column_position) \
                  FROM all_ind_columns c WHERE c.index_owner = i.owner AND c.index_name = i.index_name \
                  AND c.table_owner = i.table_owner AND c.table_name = i.table_name) AS columns_text \
                 FROM all_indexes i \
                 WHERE i.table_owner = {owner} AND i.table_name = {table} \
                 ORDER BY i.index_name"
            ),
            Fetch::default(),
        )?;
        let mut indexes = Vec::new();
        for row in &indexes_result.rows {
            let name = cell_req(&indexes_result, row, "index_name")?.to_string();
            let unique = cell_req(&indexes_result, row, "uniqueness")? == "UNIQUE";
            let columns_text = cell_opt(&indexes_result, row, "columns_text")?
                .unwrap_or("")
                .to_string();
            let columns: Vec<String> = columns_text
                .split(", ")
                .filter(|column| !column.is_empty())
                .map(str::to_string)
                .collect();
            // The index backing a primary key constraint shares the
            // constraint's name on Oracle unless one of them was renamed.
            let kind = if constraints.iter().any(|constraint| {
                constraint.name == name && constraint.definition.starts_with("PRIMARY KEY")
            }) {
                IndexKind::Primary
            } else if unique {
                IndexKind::Unique
            } else {
                IndexKind::Plain
            };
            indexes.push(Index {
                definition: format!(
                    "{}{} ({})",
                    if unique { "UNIQUE " } else { "" },
                    name,
                    columns_text
                ),
                name,
                kind,
                columns,
                predicate: None,
            });
        }
        Ok(Structure {
            columns,
            indexes,
            constraints,
            foreign_keys,
            referenced_by: Vec::new(),
        })
    }

    /// A constraint's columns in position order.
    fn constraint_columns(
        &self,
        schema: &str,
        relation: &str,
        constraint: &str,
    ) -> Result<Vec<String>, DbError> {
        let result = self.run(
            &format!(
                "SELECT column_name FROM all_cons_columns \
                 WHERE owner = {} AND table_name = {} AND constraint_name = {} \
                 ORDER BY position",
                literal_quoted(schema),
                literal_quoted(relation),
                literal_quoted(constraint)
            ),
            Fetch::default(),
        )?;
        result
            .rows
            .iter()
            .map(|row| cell_req(&result, row, "column_name").map(str::to_string))
            .collect()
    }

    /// The schema, table and ordered columns of the constraint a foreign key
    /// references.
    fn referenced_constraint(
        &self,
        schema: &str,
        constraint: &str,
    ) -> Result<Option<(String, String, Vec<String>)>, DbError> {
        let result = self.run(
            &format!(
                "SELECT r.owner, r.table_name, r.constraint_name \
                 FROM all_constraints c \
                 JOIN all_constraints r ON r.owner = c.r_owner AND r.constraint_name = c.r_constraint_name \
                 WHERE c.owner = {} AND c.constraint_name = {}",
                literal_quoted(schema),
                literal_quoted(constraint)
            ),
            Fetch::default(),
        )?;
        let Some(row) = result.rows.first() else {
            return Ok(None);
        };
        let r_owner = cell_req(&result, row, "owner")?.to_string();
        let r_table = cell_req(&result, row, "table_name")?.to_string();
        let r_name = cell_req(&result, row, "constraint_name")?.to_string();
        let columns = self.constraint_columns(&r_owner, &r_table, &r_name)?;
        Ok(Some((r_owner, r_table, columns)))
    }

    /// The `CREATE` statement `DBMS_METADATA` renders for the relation. Its
    /// output arrives inline as a `LONG` (see `run_on`), which is the string
    /// the answer is. Views are `GET_DDL('VIEW', …)` on Oracle, not `TABLE`.
    pub fn ddl(&self, schema: &str, relation: &str, kind: RelationKind) -> Result<String, DbError> {
        let object_type = match kind {
            RelationKind::View => "VIEW",
            RelationKind::MaterializedView => "MATERIALIZED_VIEW",
            _ => "TABLE",
        };
        let result = self.run(
            &format!(
                "SELECT DBMS_METADATA.GET_DDL('{object_type}', {}, {}) AS ddl FROM dual",
                literal_quoted(relation),
                literal_quoted(schema)
            ),
            Fetch::default(),
        )?;
        result
            .rows
            .first()
            .and_then(|row| row.get(0))
            .map(|ddl| format!("{}\n", ddl.trim_end()))
            .ok_or_else(|| plain_error(format!("{schema}.{relation} has no definition to show.")))
    }

    /// The object's `VALID`/`INVALID` in `ALL_OBJECTS` with the compile errors
    /// the server recorded against it, each as its unit (`PACKAGE` or
    /// `PACKAGE BODY` for a package, its own type otherwise), line and
    /// position within the unit, and text. A job is not a compilation unit
    /// and reads nothing. The errors are read rather than inferred from the
    /// compile's own failure because a compile can leave an object invalid
    /// for reasons the run itself never says -- a dropped dependency among
    /// them -- and because warnings compile clean and are still worth showing.
    pub fn compile_errors(
        &self,
        schema: &str,
        kind: RoutineKind,
        name: &str,
    ) -> Result<super::CompileErrors, DbError> {
        let object_type = match kind {
            RoutineKind::Function => "FUNCTION",
            RoutineKind::Procedure => "PROCEDURE",
            RoutineKind::Package => "PACKAGE",
            RoutineKind::Trigger => "TRIGGER",
            RoutineKind::Job => return Ok((String::new(), Vec::new())),
        };
        let status = self.run(
            &format!(
                "SELECT status FROM all_objects \
                 WHERE owner = {} AND object_name = {} AND object_type = '{object_type}'",
                literal_quoted(schema),
                literal_quoted(name)
            ),
            Fetch::default(),
        )?;
        let status = status
            .rows
            .first()
            .and_then(|row| cell_opt(&status, row, "status").ok().flatten())
            .unwrap_or_default()
            .to_string();
        // A package's errors belong to the spec or the body and say which in
        // the row's own type, so the one query reads both.
        let types = match kind {
            RoutineKind::Package => "'PACKAGE', 'PACKAGE BODY'".to_string(),
            _ => format!("'{object_type}'"),
        };
        let errors = self.run(
            &format!(
                "SELECT type, line, position, text FROM all_errors \
                 WHERE owner = {} AND name = {} AND type IN ({}) \
                 ORDER BY type, sequence",
                literal_quoted(schema),
                literal_quoted(name),
                types
            ),
            Fetch::default(),
        )?;
        let mut found = Vec::new();
        for row in &errors.rows {
            let unit = cell_req(&errors, row, "type")?.to_string();
            let line = cell_req(&errors, row, "line")?
                .parse()
                .map_err(|_| super::unexpected_catalog_value("error line", "not a number"))?;
            let position = cell_req(&errors, row, "position")?
                .parse()
                .map_err(|_| super::unexpected_catalog_value("error position", "not a number"))?;
            let text = cell_req(&errors, row, "text")?.to_string();
            found.push((unit, line, position, text));
        }
        Ok((status, found))
    }

    /// A sequence's `CREATE`, the same `DBMS_METADATA` read as a table's with
    /// no table involved.
    pub fn sequence_ddl(&self, schema: &str, name: &str) -> Result<String, DbError> {
        let result = self.run(
            &format!(
                "SELECT DBMS_METADATA.GET_DDL('SEQUENCE', {}, {}) AS ddl FROM dual",
                literal_quoted(name),
                literal_quoted(schema)
            ),
            Fetch::default(),
        )?;
        result
            .rows
            .first()
            .and_then(|row| row.get(0))
            .map(|ddl| format!("{}\n", ddl.trim_end()))
            .ok_or_else(|| plain_error(format!("{schema}.{name} has no definition to show.")))
    }

    /// Oracle connects to one service: there is no list of databases to
    /// answer. The current one is the service the profile named, which is what
    /// a database switcher never offers.
    pub fn databases(&self) -> Result<Databases, DbError> {
        Ok(Databases {
            names: vec![self.server.database.clone()],
            current: Some(self.server.database.clone()),
            left_out: 0,
        })
    }

    pub fn catalog_databases(&self) -> Result<Databases, DbError> {
        self.databases()
    }
}

/// Connect once, plaintext, through the tunnel's loopback address where one
/// forwards the port. The profile's statement timeout is the driver's call
/// timeout, which bounds any call rather than only reads -- closer to
/// MariaDB's answer than to MySQL's, and the only one the driver offers.
fn connect(
    server: &ServerConfig,
    sid: bool,
    tunnel: Option<&Tunnel>,
) -> Result<oracledb::Connection, DbError> {
    let connect_string = Connection::connect_string(server, sid, tunnel)?;
    let config = oracledb::Config::default()
        .set_credentials(&server.user, &server.password)
        .set_connect_string(&connect_string)
        .map_err(|error| query_error(&error))?;
    let connection = oracledb::connect(config).map_err(|error| query_error(&error))?;
    if server.statement_timeout > 0 {
        connection
            .set_call_timeout(Some(std::time::Duration::from_secs(
                server.statement_timeout as u64,
            )))
            .map_err(|error| query_error(&error))?;
    }
    Ok(connection)
}

/// The type as the structure tab shows it: `VARCHAR2(100)`, `NUMBER(10,2)`,
/// `NUMBER` plain where precision and scale are both null, as Oracle renders
/// them itself elsewhere.
fn oracle_type_rendered(result: &QueryResult, row: &Row) -> Result<String, DbError> {
    let base = cell_req(result, row, "data_type")?;
    let rendered = match base {
        "VARCHAR2" | "NVARCHAR2" | "CHAR" | "NCHAR" => {
            let length = cell_opt(result, row, "char_length")?
                .or(cell_opt(result, row, "data_length")?)
                .unwrap_or("0");
            format!("{base}({length})")
        }
        "NUMBER" => {
            match (
                cell_opt(result, row, "data_precision")?,
                cell_opt(result, row, "data_scale")?,
            ) {
                (Some(precision), Some(scale)) if scale != "0" => {
                    format!("NUMBER({precision},{scale})")
                }
                (Some(precision), _) => format!("NUMBER({precision})"),
                _ => "NUMBER".to_string(),
            }
        }
        other => other.to_string(),
    };
    Ok(rendered)
}

/// Oracle folds an unquoted alias upper, which is the case every catalog
/// column here arrives in, so the lookup is by the upper-case spelling of
/// the name the query wrote lower.
fn cell_req<'a>(result: &'a QueryResult, row: &'a Row, column: &str) -> Result<&'a str, DbError> {
    required_cell(result, row, &column.to_ascii_uppercase())
}

/// [`cell_req`] where a NULL is an answer.
fn cell_opt<'a>(
    result: &'a QueryResult,
    row: &'a Row,
    column: &str,
) -> Result<Option<&'a str>, DbError> {
    nullable_cell(result, row, &column.to_ascii_uppercase())
}

/// One statement on a connection already held: rows streamed out of the
/// cursor where the statement reads, a row count where it writes.
///
/// The driver's own first-keyword read decides whether rows come back
/// (`SELECT` and `WITH`); anything else is executed for its row count.
/// ponytail: a statement opened with a parenthesis, `(SELECT …) UNION …`,
/// reads as neither and runs as a non-query, its rows unfetched. Upgrade
/// path: ask the server after prepare, the way the wire protocol already
/// knows, once the driver exposes it.
fn run_on(
    connection: &oracledb::Connection,
    sql: &str,
    fetch: Fetch,
) -> Result<QueryResult, DbError> {
    // No `fetch_lobs`: the name reads backwards. With it the driver hands
    // every LOB over as a locator object no `String` or `Vec<u8>` extraction
    // reads, and `GET_DDL`'s `CLOB` output with it; without it the columns
    // are defined for inline conversion and arrive as `LONG`/`LONG_RAW`
    // text and bytes, which the extraction arms below are written against
    // (verified live against 23ai: `DBMS_METADATA.GET_DDL` arrives as
    // `DB_TYPE_LONG` and reads as a `String`).
    let mut statement = connection
        .statement(sql)
        .map_err(|error| query_error(&error))?
        .build()
        .map_err(|error| query_error(&error))?;
    if statement.is_query() {
        let cursor = statement.query(&[]).map_err(|error| query_error(&error))?;
        read_rows(cursor, fetch)
    } else {
        let executed = statement
            .execute(&[])
            .map_err(|error| query_error(&error))?;
        Ok(QueryResult {
            rows_affected: Some(executed.rows_affected()),
            ..QueryResult::default()
        })
    }
}

/// The cursor's rows, rendered cell by cell as its metadata types them, kept
/// to `fetch`'s limit and fed as they arrive. Rows past the limit of a
/// read-only statement are never read at all: the cursor is dropped, which is
/// the driver closing the server-side cursor it reads from, so a read stopped
/// there cost the server no more than the rows it sent.
fn read_rows(mut cursor: oracledb::Cursor, fetch: Fetch) -> Result<QueryResult, DbError> {
    let metadata: Vec<oracledb::Metadata> = cursor.columns().to_vec();
    let columns: Vec<Column> = metadata
        .iter()
        .map(|column| Column {
            name: column.name().to_string(),
            data_type: Some(column.data_type()),
        })
        .collect();
    let types: Vec<&'static oracledb::DbType> =
        metadata.iter().map(|column| column.db_type()).collect();
    // The types came with the description, so the rows are shown by type from
    // the first -- the same protocol every fed engine follows.
    if let Some(feed) = fetch.feed {
        feed.begin(columns.clone());
    }
    let mut rows = Vec::new();
    let mut bytes = 0usize;
    // This set's rows, kept or not, and kept: a fed row is not in `rows` to
    // be counted, as MySQL's read says it.
    let (mut arrived, mut kept) = (0usize, 0usize);
    let mut stopped = false;
    for row in cursor.by_ref() {
        let row = row.map_err(|error| query_error(&error))?;
        arrived += 1;
        if fetch.limit.is_some_and(|limit| kept >= limit) {
            if fetch.reads_only {
                // The cursor is dropped when this returns, which is the
                // driver closing the server-side cursor it reads from, so a
                // read stopped here cost the server no more than the rows it
                // sent.
                stopped = true;
                break;
            }
            continue;
        }
        let mut cells = Vec::with_capacity(types.len());
        for (index, db_type) in types.iter().enumerate() {
            cells.push(render(&row, index, db_type).map_err(|error| query_error(&error))?);
        }
        let row = Row::new(cells)?;
        bytes += row.text_len();
        match fetch.feed {
            Some(feed) => feed.push(row),
            None => rows.push(row),
        }
        kept += 1;
        if fetch.limit == Some(kept)
            && let Some(feed) = fetch.feed
        {
            feed.fill();
        }
    }
    // A query's count is the rows it returned, which is what Postgres
    // reports for a select too; zero would read as a result set that came
    // back empty.
    let capped_from = (!stopped && arrived > kept).then_some(arrived);
    Ok(QueryResult {
        columns,
        rows,
        bytes,
        rows_affected: Some(arrived as u64),
        capped_from,
        stopped: stopped.then_some(super::Stopped::AtLimit),
        ..QueryResult::default()
    })
}

/// One cell as text, by the type the server said the column is. `NULL` is
/// `None` everywhere, so no type's spelling has to mean it.
fn render(
    row: &oracledb::Row,
    index: usize,
    db_type: &'static oracledb::DbType,
) -> Result<Option<String>, oracledb::Error> {
    // The driver's type constants are singletons compared by value: `DbType`
    // derives `PartialEq`, and a name the string could collide with is never
    // what is compared.
    let is = |constant: &'static oracledb::DbType| db_type == constant;
    macro_rules! typed {
        ($rust:ty) => {
            row.get::<Option<$rust>>(index)
                .map(|value| value.map(|value| value.to_string()))
        };
    }
    if is(oracledb::DB_TYPE_VARCHAR)
        || is(oracledb::DB_TYPE_NVARCHAR)
        || is(oracledb::DB_TYPE_CHAR)
        || is(oracledb::DB_TYPE_NCHAR)
        || is(oracledb::DB_TYPE_LONG)
        || is(oracledb::DB_TYPE_LONG_NVARCHAR)
        || is(oracledb::DB_TYPE_ROWID)
        || is(oracledb::DB_TYPE_UROWID)
        || is(oracledb::DB_TYPE_CLOB)
        || is(oracledb::DB_TYPE_NCLOB)
        || is(oracledb::DB_TYPE_XMLTYPE)
    {
        return row.get::<Option<String>>(index);
    }
    if is(oracledb::DB_TYPE_NUMBER) {
        return typed!(oracledb::OracleNumber);
    }
    if is(oracledb::DB_TYPE_BINARY_DOUBLE) {
        return typed!(f64);
    }
    if is(oracledb::DB_TYPE_BINARY_FLOAT) {
        return typed!(f32);
    }
    if is(oracledb::DB_TYPE_BOOLEAN) {
        return typed!(bool);
    }
    if is(oracledb::DB_TYPE_DATE)
        || is(oracledb::DB_TYPE_TIMESTAMP)
        || is(oracledb::DB_TYPE_TIMESTAMP_TZ)
        || is(oracledb::DB_TYPE_TIMESTAMP_LTZ)
    {
        return typed!(oracledb::OracleTimestamp);
    }
    if is(oracledb::DB_TYPE_INTERVAL_DS) {
        return typed!(oracledb::OracleIntervalDS);
    }
    if is(oracledb::DB_TYPE_INTERVAL_YM) {
        return typed!(oracledb::OracleIntervalYM);
    }
    if is(oracledb::DB_TYPE_RAW)
        || is(oracledb::DB_TYPE_LONG_RAW)
        || is(oracledb::DB_TYPE_BLOB)
        || is(oracledb::DB_TYPE_BFILE)
    {
        // Bytes as bare uppercase hex, SQL*Plus's own spelling of a RAW.
        return row
            .get::<Option<Vec<u8>>>(index)
            .map(|value| value.map(|bytes| hex_upper(&bytes)));
    }
    if is(oracledb::DB_TYPE_JSON) {
        return row
            .get::<Option<oracledb::JsonValue>>(index)
            .map(|value| value.map(|json| json_render(&json)));
    }
    if is(oracledb::DB_TYPE_VECTOR) {
        return row
            .get::<Option<oracledb::Vector>>(index)
            .map(|value| value.map(|vector| vector_render(&vector)));
    }
    // OBJECT, CURSOR and whatever the next server version adds: no text
    // rather than a misrendered value or a failed row.
    Ok(None)
}

/// A vector as Oracle itself spells one: dense as `[v1,v2,...]`, sparse as
/// `[dimensions,[indices],[values]]`. The driver's `Vector` renders nothing
/// of its own (beta.6).
fn vector_render(vector: &oracledb::Vector) -> String {
    fn data_render(data: &oracledb::VectorData) -> String {
        match data {
            oracledb::VectorData::Float32(values) => values
                .iter()
                .map(|value| value.to_string())
                .collect::<Vec<_>>()
                .join(","),
            oracledb::VectorData::Float64(values) => values
                .iter()
                .map(|value| value.to_string())
                .collect::<Vec<_>>()
                .join(","),
            oracledb::VectorData::Int8(values) => values
                .iter()
                .map(|value| value.to_string())
                .collect::<Vec<_>>()
                .join(","),
            oracledb::VectorData::Binary(bytes) => hex_upper(bytes),
        }
    }
    match vector {
        oracledb::Vector::Dense(data) => format!("[{}]", data_render(data)),
        oracledb::Vector::Sparse(sparse) => {
            let indices = sparse
                .indices()
                .iter()
                .map(|index| index.to_string())
                .collect::<Vec<_>>()
                .join(",");
            format!(
                "[{},[{}],[{}]]",
                sparse.num_dimensions(),
                indices,
                data_render(sparse.values())
            )
        }
    }
}

fn hex_upper(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        out.push_str(&format!("{byte:02X}"));
    }
    out
}

/// A JSON value as its text: the driver's `JsonValue` is a tree and renders
/// none of its own (beta.6), so the spelling is written here, once.
fn json_render(value: &oracledb::JsonValue) -> String {
    use oracledb::JsonValue as Json;
    match value {
        Json::Null => "null".into(),
        Json::Boolean(value) => value.to_string(),
        Json::Number(value) => value.to_string(),
        Json::BinaryDouble(value) => value.to_string(),
        Json::BinaryFloat(value) => value.to_string(),
        Json::String(value) => format!("\"{}\"", value.replace('\\', "\\\\").replace('"', "\\\"")),
        Json::Timestamp(value) => format!("\"{value}\""),
        Json::IntervalDS(value) => format!("\"{value}\""),
        Json::IntervalYM(value) => format!("\"{value}\""),
        Json::Raw(bytes) | Json::JsonId(bytes) => format!("\"{}\"", hex_upper(bytes)),
        Json::Vector(_) => "\"<vector>\"".into(),
        Json::JsonArray(values) => {
            let items: Vec<String> = values.iter().map(json_render).collect();
            format!("[{}]", items.join(","))
        }
        Json::JsonObject(entries) => {
            let pairs: Vec<String> = entries
                .iter()
                .map(|(key, value)| {
                    format!(
                        "\"{}\":{}",
                        key.replace('\\', "\\\\").replace('"', "\\\""),
                        json_render(value)
                    )
                })
                .collect();
            format!("{{{}}}", pairs.join(","))
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn literals_double_their_quotes() {
        assert_eq!(super::literal_quoted("it's"), "'it''s'");
        assert_eq!(super::literal_quoted("plain"), "'plain'");
    }

    #[test]
    fn the_connect_string_separates_a_service_and_a_sid() {
        let server = super::ServerConfig {
            host: "dbhost".into(),
            port: Some(1521),
            database: "FREEPDB1".into(),
            ..Default::default()
        };
        assert_eq!(
            super::Connection::connect_string(&server, false, None).unwrap(),
            "dbhost:1521/FREEPDB1"
        );
        assert_eq!(
            super::Connection::connect_string(&server, true, None).unwrap(),
            "dbhost:1521:FREEPDB1"
        );
    }

    #[test]
    fn json_renders_as_json() {
        let mut entries = std::collections::HashMap::new();
        entries.insert(
            "key".to_string(),
            oracledb::JsonValue::String("va\"l".to_string()),
        );
        let rendered = super::json_render(&oracledb::JsonValue::JsonObject(entries));
        assert_eq!(rendered, "{\"key\":\"va\\\"l\"}");
    }

    #[test]
    fn bytes_render_as_bare_uppercase_hex() {
        assert_eq!(super::hex_upper(&[0xde, 0xad, 0xbe, 0xef]), "DEADBEEF");
        assert_eq!(super::hex_upper(&[]), "");
    }

    /// The server the `live_` tests talk to, from `dbdelve_ORACLE_URL`.
    fn live_config() -> super::OracleConfig {
        let variable = "dbdelve_ORACLE_URL";
        let url = std::env::var(variable).unwrap_or_else(|_| panic!("{variable} is required"));
        super::config_from_url(&url).unwrap_or_else(|_| panic!("{variable} should parse"))
    }

    fn live() -> super::Connection {
        super::Connection::open(&super::OracleConfig {
            // The compose database speaks no TLS, and these tests are the one
            // place a plaintext connection is the point.
            server: super::ServerConfig {
                sslmode: super::SslMode::Disable,
                ..live_config().server
            },
            ..live_config()
        })
        .expect("connection should open")
    }

    /// The whole read path against the dev seed: every seeded type renders
    /// through the driver's extraction as the grid renders it, and a capped
    /// read stops at its limit.
    #[test]
    #[ignore = "requires the dev Oracle configured through dbdelve_ORACLE_URL"]
    fn live_seeded_types_render_and_reads_cap() {
        let connection = live();
        let result = connection
            .query(
                "SELECT name, amount, created, data, payload, jdoc, ivec, price, ratio, \
                 bigid, ts, tstz, tsltz, iym, ids, guid FROM dbdelve.conformance ORDER BY id",
                super::Fetch::default(),
            )
            .expect("select should run");
        assert!(!result.rows.is_empty(), "the seed rows should be there");
        let row = &result.rows[0];
        let text = |at: usize| row.get(at).unwrap_or("").to_string();
        assert!(!text(0).is_empty(), "name renders");
        assert!(
            text(3).chars().all(|c| c.is_ascii_hexdigit()),
            "blob is hex: {}",
            text(3)
        );
        assert!(text(4).starts_with('{'), "clob is its text: {}", text(4));
        assert!(text(5).starts_with('{'), "json renders: {}", text(5));
        assert!(text(6).starts_with('['), "vector renders: {}", text(6));
        assert!(text(10).contains('T'), "timestamp renders: {}", text(10));
        assert!(text(13).starts_with('P'), "interval renders: {}", text(13));

        let capped = connection
            .query(
                "SELECT id FROM dbdelve.conformance ORDER BY id",
                super::Fetch {
                    limit: Some(1),
                    ..super::Fetch::default()
                },
            )
            .expect("capped read should run");
        assert_eq!(capped.rows.len(), 1, "the cap holds: {:?}", capped.rows);
        assert!(capped.capped_from.is_some(), "the cap is said");
    }

    /// The catalog lists the seed's objects of every kind the tree knows:
    /// tables and views, procedures, functions, a package with its body
    /// joined, a trigger, sequences and the scheduler job, each definition
    /// the server's own `CREATE OR REPLACE`.
    #[test]
    #[ignore = "requires the dev Oracle configured through dbdelve_ORACLE_URL"]
    fn live_catalog_lists_every_object_kind_with_its_definition() {
        let connection = live();
        let catalog = connection
            .catalog(&crate::db::Shown::default())
            .expect("catalog");
        let schema = catalog
            .schemas
            .iter()
            .find(|schema| schema.name == "DBDELVE")
            .expect("the seed user's schema");
        assert!(
            schema
                .relations
                .iter()
                .any(|relation| relation.name == "CONFORMANCE"),
            "relations fold to the server's own case: {:?}",
            schema
                .relations
                .iter()
                .map(|relation| &relation.name)
                .collect::<Vec<_>>()
        );
        let routines = connection
            .routines(&crate::db::Shown::default())
            .expect("routines");
        let schema = routines
            .schemas
            .iter()
            .find(|schema| schema.name == "DBDELVE")
            .expect("the seed user's routine schema");
        assert!(
            schema
                .sequences
                .iter()
                .any(|sequence| sequence == "AUDITING_SEQ"),
            "sequences: {:?}",
            schema.sequences
        );
        let find = |kind: crate::db::RoutineKind, name: &str| {
            schema
                .routines
                .iter()
                .find(|routine| routine.kind == kind && routine.name == name)
        };
        for (kind, name) in [
            (crate::db::RoutineKind::Procedure, "RECORD_ACTION"),
            (crate::db::RoutineKind::Function, "ACTION_COUNT"),
            (crate::db::RoutineKind::Trigger, "CONFORMANCE_TRG"),
            (crate::db::RoutineKind::Package, "AUDIT_PKG"),
            (crate::db::RoutineKind::Job, "NIGHTLY_ROLLUP"),
        ] {
            let routine = find(kind, name).unwrap_or_else(|| panic!("{name} is listed"));
            // The listing pass carries names only: one `DBMS_METADATA` round
            // trip per object would keep a schema of a thousand procedures
            // loading for minutes, so the text is read when its tab opens.
            assert!(
                routine.definition.is_empty(),
                "{name} definition stays out of the listing: {:.60}",
                routine.definition
            );
            let definition = connection
                .routine_ddl(&schema.name, kind, &routine.name)
                .unwrap_or_else(|error| panic!("{name} reads back: {error}"));
            assert!(
                definition.contains("CREATE")
                    || definition
                        .to_ascii_lowercase()
                        .contains("dbms_scheduler.create_job"),
                "{name} definition is the server's own: {:.60}",
                definition
            );
        }
        // The package carries its body behind the spec, joined by the `/`
        // line the splitter reads as the unit boundary.
        let definition = connection
            .routine_ddl(&schema.name, crate::db::RoutineKind::Package, "AUDIT_PKG")
            .expect("package reads back");
        assert!(
            definition.contains("\n/\n"),
            "the body joins the spec at the slash line: {:.80}",
            definition
        );
        assert!(
            definition.contains("PACKAGE BODY"),
            "the body is there: {:.80}",
            definition
        );
    }

    /// The compile loop end to end: a broken object compiles to invalid, its
    /// error reads back with line and position, and a fixed compile clears
    /// both. This is the object editor's Compile button's exact path.
    #[test]
    #[ignore = "requires the dev Oracle configured through dbdelve_ORACLE_URL"]
    fn live_compile_errors_read_back_and_clear() {
        let connection = live();
        connection
            .query(
                "CREATE OR REPLACE PROCEDURE live_probe IS BEGIN nope END;",
                super::Fetch::default(),
            )
            .expect("a broken compile is not an error at the wire");
        let (status, errors) = connection
            .compile_errors("DBDELVE", crate::db::RoutineKind::Procedure, "LIVE_PROBE")
            .expect("compile errors read");
        assert_eq!(status, "INVALID", "the object is invalid: {status:?}");
        assert!(!errors.is_empty(), "the error is recorded");
        let (unit, line, position, text) = &errors[0];
        assert_eq!(unit, "PROCEDURE");
        assert!(*line >= 1, "line: {line}");
        assert!(*position >= 1, "position: {position}");
        assert!(!text.is_empty());

        connection
            .query(
                "CREATE OR REPLACE PROCEDURE live_probe IS BEGIN NULL; END;",
                super::Fetch::default(),
            )
            .expect("the fixed compile runs");
        let (status, errors) = connection
            .compile_errors("DBDELVE", crate::db::RoutineKind::Procedure, "LIVE_PROBE")
            .expect("compile errors read");
        assert_eq!(status, "VALID", "the object compiles: {status:?}");
        assert!(errors.is_empty(), "the errors clear: {errors:?}");
        connection
            .query("DROP PROCEDURE live_probe", super::Fetch::default())
            .expect("the probe drops");
    }

    /// The run end to end: a procedure with every parameter shape and a
    /// function's return, read back with the run's `DBMS_OUTPUT`.
    #[test]
    #[ignore = "requires the dev Oracle configured through dbdelve_ORACLE_URL"]
    fn live_execute_routine_reads_outs_and_output() {
        use crate::db::{RoutineDirection, RoutineKind};
        let connection = live();
        connection
            .query(
                "CREATE OR REPLACE PROCEDURE live_run_probe(p_in IN VARCHAR2, p_out OUT NUMBER, p_inout IN OUT VARCHAR2) IS BEGIN p_out := LENGTH(p_in) * 2; p_inout := p_inout || '-out'; DBMS_OUTPUT.PUT_LINE('probe says ' || p_in); END;",
                super::Fetch::default(),
            )
            .expect("the fixture compiles");
        let arguments = connection
            .routine_arguments("DBDELVE", RoutineKind::Procedure, "LIVE_RUN_PROBE")
            .expect("the arguments read");
        assert_eq!(arguments.len(), 3, "{arguments:?}");
        assert_eq!(arguments[0].name, "P_IN");
        assert_eq!(arguments[0].direction, RoutineDirection::In);
        assert_eq!(arguments[1].direction, RoutineDirection::Out);
        assert_eq!(arguments[2].direction, RoutineDirection::InOut);

        // The inputs are parallel to the arguments that take one, so P_IN
        // and P_INOUT, in order.
        let run = connection
            .execute_routine(
                "DBDELVE",
                RoutineKind::Procedure,
                "LIVE_RUN_PROBE",
                &arguments,
                &["hello".to_string(), "seed".to_string()],
            )
            .expect("the run answers");
        let out = run
            .outs
            .iter()
            .find(|(name, _)| name == "P_OUT")
            .and_then(|(_, value)| value.as_deref().map(|value| value.trim().to_string()));
        assert_eq!(out.as_deref(), Some("10"), "LENGTH('hello') * 2: {out:?}");
        let inout = run
            .outs
            .iter()
            .find(|(name, _)| name == "P_INOUT")
            .and_then(|(_, value)| value.as_deref().map(|value| value.trim().to_string()));
        assert_eq!(inout.as_deref(), Some("seed-out"), "{inout:?}");
        assert!(
            run.output.contains("probe says hello"),
            "the output lines read back: {:?}",
            run.output
        );

        let count_arguments = connection
            .routine_arguments("DBDELVE", RoutineKind::Function, "ACTION_COUNT")
            .expect("the function's arguments read");
        assert!(
            count_arguments
                .iter()
                .any(|argument| argument.direction == RoutineDirection::Return),
            "the return is an argument: {count_arguments:?}"
        );
        let run = connection
            .execute_routine(
                "DBDELVE",
                RoutineKind::Function,
                "ACTION_COUNT",
                &count_arguments,
                &[],
            )
            .expect("the function runs");
        let returned = run
            .outs
            .iter()
            .find(|(name, _)| name == "RETURN")
            .and_then(|(_, value)| value.as_deref().map(|value| value.trim().to_string()));
        assert!(
            returned
                .as_deref()
                .is_some_and(|value| value.parse::<f64>().is_ok()),
            "the count is a number: {returned:?}"
        );
        connection
            .query("DROP PROCEDURE live_run_probe", super::Fetch::default())
            .expect("the probe drops");
    }

    /// What the beta driver cannot do is said, not pretended: a cancel is an
    /// error naming the reason, and an sslmode beyond plaintext is refused
    /// by name.
    #[test]
    #[ignore = "requires the dev Oracle configured through dbdelve_ORACLE_URL"]
    fn live_cancel_and_sslmode_fail_honestly() {
        let connection = live();
        let Err(error) = connection.cancel() else {
            panic!("no cancel api");
        };
        assert!(
            error.message.contains("cancel"),
            "the reason says why: {}",
            error.message
        );

        let Err(refused) = super::Connection::open(&super::OracleConfig {
            server: super::ServerConfig {
                sslmode: super::SslMode::Require,
                ..live_config().server
            },
            ..live_config()
        }) else {
            panic!("require cannot be honoured");
        };
        assert!(
            refused.message.contains("sslmode"),
            "the refusal names the mode: {}",
            refused.message
        );
    }
}
