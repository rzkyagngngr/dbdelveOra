//! PL/SQL debugging: the session state machine behind a routine tab's Debug
//! mode.
//!
//! One debug run is two database sessions of the same connection -- the
//! target, which executes the routine, and the debugger, which attaches to
//! the target by the probe id and hears every stop. Both are plain
//! connections: Oracle's probe passes the runtime information between them
//! itself, so no network callback of the server is ever needed, which is
//! what makes the feature reachable where a cloud database could not connect
//! back.
//!
//! Every debugger operation blocks inside the server until the target
//! reaches something, so each runs as a blocking task of its own and the
//! answers land here through the usual completion closures. The sessions
//! serialize themselves: a step cannot start while another is in flight
//! because the buttons that would send it are disabled for the same state.

use std::collections::BTreeSet;

use gpui::Context;

use crate::db::{self, DebugPosition, DebugStep, RoutineArgument, RoutineKind};
use crate::session::{ObjectBody, Tab};

use super::Workspace;

/// How far a debug run is.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) enum DebugPhase {
    /// Nothing is running: breakpoints can be edited, and Debug starts a run.
    #[default]
    Idle,
    /// The sessions are being established and the breakpoints registered.
    Starting,
    /// The target is executing free, or a step is in flight.
    Running,
    /// The target is suspended at a line: the step buttons are live.
    Stopped,
    /// The run reached the end of the routine.
    Terminated,
    /// Something broke; `DebugTab::notice` says what.
    Failed,
}

/// One routine tab's debugging: the breakpoints and where the run is. The
/// sessions are the workspace's ([`Workspace::debug_sessions`]): one run at a
/// time app-wide, so a second Debug asks the first to stop.
#[derive(Clone, Debug, Default)]
pub(crate) struct DebugTab {
    /// The lines a breakpoint is on, 1-based as the editor counts them and
    /// the probe counts them. Editable while idle; a run registers what was
    /// there when it started and changing them mid-run does nothing yet.
    pub(crate) breakpoints: BTreeSet<usize>,
    pub(crate) phase: DebugPhase,
    /// Where the target is suspended: owner, name and the line as the probe
    /// counts it.
    pub(crate) position: Option<(String, String, i64)>,
    /// What went wrong, or the run's end result summary.
    pub(crate) notice: Option<String>,
    /// The id the run's completion closures recognize their own work by, so
    /// a stopped run's late answer never lands on the next one.
    pub(crate) generation: u64,
}

/// The two sessions of the run in flight, dropped together when it ends.
pub(crate) struct DebugSessions {
    target: db::Connection,
    debugger: db::Connection,
    /// The run the sessions belong to, matched against `DebugTab::generation`
    /// before any answer is applied.
    generation: u64,
}

impl Workspace {
    /// Toggle a breakpoint on one editor line of the tab in front. A toggle
    /// mid-run is planted on the next run: the probe's breakpoint ids are the
    /// server's own, and removing one mid-run cannot name which to drop.
    pub(crate) fn debug_toggle_breakpoint(&mut self, line: usize, cx: &mut Context<Self>) {
        let Some(routine_tab) = self.debug_tab() else {
            return;
        };
        let mut breakpoints = routine_tab.debug.breakpoints.clone();
        let removed = breakpoints.remove(&line);
        if !removed {
            breakpoints.insert(line);
        }
        if let Some(routine_tab) = self.debug_tab_mut() {
            routine_tab.debug.breakpoints = breakpoints;
        }
        cx.notify();
    }

    /// `F9`: toggle a breakpoint on the line the cursor is on, as TOAD's
    /// gutter click does. The line is read off the editor's own text, so it
    /// is the line the user sees, not one the probe counts.
    pub(crate) fn toggle_breakpoint_action(
        &mut self,
        _: &crate::actions::ToggleBreakpoint,
        _window: &mut gpui::Window,
        cx: &mut Context<Self>,
    ) {
        let Some(routine_tab) = self.debug_tab() else {
            return;
        };
        let editor = routine_tab.editor.clone();
        let line = {
            let state = editor.read(cx);
            let text = state.value().to_string();
            let mut at = state.selected_range().start.min(text.len());
            // A cursor between the bytes of one character is not a line
            // boundary either way; count the newlines behind whole bytes.
            while at > 0 && !text.is_char_boundary(at) {
                at -= 1;
            }
            text[..at].bytes().filter(|byte| *byte == b'\n').count() + 1
        };
        self.debug_toggle_breakpoint(line, cx);
    }

    /// The step actions: one handler per key the keymap names, all reading
    /// the one `debug_step`.
    pub(crate) fn debug_step_over_action(
        &mut self,
        _: &crate::actions::DebugStepOver,
        _window: &mut gpui::Window,
        cx: &mut Context<Self>,
    ) {
        self.debug_step(DebugStep::Over, cx);
    }

    pub(crate) fn debug_step_into_action(
        &mut self,
        _: &crate::actions::DebugStepInto,
        _window: &mut gpui::Window,
        cx: &mut Context<Self>,
    ) {
        self.debug_step(DebugStep::Into, cx);
    }

    pub(crate) fn debug_step_out_action(
        &mut self,
        _: &crate::actions::DebugStepOut,
        _window: &mut gpui::Window,
        cx: &mut Context<Self>,
    ) {
        self.debug_step(DebugStep::Out, cx);
    }

    pub(crate) fn debug_resume_action(
        &mut self,
        _: &crate::actions::DebugResume,
        _window: &mut gpui::Window,
        cx: &mut Context<Self>,
    ) {
        self.debug_step(DebugStep::Resume, cx);
    }

    pub(crate) fn debug_stop_action(
        &mut self,
        _: &crate::actions::DebugStop,
        _window: &mut gpui::Window,
        cx: &mut Context<Self>,
    ) {
        self.debug_stop(cx);
    }

    /// `Debug` on the toolbar: open the routine's Run dialog, whose own
    /// Debug button starts the run with the inputs collected there.
    pub(crate) fn debug_routine_action(
        &mut self,
        _: &crate::actions::DebugRoutine,
        _window: &mut gpui::Window,
        cx: &mut Context<Self>,
    ) {
        self.run_routine(cx);
    }

    /// Start a debug run of the routine the dialog collected the inputs for.
    /// `arguments` and `inputs` are what [`db::Connection::execute_routine`]
    /// takes: the run executes exactly what Run would, only watched.
    #[allow(clippy::too_many_arguments)]
    pub(crate) fn debug_start(
        &mut self,
        schema: String,
        name: String,
        kind: RoutineKind,
        arguments: Vec<RoutineArgument>,
        inputs: Vec<String>,
        cx: &mut Context<Self>,
    ) {
        let Some(profile) = self.profile() else {
            return;
        };
        let database = match profile.session.active_object() {
            Some(tab) => tab.database.clone(),
            None => return,
        };
        let profile_id_owned = profile.id.clone();
        let generation = {
            let Some(routine_tab) = self.debug_tab_mut() else {
                return;
            };
            routine_tab.debug.generation += 1;
            routine_tab.debug.phase = DebugPhase::Starting;
            routine_tab.debug.notice = None;
            routine_tab.debug.position = None;
            routine_tab.debug.generation
        };
        cx.notify();
        let breakpoints: Vec<i64> = {
            let Some(routine_tab) = self.debug_tab() else {
                return;
            };
            routine_tab
                .debug
                .breakpoints
                .iter()
                .map(|line| *line as i64)
                .collect()
        };
        let Some((profile_id, tab_generation, routed)) =
            self.route_in(&profile_id_owned, database.clone())
        else {
            return;
        };
        let schema_c = schema.clone();
        let name_c = name.clone();
        let task = self.run_routed(
            &profile_id,
            tab_generation,
            routed,
            move |connection| {
                let (target, debugger) = connection.debug_alongside()?;
                // The object must carry debug information; the compile is the
                // same spelling the server means by `COMPILE DEBUG` -- nothing
                // is dropped or rewritten, only recompiled as TOAD does it.
                compile_debug(&target, &schema_c, kind, &name_c)?;
                let session_id = oracle_session_id(&target)?;
                attach_debugger(&debugger, &session_id)?;
                for line in &breakpoints {
                    breakpoint_set(&debugger, &schema_c, &name_c, kind, *line)?;
                }
                Ok::<_, db::DbError>((target, debugger))
            },
            cx,
        );
        cx.spawn(async move |workspace, cx| {
            let result = task.await;
            _ = workspace.update(cx, |workspace, cx| match result {
                Ok((target, debugger)) => {
                    workspace.debug_sessions = Some(DebugSessions {
                        target,
                        debugger,
                        generation,
                    });
                    workspace.debug_launch(schema, name, kind, arguments, inputs, generation, cx);
                }
                Err(error) => {
                    workspace.debug_fail(generation, error.message, cx);
                }
            });
        })
        .detach();
    }

    /// The sessions are up: run the routine on the target and wait for the
    /// first stop on the debugger, the two concurrently.
    #[allow(clippy::too_many_arguments)]
    fn debug_launch(
        &mut self,
        schema: String,
        name: String,
        kind: RoutineKind,
        arguments: Vec<RoutineArgument>,
        inputs: Vec<String>,
        generation: u64,
        cx: &mut Context<Self>,
    ) {
        let Some(sessions) = self.debug_sessions.as_ref() else {
            return;
        };
        if sessions.generation != generation {
            return;
        }
        let target = sessions.target.clone();
        let debugger = sessions.debugger.clone();
        self.debug_mark(generation, DebugPhase::Running, cx);

        // The target executes the routine exactly as Run would; what comes
        // back is the same outputs, read when the run ends.
        let schema_run = schema.clone();
        let name_run = name.clone();
        let run_task = super::spawn_blocking(cx.background_executor(), move || {
            target.execute_routine(&schema_run, kind, &name_run, &arguments, &inputs)
        });
        cx.spawn(async move |workspace, cx| {
            let result = run_task.await;
            _ = workspace.update(cx, |workspace, cx| {
                if !workspace.debug_owns(generation) {
                    return;
                }
                match result {
                    Ok(run) => {
                        let summary = match run.output.trim().is_empty() {
                            true => format!("Debug run finished in {:?}.", run.elapsed),
                            false => format!(
                                "Debug run finished in {:?}.\nDBMS_OUTPUT:\n{}",
                                run.elapsed,
                                run.output.trim_end()
                            ),
                        };
                        workspace.debug_finish(generation, summary, cx);
                    }
                    Err(error) => {
                        // A failure after the termination was already read is
                        // no news; the probe's own answer is what counts.
                        let phase = workspace.debug_tab().map(|tab| tab.debug.phase.clone());
                        if !matches!(phase, Some(DebugPhase::Terminated)) {
                            workspace.debug_fail(generation, error.message, cx);
                        }
                    }
                }
            });
        })
        .detach();

        // The debugger shakes hands, then asks for the first stop at once:
        // `synchronize` itself is a bare handshake whose answer holds no
        // position, and the first `break_next_line` is what lands the run on
        // its first executable line -- or the first breakpoint -- as TOAD's
        // entry into a debugged call does.
        let wait = super::spawn_blocking(cx.background_executor(), move || {
            let _ = debugger_synchronize(&debugger)?;
            debugger_continue(&debugger, DebugStep::Over)
        });
        cx.spawn(async move |workspace, cx| {
            let result = wait.await;
            _ = workspace.update(cx, |workspace, cx| {
                workspace.debug_position(generation, result, cx);
            });
        })
        .detach();
    }

    /// One step from a stop: over, into, out, or resume to the end.
    pub(crate) fn debug_step(&mut self, step: DebugStep, cx: &mut Context<Self>) {
        let generation = match self.debug_tab() {
            Some(tab) if tab.debug.phase == DebugPhase::Stopped => tab.debug.generation,
            _ => return,
        };
        let Some(sessions) = self.debug_sessions.as_ref() else {
            return;
        };
        let debugger = sessions.debugger.clone();
        self.debug_mark(generation, DebugPhase::Running, cx);
        let wait = super::spawn_blocking(cx.background_executor(), move || {
            debugger_continue(&debugger, step)
        });
        cx.spawn(async move |workspace, cx| {
            let result = wait.await;
            _ = workspace.update(cx, |workspace, cx| {
                workspace.debug_position(generation, result, cx);
            });
        })
        .detach();
    }

    /// Stop the run where it is: the target is told to abort, and the
    /// sessions are dropped when the dust settles.
    pub(crate) fn debug_stop(&mut self, cx: &mut Context<Self>) {
        let Some(tab) = self.debug_tab() else {
            return;
        };
        let generation = tab.debug.generation;
        let Some(sessions) = self.debug_sessions.take() else {
            self.debug_finish(generation, "Debug stopped.".to_string(), cx);
            return;
        };
        let debugger = sessions.debugger.clone();
        drop(sessions);
        let task = super::spawn_blocking(cx.background_executor(), move || {
            debugger_continue(&debugger, DebugStep::Abort)
        });
        cx.spawn(async move |workspace, cx| {
            _ = task.await;
            _ = workspace.update(cx, |workspace, cx| {
                workspace.debug_finish(generation, "Debug stopped.".to_string(), cx);
            });
        })
        .detach();
    }

    /// What a stop or a step answered: the new position, the run's end, or
    /// the server's complaint.
    fn debug_position(
        &mut self,
        generation: u64,
        result: Result<Result<DebugPosition, String>, db::DbError>,
        cx: &mut Context<Self>,
    ) {
        if !self.debug_owns(generation) {
            return;
        }
        match result {
            Ok(Ok(position)) if position.terminated => {
                self.debug_finish(generation, "The routine ran to its end.".to_string(), cx);
            }
            Ok(Ok(position)) => {
                if let Some(tab) = self.debug_tab_mut() {
                    tab.debug.position = Some((position.owner, position.name, position.line));
                    tab.debug.phase = DebugPhase::Stopped;
                }
                cx.notify();
            }
            Ok(Err(message)) => {
                // A timeout is the target still running free: the run is not
                // broken, only not stopped anywhere yet.
                if let Some(tab) = self.debug_tab_mut() {
                    tab.debug.phase = match message.contains("Timeout") {
                        true => DebugPhase::Running,
                        false => DebugPhase::Stopped,
                    };
                    tab.debug.notice = Some(message);
                }
                cx.notify();
            }
            Err(error) => {
                self.debug_fail(generation, error.message, cx);
            }
        }
    }

    /// Mark the run's phase, generation-checked.
    fn debug_mark(&mut self, generation: u64, phase: DebugPhase, cx: &mut Context<Self>) {
        if !self.debug_owns(generation) {
            return;
        }
        if let Some(tab) = self.debug_tab_mut() {
            tab.debug.phase = phase;
        }
        cx.notify();
    }

    /// End the run with what there is to say, and drop the sessions.
    fn debug_finish(&mut self, generation: u64, summary: String, cx: &mut Context<Self>) {
        if !self.debug_owns(generation) {
            return;
        }
        if self
            .debug_sessions
            .as_ref()
            .is_some_and(|sessions| sessions.generation == generation)
        {
            let sessions = self.debug_sessions.take();
            // The detach is manners, not need: the session's own close is
            // what really ends the pairing, and it happens with the drop.
            if let Some(sessions) = sessions {
                let debugger = sessions.debugger.clone();
                super::spawn_blocking(cx.background_executor(), move || {
                    debugger.debug_detach();
                })
                .detach();
            }
        }
        if let Some(tab) = self.debug_tab_mut() {
            tab.debug.phase = DebugPhase::Terminated;
            tab.debug.position = None;
            tab.debug.notice = Some(summary);
        }
        cx.notify();
    }

    /// Break the run with what the server or the setup said.
    fn debug_fail(&mut self, generation: u64, message: String, cx: &mut Context<Self>) {
        if !self.debug_owns(generation) {
            return;
        }
        if self
            .debug_sessions
            .as_ref()
            .is_some_and(|sessions| sessions.generation == generation)
        {
            self.debug_sessions = None;
        }
        if let Some(tab) = self.debug_tab_mut() {
            tab.debug.phase = DebugPhase::Failed;
            tab.debug.position = None;
            tab.debug.notice = Some(message);
        }
        cx.notify();
    }

    /// Whether the tab in front is the run `generation` answers belong to.
    fn debug_owns(&self, generation: u64) -> bool {
        self.debug_tab()
            .is_some_and(|tab| tab.debug.generation == generation)
    }

    /// The routine tab a debug action speaks of: the one in front, when it is
    /// one. Reading it through the active object keeps the debug state with
    /// the tab it belongs to.
    fn debug_tab(&self) -> Option<&crate::session::RoutineTab> {
        active_routine(self)
    }

    fn debug_tab_mut(&mut self) -> Option<&mut crate::session::RoutineTab> {
        active_routine_mut(self)
    }
}

/// The front object tab when it is a routine's, as `active_object` reads it.
fn active_routine(workspace: &Workspace) -> Option<&crate::session::RoutineTab> {
    let profile = workspace.profile()?;
    let session = &profile.session;
    let tab = match session.active {
        Tab::Object(id) => session.objects.iter().find(|tab| tab.id == id)?,
        Tab::Query(_) => return None,
    };
    match &tab.body {
        ObjectBody::Routine(routine_tab) => Some(routine_tab),
        _ => None,
    }
}

fn active_routine_mut(workspace: &mut Workspace) -> Option<&mut crate::session::RoutineTab> {
    let index = workspace.active?;
    let profile = workspace.profiles.get_mut(index)?;
    let session = &mut profile.session;
    let tab = match session.active {
        Tab::Object(id) => session.objects.iter_mut().find(|tab| tab.id == id)?,
        Tab::Query(_) => return None,
    };
    match &mut tab.body {
        ObjectBody::Routine(routine_tab) => Some(routine_tab),
        _ => None,
    }
}

// -- the driver calls, dispatched through the enum -------------------------

fn compile_debug(
    connection: &db::Connection,
    schema: &str,
    kind: RoutineKind,
    name: &str,
) -> Result<(), db::DbError> {
    connection.compile_debug(schema, kind, name)
}

fn oracle_session_id(connection: &db::Connection) -> Result<String, db::DbError> {
    connection.debug_initialize()
}

fn attach_debugger(connection: &db::Connection, session_id: &str) -> Result<(), db::DbError> {
    connection.debug_attach(session_id)
}

fn breakpoint_set(
    connection: &db::Connection,
    schema: &str,
    name: &str,
    kind: RoutineKind,
    line: i64,
) -> Result<(), db::DbError> {
    let (_, message) = connection.debug_breakpoint_set(schema, name, kind, line)?;
    match message {
        Some(message) => Err(db::DbError {
            message,
            position: None,
        }),
        None => Ok(()),
    }
}

fn debugger_synchronize(
    connection: &db::Connection,
) -> Result<Result<DebugPosition, String>, db::DbError> {
    connection.debug_synchronize()
}

fn debugger_continue(
    connection: &db::Connection,
    step: DebugStep,
) -> Result<Result<DebugPosition, String>, db::DbError> {
    connection.debug_continue(step)
}
