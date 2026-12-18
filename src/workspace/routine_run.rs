//! Run a procedure or function: the dialog that gathers the routine's inputs,
//! runs it, and shows what the run handed back -- the `OUT` and `IN OUT`
//! parameters and whatever it wrote to `DBMS_OUTPUT`.
//!
//! Oracle only so far (`Target::runs_routines`); the driver's answer arrives
//! as text because every value crosses through a `TO_CHAR` in the block that
//! runs the routine.

use gpui_component::button::{Button, ButtonVariants};
use gpui_component::input::{Input, InputState};

use super::*;

use crate::db::{RoutineArgument, RoutineDirection, RoutineRun};

/// Where the dialog is in its one run: gathering, waiting on the server, or
/// showing what came back. A failed run keeps the inputs for a retry.
pub(crate) enum RoutineRunStage {
    Editing,
    Running,
    Done(Box<RoutineRun>),
    Failed(String),
}

pub(crate) struct RoutineRunDialog {
    /// What the run needs to name the routine: the pure name, since a tab's
    /// name carries the identity arguments.
    schema: String,
    name: String,
    kind: crate::db::RoutineKind,
    database: Option<String>,
    /// The title shows the name as the tab does, arguments and all.
    display: String,
    arguments: Vec<RoutineArgument>,
    /// One input per `IN` or `IN OUT` argument, as its index into `arguments`.
    inputs: Vec<(usize, Entity<InputState>)>,
    /// Whether the target this dialog runs on can debug, as
    /// [`Target::debugs_routines`] answered when it opened.
    debugs: bool,
    stage: RoutineRunStage,
    /// Set when the dialog opens so the first field takes the keyboard on the
    /// frame after the layer has it, as the filter picker's search box does.
    focus_first: std::cell::Cell<bool>,
}

/// One input entity per `IN` or `IN OUT` argument, keyed by its index into
/// the arguments.
fn routine_run_inputs(
    arguments: &[RoutineArgument],
    window: &mut Window,
    cx: &mut App,
) -> Vec<(usize, Entity<InputState>)> {
    arguments
        .iter()
        .enumerate()
        .filter(|(_, argument)| {
            matches!(
                argument.direction,
                RoutineDirection::In | RoutineDirection::InOut
            )
        })
        .map(|(at, argument)| {
            let placeholder = match argument.defaulted {
                true => format!("{} -- empty uses the default", argument.data_type),
                false => argument.data_type.clone(),
            };
            let input = cx.new(|cx| InputState::new(window, cx).placeholder(placeholder));
            (at, input)
        })
        .collect()
}

impl Workspace {
    /// The Run button on a routine tab: read the routine's arguments, then
    /// open the dialog with a field per input. The read is fast -- one
    /// dictionary query -- so the dialog goes up on its answer rather than
    /// empty.
    pub(crate) fn run_routine(&mut self, cx: &mut Context<Self>) {
        let Some(profile) = self.profile() else {
            return;
        };
        let Some(tab) = profile.session.active_object() else {
            return;
        };
        let ObjectBody::Routine(routine_tab) = &tab.body else {
            return;
        };
        let (schema, name, kind) = (
            tab.schema.clone(),
            routine_tab.routine.name.clone(),
            routine_tab.routine.kind,
        );
        let database = tab.database.clone();
        let display = crate::session::routine_name(&routine_tab.routine);
        let Some((profile_id, generation, routed)) =
            self.route_in(&profile.id.clone(), database.clone())
        else {
            return;
        };
        let task = self.run_routed(
            &profile_id,
            generation,
            routed,
            {
                let (schema, name) = (schema.clone(), name.clone());
                move |connection| connection.routine_arguments(&schema, kind, &name)
            },
            cx,
        );
        cx.spawn(async move |workspace, cx| {
            let result = task.await;
            workspace
                .update(cx, |workspace, cx| {
                    match result {
                        Ok(arguments) => {
                            // Input entities want the window they are drawn
                            // in; the workspace's own is the only one there
                            // is. Built ahead of the dialog so render stays a
                            // read, as the layer's other dialogs are.
                            let inputs = match cx.windows().first().copied() {
                                Some(handle) => {
                                    let mut inputs = Vec::new();
                                    _ = handle.update(cx, |_, window, cx| {
                                        inputs = routine_run_inputs(&arguments, window, cx);
                                    });
                                    inputs
                                }
                                None => Vec::new(),
                            };
                            let debugs = workspace.target().debugs_routines();
                            workspace.open_routine_run(
                                RoutineRunDialog {
                                    schema,
                                    name,
                                    kind,
                                    database,
                                    display,
                                    arguments,
                                    inputs,
                                    debugs,
                                    stage: RoutineRunStage::Editing,
                                    focus_first: std::cell::Cell::new(true),
                                },
                                cx,
                            );
                        }
                        Err(error) => {
                            if let Some(profile) = workspace.profile_mut() {
                                profile.session.notice = Some(error.message);
                            }
                        }
                    }
                    cx.notify();
                })
                .ok();
        })
        .detach();
    }

    fn open_routine_run(&mut self, dialog: RoutineRunDialog, cx: &mut Context<Self>) {
        self.routine_run = Some(dialog);
        cx.notify();
    }

    pub(crate) fn close_routine_run(&mut self, cx: &mut Context<Self>) -> bool {
        // A run under way is not cancelled by closing; its answer lands on a
        // dialog that is no longer there and is dropped.
        if self.routine_run.take().is_none() {
            return false;
        }
        self.refocus_front();
        cx.notify();
        true
    }

    /// Run with what the inputs hold. Empty text is Oracle's `NULL` already,
    /// and a defaulted argument left empty is left out of the call, so the
    /// server applies its default.
    /// The dialog's Debug: the same inputs, but the run is the debugger's.
    /// The dialog closes as the run leaves it: stepping happens in the
    /// editor, not here.
    pub(crate) fn start_debug_run(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(dialog) = self.routine_run.as_ref() else {
            return;
        };
        let inputs: Vec<String> = dialog
            .inputs
            .iter()
            .map(|(_, input)| input.read(cx).value().to_string())
            .collect();
        let (schema, name, kind, arguments) = (
            dialog.schema.clone(),
            dialog.name.clone(),
            dialog.kind,
            dialog.arguments.clone(),
        );
        self.close_routine_run(cx);
        self.debug_start(schema, name, kind, arguments, inputs, cx);
        _ = window;
    }

    pub(crate) fn start_routine_run(&mut self, window: &mut Window, cx: &mut Context<Self>) {
        let Some(dialog) = self.routine_run.as_ref() else {
            return;
        };
        if matches!(dialog.stage, RoutineRunStage::Running) {
            return;
        }
        let inputs: Vec<String> = dialog
            .inputs
            .iter()
            .map(|(_, input)| input.read(cx).value().to_string())
            .collect();
        let arguments = dialog.arguments.clone();
        let (schema, name, kind, database) = (
            dialog.schema.clone(),
            dialog.name.clone(),
            dialog.kind,
            dialog.database.clone(),
        );
        let Some(profile) = self.profile() else {
            return;
        };
        let Some((profile_id, generation, routed)) =
            self.route_in(&profile.id.clone(), database.clone())
        else {
            return;
        };
        let task = self.run_routed(
            &profile_id,
            generation,
            routed,
            {
                let (schema, name) = (schema.clone(), name.clone());
                move |connection| {
                    connection.execute_routine(&schema, kind, &name, &arguments, &inputs)
                }
            },
            cx,
        );
        if let Some(dialog) = self.routine_run.as_mut() {
            dialog.stage = RoutineRunStage::Running;
        }
        cx.notify();
        cx.spawn(async move |workspace, cx| {
            let result = task.await;
            workspace
                .update(cx, |workspace, cx| {
                    if let Some(dialog) = workspace.routine_run.as_mut() {
                        dialog.stage = match result {
                            Ok(run) => RoutineRunStage::Done(Box::new(run)),
                            Err(error) => RoutineRunStage::Failed(error.message),
                        };
                        cx.notify();
                    }
                })
                .ok();
        })
        .detach();
        _ = window;
    }

    /// The dialog, drawn maximized as TOAD draws its execution panel: the
    /// inputs up top, and after the run a table of every parameter -- what
    /// went in, what came back -- with the run's `DBMS_OUTPUT` underneath,
    /// every value a click away from the clipboard. Its buttons act through
    /// their own handlers, so the layer's ring counts none
    /// (`Self::dialog_buttons`).
    pub(crate) fn render_routine_run(
        &self,
        window: &mut Window,
        cx: &mut Context<Self>,
    ) -> Option<AnyElement> {
        let dialog_state = self.routine_run.as_ref()?;
        let t = popup_theme(cx);
        let text_size = px(layout::chrome(layout::TEXT_SM));
        if dialog_state.focus_first.replace(false)
            && let Some((_, input)) = dialog_state.inputs.first()
        {
            let input = input.clone();
            cx.on_next_frame(window, move |_, window, cx| {
                input.update(cx, |input, cx| input.focus(window, cx));
            });
        }
        let running = matches!(dialog_state.stage, RoutineRunStage::Running);

        // The input rows, one per `IN` or `IN OUT` argument.
        let rows: Vec<AnyElement> = dialog_state
            .inputs
            .iter()
            .map(|(at, input)| {
                let argument = &dialog_state.arguments[*at];
                let direction = match argument.direction {
                    RoutineDirection::In => "IN",
                    RoutineDirection::InOut => "IN OUT",
                    _ => "",
                };
                div()
                    .flex()
                    .items_center()
                    .gap(px(layout::SPACE_MD))
                    .child(
                        div()
                            .w(px(240.0))
                            .flex_shrink_0()
                            .text_size(text_size)
                            .child(format!("{}  {}", argument.name, direction)),
                    )
                    .child(
                        div()
                            .flex_1()
                            .min_w_0()
                            .child(gpui_component::Sizable::small(Input::new(input))),
                    )
                    .into_any_element()
            })
            .collect();

        // One cell of the results table. A click copies the value.
        let copyable = |id_key: usize, value: String, width: Option<f32>| {
            let mut cell = div()
                .id(("routine-run-copy", id_key))
                .text_size(text_size)
                .cursor_pointer()
                .hover(|style| style.bg(t.border))
                .child(value.clone());
            if let Some(width) = width {
                cell = cell.w(px(width)).flex_shrink_0();
            }
            cell.on_click(move |_, _, cx| {
                cx.write_to_clipboard(ClipboardItem::new_string(value.clone()));
            })
        };

        let results = match &dialog_state.stage {
            RoutineRunStage::Editing => None,
            RoutineRunStage::Running => Some(
                div()
                    .text_size(text_size)
                    .text_color(t.text_muted)
                    .child("Running\u{2026}")
                    .into_any_element(),
            ),
            RoutineRunStage::Failed(message) => Some(
                div()
                    .text_size(text_size)
                    .text_color(t.danger)
                    .child(message.clone())
                    .into_any_element(),
            ),
            RoutineRunStage::Done(run) => {
                let mut list = div()
                    .flex()
                    .flex_col()
                    .gap(px(layout::SPACE_XS))
                    .flex_1()
                    .min_h_0();
                list = list.child(div().text_size(text_size).text_color(t.text_muted).child(
                    format!("Ran in {:?}. Click a value to copy it.", run.elapsed),
                ));
                // The table TOAD's execution panel draws: every parameter,
                // its mode and type, what went in and what came back after.
                let header = |label: &str, width: f32| {
                    div()
                        .w(px(width))
                        .flex_shrink_0()
                        .text_size(text_size)
                        .text_color(t.text_muted)
                        .child(label.to_string())
                };
                list = list.child(
                    div()
                        .flex()
                        .gap(px(layout::SPACE_MD))
                        .border_b_1()
                        .border_color(t.border)
                        .pb(px(layout::SPACE_XS))
                        .child(header("Parameter", 240.0))
                        .child(header("Mode", 80.0))
                        .child(header("Type", 160.0))
                        .child(header("Before", 200.0))
                        .child(header("After", 200.0)),
                );
                let after = |name: &str| {
                    run.outs
                        .iter()
                        .find(|(held, _)| held == name)
                        .and_then(|(_, value)| value.clone())
                };
                let mut input_at = 0usize;
                let mut table = div().flex().flex_col().id("routine-run-table");
                for argument in &dialog_state.arguments {
                    let direction = match argument.direction {
                        RoutineDirection::In => "IN",
                        RoutineDirection::Out => "OUT",
                        RoutineDirection::InOut => "IN OUT",
                        RoutineDirection::Return => "RETURN",
                    };
                    let name = match argument.direction {
                        RoutineDirection::Return => "RETURN".to_string(),
                        _ => argument.name.clone(),
                    };
                    let takes_input = matches!(
                        argument.direction,
                        RoutineDirection::In | RoutineDirection::InOut
                    );
                    let before = if takes_input {
                        let held = dialog_state
                            .inputs
                            .get(input_at)
                            .map(|(_, input)| input.read(cx).value().to_string())
                            .unwrap_or_default();
                        input_at += 1;
                        held
                    } else {
                        String::new()
                    };
                    let answer = match argument.direction {
                        RoutineDirection::In => before.clone(),
                        _ => match after(&name) {
                            Some(value) => value.trim_end().to_string(),
                            None => "NULL".to_string(),
                        },
                    };
                    table = table.child(
                        div()
                            .flex()
                            .gap(px(layout::SPACE_MD))
                            .py(px(2.0))
                            .child(
                                div()
                                    .w(px(240.0))
                                    .flex_shrink_0()
                                    .text_size(text_size)
                                    .child(name),
                            )
                            .child(
                                div()
                                    .w(px(80.0))
                                    .flex_shrink_0()
                                    .text_size(text_size)
                                    .text_color(t.text_muted)
                                    .child(direction),
                            )
                            .child(
                                div()
                                    .w(px(160.0))
                                    .flex_shrink_0()
                                    .text_size(text_size)
                                    .text_color(t.text_muted)
                                    .child(argument.data_type.clone()),
                            )
                            .child(div().w(px(200.0)).flex_shrink_0().child(copyable(
                                argument.position * 2,
                                before,
                                None,
                            )))
                            .child(div().w(px(200.0)).flex_shrink_0().child(copyable(
                                argument.position * 2 + 1,
                                answer,
                                None,
                            ))),
                    );
                }
                if dialog_state.arguments.is_empty() {
                    table = table.child(
                        div()
                            .text_size(text_size)
                            .text_color(t.text_muted)
                            .child("The routine takes no parameters."),
                    );
                }
                list = list.child(table);
                let output = run.output.trim_end().to_string();
                list = list.child(
                    div()
                        .text_size(text_size)
                        .text_color(t.text_muted)
                        .child("DBMS_OUTPUT:"),
                );
                if output.is_empty() {
                    list = list.child(
                        div()
                            .text_size(text_size)
                            .text_color(t.text_muted)
                            .child("(no output)"),
                    );
                } else {
                    let copied = output.clone();
                    list = list.child(
                        div()
                            .id("routine-run-output")
                            .text_size(text_size)
                            .cursor_pointer()
                            .hover(|style| style.bg(t.border))
                            .child(output)
                            .on_click(move |_, _, cx| {
                                cx.write_to_clipboard(ClipboardItem::new_string(copied.clone()));
                            }),
                    );
                }
                Some(list.into_any_element())
            }
        };

        Some(
            div()
                .absolute()
                .inset_0()
                .occlude()
                .flex()
                .items_center()
                .justify_center()
                .child(
                    dialog(t)
                        .debug_selector(|| "routine-run".into())
                        .w(gpui::relative(0.92))
                        .h(gpui::relative(0.88))
                        .child(section_label(t, &format!("Run {}", dialog_state.display)))
                        .child(
                            div()
                                .id("routine-run-inputs")
                                .flex()
                                .flex_col()
                                .gap(px(layout::SPACE_SM))
                                .max_h(px(260.0))
                                .overflow_y_scroll()
                                .children(rows),
                        )
                        .child(
                            div()
                                .id("routine-run-results")
                                .flex()
                                .flex_col()
                                .max_h(gpui::relative(0.6))
                                .overflow_y_scroll()
                                .children(results),
                        )
                        .child(
                            div()
                                .flex()
                                .items_center()
                                .justify_end()
                                .gap(px(layout::SPACE_MD))
                                .child(Button::new("routine-run-close").label("Close").on_click(
                                    cx.listener(|workspace, _, _, cx| {
                                        workspace.close_routine_run(cx);
                                    }),
                                ))
                                .child(
                                    Button::new("routine-run-debug")
                                        .label("Debug")
                                        .disabled(running || !dialog_state.debugs)
                                        .on_click(cx.listener(|workspace, _, window, cx| {
                                            workspace.start_debug_run(window, cx);
                                        })),
                                )
                                .child(
                                    Button::new("routine-run-go")
                                        .primary()
                                        .label("Run")
                                        .disabled(running)
                                        .on_click(cx.listener(|workspace, _, window, cx| {
                                            workspace.start_routine_run(window, cx);
                                        })),
                                ),
                        ),
                )
                .into_any_element(),
        )
    }
}
