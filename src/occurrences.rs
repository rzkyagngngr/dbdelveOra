//! Occurrence highlighting: marking a word in an editor shades every other
//! occurrence of it, the way an IDE does. The shade is a `TextDecoration`
//! collection on the editor itself, so it follows the text as it is edited.
//!
//! The shades are recomputed in an observer of the editor, the one hook that
//! fires after the editor's own update is over: writing them from a render or
//! a spawn can land in the middle of the click cascade that moved the
//! selection, which the entity map refuses with a panic. The recompute writes
//! the collection only when the selection or the occurrences actually moved,
//! which is what keeps the write's own notify from coming around forever.

use std::cell::RefCell;
use std::collections::HashMap;
use std::ops::Range;

use gpui::{Context, Entity, EntityId, HighlightStyle, Subscription};
use gpui_component::input::{EditorState, TextDecoration, TextDecorationCollection};

use crate::workspace::Workspace;

struct OccurrenceMark {
    collection: Option<TextDecorationCollection>,
    selection: Range<usize>,
    ranges: Vec<Range<usize>>,
    /// Held, never read: dropping it is what stops the observing.
    _subscription: Subscription,
}

thread_local! {
    // ponytail: entries are never reaped when an editor drops with its tab.
    // The collection's weak entity then upgrades to nothing and writes no-op,
    // so the cost is the entry's own bytes; a tab-heavy session's ceiling is
    // small, and the upgrade is keying the marks off the tab's lifetime.
    static MARKS: RefCell<HashMap<EntityId, OccurrenceMark>> = RefCell::new(HashMap::new());
}

/// The occurrences of `marked` in `text` as byte ranges, skipping any that
/// overlap the selection itself. Word characters only on either side, so
/// marking `XTGL` does not shade one inside a longer name.
fn occurrences(text: &str, marked: &str, selection: &Range<usize>) -> Vec<Range<usize>> {
    let word = |byte: u8| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'$' | b'#');
    let bytes = text.as_bytes();
    let mut ranges = Vec::new();
    let mut at = 0usize;
    while let Some(found) = text[at..].find(marked) {
        let start = at + found;
        let end = start + marked.len();
        at = end;
        let bounded_before = start > 0 && word(bytes[start - 1]);
        let bounded_after = end < bytes.len() && word(bytes[end]);
        if bounded_before || bounded_after {
            continue;
        }
        if start < selection.end && end > selection.start {
            continue;
        }
        ranges.push(start..end);
        // A procedure of ten thousand mentions is shaded no further; the
        // first page of them is the picture already.
        if ranges.len() >= 500 {
            break;
        }
    }
    ranges
}

/// What the selection marks, when it is one word long enough that shading it
/// says something.
fn marked_word<'a>(value: &'a str, selection: &Range<usize>) -> Option<&'a str> {
    if selection.is_empty() || selection.end > value.len() {
        return None;
    }
    let held = value.get(selection.clone())?;
    match held.len() >= 2
        && held.len() <= 128
        && held
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'$' | b'#'))
    {
        true => Some(held),
        false => None,
    }
}

/// Recompute the editor's shades from its selection. Runs in the observer,
/// where the editor may be updated again; the comparison against the marks
/// held is what keeps the write's notify from re-entering forever.
fn refresh(
    editor: Entity<EditorState>,
    accent: crate::theme::color::Srgb,
    cx: &mut Context<Workspace>,
) {
    let id = editor.entity_id();
    let (selection, value) = {
        let state = editor.read(cx);
        (state.selected_range(), state.value().to_string())
    };
    let ranges = marked_word(&value, &selection)
        .map(|marked| occurrences(&value, marked, &selection))
        .unwrap_or_default();
    let stale = MARKS.with(|marks| {
        let marks = marks.borrow();
        match marks.get(&id) {
            Some(mark) => mark.selection != selection || mark.ranges != ranges,
            None => true,
        }
    });
    if !stale {
        return;
    }
    // The collection is created inside the editor's own update, where the
    // state's methods live, and nothing else: `TextDecorationCollection::set`
    // leases the editor again internally, so calling it inside this update
    // is the double lease the entity map panics on.
    let missing = MARKS.with(|marks| {
        marks
            .borrow()
            .get(&id)
            .map(|mark| mark.collection.is_none())
            .unwrap_or(true)
    });
    if missing {
        let collection = editor.update(cx, |state, cx| {
            state.create_decorations_collection(Vec::new(), cx)
        });
        MARKS.with(|marks| {
            if let Some(mark) = marks.borrow_mut().get_mut(&id) {
                mark.collection = Some(collection);
            }
        });
    }
    let color: gpui::Hsla = accent.into();
    let style = HighlightStyle {
        background_color: Some(color.opacity(0.28)),
        ..Default::default()
    };
    let decorations: Vec<TextDecoration> = ranges
        .iter()
        .map(|range| TextDecoration::new(range.clone(), style))
        .collect();
    // The cache moves first: `set` notifies the editor, the observer comes
    // back here, and only the cache already reading as current keeps that
    // visit from writing again.
    MARKS.with(|marks| {
        if let Some(mark) = marks.borrow_mut().get_mut(&id) {
            mark.selection = selection;
            mark.ranges = ranges;
        }
    });
    let collection = MARKS.with(|marks| {
        marks
            .borrow()
            .get(&id)
            .and_then(|mark| mark.collection.clone())
    });
    if let Some(collection) = collection {
        collection.set(decorations, cx);
    }
}

/// Watch the editor for occurrence shading. Cheap after the first call: the
/// observer is registered once per editor and the marks do the rest.
pub(crate) fn sync_occurrences(
    editor: &Entity<EditorState>,
    accent: crate::theme::color::Srgb,
    cx: &mut Context<Workspace>,
) {
    let id = editor.entity_id();
    let registered = MARKS.with(|marks| marks.borrow().contains_key(&id));
    if registered {
        return;
    }
    let subscription = cx.observe(editor, move |_, editor, cx| {
        refresh(editor, accent, cx);
    });
    MARKS.with(|marks| {
        marks.borrow_mut().insert(
            id,
            OccurrenceMark {
                collection: None,
                selection: 0..0,
                ranges: Vec::new(),
                _subscription: subscription,
            },
        );
    });
}

// -- debug marks: breakpoint lines and the statement the probe is stopped at --

#[derive(Clone)]
struct DebugMark {
    /// One collection per kind: the breakpoints under, the stopped statement
    /// over, since gpui's layers are insertion-ordered and the first wins a
    /// conflict.
    breakpoints_collection: Option<TextDecorationCollection>,
    position_collection: Option<TextDecorationCollection>,
    breakpoints: std::collections::BTreeSet<usize>,
    position: Option<(usize, usize)>,
}

thread_local! {
    static DEBUG_MARKS: RefCell<HashMap<gpui::EntityId, DebugMark>> = RefCell::new(HashMap::new());
}

/// The byte offsets one editor line covers as a `(start, end)` pair into
/// `text` -- start of the line to the start of the next, so the shade spans
/// the line whole. Lines are one-based, as `ALL_SOURCE` and the user count
/// them; a line past the end answers `None` and shades nothing.
fn debug_line_offsets(text: &str, line: usize) -> Option<(usize, usize)> {
    if line == 0 {
        return None;
    }
    let mut start = 0usize;
    for _ in 1..line {
        start = text[start..].find('\n').map(|at| start + at + 1)?;
    }
    let end = text[start..]
        .find('\n')
        .map(|at| start + at + 1)
        .unwrap_or(text.len());
    Some((start, end))
}

/// The statement a stopped line is part of, as a `(first, last)` line pair:
/// backwards past every line that is not a boundary, forward to the first
/// line-ending `;`. PL/SQL's statements end in `;` on the server's count,
/// and the probe's line is inside the statement, so the scan only ever moves
/// outward. The heuristic reads lines, not tokens, and a `;` inside a string
/// misleads it; the next stop corrects, and TOAD's own gutter is no smarter.
fn statement_lines(text: &str, line: usize) -> (usize, usize) {
    let lines: Vec<&str> = text.split('\n').collect();
    if line == 0 || line > lines.len() {
        return (line.max(1), line.max(1));
    }
    let mut start = line;
    while start > 1 {
        let before = lines[start - 2].trim_end();
        if before.ends_with(';')
            || before == "/"
            || before.eq_ignore_ascii_case("begin")
            || before.eq_ignore_ascii_case("declare")
            || before.to_ascii_lowercase().ends_with(" then")
        {
            break;
        }
        start -= 1;
    }
    let mut end = line;
    while end < lines.len() {
        if lines[end - 1].trim_end().ends_with(';') {
            break;
        }
        end += 1;
    }
    (start, end)
}

/// Sync the debug shades onto the routine editor: every breakpoint line in
/// one shade, and the statement the probe is stopped at in a brighter one.
/// Called from the tab's render; the cached lines make a frame with nothing
/// new a no-op, the same guard the occurrence shades get. `stopped` is the
/// probe's one-based line, or `None` while the run is anywhere else.
pub(crate) fn sync_debug_marks(
    editor: &Entity<EditorState>,
    breakpoints: &std::collections::BTreeSet<usize>,
    stopped: Option<usize>,
    breakpoint_color: crate::theme::color::Srgb,
    stopped_color: crate::theme::color::Srgb,
    cx: &mut Context<Workspace>,
) {
    let id = editor.entity_id();
    let text = editor.read(cx).value().to_string();
    let position = stopped.map(|line| statement_lines(&text, line));

    let missing = DEBUG_MARKS.with(|marks| {
        let mut marks = marks.borrow_mut();
        match marks.get(&id) {
            Some(mark) => mark.breakpoints != *breakpoints || mark.position != position,
            None => {
                marks.insert(
                    id,
                    DebugMark {
                        breakpoints_collection: None,
                        position_collection: None,
                        breakpoints: std::collections::BTreeSet::new(),
                        position: None,
                    },
                );
                true
            }
        }
    });
    if !missing {
        return;
    }

    // The collections are created inside the editor's own update, where the
    // state's methods live, and nothing else: `set` leases the editor again
    // internally, so creating inside this update is fine but setting is the
    // double lease the entity map panics on.
    let (bp_collection, pos_collection) = editor.update(cx, |state, cx| {
        (
            state.create_decorations_collection(Vec::new(), cx),
            state.create_decorations_collection(Vec::new(), cx),
        )
    });

    let bp_style = HighlightStyle {
        background_color: Some(gpui::Hsla::from(breakpoint_color).opacity(0.22)),
        ..Default::default()
    };
    let bp_decorations: Vec<TextDecoration> = breakpoints
        .iter()
        .filter_map(|line| debug_line_offsets(&text, *line))
        .map(|(start, end)| TextDecoration::new(Range { start, end }, bp_style))
        .collect();

    let pos_style = HighlightStyle {
        background_color: Some(gpui::Hsla::from(stopped_color).opacity(0.32)),
        ..Default::default()
    };
    let pos_decorations: Vec<TextDecoration> = position
        .into_iter()
        .filter_map(|(first, last)| {
            let (start, _) = debug_line_offsets(&text, first)?;
            let (_, end) = debug_line_offsets(&text, last)?;
            Some(TextDecoration::new(Range { start, end }, pos_style))
        })
        .collect();

    // The cache moves first: `set` notifies the editor, the render comes
    // back here, and only the cache already reading as current keeps that
    // visit from writing again.
    DEBUG_MARKS.with(|marks| {
        if let Some(mark) = marks.borrow_mut().get_mut(&id) {
            mark.breakpoints = breakpoints.clone();
            mark.position = position;
        }
    });
    bp_collection.set(bp_decorations, cx);
    pos_collection.set(pos_decorations, cx);
    DEBUG_MARKS.with(|marks| {
        if let Some(mark) = marks.borrow_mut().get_mut(&id) {
            mark.breakpoints_collection = Some(bp_collection);
            mark.position_collection = Some(pos_collection);
        }
    });
}
