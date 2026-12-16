use crate::coa::Operation;
use crate::backends;

#[derive(Debug, Clone, PartialEq)]
pub struct Dispatched {
    pub ability: String,
    /// The real command line a matching backend built from this step's params, or an
    /// `error: ...` message naming exactly what's missing (no backend, no required param).
    pub outcome: String,
}

/// What Enter/typed-chars currently act on: the ability id itself, or one of that ability's
/// declared `editable_fields` (Mythic-style per-backend fields, cycled with Tab).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EditTarget {
    Ability,
    Param(usize),
}

pub struct App {
    pub candidates: Vec<Operation>,
    pub selected: usize,
    /// Which step of the selected candidate is focused for editing/dispatch.
    pub step_focus: usize,
    pub edit_target: EditTarget,
    pub editing: bool,
    pub edit_buffer: String,
    /// What the focused field's value was when editing began — shown alongside the (blank)
    /// edit buffer so the operator can see what they're replacing without it being baked into
    /// what they type.
    pub editing_previous: String,
    pub dispatch_log: Vec<Dispatched>,
    pub status: String,
}

impl App {
    pub fn new(candidates: Vec<Operation>) -> App {
        App {
            candidates,
            selected: 0,
            step_focus: 0,
            edit_target: EditTarget::Ability,
            editing: false,
            edit_buffer: String::new(),
            editing_previous: String::new(),
            dispatch_log: vec![],
            status: String::new(),
        }
    }

    pub fn select_next(&mut self) {
        if self.selected + 1 < self.candidates.len() {
            self.selected += 1;
            self.step_focus = 0;
            self.edit_target = EditTarget::Ability;
        }
    }

    pub fn select_prev(&mut self) {
        if self.selected > 0 {
            self.selected -= 1;
            self.step_focus = 0;
            self.edit_target = EditTarget::Ability;
        }
    }

    /// Jumps straight to a candidate index — what a mouse click on a candidates-list row does,
    /// as opposed to select_next/select_prev's one-at-a-time keyboard navigation. Out-of-range
    /// is silently ignored rather than panicking (a click can land past the last real row).
    pub fn select_index(&mut self, i: usize) {
        if i < self.candidates.len() {
            self.selected = i;
            self.step_focus = 0;
            self.edit_target = EditTarget::Ability;
        }
    }

    /// Jumps straight to a step index within the selected candidate — the mouse-click
    /// equivalent of focus_next_step/focus_prev_step.
    pub fn focus_step_index(&mut self, i: usize) {
        if i < self.current_step_count() {
            self.step_focus = i;
            self.edit_target = EditTarget::Ability;
        }
    }

    fn current_step_count(&self) -> usize {
        self.candidates.get(self.selected).map(|c| c.steps.len()).unwrap_or(0)
    }

    /// Moves focus to the next step in the selected candidate's chain (wraps). A no-op when
    /// there's nothing selected or the candidate has one step.
    pub fn focus_next_step(&mut self) {
        let n = self.current_step_count();
        if n > 0 {
            self.step_focus = (self.step_focus + 1) % n;
            self.edit_target = EditTarget::Ability;
        }
    }

    pub fn focus_prev_step(&mut self) {
        let n = self.current_step_count();
        if n > 0 {
            self.step_focus = (self.step_focus + n - 1) % n;
            self.edit_target = EditTarget::Ability;
        }
    }

    /// The ability id of the currently focused step, if a candidate and step are actually
    /// selected (empty candidate list, or an edit that raced a selection change, both land here
    /// safely instead of panicking).
    fn focused_ability_id(&self) -> Option<&str> {
        self.candidates.get(self.selected)?.steps.get(self.step_focus).map(|s| s.ability.as_str())
    }

    /// How many declared editable fields the focused step's ability has — 0 if its ability id
    /// doesn't resolve to any registered backend (e.g. hand-edited to something custom).
    fn focused_field_count(&self) -> usize {
        self.focused_ability_id().and_then(backends::find).map(|a| a.editable_fields().len()).unwrap_or(0)
    }

    /// Cycles what Enter will edit next: the ability id, then each of its backend's declared
    /// fields in turn, then back to the ability id.
    pub fn cycle_edit_target(&mut self) {
        let n = self.focused_field_count();
        self.edit_target = match self.edit_target {
            EditTarget::Ability if n > 0 => EditTarget::Param(0),
            EditTarget::Ability => EditTarget::Ability,
            EditTarget::Param(i) if i + 1 < n => EditTarget::Param(i + 1),
            EditTarget::Param(_) => EditTarget::Ability,
        };
    }

    /// The field name the TUI should label the edit box with right now, if any.
    pub fn edit_target_label(&self) -> String {
        match self.edit_target {
            EditTarget::Ability => "ability".to_string(),
            EditTarget::Param(i) => self
                .focused_ability_id()
                .and_then(backends::find)
                .and_then(|a| a.editable_fields().get(i).map(|s| s.to_string()))
                .unwrap_or_else(|| "?".to_string()),
        }
    }

    /// Begins editing whatever `edit_target` currently points at. The buffer starts empty — what
    /// the operator types fully replaces the field, it isn't appended to the old value — but
    /// `editing_previous` records what that old value was, purely for the TUI to display.
    pub fn start_edit(&mut self) {
        if self.candidates.get(self.selected).and_then(|c| c.steps.get(self.step_focus)).is_none() {
            return;
        }
        self.editing = true;
        self.edit_buffer.clear();
        self.editing_previous = match self.edit_target {
            EditTarget::Ability => self.focused_ability_id().unwrap_or("").to_string(),
            EditTarget::Param(i) => {
                let field = self.focused_ability_id().and_then(backends::find).and_then(|a| a.editable_fields().get(i).copied());
                match field {
                    Some(f) => self.candidates[self.selected].steps[self.step_focus].params.get(f).unwrap_or("").to_string(),
                    None => String::new(),
                }
            }
        };
    }

    pub fn push_edit_char(&mut self, c: char) {
        if self.editing {
            self.edit_buffer.push(c);
        }
    }

    pub fn pop_edit_char(&mut self) {
        if self.editing {
            self.edit_buffer.pop();
        }
    }

    pub fn cancel_edit(&mut self) {
        self.editing = false;
        self.edit_buffer.clear();
        self.editing_previous.clear();
    }

    /// Commits the edit buffer into whatever `edit_target` points at. `Operation::edit_step`/
    /// `edit_param` only ever mutate `self.candidates[selected]` — editing one candidate never
    /// touches another (see `coa::tests::editing_one_candidate_never_mutates_another`).
    pub fn commit_edit(&mut self) -> Result<(), String> {
        if !self.editing {
            return Err("not editing".to_string());
        }
        let idx = self.selected;
        let step_idx = self.step_focus;
        let value = self.edit_buffer.clone();
        match self.edit_target {
            EditTarget::Ability => self.candidates[idx].edit_step(step_idx, value)?,
            EditTarget::Param(i) => {
                let field = self
                    .focused_ability_id()
                    .and_then(backends::find)
                    .and_then(|a| a.editable_fields().get(i).copied())
                    .ok_or_else(|| "focused ability has no such field".to_string())?;
                self.candidates[idx].edit_param(step_idx, field, value)?;
            }
        }
        self.editing = false;
        self.editing_previous.clear();
        Ok(())
    }

    /// Resolves the focused step's ability against the real backend registry and asks it to
    /// build the actual command line from whatever params have been edited in. No matching
    /// backend, or a missing required param, is recorded as the outcome in plain words — never
    /// silently skipped or faked as success.
    pub fn dispatch_selected(&mut self) {
        let Some(op) = self.candidates.get(self.selected) else { return };
        let Some(step) = op.steps.get(self.step_focus) else { return };
        let ability_id = step.ability.clone();
        let outcome = match backends::find(&ability_id) {
            Some(backend) => backend.build_command(&step.params).unwrap_or_else(|e| format!("error: {e}")),
            None => format!("error: no registered backend for ability '{ability_id}'"),
        };
        self.status = outcome.clone();
        self.dispatch_log.push(Dispatched { ability: ability_id, outcome });
    }
}
