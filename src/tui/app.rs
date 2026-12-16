use crate::coa::Operation;

#[derive(Debug, Clone, Default, PartialEq)]
pub struct Dispatched {
    pub ability: String,
}

pub struct App {
    pub candidates: Vec<Operation>,
    pub selected: usize,
    pub editing: bool,
    pub edit_buffer: String,
    pub dispatch_log: Vec<Dispatched>,
}

impl App {
    pub fn new(candidates: Vec<Operation>) -> App {
        App { candidates, selected: 0, editing: false, edit_buffer: String::new(), dispatch_log: vec![] }
    }

    pub fn select_next(&mut self) {
        if self.selected + 1 < self.candidates.len() {
            self.selected += 1;
        }
    }

    pub fn select_prev(&mut self) {
        if self.selected > 0 {
            self.selected -= 1;
        }
    }

    pub fn start_edit(&mut self) {
        self.editing = true;
        self.edit_buffer.clear();
    }

    pub fn push_edit_char(&mut self, c: char) {
        if self.editing {
            self.edit_buffer.push(c);
        }
    }

    /// Commits the edit buffer as the selected candidate's first step's ability.
    /// Operation::edit_step only mutates self.candidates[selected] — editing one candidate
    /// never touches another.
    pub fn commit_edit(&mut self) -> Result<(), String> {
        if !self.editing {
            return Err("not editing".to_string());
        }
        let idx = self.selected;
        let ability = self.edit_buffer.clone();
        self.candidates[idx].edit_step(0, ability)?;
        self.editing = false;
        Ok(())
    }

    /// Mock dispatch: records what would have been sent to a real backend. Real backend
    /// wiring (actually invoking an Ability's build_command) is a later step, not this one.
    pub fn dispatch_selected(&mut self) {
        if let Some(op) = self.candidates.get(self.selected) {
            if let Some(step) = op.steps.first() {
                self.dispatch_log.push(Dispatched { ability: step.ability.clone() });
            }
        }
    }
}
