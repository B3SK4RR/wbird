use crate::backends::AbilityParams;

#[derive(Debug, Clone, PartialEq)]
pub struct OperationStep {
    pub from: String,
    pub to: String,
    pub ability: String,
    pub cost: f64,
    pub detection_risk: f64,
    pub reversibility: f64,
    pub blast_radius: f64,
    /// Operator-editable parameters for whichever backend `ability` resolves to (see
    /// `backends::find`). Empty until the operator edits a field in the TUI.
    pub params: AbilityParams,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Operation {
    pub steps: Vec<OperationStep>,
    pub total_cost: f64,
    pub total_detection_risk: f64,
    pub min_reversibility: f64,
    /// Sum of the steps' blast radius. Like detection risk, it adds up along the chain.
    pub total_blast_radius: f64,
}

impl Operation {
    /// cost, detection risk and blast radius sum across the chain; reversibility is the weakest link (the minimum).
    pub fn from_steps(steps: Vec<OperationStep>) -> Operation {
        let total_cost = steps.iter().map(|s| s.cost).sum();
        let total_detection_risk = steps.iter().map(|s| s.detection_risk).sum();
        let min_reversibility = steps.iter().map(|s| s.reversibility).fold(f64::INFINITY, f64::min);
        let total_blast_radius = steps.iter().map(|s| s.blast_radius).sum();
        Operation { steps, total_cost, total_detection_risk, min_reversibility, total_blast_radius }
    }

    /// Clone the Operation first if you need to keep the original — Operation derives Clone,
    /// so cloning one candidate never aliases another.
    pub fn edit_step(&mut self, index: usize, ability: String) -> Result<(), String> {
        let step = self.steps.get_mut(index).ok_or_else(|| "step index out of range".to_string())?;
        step.ability = ability;
        Ok(())
    }

    /// Sets one named parameter on one step — e.g. editing `rhosts` on a `metasploit_exploit`
    /// step without touching its ability name or any other step/candidate.
    pub fn edit_param(&mut self, index: usize, key: &str, value: String) -> Result<(), String> {
        let step = self.steps.get_mut(index).ok_or_else(|| "step index out of range".to_string())?;
        step.params.0.insert(key.to_string(), value);
        Ok(())
    }
}
