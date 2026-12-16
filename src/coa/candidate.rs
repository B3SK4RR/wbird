#[derive(Debug, Clone, PartialEq)]
pub struct OperationStep {
    pub from: String,
    pub to: String,
    pub ability: String,
    pub cost: f64,
    pub detection_risk: f64,
    pub reversibility: f64,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Operation {
    pub steps: Vec<OperationStep>,
    pub total_cost: f64,
    pub total_detection_risk: f64,
    pub min_reversibility: f64,
}

impl Operation {
    /// cost/detection sum across the chain; reversibility is the weakest link (the minimum).
    pub fn from_steps(steps: Vec<OperationStep>) -> Operation {
        let total_cost = steps.iter().map(|s| s.cost).sum();
        let total_detection_risk = steps.iter().map(|s| s.detection_risk).sum();
        let min_reversibility = steps.iter().map(|s| s.reversibility).fold(f64::INFINITY, f64::min);
        Operation { steps, total_cost, total_detection_risk, min_reversibility }
    }

    /// Clone the Operation first if you need to keep the original — Operation derives Clone,
    /// so cloning one candidate never aliases another.
    pub fn edit_step(&mut self, index: usize, ability: String) -> Result<(), String> {
        let step = self.steps.get_mut(index).ok_or_else(|| "step index out of range".to_string())?;
        step.ability = ability;
        Ok(())
    }
}
