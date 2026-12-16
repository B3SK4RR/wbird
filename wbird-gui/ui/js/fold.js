// Pure helpers for the candidate detail: which steps are real techniques and which are observed
// facts that only restate a graph edge. No DOM, so the same logic runs under node in tests.

/** A real technique is a step whose ability resolves to a registered backend. */
export function isTechnique(step) {
  return step.risk_source === "backend";
}

/** The ability ids of the techniques in a chain, in order. Observed-fact edges are left out. */
export function techniquesOf(steps) {
  return steps.filter(isTechnique).map((s) => s.ability);
}

/**
 * Folds observed-fact steps into the technique they lead to. Each group is one technique with the
 * observed steps that came before it (its "found via" context). Observed steps after the last
 * technique are returned as `trailing`, so nothing is dropped.
 */
export function groupSteps(steps) {
  const groups = [];
  let pending = [];
  for (const step of steps) {
    if (isTechnique(step)) {
      groups.push({ technique: step, context: pending });
      pending = [];
    } else {
      pending.push(step);
    }
  }
  return { groups, trailing: pending };
}

/** One observed step as a short phrase, e.g. `has_service (127.0.0.1 → unknown 43505/tcp)`. */
export function contextPhrase(step) {
  return `${step.ability} (${step.from_label} → ${step.to_label})`;
}
