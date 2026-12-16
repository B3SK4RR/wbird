// A damped spring, written out by hand. Each frame, the spring's acceleration is
//
//     a = (stiffness * (target - position) - damping * velocity) / mass
//
// which pulls the position toward the target and bleeds off speed. Velocity and position are advanced
// with semi-implicit Euler (velocity first, then position), in fixed sub-steps no longer than 1/240 s.
// Sub-stepping keeps the integration stable when a frame arrives late. A spring is at rest once it is
// within `restDelta` of its target and moving slower than `restSpeed`.

export const PRESETS = {
  // Critically damped: arrives without overshoot. Used for panels entering and leaving.
  settle: { stiffness: 170, damping: 26, mass: 1 },
  // Underdamped: overshoots the target and comes back. Used where a success should land with a little weight.
  bouncy: { stiffness: 260, damping: 14, mass: 1 },
  // Heavily underdamped and stiff: oscillates around zero for a moment. Used for a failure shake.
  shake: { stiffness: 420, damping: 12, mass: 1 },
  // Stiff and nearly critical: a control's press-in and release. Settles in about 150 ms.
  snappy: { stiffness: 380, damping: 32, mass: 1 },
};

const DEFAULTS = { ...PRESETS.settle, restDelta: 0.001, restSpeed: 0.01 };
const MAX_SUBSTEP = 1 / 240;

/** Advances one spring by `dt` seconds. Pure: returns a new state, never changes its input. */
export function springStep(state, target, config = {}, dt) {
  const { stiffness, damping, mass } = { ...DEFAULTS, ...config };
  let x = state.position;
  let v = state.velocity;
  let remaining = Math.max(0, dt);
  while (remaining > 0) {
    const h = Math.min(remaining, MAX_SUBSTEP);
    const acceleration = (stiffness * (target - x) - damping * v) / mass;
    v += acceleration * h;
    x += v * h;
    remaining -= h;
  }
  return { position: x, velocity: v };
}

/** True when the spring is within `restDelta` of `target` and slower than `restSpeed`. */
export function isSettled(state, target, config = {}) {
  const { restDelta, restSpeed } = { ...DEFAULTS, ...config };
  return Math.abs(target - state.position) < restDelta && Math.abs(state.velocity) < restSpeed;
}

/** Whether the OS or browser asks for less motion. Read at call time, so a change takes effect at once. */
export function prefersReducedMotion() {
  return typeof window !== "undefined" && typeof window.matchMedia === "function"
    && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
}

const browserFrames = {
  request: (cb) => requestAnimationFrame(cb),
  cancel: (id) => cancelAnimationFrame(id),
  now: () => performance.now(),
};

/**
 * Runs a spring from `from` to `to` and calls `onUpdate(position)` on every frame, then `onDone()` once
 * it settles. The frame clock is injectable so the runner can be tested without a browser. With
 * reduced motion on, it jumps straight to `to`. Returns cancel(), which stops it without calling onDone.
 */
export function runSpring({
  from,
  to,
  config,
  velocity = 0,
  onUpdate,
  onDone,
  reduced = prefersReducedMotion(),
  frames = browserFrames,
}) {
  if (reduced || from === to) {
    onUpdate?.(to);
    onDone?.();
    return () => {};
  }

  let state = { position: from, velocity };
  let last = frames.now();
  let id = 0;
  let cancelled = false;

  const tick = () => {
    if (cancelled) return;
    const now = frames.now();
    // A frame after a long pause (a hidden tab, a debugger) is clamped, so the spring does not jump.
    const dt = Math.min(0.064, Math.max(0, (now - last) / 1000));
    last = now;
    state = springStep(state, to, config, dt);
    if (isSettled(state, to, config)) {
      onUpdate?.(to);
      onDone?.();
      return;
    }
    onUpdate?.(state.position);
    id = frames.request(tick);
  };

  id = frames.request(tick);
  return () => {
    cancelled = true;
    frames.cancel(id);
  };
}
