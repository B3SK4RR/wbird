// DOM helpers over the spring runner. Each element can carry one running animation at a time: starting
// a new one cancels the old one, so an interrupted panel never fights its own earlier motion.

import { runSpring } from "./spring.js";

const running = new WeakMap();

/** Stops whatever spring is currently driving `el`, if any. */
export function stopMotion(el) {
  const cancel = running.get(el);
  if (cancel) {
    cancel();
    running.delete(el);
  }
}

/**
 * Drives `apply(el, value)` from `from` to `to` with a spring. `onDone` runs when it settles, or
 * immediately under reduced motion. Returns cancel().
 */
export function springElement(el, { from, to, config, velocity, apply, onDone, reduced }) {
  stopMotion(el);
  const cancel = runSpring({
    from,
    to,
    config,
    velocity,
    reduced,
    onUpdate: (value) => apply(el, value),
    onDone: () => {
      running.delete(el);
      onDone?.();
    },
  });
  running.set(el, cancel);
  return () => {
    cancel();
    running.delete(el);
  };
}
