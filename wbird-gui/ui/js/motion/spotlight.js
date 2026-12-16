// Spotlight: a soft light that follows the pointer across a row. The position is written to two CSS
// custom properties on the hovered element, and the gradient itself lives in styles.css (.spot::after).
// One delegated listener serves every row, so a re-render never needs rewiring.

/** Clamps a number into [lo, hi]. */
function clamp(v, lo, hi) {
  return Math.min(hi, Math.max(lo, v));
}

/**
 * Where the pointer is inside a box, in pixels from the box's top-left corner, clamped to the box so
 * the light never lands outside the row it belongs to. Pure, so it runs under node in tests.
 */
export function spotlightPoint(rect, clientX, clientY) {
  const x = clamp(clientX - rect.left, 0, rect.width);
  const y = clamp(clientY - rect.top, 0, rect.height);
  return { x: Math.round(x * 10) / 10, y: Math.round(y * 10) / 10 };
}

/** Wires the spotlight for every element matching `selector` under `root`. Call once at startup. */
export function wireSpotlight(root = document, selector = ".spot") {
  root.addEventListener(
    "pointermove",
    (event) => {
      const el = event.target.closest?.(selector);
      if (!el) return;
      const p = spotlightPoint(el.getBoundingClientRect(), event.clientX, event.clientY);
      el.style.setProperty("--spot-x", `${p.x}px`);
      el.style.setProperty("--spot-y", `${p.y}px`);
      el.style.setProperty("--spot-o", "1");
    },
    { passive: true },
  );

  // pointerout bubbles, pointerleave does not, so this is the delegated way to know the pointer left a row.
  root.addEventListener("pointerout", (event) => {
    const el = event.target.closest?.(selector);
    if (el && !el.contains(event.relatedTarget)) el.style.setProperty("--spot-o", "0");
  });
}
