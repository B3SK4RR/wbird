// FLIP for reordered lists: First, Last, Invert, Play. Before a list re-renders we record where each
// row is (First). After the re-render we record where it is now (Last). Each row that moved is given a
// transform that puts it back where it was (Invert), and a spring takes that transform to zero (Play),
// so the row appears to slide from its old place to its new one. The arithmetic is pure and tested on
// its own; the DOM wiring is only in captureRects and playFlip.

import { PRESETS } from "./spring.js";
import { springElement } from "./dom.js";

/**
 * Pure. Given the positions of rows before (First) and after (Last), returns the Invert offset of each
 * row that moved, and the keys of rows that did not exist before. `before` and `after` map a key to
 * `{ top, left }`. A move smaller than `threshold` pixels counts as no move.
 */
export function flipDeltas(before, after, threshold = 0.5) {
  const moves = new Map();
  const entered = [];
  for (const [key, now] of after) {
    const was = before.get(key);
    if (!was) {
      entered.push(key);
      continue;
    }
    // The row is drawn at `now`; offsetting it by (was - now) puts it visually back at `was`.
    const dx = was.left - now.left;
    const dy = was.top - now.top;
    if (Math.abs(dx) >= threshold || Math.abs(dy) >= threshold) moves.set(key, { dx, dy });
  }
  return { moves, entered };
}

/** DOM. Records the on-screen position of every keyed row under `container`. */
export function captureRects(container, attr = "data-key") {
  const rects = new Map();
  if (!container) return rects;
  container.querySelectorAll(`[${attr}]`).forEach((el) => {
    const r = el.getBoundingClientRect();
    rects.set(el.getAttribute(attr), { top: r.top, left: r.left });
  });
  return rects;
}

/**
 * DOM. Call after the list has re-rendered, with the positions captured before it did. Rows that
 * moved slide into place on a spring; rows that are new fade in. Rows that are not visible in the
 * container are still measured, so the motion is consistent when the list is scrolled.
 */
export function playFlip(container, before, attr = "data-key") {
  if (!container) return;
  const after = captureRects(container, attr);
  const { moves, entered } = flipDeltas(before, after);

  container.querySelectorAll(`[${attr}]`).forEach((el) => {
    const key = el.getAttribute(attr);
    const move = moves.get(key);
    if (move) {
      springElement(el, {
        from: 1,
        to: 0,
        config: PRESETS.settle,
        apply: (node, p) => {
          node.style.transform = `translate(${move.dx * p}px, ${move.dy * p}px)`;
        },
        onDone: () => {
          el.style.transform = "";
        },
      });
    } else if (entered.includes(key)) {
      springElement(el, {
        from: 0,
        to: 1,
        config: PRESETS.settle,
        apply: (node, p) => {
          node.style.opacity = String(Math.min(1, Math.max(0, p)));
        },
        onDone: () => {
          el.style.opacity = "";
        },
      });
    }
  });
}
