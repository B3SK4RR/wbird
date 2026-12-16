// Key hints: a small keycap tag that appears above a control after the pointer rests on it. The control
// names its shortcut in data-keys, so the hint can never show a key the control does not take.

import { keycapsHtml } from "./keys.js";

/**
 * Where a hint goes for an anchor box: centered above it, or below when there is no room above, and
 * kept inside the viewport. Boxes are {left, top, width, height}. Pure, so it runs under node.
 */
export function keyHintPlacement(anchor, hint, viewport, gap = 6, margin = 6) {
  const cx = anchor.left + anchor.width / 2;
  const left = Math.min(Math.max(cx - hint.width / 2, margin), viewport.width - hint.width - margin);
  let top = anchor.top - hint.height - gap;
  if (top < margin) top = anchor.top + anchor.height + gap;
  top = Math.min(Math.max(top, margin), viewport.height - hint.height - margin);
  return { left: Math.round(left), top: Math.round(top) };
}

/** Shows a keycap hint for any element with data-keys, after `delay` ms of rest. One listener serves all. */
export function wireKeyHints({ root = document, isMac = () => false, delay = 350 } = {}) {
  const hint = document.createElement("div");
  hint.className = "keyhint";
  hint.setAttribute("role", "tooltip");
  hint.hidden = true;
  document.body.appendChild(hint);

  let timer = 0;
  let anchor = null;

  function hide() {
    clearTimeout(timer);
    anchor = null;
    hint.hidden = true;
  }

  function show(el) {
    hint.innerHTML = keycapsHtml(el.dataset.keys, isMac());
    hint.hidden = false;
    const box = el.getBoundingClientRect();
    const size = hint.getBoundingClientRect();
    const at = keyHintPlacement(
      { left: box.left, top: box.top, width: box.width, height: box.height },
      { width: size.width, height: size.height },
      { width: window.innerWidth, height: window.innerHeight },
    );
    hint.style.left = `${at.left}px`;
    hint.style.top = `${at.top}px`;
  }

  root.addEventListener("pointerover", (event) => {
    const el = event.target.closest?.("[data-keys]");
    if (el === anchor) return;
    hide();
    if (!el) return;
    anchor = el;
    timer = setTimeout(() => show(el), delay);
  });

  root.addEventListener("pointerout", (event) => {
    const el = event.target.closest?.("[data-keys]");
    if (el && !el.contains(event.relatedTarget)) hide();
  });

  // A press or a scroll means the hint no longer points at what is under the pointer.
  root.addEventListener("pointerdown", hide, true);
  window.addEventListener("scroll", hide, true);

  return { hide };
}
