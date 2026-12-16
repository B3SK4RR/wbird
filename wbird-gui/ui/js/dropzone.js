// The drop target: a full-window overlay with an animated dashed border, shown while a file is dragged
// over the window. The native drag events come from tauri (see store-drop.js for the names and payloads).

import { onNativeEvent } from "./api.js";
import { DROP_EVENTS, pickStoreDrop, dragCarriesStore } from "./store-drop.js";

/**
 * Wires the overlay in #dropzone. `onStore(path, skipped)` opens a dropped store, and `onRejected()` is
 * called when a drop holds no store. Nothing is opened on a drag alone; only a drop does that.
 */
export function wireDropzone({ onStore, onRejected }) {
  const zone = document.getElementById("dropzone");
  const line = document.getElementById("dzLine");
  const text = document.getElementById("dzText");
  if (!zone || !line || !text) return;

  // The dashed border is an SVG rectangle, sized to the overlay, so its corners stay round at any size.
  function size() {
    const box = zone.getBoundingClientRect();
    line.setAttribute("x", "3");
    line.setAttribute("y", "3");
    line.setAttribute("width", String(Math.max(0, box.width - 6)));
    line.setAttribute("height", String(Math.max(0, box.height - 6)));
  }

  function show(paths) {
    const ok = dragCarriesStore(paths);
    zone.dataset.state = ok ? "store" : "other";
    text.textContent = ok ? "drop to open this fact store" : "not a fact store (.db)";
    if (zone.hidden) zone.hidden = false;
    size();
  }

  function hide() {
    zone.hidden = true;
    zone.dataset.state = "";
  }

  onNativeEvent(DROP_EVENTS.enter, (event) => show(event?.payload?.paths));
  onNativeEvent(DROP_EVENTS.leave, hide);
  onNativeEvent(DROP_EVENTS.drop, (event) => {
    hide();
    const { path, skipped } = pickStoreDrop(event?.payload?.paths);
    if (path === null) onRejected();
    else onStore(path, skipped);
  });
  window.addEventListener("resize", () => {
    if (!zone.hidden) size();
  });
}
