// Dropping a fact store onto the window opens it. The native layer reports a drag as enter, over and leave,
// and the drop with the dropped paths (names taken from tauri's own event constants in the pinned tauri
// 2.13.1 crate, wbird-gui/src/manager/window.rs). This module decides what those paths mean. Pure.

export const DROP_EVENTS = {
  enter: "tauri://drag-enter",
  over: "tauri://drag-over",
  leave: "tauri://drag-leave",
  drop: "tauri://drag-drop",
};

/** A path can be a fact store when it names a .db file, whatever the case of the extension. */
export function isStoreFile(path) {
  return typeof path === "string" && /\.db$/i.test(path.trim());
}

/**
 * The store to open for a drop: the first .db among the dropped paths, and how many other items were
 * dropped with it and are ignored. `path` is null when nothing dropped is a store.
 */
export function pickStoreDrop(paths) {
  const list = Array.isArray(paths) ? paths : [];
  const path = list.find(isStoreFile) ?? null;
  return { path, skipped: path === null ? list.length : list.length - 1 };
}

/** Whether a drag entering the window carries a store, so the dropzone can say whether it will open. */
export function dragCarriesStore(paths) {
  return pickStoreDrop(paths).path !== null;
}
