// Thin wrapper over Tauri's injected global (withGlobalTauri), so the UI needs no bundler and no
// network. Every call goes to a command in wbird-gui/src/main.rs.

const T = window.__TAURI__;

export const hasRuntime = Boolean(T && T.core && typeof T.core.invoke === "function");

export function invoke(command, args) {
  if (!hasRuntime) return Promise.reject("The Tauri runtime is not available in this window.");
  return T.core.invoke(command, args);
}

export async function setWindowTitle(title) {
  if (!hasRuntime || !T.window) return;
  try {
    await T.window.getCurrentWindow().setTitle(title);
  } catch (_) {
    // A title is cosmetic; never let it break a load.
  }
}
