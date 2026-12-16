import { telemetry } from "./telemetry.js";

// Thin wrapper over Tauri's injected global (withGlobalTauri), so the UI needs no bundler and no
// network. Every call goes to a command in wbird-gui/src/main.rs.

const T = window.__TAURI__;

export const hasRuntime = Boolean(T && T.core && typeof T.core.invoke === "function");

/**
 * Calls a command and records how long the round trip took. The duration covers the whole call, from
 * the request to the reply, so the footer's latency is what the window actually waited.
 */
export function invoke(command, args) {
  if (!hasRuntime) return Promise.reject("The Tauri runtime is not available in this window.");
  const started = performance.now();
  return T.core.invoke(command, args).finally(() => telemetry.record(command, performance.now() - started));
}

/**
 * Opens a channel the backend can push messages into: pass it to a command as an argument, and each
 * `send` from Rust calls `onMessage`. The window never polls for what a running command reports.
 */
export function openChannel(onMessage) {
  if (!hasRuntime || !T.core.Channel) return null;
  const channel = new T.core.Channel();
  channel.onmessage = onMessage;
  return channel;
}

/**
 * Listens for a native event the window itself receives (for example a file dragged onto it). Returns
 * a function that stops listening. Outside the Tauri runtime it does nothing.
 */
export function onNativeEvent(name, handler) {
  if (!hasRuntime || !T.event || typeof T.event.listen !== "function") return () => {};
  let stop = () => {};
  T.event.listen(name, handler).then((unlisten) => { stop = unlisten; }).catch(() => {});
  return () => stop();
}

export async function setWindowTitle(title) {
  if (!hasRuntime || !T.window) return;
  try {
    await T.window.getCurrentWindow().setTitle(title);
  } catch (_) {
    // A title is cosmetic; never let it break a load.
  }
}

// Frameless window controls. The window has no OS chrome, so these are the only way to minimize,
// maximize or close it. Each call is a no-op outside the Tauri runtime.
const CONTROL = {
  minimize: (w) => w.minimize(),
  toggle: (w) => w.toggleMaximize(),
  close: (w) => w.close(),
};

export async function windowControl(name) {
  if (!hasRuntime || !T.window) return;
  const run = CONTROL[name];
  if (run) await run(T.window.getCurrentWindow());
}

/** Reports whether the window is maximized, so the control can show restore instead. */
export async function isWindowMaximized() {
  if (!hasRuntime || !T.window) return false;
  try {
    return await T.window.getCurrentWindow().isMaximized();
  } catch (_) {
    return false;
  }
}

/** Calls `handler` after every resize, which is when maximized state can change. */
export function onWindowResized(handler) {
  if (!hasRuntime || !T.window) return;
  T.window.getCurrentWindow().onResized(() => handler()).catch(() => {});
}
