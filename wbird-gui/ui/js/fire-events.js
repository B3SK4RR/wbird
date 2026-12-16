// The fire progress the window shows, built from the messages the backend pushes over a channel
// (see FireEvent in wbird-gui/src/fire.rs). Pure, so the same code runs under node in tests.

/** What is known about the running command. Idle means no command is running. */
export const IDLE_FIRE = Object.freeze({ running: false, pid: null, elapsedMs: 0 });

/**
 * Folds one channel message into the status. A message that is not a valid progress report (an unknown
 * event, or a missing or malformed number) leaves the status unchanged, so a bad message never shows
 * a wrong pid or time.
 */
export function applyFireEvent(status, message) {
  const data = message?.data;
  if (!data || !Number.isInteger(data.pid) || !Number.isFinite(data.elapsedMs)) return status;
  if (message.event !== "started" && message.event !== "tick") return status;
  return { running: true, pid: data.pid, elapsedMs: data.elapsedMs };
}

/** The footer's one line for a status: "idle", or the running command's pid and elapsed seconds. */
export function fireFooterText(status) {
  if (!status.running) return "idle";
  const pid = status.pid ? `pid ${status.pid}` : "starting";
  return `running · ${pid} · ${(status.elapsedMs / 1000).toFixed(1)}s`;
}

/** The elapsed text on the fire panel, in seconds to one decimal place. */
export function fireElapsedText(elapsedMs) {
  return `${(elapsedMs / 1000).toFixed(1)}s`;
}

/**
 * Passes channel messages to `apply` until `close()` is called. A run's messages can still arrive after
 * its command has returned, because the channel and the reply travel separately; once closed, they are
 * dropped, so a late message cannot show a finished command as running again.
 */
export function createRunListener(apply) {
  let open = true;
  return {
    handle(message) {
      if (open) apply(message);
    },
    close() {
      open = false;
    },
  };
}
