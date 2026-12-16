// Quick look: the state of the one peek overlay. Space opens it on the focused item and closes it again;
// Escape closes it. Pure, so the open and close rules run under node in tests.

/** A peek that is open or closed. `target` says what it shows, and is handed back to the caller unchanged. */
export function createPeek() {
  let current = null;
  return {
    isOpen: () => current !== null,
    current: () => current,
    /** Space: opens the peek on `target`, or closes it if one is already open. Returns what is open now. */
    press(target) {
      if (current !== null) {
        current = null;
        return null;
      }
      current = target;
      return target;
    },
    /** Escape: closes it. Returns what was open, or null. */
    close() {
      const was = current;
      current = null;
      return was;
    },
  };
}
