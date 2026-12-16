// Window controls, placed the way each platform expects them: traffic lights at the start of the bar on
// macOS, and the minimize, maximize and close buttons at the end on Windows and Linux. The decision is
// a pure function of the OS name the backend reports (see model::AppInfo), so it runs under node.

/** "start" on macOS, where the controls lead the bar; "end" everywhere else. */
export function windowControlsSide(os) {
  return os === "macos" ? "start" : "end";
}

/** Moves the controls to their side and records it on <html> so the stylesheet can match the layout. */
export function placeWindowControls(os, doc = document) {
  const bar = doc.querySelector(".topbar");
  const controls = doc.querySelector(".win-controls");
  if (!bar || !controls) return;
  const side = windowControlsSide(os);
  if (side === "start") bar.insertBefore(controls, bar.firstChild);
  else doc.querySelector(".topbar-end")?.appendChild(controls);
  doc.documentElement.dataset.titlebar = side;
}
