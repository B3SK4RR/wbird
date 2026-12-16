// Tab selection as one pure function over the tab elements. The active tab is whatever the state
// says, set in one pass, before any view is rendered, so no tab can keep a stale selection.

/**
 * Sets aria-selected and tabindex on every tab element so exactly one tab (the active one) is
 * selected. Returns the number of tabs that were selected, which is 1 for a known tab name and 0
 * when `active` names no tab. Anything not matched is explicitly deselected.
 */
export function applyTabSelection(tabs, active) {
  let selected = 0;
  for (const tab of tabs) {
    const on = tab.dataset.tab === active;
    tab.setAttribute("aria-selected", on ? "true" : "false");
    tab.setAttribute("tabindex", on ? "0" : "-1");
    if (on) selected += 1;
  }
  return selected;
}
