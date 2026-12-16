import { esc } from "../util.js";

/** The fact-store path field, shown wherever the store cannot be used as it is. */
export function openStoreForm(current, draft = "") {
  return `
    <div class="state-row">
      <input class="input grow" id="storeInput" type="text" spellcheck="false" autocomplete="off"
        value="${esc(draft || current)}" placeholder="/path/to/store.db"
        data-draft="store" data-enter="open-store" aria-label="Fact store path">
      <button class="btn primary" type="button" data-action="open-store">Open store</button>
    </div>`;
}

export function emptyPanel(title, message) {
  return `<div class="panel-head"><span class="panel-title">${esc(title)}</span></div>
    <div class="detail-scroll"><p class="muted">${esc(message)}</p></div>`;
}
