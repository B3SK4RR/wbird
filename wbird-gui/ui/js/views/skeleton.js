// Skeleton placeholders. Each one has the same grid, panels and row heights as the view it stands in
// for, so when the real content arrives it lands in the same places instead of popping into new ones.
// Only shapes are drawn here: no text, no values, so there is nothing to mistake for data.

const bar = (w) => `<span class="skel skel-line" style="width:${w}"></span>`;
const dot = () => `<span class="skel skel-dot"></span>`;

function candidateRows(n) {
  const widths = ["78%", "64%", "84%", "70%", "58%", "80%", "66%", "74%", "62%"];
  return Array.from({ length: n }, (_, i) => `
    <div class="cand-row skel-row" style="--i:${i}">
      <span class="idx">${bar("34px")}</span>
      <span class="chain">${bar(widths[i % widths.length])}<span style="height:6px"></span>${bar("86%")}</span>
      <span class="num">${bar("36px")}<span class="meter skel-meter"><i style="width:${40 + ((i * 17) % 50)}%"></i></span></span>
      <span class="num">${bar("36px")}<span class="meter skel-meter"><i style="width:${30 + ((i * 23) % 55)}%"></i></span></span>
      <span class="num">${bar("36px")}<span class="meter skel-meter"><i style="width:${35 + ((i * 11) % 45)}%"></i></span></span>
    </div>`).join("");
}

/** The detail pane's body: a title, three stat boxes, and two technique cards. */
export function detailSkeleton() {
  const card = () => `
    <article class="step skel-step">
      <span class="step-no skel-chip"></span>
      <div class="step-head">${bar("130px")}${bar("72px")}${bar("72px")}</div>
      <div class="route">${bar("34px")}${bar("82%")}${bar("34px")}${bar("72%")}</div>
      <div class="step-metrics">${bar("72px")}${bar("84px")}${bar("112px")}</div>
      <p class="rationale">${bar("96%")}${bar("88%")}</p>
    </article>`;
  return `
    <div class="panel-head">
      <div class="detail-title">${bar("150px")}${bar("96px")}${bar("60px")}</div>
      <span class="spacer"></span>
      ${bar("240px")}
    </div>
    <div class="detail-scroll" aria-hidden="true">
      <div class="stat-row">
        <div class="stat">${bar("60%")}<div style="height:8px"></div>${bar("40%")}</div>
        <div class="stat">${bar("60%")}<div style="height:8px"></div>${bar("40%")}</div>
        <div class="stat">${bar("60%")}<div style="height:8px"></div>${bar("40%")}</div>
      </div>
      <div class="steps">${card()}${card()}</div>
    </div>`;
}

function candidatesSkeleton() {
  return `
    <section class="cand-toolbar" aria-hidden="true">
      <div class="field">${bar("40px")}${bar("260px")}</div>
      <div class="field">${bar("28px")}${bar("260px")}</div>
      <span class="skel skel-button"></span>
      <span class="toolbar-sep"></span>
      <div class="field">${bar("32px")}${bar("120px")}</div>
      <div class="field">${bar("32px")}${bar("120px")}</div>
      <span class="toolbar-spacer"></span>
      ${bar("110px")}
    </section>
    <section class="master-detail" aria-hidden="true">
      <div class="panel list-panel">
        <div class="list-head"><span></span>${bar("70px")}<span></span><span></span><span></span></div>
        <div class="cand-list skel-list">${candidateRows(9)}</div>
      </div>
      <div class="panel detail-panel">${detailSkeleton()}</div>
    </section>`;
}

function chainSkeleton() {
  const node = (i) => `
    <div class="tl-node">
      <div class="tl-rail">${dot()}<span class="tl-line"></span></div>
      <div>${bar(`${40 + (i * 13) % 35}%`)}<div style="height:6px"></div>${bar("55%")}</div>
    </div>`;
  const edge = () => `
    <div class="tl-node">
      <div class="tl-rail"><span class="tl-line"></span></div>
      <div class="tl-edge">${bar("48%")}${bar("72%")}</div>
    </div>`;
  const timeline = [0, 1, 2].map((i) => node(i) + edge()).join("") + node(3);
  return `
    <div class="chain-layout" aria-hidden="true">
      <section class="panel" style="display:flex;flex-direction:column;min-height:0;overflow:hidden">
        <div class="panel-head"><div class="detail-title">${bar("150px")}${bar("96px")}</div></div>
        <div class="timeline-scroll"><div class="timeline">${timeline}</div></div>
      </section>
      <div class="side-stack">
        <section class="panel"><div class="panel-head">${bar("80px")}</div>
          <div class="big-number">${bar("120px")}</div>
          <div class="overlap-note">${bar("80%")}</div></section>
        <section class="panel"><div class="panel-head">${bar("160px")}</div>
          <div class="shared-list">${bar("100%")}${bar("100%")}</div></section>
      </div>
    </div>`;
}

function factsSkeleton() {
  const rows = (n) => Array.from({ length: n }, () => `<tr>${[0, 1, 2, 3].map(() => `<td>${bar("70%")}</td>`).join("")}</tr>`).join("");
  const panel = (title) => `
    <section class="panel">
      <div class="panel-head">${bar(title)}<span class="spacer"></span></div>
      <div class="table-scroll"><table><tbody>${rows(4)}</tbody></table></div>
    </section>`;
  return `
    <div class="facts-layout" aria-hidden="true">
      <section class="query-bar">${bar("100%")}</section>
      <div class="facts-grid">${panel("90px")}${panel("120px")}${panel("100px")}${panel("100px")}</div>
    </div>`;
}

function dispatchSkeleton() {
  const entry = () => `
    <article class="log-entry">
      <div class="log-head">${bar("56px")}${bar("56px")}${bar("120px")}${bar("90px")}</div>
      <div class="skel-block"></div>
    </article>`;
  return `
    <div class="log-layout" aria-hidden="true">
      <div class="notice">${bar("100%")}</div>
      <section class="panel" style="flex:1;display:flex;flex-direction:column;min-height:0;overflow:hidden">
        <div class="panel-head">${bar("90px")}</div>
        <div class="log-list">${entry()}${entry()}${entry()}</div>
      </section>
    </div>`;
}

function engagementsSkeleton() {
  const card = () => `
    <article class="panel eng-card">
      <div class="eng-head">${bar("56px")}${bar("64px")}</div>
      <div>${bar("60%")}</div>
      <div>${bar("45%")}</div>
      <div class="eng-foot">${bar("90px")}${bar("64px")}</div>
    </article>`;
  return `<div class="eng-layout" aria-hidden="true">${card()}${card()}${card()}${card()}</div>`;
}

/** The skeleton for the view that is loading. */
export function skeletonFor(tab) {
  const body = {
    candidates: candidatesSkeleton,
    chain: chainSkeleton,
    facts: factsSkeleton,
    dispatch: dispatchSkeleton,
    engagements: engagementsSkeleton,
  }[tab] ?? candidatesSkeleton;
  return `<div class="skeleton" role="status" aria-busy="true"><span class="sr-only">Loading</span>${body()}</div>`;
}

/** The chain view's placeholder while the selected candidate's detail is on its way. */
export function chainLoadingSkeleton() {
  return chainSkeleton();
}
