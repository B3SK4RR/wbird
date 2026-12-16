const ESC = { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" };

/** Escapes anything that came from the fact store before it goes into markup. */
export const esc = (value) => String(value ?? "").replace(/[&<>"']/g, (c) => ESC[c]);

export const num = (value, digits = 2) => (Number.isFinite(value) ? value.toFixed(digits) : "-");

export const pct = (value, max) => (max > 0 ? Math.max(2, Math.min(100, (value / max) * 100)) : 0);

export const pad2 = (n) => String(n).padStart(2, "0");

export function clock(ms) {
  const d = new Date(ms);
  return `${pad2(d.getHours())}:${pad2(d.getMinutes())}:${pad2(d.getSeconds())}`;
}

/** Amban writes last_touched as Unix seconds. */
export function when(seconds) {
  if (seconds == null) return "never recorded";
  return new Date(seconds * 1000).toLocaleString([], {
    year: "numeric", month: "short", day: "2-digit", hour: "2-digit", minute: "2-digit",
  });
}

/** Last two path segments, so a long store path stays readable in the status bar. */
export function shortPath(path) {
  const parts = String(path || "").split(/[\\/]/).filter(Boolean);
  if (parts.length <= 2) return path || "";
  return `…/${parts.slice(-2).join("/")}`;
}

export const plural = (n, one, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;

/** Elapsed milliseconds as H:MM:SS, for the session clock. */
export function duration(ms) {
  const total = Math.max(0, Math.floor(ms / 1000));
  const h = Math.floor(total / 3600);
  const m = Math.floor((total % 3600) / 60);
  return `${h}:${pad2(m)}:${pad2(total % 60)}`;
}
