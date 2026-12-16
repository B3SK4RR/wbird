// The working indicator: a small ASCII route in a canvas. A marker runs along two candidate
// routes between nodes, leaving a fading trail, and the nodes it passes light up. It is drawn with
// real glyphs in the app's mono font, not a GIF or a CSS spinner.

const PHASES = [
  "resolving store",
  "reading facts",
  "building attack graph",
  "enumerating chains",
  "scoring pareto front",
];

const COLS = 46;
const ROWS = 11;
const CELL_H = 18;
const SPEED = 15; // grid cells per second

// Node positions in grid cells, and the two candidate routes through them.
const NODES = {
  s: { x: 3, y: 5, label: "target" },
  a: { x: 15, y: 2, label: "ssh" },
  b: { x: 15, y: 8, label: "smb" },
  c: { x: 27, y: 5, label: "user" },
  d: { x: 40, y: 5, label: "admin" },
};
const ROUTES = [["s", "a", "c", "d"], ["s", "b", "c", "d"]];

/** Expands a polyline of node keys into the grid cells between them, recording node indices. */
function expand(keys) {
  const cells = [];
  const at = {};
  keys.forEach((key, k) => {
    const from = k === 0 ? NODES[keys[0]] : NODES[keys[k - 1]];
    const to = NODES[key];
    const n = Math.max(Math.abs(to.x - from.x), Math.abs(to.y - from.y));
    const start = k === 0 ? 0 : 1;
    for (let i = start; i <= n; i++) {
      const x = Math.round(from.x + ((to.x - from.x) * i) / n);
      const y = Math.round(from.y + ((to.y - from.y) * i) / n);
      if (i === n) at[key] = cells.length;
      cells.push({ x, y });
    }
  });
  return { cells, at };
}

/** Deterministic hash, so the background speckle is the same on every frame. */
function speckle(x, y) {
  const v = Math.sin(x * 127.1 + y * 311.7) * 43758.5453;
  return v - Math.floor(v);
}

/**
 * Starts the animation on `canvas`. Returns a stop() function. Respects reduced motion by drawing
 * one still frame, and pauses while the window is hidden.
 */
export function routeTrace(canvas) {
  const ctx = canvas.getContext("2d");
  const dpr = Math.max(1, window.devicePixelRatio || 1);
  const font = '13px "JetBrains Mono", ui-monospace, monospace';
  ctx.font = font;
  const cellW = Math.ceil(ctx.measureText("M").width);
  const width = COLS * cellW;
  const height = ROWS * CELL_H;
  canvas.width = Math.round(width * dpr);
  canvas.height = Math.round(height * dpr);
  canvas.style.width = `${width}px`;
  canvas.style.height = `${height}px`;
  ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
  ctx.font = font;
  ctx.textAlign = "center";
  ctx.textBaseline = "middle";

  const routes = ROUTES.map((keys) => expand(keys));
  const onRoute = new Set();
  routes.forEach((r) => r.cells.forEach((c) => onRoute.add(`${c.x},${c.y}`)));

  const cx = (x) => x * cellW + cellW / 2;
  const cy = (y) => y * CELL_H + CELL_H / 2;
  const reduced = window.matchMedia && window.matchMedia("(prefers-reduced-motion: reduce)").matches;
  const hit = {};

  function draw(now) {
    ctx.clearRect(0, 0, width, height);

    for (let y = 0; y < ROWS; y++) {
      for (let x = 0; x < COLS; x++) {
        if (onRoute.has(`${x},${y}`)) continue;
        if (speckle(x, y) > 0.93) {
          ctx.fillStyle = "rgba(146, 163, 177, 0.16)";
          ctx.fillText(".", cx(x), cy(y));
        }
      }
    }

    routes.forEach((r) => {
      r.cells.forEach((c) => {
        ctx.fillStyle = "rgba(146, 163, 177, 0.32)";
        ctx.fillText("·", cx(c.x), cy(c.y));
      });
    });

    Object.entries(NODES).forEach(([key, n]) => {
      const flash = hit[key] ? Math.max(0, 1 - (now - hit[key]) / 700) : 0;
      ctx.fillStyle = flash > 0 ? `rgba(127, 247, 222, ${0.6 + flash * 0.4})` : "rgba(212, 225, 233, 0.7)";
      ctx.fillText(key === "d" ? "#" : "o", cx(n.x), cy(n.y));
      ctx.fillStyle = flash > 0 ? `rgba(127, 247, 222, ${0.5 + flash * 0.5})` : "rgba(90, 107, 121, 0.95)";
      ctx.fillText(n.label, cx(n.x), cy(n.y - 1.4) - 2);
    });

    const progress = (now / 1000) * SPEED;
    const loop = Math.floor(progress / routes[0].cells.length);
    const route = routes[loop % routes.length];
    const len = route.cells.length;
    const head = progress % len;
    const headIdx = Math.floor(head);

    for (let k = 9; k >= 1; k--) {
      const i = headIdx - k;
      if (i < 0) continue;
      const c = route.cells[i];
      ctx.fillStyle = `rgba(57, 230, 194, ${0.5 * (1 - k / 10)})`;
      ctx.fillText("=", cx(c.x), cy(c.y));
    }
    const h = route.cells[headIdx];
    ctx.fillStyle = "#7ff7de";
    ctx.fillText(">", cx(h.x), cy(h.y));

    Object.entries(route.at).forEach(([key, idx]) => {
      if (headIdx === idx || headIdx === idx + 1) hit[key] = now;
    });
  }

  let raf = 0;
  let running = false;
  function loop(now) {
    if (!running) return;
    if (!document.hidden) draw(now);
    raf = requestAnimationFrame(loop);
  }

  if (reduced) {
    draw(1400);
  } else {
    running = true;
    raf = requestAnimationFrame(loop);
  }

  return () => {
    running = false;
    cancelAnimationFrame(raf);
  };
}

/**
 * Renders the working panel into `host` and animates it. Returns a stop() that clears timers and
 * the animation frame. Callers must stop it before replacing `host`'s contents.
 */
export function mountWorking(host, phases = PHASES) {
  host.innerHTML = `
    <div class="working" role="status" aria-label="Working">
      <div class="working-frame"><canvas aria-hidden="true"></canvas></div>
      <div class="working-line"><span class="phase">${phases[0]}</span><span class="caret" aria-hidden="true"></span></div>
    </div>`;
  const canvas = host.querySelector("canvas");
  const label = host.querySelector(".phase");
  const stopTrace = routeTrace(canvas);
  let i = 0;
  const timer = setInterval(() => {
    i = (i + 1) % phases.length;
    label.textContent = phases[i];
  }, 900);
  return () => {
    clearInterval(timer);
    stopTrace();
  };
}
