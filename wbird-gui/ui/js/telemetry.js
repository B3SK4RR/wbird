// Live telemetry for the footer: the measured round-trip time of every backend call the window makes,
// kept in a fixed-size window. Pure, so the same code runs under node in tests. Nothing here is
// generated: every sample is a duration that api.js measured around a real invoke().

/** Nearest-rank percentile of `values`. Null when there are none. */
export function percentile(values, p) {
  if (values.length === 0) return null;
  const sorted = values.slice().sort((a, b) => a - b);
  const rank = Math.min(sorted.length, Math.max(1, Math.ceil((p / 100) * sorted.length)));
  return sorted[rank - 1];
}

/** A rolling window of call timings. Once full, the oldest sample is dropped for each new one. */
export function createTelemetry(capacity = 120) {
  const samples = [];
  const listeners = new Set();

  return {
    /** Records one call: its command name, its duration in milliseconds, and when it finished. */
    record(name, ms, at = Date.now()) {
      if (!Number.isFinite(ms) || ms < 0) return;
      samples.push({ name, ms, at });
      if (samples.length > capacity) samples.splice(0, samples.length - capacity);
      for (const listener of listeners) listener();
    },

    /** Calls `listener` after every recorded sample, so the footer repaints when a real call finishes. */
    subscribe(listener) {
      listeners.add(listener);
      return () => listeners.delete(listener);
    },

    /** Summary of the window: the last call, the median and 95th percentile, and the series for the chart. */
    stats() {
      const ms = samples.map((s) => s.ms);
      return {
        count: samples.length,
        last: samples.length ? samples[samples.length - 1] : null,
        p50: percentile(ms, 50),
        p95: percentile(ms, 95),
        // Seconds since the epoch on x, milliseconds on y, for the chart.
        series: { xs: samples.map((s) => s.at / 1000), ys: ms },
      };
    },
  };
}

/** The window the app records into. */
export const telemetry = createTelemetry();
