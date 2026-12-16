// Fuzzy matching for the command palette. Pure: no DOM, so the same code runs under node in tests.
//
// A query matches a label when its characters appear in the label in order (a subsequence), ignoring
// case. Matches are ranked: a run of adjacent characters scores more than the same characters spread
// out, a match that starts at a word boundary scores more than one in the middle of a word, and a gap
// costs a little. Ties keep the order the commands were listed in.

// A keyword-only match ranks below any label match, however good its score.
const KEYWORD_PENALTY = 20;

const BOUNDARY = /[\s:_\-./>→()[\]#]/;

function isBoundary(text, i) {
  return i === 0 || BOUNDARY.test(text[i - 1]);
}

/** One greedy alignment that begins with the query's first character at `start`. */
function alignFrom(q, t, start) {
  const indices = [];
  let score = 0;
  let prev = -2;
  let from = start;
  for (let k = 0; k < q.length; k++) {
    const at = k === 0 ? start : t.indexOf(q[k], from);
    if (at === -1) return null;
    let gain = 1;
    if (at === prev + 1) gain += 5; // adjacent to the previous matched character
    if (isBoundary(t, at)) gain += 4; // starts a word
    if (at === 0) gain += 3; // starts the whole label
    if (k > 0) score -= Math.min(3, (at - prev - 1) * 0.25); // gap cost, capped
    score += gain;
    indices.push(at);
    prev = at;
    from = at + 1;
  }
  return { score, indices };
}

/**
 * Scores `query` against `text`. Returns null when the query is not a subsequence of the text, else
 * `{ score, indices }`, where `indices` are the positions in `text` of each matched character. Every
 * place the first character occurs is tried as the start, so a word-start match beats an earlier
 * match inside a word.
 */
export function fuzzyMatch(query, text) {
  const q = query.trim().toLowerCase();
  if (q === "") return { score: 0, indices: [] };
  const t = text.toLowerCase();

  let best = null;
  for (let s = t.indexOf(q[0]); s !== -1; s = t.indexOf(q[0], s + 1)) {
    const hit = alignFrom(q, t, s);
    if (hit && (!best || hit.score > best.score)) best = hit;
  }
  if (!best) return null;
  // A shorter label that holds the same match is the more specific answer.
  best.score -= t.length * 0.01;
  return best;
}

/**
 * Filters and ranks palette commands. A command matches on its `label`, and failing that on one word
 * of its `keywords`, so a query cannot borrow letters from two different keywords. A keyword match
 * ranks below a label match, and its characters are never highlighted. An empty query returns every
 * command in its original order.
 */
export function filterCommands(commands, query) {
  if (query.trim() === "") return commands.map((command) => ({ command, indices: [] }));
  const ranked = [];
  commands.forEach((command, order) => {
    const direct = fuzzyMatch(query, command.label);
    if (direct) {
      ranked.push({ command, indices: direct.indices, score: direct.score, order });
      return;
    }
    const words = (command.keywords ?? "").split(/\s+/).filter(Boolean);
    let best = null;
    for (const word of words) {
      const m = fuzzyMatch(query, word);
      if (m && (!best || m.score > best.score)) best = m;
    }
    if (best) ranked.push({ command, indices: [], score: best.score - KEYWORD_PENALTY, order });
  });
  ranked.sort((a, b) => b.score - a.score || a.order - b.order);
  return ranked.map(({ command, indices }) => ({ command, indices }));
}
