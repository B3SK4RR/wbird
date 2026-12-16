# wbird

A course-of-action (COA) generator for [Amban](https://github.com/B3SK4RR/Amban)'s fact store.

Amban scans a target and records what it finds — open services, credentials,
access levels — into a SQLite fact store. wbird reads that fact store, builds
an attack graph out of it, and proposes ranked, editable chains of action
toward an objective: which backend tool to run, in what order, at what cost,
detection risk and blast radius.

It ships two front ends over the same library: **`wbird-gui`**, a native
desktop app, and **`wbird`**, the original terminal UI. Neither one scans
anything itself — wbird only reads what Amban already recorded, and only
touches a target again when you explicitly fire a step.

![Candidate chains, cost/risk/reversibility/blast-radius scoring](docs/screenshot-gui-candidates.png)

## What it actually does

- **Attack graph.** Every fact Amban recorded (targets, services, credentials,
  access levels) becomes a graph node; what connects them becomes an edge.
- **Proposes what Amban hasn't found yet, too.** The graph isn't limited to
  already-observed facts — it also adds edges for things a backend *could* do
  from where you are: phishing-based initial access from any target, an
  exploit attempt against any open service, payload delivery turning a
  foothold into stabilized access. A target with zero recorded facts still
  produces real candidate chains.
- **Multiple ranked candidates, not one answer.** For a given start and
  objective, wbird enumerates every reasonable path up to a depth limit,
  scores each on cost / detection risk / reversibility / blast radius, and
  keeps the non-dominated ones (the Pareto front) — so you're choosing
  between real trade-offs, not reading a single recommendation.
- **16 real backend adapters** behind one shared `Ability` trait — Metasploit,
  Nuclei, Impacket, NetExec, Hashcat, Ligolo-ng, BloodHound/RustHound, SET,
  Gophish, Evilginx2, Phishery, EvilClippy, a ShellForge-style mutator,
  ScareCrow, searchsploit, and report export. Each one declares its own real
  risk score and which of its own fields you're allowed to edit — a different
  tool genuinely scores differently, it's not one flat number for everything.
- **Mixed-initiative editing.** Pick a candidate, retarget any step to a
  different backend, edit that backend's own declared fields, and dispatch —
  wbird resolves the backend for real and builds the actual command line from
  what you set. A backend's own safety gate (e.g. Metasploit's
  `enable_dangerous_actions`) still applies; wbird doesn't route around it.
- **A small query language** over the graph, in both front ends:
  `PATH FROM <id> TO <id>` and
  `NODES WHERE kind = <Target|Service|Credential|Access|Hypothetical>`.

## Live fire — real execution, not a mockup

Firing a step is a deliberate two-step gate: **arm**, then **confirm** — not
a single click. Arming checks the target host against Amban's own
`authorized_at` field; a passively-discovered host stays dry-run-only even
inside an otherwise-authorized engagement.

When a fired `netexec_smb_auth_check` succeeds, wbird parses its real output
and writes the actual result back into the same SQLite store Amban reads and
writes — a genuine `credentials` row and `access_levels` row, tagged
`wbird:netexec_smb_auth_check`, with Amban's own upsert semantics (so a later
Amban run sees it too). Every other backend still chains on an honest
"assumed success" basis — wbird doesn't fabricate a parsed result for a tool
it can't actually verify output from.

Every secret — stored or freshly typed — is masked everywhere in the audit
log: the command line *and* the raw captured output, longest-match-first, so
a password embedded in a tool's own stdout line doesn't leak either.

![Real services, a masked credential, and access levels — straight from the fact store](docs/screenshot-gui-facts.png)

## wbird-gui — the native desktop app

A frameless, native-chrome Tauri app, not a themed web page:

- **Native window chrome** — app-drawn minimize/maximize/close, a real
  drag region, and a platform-matched backdrop (Mica/Acrylic on Windows,
  vibrancy on macOS) on the outer chrome only; the content canvas stays
  solid and readable.
- **Command palette** (`Ctrl`/`Cmd`+`K`) — fuzzy-filters views and actions,
  arrow-key navigation, `Ctrl 1`–`5` to jump straight to a view.
- **Quick Look** — `Space` on a focused row opens an instant read-only peek
  at that candidate or fact without losing your place in the list; `Space`
  or `Esc` closes it.
- **Floating contextual action bar** on selection, with keycap-style
  shortcut hints shown on hover and in the palette.
- **Real progress, not a spinner guess** — fire progress streams over a
  Tauri `Channel` (real pid, then live ticks) straight from the Rust side.
- **Drag-and-drop** a `.db` file onto the window to open it, with a live
  dashed-border dropzone.
- **Live telemetry footer** — real measured IPC latency (last/p50/p95) and
  a session call counter, charted with a vendored `uPlot`.
- **Optional tactile sound feedback** on key actions — synthesized in the
  page, off by default, toggleable from the command palette.

![Cmd/Ctrl+K command palette — views, actions, and shortcuts](docs/screenshot-gui-palette.png)

![A candidate chain, step by step, from target to objective](docs/screenshot-gui-chain.png)

## Clone and build

### The native app (`wbird-gui`)

Needs a Rust toolchain and Tauri's usual Linux/macOS/Windows system
dependencies (webview + native toolchain for your OS — see the
[Tauri prerequisites](https://v2.tauri.app/start/prerequisites/) if `cargo
build` can't find a webview library):

```bash
git clone https://github.com/B3SK4RR/wbird
cd wbird
cargo build --release --bin wbird-gui
./target/release/wbird-gui /path/to/beskar.db   # or omit the path for the bundled fixture
```

### The terminal UI (`wbird`)

Only needs `git` already on the box — `install.sh` bootstraps everything
else itself (a C compiler and a current Rust toolchain via rustup), so this
works on a fresh box whether or not Rust is installed yet, and regardless of
how stale the distro's own `cargo` package is:

```bash
git clone https://github.com/B3SK4RR/wbird
cd wbird
./install.sh
```

That builds the release binary and installs it to `/usr/local/bin/wbird`, so
`wbird` is just a command afterward — no `./target/release/...` path needed.
If you'd rather not install it system-wide, `cargo build --release --bin
wbird` still works directly, you'll just need a Rust toolchain already in
place first.

## Run it

Both binaries take the same command line:

```bash
# against your own Amban fact store (defaults to ~/.local/share/beskar/beskar.db
# via BESKAR_HOME, or pass Amban's db path directly)
wbird /path/to/beskar.db
wbird-gui /path/to/beskar.db

# no db handy yet? the bundled fixture works for a look around
wbird fixtures/sample.db

# plain-ANSI fallback for an SSH session into an engagement box (TUI only)
wbird /path/to/beskar.db --theme basic

# pick your own start/objective instead of the derived default
wbird /path/to/beskar.db --from target:10.10.11.5 --to access:10.10.11.5:admin:user

# non-interactive scripted smoke test (no tty needed, TUI only)
wbird /path/to/beskar.db --demo

# one engagement out of many (a store can hold several; they never mix in one graph).
# Without --engagement, wbird loads the most recently touched engagement.
wbird /path/to/beskar.db --engagement 2

# how many candidate chains to keep (default 50); 'all' keeps every one
wbird /path/to/beskar.db --max-candidates 10
wbird /path/to/beskar.db --max-candidates all
```

## Keybindings

### `wbird-gui`

| Key | Does |
|---|---|
| `Ctrl`/`Cmd` + `K` | open the command palette |
| `Ctrl` + `1`–`5` | jump to Candidates / Chain / Facts / Dispatch Log / Engagements |
| `Space` | Quick Look the focused row; `Space`/`Esc` closes it |
| `Esc` | close the palette or peek overlay |
| drag a `.db` file onto the window | open that store |

### `wbird` (TUI)

| Key | Does |
|---|---|
| `↑` / `↓` | select candidate |
| `←` / `→` | move step focus within the selected candidate |
| `Tab` | cycle through the focused step's editable fields (ability id, then each backend-declared field) |
| `Enter` | edit the currently-focused field |
| `d` | dispatch the focused step — resolves the real backend and builds its real command |
| `/` or `:` | open the query bar |
| `q` / `Esc` | quit |

Mouse: click a candidate row or a chain-step row to select/focus it directly.

## What this is not

The chain view — in both the GUI and the TUI — is a vertical list of steps
from target to objective, not a force-directed BloodHound-style canvas; that
was a deliberate scope choice, not a limitation of either medium. wbird also
never dispatches anything on its own: firing a step always goes through the
arm-then-confirm gate, and every other backend's "did this work" is an
honest assumption unless its own output was actually parsed back (currently
only `netexec_smb_auth_check`) — running something against a real target is
still on you.

## Architecture

```
src/lib.rs       the reusable library crate (`wbird`) both front ends depend on
src/cli.rs       shared command-line parsing for both binaries
src/session.rs   open one engagement -> graph -> candidates (no UI code)
src/graph/       fact store -> attack graph, shortest-path, the query DSL
src/coa/         candidate generation, Pareto front, choke-point analysis, candidate_detail, blast radius
src/backends/    one file per tool, all implementing the shared Ability trait
src/writeback/   parses real backend output and writes confirmed facts back to the store
src/tui/         theme, dashboard layout, app state, and the interactive event loop (the `wbird` binary)
src/main.rs      thin CLI binary over the library (the TUI front end)
wbird-gui/       the native Tauri front end: Rust commands + fire/audit gating, plain-JS UI
```
