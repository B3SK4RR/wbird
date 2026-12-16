# wbird

A course-of-action (COA) generator for [Amban](https://github.com/B3SK4RR/Amban)'s fact store.

Amban scans a target and records what it finds — open services, credentials,
access levels — into a SQLite fact store. wbird never scans anything itself.
It reads that fact store, builds an attack graph out of it, and proposes
ranked, editable chains of action toward an objective: which backend tool to
run, in what order, at what cost and detection risk.

![wbird overview — candidate chains, risk gauges, dispatch log](docs/screenshot-overview.png)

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
  scores each on cost / detection risk / reversibility, and keeps the
  non-dominated ones (the Pareto front) — so you're choosing between real
  trade-offs, not reading a single recommendation.
- **16 real backend adapters** behind one shared `Ability` trait — Metasploit,
  Nuclei, Impacket, NetExec, Hashcat, Ligolo-ng, BloodHound/RustHound, SET,
  Gophish, Evilginx2, Phishery, EvilClippy, a ShellForge-style mutator,
  ScareCrow, searchsploit, and report export. Each one declares its own real
  risk score and which of its own fields you're allowed to edit — a different
  tool genuinely scores differently, it's not one flat number for everything.
- **Mixed-initiative editing.** Pick a candidate, retarget any step to a
  different backend, Tab through *that backend's own declared fields*, edit
  them, and dispatch — wbird resolves the backend for real and builds the
  actual command line from what you set. A backend's own safety gate (e.g.
  Metasploit's `enable_dangerous_actions`) still applies; wbird doesn't route
  around it.
- **A small query language** over the graph: `PATH FROM <id> TO <id>` and
  `NODES WHERE kind = <Target|Service|Credential|Access|Hypothetical>`.

![A real command built live from operator-edited fields, in the dispatch log](docs/screenshot-dispatch.png)

## Clone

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
If you'd rather not install it system-wide, `cargo build --release` still
works directly, you'll just need a Rust toolchain already in place first.

## Run it

```bash
# against your own Amban fact store (defaults to ~/.local/share/beskar/beskar.db
# via BESKAR_HOME, or pass Amban's db path directly)
./target/release/wbird /path/to/beskar.db

# no db handy yet? the bundled fixture works for a look around
./target/release/wbird fixtures/sample.db

# plain-ANSI fallback for an SSH session into an engagement box
./target/release/wbird /path/to/beskar.db --theme basic

# pick your own start/objective instead of the derived default
./target/release/wbird /path/to/beskar.db --from target:10.10.11.5 --to access:10.10.11.5:admin:user

# non-interactive scripted smoke test (no tty needed)
./target/release/wbird /path/to/beskar.db --demo

# one engagement out of many (a store can hold several; they never mix in one graph).
# Without --engagement, wbird loads the most recently touched engagement.
./target/release/wbird /path/to/beskar.db --engagement 2

# how many candidate chains to keep (default 50); 'all' keeps every one
./target/release/wbird /path/to/beskar.db --max-candidates 10
./target/release/wbird /path/to/beskar.db --max-candidates all
```

## Keybindings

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

A terminal can't render BloodHound's force-directed 2D graph canvas — the
chain view is a tree, the honest TUI-native equivalent, not a cut-down
version of one. wbird also never dispatches anything over the network itself;
`d` builds the real command line for a real backend and logs it — running it
against a target is still on you.

## Architecture

```
src/lib.rs     the reusable library crate (`wbird`) a frontend can depend on
src/session.rs open one engagement -> graph -> candidates (no terminal code)
src/graph/     fact store -> attack graph, shortest-path, the query DSL
src/coa/       candidate generation, Pareto front, choke-point analysis, candidate_detail
src/backends/  one file per tool, all implementing the shared Ability trait
src/tui/       theme, dashboard layout, app state, and the interactive event loop
src/main.rs    thin CLI binary over the library
```
