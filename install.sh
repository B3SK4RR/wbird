#!/bin/sh
# Builds and installs wbird. Doesn't assume anything but git/sudo is already
# on the box: bootstraps a C toolchain and a modern-enough Rust toolchain
# itself if either is missing or too old, then builds and installs.
set -e
cd "$(dirname "$0")"

# ratatui's proc-macro chain currently resolves to darling 0.24.x, which
# needs rustc >= 1.88. Debian/Kali/Parrot stable's apt-packaged rustc is
# routinely older than that, so don't trust whatever's already on PATH.
MIN_MINOR=88

have() { command -v "$1" >/dev/null 2>&1; }

# --- get root out of the way, once, up front -------------------------------
# Installing a C toolchain and placing the binary in /usr/local/bin both need
# root. Asking once here (and keeping the credential alive for the life of
# this script) beats a password prompt popping up mid-build, or a later step
# silently failing because the cached sudo timestamp expired.
SUDO=""
ensure_sudo() {
  if [ "$(id -u)" = "0" ]; then
    return 0
  fi
  if ! have sudo; then
    echo "error: this needs root (installing build tools + the binary in /usr/local/bin)," >&2
    echo "and sudo isn't on this box. run this script as root instead, or install sudo first." >&2
    exit 1
  fi
  echo "this needs root for a couple of steps (build tools, installing into /usr/local/bin) - asking once now:"
  sudo -v
  # Keep the cached credential alive for as long as this script runs, so a
  # slow cargo build / rustup bootstrap doesn't let it expire before the final
  # install step. Sleep in 1s increments (not one long 'sleep 60') and
  # re-check the parent's liveness between each: if we slept a full minute at
  # a time, this background loop could outlive the script by up to a minute
  # after exit, since a shell blocked inside 'sleep' doesn't notice it's been
  # asked to stop until that sleep returns.
  ( while kill -0 "$$" 2>/dev/null; do
      sudo -n true 2>/dev/null
      t=0
      while [ "$t" -lt 60 ] && kill -0 "$$" 2>/dev/null; do sleep 1; t=$((t + 1)); done
    done ) >/dev/null 2>&1 &
  sudo_keepalive_pid=$!
  trap 'kill "$sudo_keepalive_pid" 2>/dev/null' EXIT
  SUDO="sudo"
}

# --- pretty step output ---------------------------------------------------
# A real terminal gets a spinner and a clean checkmark per step, with the
# noisy command output (cargo's page of "Compiling ..." lines, apt's output,
# rustup's installer chatter) captured to a temp file and only ever shown if
# that step actually fails. Anything that isn't a tty (piped, logged, CI)
# falls back to plain "-> doing X" / "done: X" lines instead, same info, no
# control characters in the log.
if [ -t 1 ]; then
  if have tput && [ "$(tput colors 2>/dev/null || echo 0)" -ge 8 ]; then
    C_GREEN=$(tput setaf 2); C_RED=$(tput setaf 1); C_DIM=$(tput dim); C_RESET=$(tput sgr0)
  else
    C_GREEN=""; C_RED=""; C_DIM=""; C_RESET=""
  fi
  USE_SPINNER=1
  if ! sleep 0.1 2>/dev/null; then SPIN_DELAY=1; else SPIN_DELAY=0.08; fi
else
  C_GREEN=""; C_RED=""; C_DIM=""; C_RESET=""
  USE_SPINNER=0
fi

# POSIX sh has no arrays - stash the spinner frames as positional params and
# index into them with eval, so nothing ever slices a multibyte UTF-8 glyph
# by byte offset (plain 'cut -c'/substring tricks can mangle these).
spin_frame() {
  set -- '⠋' '⠙' '⠹' '⠸' '⠼' '⠴' '⠦' '⠧' '⠇' '⠏'
  n=$#
  eval "printf '%s' \"\${$(( (SPIN_I % n) + 1 ))}\""
}

# run_step LABEL cmd...  - runs cmd with its output captured; shows a spinner
# (or a plain line) while it runs; prints a check/cross when it's done; dumps
# the captured output and exits non-zero if the command failed.
run_step() {
  label="$1"; shift
  logf="$(mktemp)"
  if [ "$USE_SPINNER" = "1" ]; then
    "$@" >"$logf" 2>&1 &
    pid=$!
    SPIN_I=0
    while kill -0 "$pid" 2>/dev/null; do
      printf '\r  %s%s%s %s...  ' "$C_DIM" "$(spin_frame)" "$C_RESET" "$label"
      SPIN_I=$((SPIN_I + 1))
      sleep "$SPIN_DELAY"
    done
    # `if wait ...` (not a bare statement) so a failing step doesn't trip
    # this script's own `set -e` before the error-display branch below runs.
    if wait "$pid"; then status=0; else status=$?; fi
    printf '\r\033[K'
  else
    printf '  -> %s...\n' "$label"
    if "$@" >"$logf" 2>&1; then status=0; else status=$?; fi
  fi

  if [ "$status" -eq 0 ]; then
    printf '  %s✓%s %s\n' "$C_GREEN" "$C_RESET" "$label"
  else
    printf '  %s✗%s %s\n' "$C_RED" "$C_RESET" "$label"
    echo "${C_DIM}--- output ---${C_RESET}"
    cat "$logf"
    rm -f "$logf"
    exit "$status"
  fi
  rm -f "$logf"
}

# best_effort LABEL cmd...  - same spinner/check UI as run_step, but a failure
# never aborts the script and its output is not dumped: it just prints a dim
# "skipped" line. For optional steps whose failure is expected and handled by
# a later fallback.
best_effort() {
  label="$1"; shift
  logf="$(mktemp)"
  if [ "$USE_SPINNER" = "1" ]; then
    "$@" >"$logf" 2>&1 &
    pid=$!
    SPIN_I=0
    while kill -0 "$pid" 2>/dev/null; do
      printf '\r  %s%s%s %s...  ' "$C_DIM" "$(spin_frame)" "$C_RESET" "$label"
      SPIN_I=$((SPIN_I + 1))
      sleep "$SPIN_DELAY"
    done
    if wait "$pid"; then status=0; else status=$?; fi
    printf '\r\033[K'
  else
    printf '  -> %s...\n' "$label"
    if "$@" >"$logf" 2>&1; then status=0; else status=$?; fi
  fi

  if [ "$status" -eq 0 ]; then
    printf '  %s✓%s %s\n' "$C_GREEN" "$C_RESET" "$label"
  else
    printf '  %s·%s %s (skipped)\n' "$C_DIM" "$C_RESET" "$label"
  fi
  rm -f "$logf"
  return 0
}

# --- actual install steps --------------------------------------------------

rust_is_new_enough() {
  have cargo || return 1
  ver="$(cargo --version | awk '{print $2}')"
  minor="$(echo "$ver" | cut -d. -f2)"
  [ "${minor:-0}" -ge "$MIN_MINOR" ] 2>/dev/null
}

ensure_c_toolchain() {
  if have cc; then
    printf '  %s✓%s C toolchain already present\n' "$C_GREEN" "$C_RESET"
    return 0
  fi
  if have apt-get; then
    # shellcheck disable=SC2086  # $SUDO is intentionally unquoted: empty when already root
    run_step "installing build-essential" $SUDO apt-get update -qq
    run_step "installing build-essential" $SUDO apt-get install -y build-essential
  elif have dnf; then
    run_step "installing gcc/make" $SUDO dnf install -y gcc make
  elif have pacman; then
    run_step "installing base-devel" $SUDO pacman -Sy --noconfirm base-devel
  elif have apk; then
    run_step "installing build-base" $SUDO apk add --no-cache build-base
  elif have brew; then
    xcode-select --install 2>/dev/null || true
  else
    echo "error: no supported package manager found - install a C compiler (gcc/clang) and make, then re-run this script" >&2
    exit 1
  fi
}

# ensure_gui_build_deps - best-effort install of the Tauri/webview system
# libraries wbird-gui links against (same package lists as Tauri v2's Linux
# prerequisites). Never exits: if this fails, the wbird-gui build attempt that
# follows is still the arbiter, and its graceful fallback is the backstop.
ensure_gui_build_deps() {
  if have pkg-config && pkg-config --exists glib-2.0 gtk+-3.0 webkit2gtk-4.1 javascriptcoregtk-4.1; then
    printf '  %s✓%s wbird-gui webview libraries already present\n' "$C_GREEN" "$C_RESET"
    return 0
  fi
  if have apt-get; then
    # shellcheck disable=SC2086  # $SUDO is intentionally unquoted: empty when already root
    best_effort "installing wbird-gui webview libraries (apt update)" $SUDO apt-get update -qq
    # shellcheck disable=SC2086
    best_effort "installing wbird-gui webview libraries" $SUDO apt-get install -y libwebkit2gtk-4.1-dev libglib2.0-dev libgtk-3-dev pkg-config build-essential curl wget file libxdo-dev libssl-dev libayatana-appindicator3-dev librsvg2-dev
  elif have dnf; then
    # shellcheck disable=SC2086
    best_effort "installing wbird-gui webview libraries" $SUDO dnf install -y webkit2gtk4.1-devel glib2-devel gtk3-devel pkgconf-pkg-config openssl-devel curl wget file libappindicator-gtk3-devel librsvg2-devel libxdo-devel
  elif have pacman; then
    # shellcheck disable=SC2086
    best_effort "installing wbird-gui webview libraries" $SUDO pacman -Sy --noconfirm --needed webkit2gtk-4.1 glib2 gtk3 pkgconf base-devel curl wget file openssl libayatana-appindicator librsvg
  elif have apk; then
    # shellcheck disable=SC2086
    best_effort "installing wbird-gui webview libraries" $SUDO apk add --no-cache build-base webkit2gtk-4.1-dev glib-dev gtk+3.0-dev pkgconfig curl wget file openssl libayatana-appindicator-dev librsvg
  fi
  return 0
}

RUSTUP_JUST_BOOTSTRAPPED=0
GUI_INSTALLED_THIS_RUN=0

ensure_rust() {
  if rust_is_new_enough; then
    printf '  %s✓%s Rust toolchain already current enough\n' "$C_GREEN" "$C_RESET"
    return 0
  fi
  RUSTUP_JUST_BOOTSTRAPPED=1
  if ! have rustup; then
    # Download to a file first, then run it, instead of 'curl ... | sh' as one
    # pipeline - a pipeline's exit status is just the LAST command's, so if
    # curl fails (network down, DNS blocked, host unreachable) but still feeds
    # an empty stdin to 'sh -s', that sh exits 0 doing nothing and this step
    # would wrongly report success, only to fail two lines later on a missing
    # ~/.cargo/env with a confusing message.
    rustup_init="$(mktemp)"
    if have curl; then
      run_step "downloading the rustup installer" curl --proto "=https" --tlsv1.2 -sSf https://sh.rustup.rs -o "$rustup_init"
    elif have wget; then
      run_step "downloading the rustup installer" wget -q https://sh.rustup.rs -O "$rustup_init"
    else
      echo "error: need curl or wget to install rustup - install one of those first" >&2
      exit 1
    fi
    run_step "installing a current Rust toolchain via rustup" sh "$rustup_init" -y --default-toolchain stable --profile minimal
    rm -f "$rustup_init"
  fi
  if [ ! -f "$HOME/.cargo/env" ]; then
    echo "error: rustup should have written \$HOME/.cargo/env but it isn't there - the installer ran but something went wrong" >&2
    exit 1
  fi
  # shellcheck disable=SC1091
  . "$HOME/.cargo/env"
  run_step "selecting the stable toolchain" rustup default stable
}

# ensure_on_path DIR - if DIR isn't already on $PATH, add it for future
# shells by appending to whichever shell rc files exist. Doesn't (can't)
# touch the PATH of this already-running parent shell - see the notice below.
ensure_on_path() {
  dir="$1"
  case ":$PATH:" in
    *":$dir:"*) return 0 ;;
  esac
  line="export PATH=\"$dir:\$PATH\""
  added=0
  for rc in "$HOME/.bashrc" "$HOME/.zshrc" "$HOME/.profile"; do
    [ -f "$rc" ] || continue
    grep -qF "$dir" "$rc" 2>/dev/null && continue
    printf '\n# added by install.sh so %s is on PATH\n%s\n' "$dir" "$line" >>"$rc"
    echo "  added $dir to PATH in $rc (new shells will pick it up automatically)"
    added=1
  done
  [ "$added" = "1" ] || { echo "export PATH=\"$dir:\$PATH\"" >>"$HOME/.profile"; echo "  added $dir to PATH in $HOME/.profile"; }
}

ensure_sudo
ensure_c_toolchain
ensure_rust
run_step "building wbird (release)" cargo build --release
# shellcheck disable=SC2086
run_step "installing to /usr/local/bin/wbird" $SUDO install -m 0755 target/release/wbird /usr/local/bin/wbird
# wbird-gui is a separate workspace member. This workspace's root is also a
# package (a "hybrid" workspace), so the plain `cargo build --release` above only
# builds the root `wbird` package and never touches wbird-gui. It needs its own
# explicit build, and that build is allowed to fail: a box without the Tauri/
# webview system libraries can't link wbird-gui, and that must not take the
# always-reliable wbird TUI install down with it. So this doesn't go through
# run_step (which aborts the script on failure).
ensure_gui_build_deps
gui_log="$(mktemp)"
printf '  -> building wbird-gui (release)...\n'
if cargo build --release -p wbird-gui >"$gui_log" 2>&1; then
  printf '  %s✓%s building wbird-gui (release)\n' "$C_GREEN" "$C_RESET"
  # shellcheck disable=SC2086
  run_step "installing to /usr/local/bin/wbird-gui" $SUDO install -m 0755 target/release/wbird-gui /usr/local/bin/wbird-gui
  GUI_INSTALLED_THIS_RUN=1
else
  printf '  %s·%s wbird-gui did not build on this box (likely missing webview libs) - only the plain wbird TUI is installed\n' "$C_DIM" "$C_RESET"
  echo "${C_DIM}--- wbird-gui build output (last 20 lines) ---${C_RESET}"
  tail -n 20 "$gui_log"
fi
rm -f "$gui_log"
ensure_on_path /usr/local/bin
echo "installed: $(command -v wbird || echo /usr/local/bin/wbird)"
if [ "$GUI_INSTALLED_THIS_RUN" = "1" ]; then
  echo "installed: $(command -v wbird-gui || echo /usr/local/bin/wbird-gui)  (native GUI - needs a display to actually launch)"
elif [ -x /usr/local/bin/wbird-gui ]; then
  echo "note: an existing /usr/local/bin/wbird-gui from an earlier install is still there, untouched this run (native GUI - needs a display to actually launch)"
fi

if [ "$RUSTUP_JUST_BOOTSTRAPPED" = "1" ]; then
  echo
  echo "*** rustup just bootstrapped a new toolchain and already wired it into your shell's"
  echo "*** rc files for NEW shells - wbird itself is already built and installed fine, but"
  echo "*** this already-open shell can't be updated from inside this script (no child process"
  echo "*** can change a parent shell's environment). If you type 'cargo'/'rustc' directly in"
  echo "*** THIS shell it'll still find the old one until you run:"
  echo "***   . \"\$HOME/.cargo/env\"   (or just open a new terminal)."
fi
