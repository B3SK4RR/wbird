//! `wbird-gui`: the native desktop front end. This file is only the Tauri shell: it parses the same
//! command line as the `wbird` binary, holds the live view, and exposes thin commands over
//! `model`, `fire` and `audit`. Everything the user sees is computed by the `wbird` library.

mod audit;
mod fire;
mod model;

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

use audit::LogEntry;
use fire::{ArmReply, FireEvent, Progress};
use model::{BootState, CandidateDetailDto, ChainBasis, LoadRequest, Loaded, QueryDto};
use serde::Serialize;
use tauri::ipc::Channel;
use tauri::{Manager, State};
use wbird::parse_args;

/// Path used when none is given on the command line: the repo's bundled fixture, resolved at
/// compile time so the app finds it regardless of the working directory.
const BUNDLED_FIXTURE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../fixtures/sample.db");

struct Shared {
    view: Mutex<Option<Loaded>>,
    defaults: LoadRequest,
    /// The append-only dispatch audit log. Never cleared or rewritten by any command.
    audit: PathBuf,
    /// Progress of the most recent fired command, so the UI can show its real pid and state.
    progress: Mutex<Option<Arc<Progress>>>,
    /// Whether the OS backdrop was really applied at startup. Set once by `setup`.
    native_backdrop: AtomicBool,
}

fn with_view<T>(shared: &Shared, f: impl FnOnce(&mut Loaded) -> Result<T, String>) -> Result<T, String> {
    let mut guard = shared.view.lock().map_err(|_| "internal state lock was poisoned".to_string())?;
    let view = guard.as_mut().ok_or_else(|| "no store is loaded".to_string())?;
    f(view)
}

fn lock_recovering<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Loads a store, replaces the live view, and returns what the UI needs to render it. A failed
/// load clears the live view so stale candidates can never be shown against a new store. Every
/// load starts a new generation, which invalidates any armed step from the previous one.
fn load_into(shared: &Shared, req: &LoadRequest, basis: ChainBasis) -> BootState {
    let (boot, view) = model::load_with(req, basis);
    let mut guard = lock_recovering(&shared.view);
    let generation = guard.as_ref().map_or(0, |v| v.generation) + 1;
    *guard = view.map(|mut v| {
        v.generation = generation;
        v
    });
    boot
}

fn nonempty(s: Option<String>) -> Option<String> {
    s.map(|v| v.trim().to_string()).filter(|v| !v.is_empty())
}

#[tauri::command]
fn bootstrap(shared: State<'_, Shared>) -> BootState {
    load_into(&shared, &shared.defaults, ChainBasis::Fresh)
}

#[tauri::command]
fn load_store(
    shared: State<'_, Shared>,
    db_path: String,
    engagement: Option<i64>,
    from: Option<String>,
    to: Option<String>,
    max_candidates: Option<u64>,
) -> BootState {
    let req = LoadRequest {
        db_path: db_path.trim().to_string(),
        engagement,
        from: nonempty(from),
        to: nonempty(to),
        max_candidates: model::cap_from_ipc(max_candidates),
    };
    load_into(&shared, &req, ChainBasis::Fresh)
}

#[tauri::command]
fn get_candidate_detail(shared: State<'_, Shared>, candidate: usize) -> Result<CandidateDetailDto, String> {
    with_view(&shared, |v| model::candidate_detail_dto(v, candidate))
}

#[tauri::command]
fn set_step_field(
    shared: State<'_, Shared>,
    candidate: usize,
    step: usize,
    field: String,
    value: String,
) -> Result<CandidateDetailDto, String> {
    with_view(&shared, |v| model::set_step_field(v, candidate, step, &field, &value))
}

/// Returns one credential's raw secret. The frontend calls this only when the operator reveals
/// secrets, one credential at a time; no other command carries a secret.
#[tauri::command]
fn reveal_credential_secret(shared: State<'_, Shared>, id: usize) -> Result<String, String> {
    with_view(&shared, |v| model::reveal_credential_secret(v, id))
}

/// Builds the command line for one step and records the build. Nothing is executed.
#[tauri::command]
fn dispatch_step(shared: State<'_, Shared>, candidate: usize, step: usize) -> Result<LogEntry, String> {
    with_view(&shared, |v| model::dispatch_step(v, &shared.audit, candidate, step))
}

/// Every audit record, newest first. There is no command that removes or rewrites them.
#[tauri::command]
fn get_dispatch_log(shared: State<'_, Shared>) -> Result<Vec<LogEntry>, String> {
    audit::read_all(&shared.audit)
}

/// First half of a fire: checks every gate in Rust against a fresh read of the store, and arms
/// the step with a token only when all of them pass. A refused arm is recorded in the audit log.
#[tauri::command]
fn arm_fire(shared: State<'_, Shared>, candidate: usize, step: usize) -> Result<ArmReply, String> {
    with_view(&shared, |v| fire::arm(v, &shared.audit, candidate, step))
}

/// Drops an armed step without firing it.
#[tauri::command]
fn cancel_fire(shared: State<'_, Shared>) -> Result<(), String> {
    with_view(&shared, |v| {
        fire::disarm(v);
        Ok(())
    })
}

#[derive(Serialize)]
pub struct FireReply {
    pub entry: LogEntry,
    pub ok: bool,
    /// The rows written to the store from this run's output. Empty when none were recognized.
    pub recorded: Vec<String>,
    /// One plain-language sentence on what was recognized, or why the step is chained as assumed.
    pub note: String,
}

/// Ends a progress stream when it goes out of scope, so an early return cannot leave the stream running.
struct StopStream(Arc<AtomicBool>);

impl Drop for StopStream {
    fn drop(&mut self) {
        self.0.store(true, Ordering::SeqCst);
    }
}

/// Second half of a fire: re-checks everything against the arm, writes the audit record, runs the
/// argv in a blocking thread (so the window stays responsive), and records the result. It is async
/// so the UI can wait on the real process without blocking the main thread. While the process runs,
/// its progress is pushed to `on_event` (a channel), so the window never polls for it.
#[tauri::command]
async fn confirm_fire(shared: State<'_, Shared>, token: u64, on_event: Channel<FireEvent>) -> Result<FireReply, String> {
    let plan = with_view(&shared, |v| fire::confirm(v, &shared.audit, token))?;
    let progress = Arc::new(Progress::default());
    *lock_recovering(&shared.progress) = Some(progress.clone());

    let stop = Arc::new(AtomicBool::new(false));
    let _stop_on_exit = StopStream(stop.clone());
    let streamer = {
        let (progress, stop) = (progress.clone(), stop.clone());
        std::thread::spawn(move || {
            fire::stream_progress(&progress, &stop, fire::PROGRESS_INTERVAL, |event| {
                // A closed window cannot receive progress, and the run itself still finishes and is recorded.
                let _ = on_event.send(event);
            })
        })
    };

    let argv = plan.argv.clone();
    let run_progress = progress.clone();
    let run = tauri::async_runtime::spawn_blocking(move || fire::run(&argv, &run_progress, fire::FIRE_TIMEOUT))
        .await
        .map_err(|e| format!("the runner stopped unexpectedly: {e}"))?;
    stop.store(true, Ordering::SeqCst);
    let _ = streamer.join();

    let fin = {
        let mut guard = lock_recovering(&shared.view);
        fire::finish(guard.as_mut(), &shared.audit, &plan, &run)?
    };
    Ok(FireReply { ok: fin.entry.ok, entry: fin.entry, recorded: fin.recorded, note: fin.note })
}

/// "Chain further": starts a new view FROM the destination of a step that just fired successfully.
/// When the step's output was recorded in the store, the view reloads from the store, so its
/// candidates reflect those facts. Otherwise the view assumes the step worked.
#[tauri::command]
fn chain_from_step(shared: State<'_, Shared>, candidate: usize, step: usize) -> Result<BootState, String> {
    let (req, basis) = with_view(&shared, |v| model::chain_request(v, candidate, step))?;
    Ok(load_into(&shared, &req, basis))
}

#[tauri::command]
fn run_query(shared: State<'_, Shared>, query: String) -> Result<QueryDto, String> {
    with_view(&shared, |v| model::query_dto(v, query.trim()))
}

#[tauri::command]
fn app_info(shared: State<'_, Shared>) -> model::AppInfo {
    model::AppInfo {
        version: env!("CARGO_PKG_VERSION"),
        default_db: shared.defaults.db_path.clone(),
        os: std::env::consts::OS,
        backdrop: if shared.native_backdrop.load(Ordering::SeqCst) { "native" } else { "none" },
    }
}

/// Where the audit log lives. `WBIRD_AUDIT_LOG` overrides it (tests use this to stay off real data).
fn audit_path() -> PathBuf {
    if let Some(p) = std::env::var_os("WBIRD_AUDIT_LOG") {
        return PathBuf::from(p);
    }
    if let Some(x) = std::env::var_os("XDG_DATA_HOME") {
        return PathBuf::from(x).join("wbird").join("dispatch-audit.jsonl");
    }
    let home = std::env::var_os("HOME").map(PathBuf::from).unwrap_or_else(|| PathBuf::from("."));
    home.join(".local/share/wbird/dispatch-audit.jsonl")
}

/// Reads the same flags as the `wbird` binary, so `wbird-gui --engagement 3 path/to/store.db`
/// behaves like the terminal. The GUI-only default is the bundled fixture, which works from any
/// working directory.
fn default_request() -> Result<LoadRequest, String> {
    let args = parse_args(std::env::args().skip(1))?;
    let db_path = if args.db_path == "fixtures/sample.db" { BUNDLED_FIXTURE.to_string() } else { args.db_path };
    Ok(LoadRequest {
        db_path,
        engagement: args.engagement,
        from: args.from,
        to: args.to,
        max_candidates: args.max_candidates,
    })
}

/// Asks the OS for a translucent backdrop behind the window's transparent edges, and reports whether one
/// was really applied. The app's chrome (top bar, status bar, footer) is translucent only when this
/// returns true, and the content canvas is always opaque (see styles.css). Each platform's call is
/// best-effort: a failure is reported as `false`, and the window is still a fully working window.
/// Linux has no backdrop API in `window-vibrancy` (every call returns `UnsupportedPlatform`), so it
/// always reports `false`; the compositor decides what, if anything, shows behind the window.
fn apply_native_backdrop(window: &tauri::WebviewWindow) -> bool {
    #[cfg(target_os = "windows")]
    {
        // Mica is the Windows 11 backdrop. Windows 10 has no Mica, so fall back to acrylic there.
        window_vibrancy::apply_mica(window, Some(true)).is_ok()
            || window_vibrancy::apply_acrylic(window, Some((12, 15, 20, 150))).is_ok()
    }
    #[cfg(target_os = "macos")]
    {
        window_vibrancy::apply_vibrancy(window, window_vibrancy::NSVisualEffectMaterial::HudWindow, None, None).is_ok()
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    {
        let _ = window;
        false
    }
}

fn main() {
    let defaults = match default_request() {
        Ok(r) => r,
        Err(e) => {
            eprintln!("wbird-gui: {e}");
            std::process::exit(2);
        }
    };

    tauri::Builder::default()
        .manage(Shared {
            view: Mutex::new(None),
            defaults,
            audit: audit_path(),
            progress: Mutex::new(None),
            native_backdrop: AtomicBool::new(false),
        })
        .setup(|app| {
            if let Some(window) = app.get_webview_window("main") {
                let applied = apply_native_backdrop(&window);
                app.state::<Shared>().native_backdrop.store(applied, Ordering::SeqCst);
            }
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![
            bootstrap,
            load_store,
            get_candidate_detail,
            reveal_credential_secret,
            set_step_field,
            dispatch_step,
            get_dispatch_log,
            arm_fire,
            cancel_fire,
            confirm_fire,
            chain_from_step,
            run_query,
            app_info
        ])
        .run(tauri::generate_context!())
        .expect("wbird-gui failed to start");
}
