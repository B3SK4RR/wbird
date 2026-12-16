//! `wbird-gui`: the native desktop front end. This file is only the Tauri shell: it parses the same
//! command line as the `wbird` binary, holds the live view, and exposes thin commands over
//! `model`. Everything the user sees is computed by the `wbird` library.

mod model;

use std::sync::Mutex;

use model::{AppInfo, BootState, CandidateDetailDto, LoadRequest, LogEntry, Loaded, QueryDto};
use tauri::State;
use wbird::parse_args;

/// Path used when none is given on the command line: the repo's bundled fixture, resolved at
/// compile time so the app finds it regardless of the working directory.
const BUNDLED_FIXTURE: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../fixtures/sample.db");

struct Shared {
    view: Mutex<Option<Loaded>>,
    defaults: LoadRequest,
}

fn with_view<T>(shared: &Shared, f: impl FnOnce(&mut Loaded) -> Result<T, String>) -> Result<T, String> {
    let mut guard = shared.view.lock().map_err(|_| "internal state lock was poisoned".to_string())?;
    let view = guard.as_mut().ok_or_else(|| "no store is loaded".to_string())?;
    f(view)
}

/// Loads a store, replaces the live view, and returns what the UI needs to render it. A failed
/// load clears the live view so stale candidates can never be shown against a new store.
fn load_into(shared: &Shared, req: &LoadRequest) -> BootState {
    let (boot, view) = model::load(req);
    match shared.view.lock() {
        Ok(mut g) => *g = view,
        Err(poisoned) => *poisoned.into_inner() = view,
    }
    boot
}

fn nonempty(s: Option<String>) -> Option<String> {
    s.map(|v| v.trim().to_string()).filter(|v| !v.is_empty())
}

#[tauri::command]
fn bootstrap(shared: State<'_, Shared>) -> BootState {
    load_into(&shared, &shared.defaults)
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
    load_into(&shared, &req)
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

#[tauri::command]
fn dispatch_step(shared: State<'_, Shared>, candidate: usize, step: usize) -> Result<LogEntry, String> {
    with_view(&shared, |v| model::dispatch_step(v, candidate, step))
}

#[tauri::command]
fn get_dispatch_log(shared: State<'_, Shared>) -> Result<Vec<LogEntry>, String> {
    with_view(&shared, |v| Ok(v.log.clone()))
}

#[tauri::command]
fn clear_dispatch_log(shared: State<'_, Shared>) -> Result<(), String> {
    with_view(&shared, |v| {
        v.log.clear();
        v.app.dispatch_log.clear();
        Ok(())
    })
}

#[tauri::command]
fn run_query(shared: State<'_, Shared>, query: String) -> Result<QueryDto, String> {
    with_view(&shared, |v| model::query_dto(v, query.trim()))
}

#[tauri::command]
fn app_info(shared: State<'_, Shared>) -> AppInfo {
    AppInfo { version: env!("CARGO_PKG_VERSION"), default_db: shared.defaults.db_path.clone() }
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

fn main() {
    let defaults = match default_request() {
        Ok(r) => r,
        Err(e) => {
            eprintln!("wbird-gui: {e}");
            std::process::exit(2);
        }
    };

    tauri::Builder::default()
        .manage(Shared { view: Mutex::new(None), defaults })
        .invoke_handler(tauri::generate_handler![
            bootstrap,
            load_store,
            get_candidate_detail,
            reveal_credential_secret,
            set_step_field,
            dispatch_step,
            get_dispatch_log,
            clear_dispatch_log,
            run_query,
            app_info
        ])
        .run(tauri::generate_context!())
        .expect("wbird-gui failed to start");
}
