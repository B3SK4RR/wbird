//! Live execution of one backend step. Nothing here runs unless every gate below passes, and every
//! gate is enforced in Rust, so a tampered frontend cannot skip one:
//!
//! 1. The command is the backend's own `build_command` output, the same string "Build command
//!    line" shows. [`parse_argv`] turns it into argv only when a POSIX shell would read it the same
//!    way (no pipes, redirects, globs, or expansions). The argv runs directly, with no shell.
//! 2. Every host the step touches must be authorized, meaning Amban recorded `authorized_at` for it
//!    in this engagement. The loaded snapshot must say so, and so must a fresh read of the store
//!    at arm time and again at confirm time.
//! 3. The operator arms a step, then confirms it. Confirm must carry the arm's token, arrive before
//!    the arm expires, and rebuild exactly the command that was shown at arm time.
//! 4. An audit record is appended before any process is spawned, and every refusal is recorded too.

use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::Serialize;
use wbird::backends;
use wbird::host_authorized_now;

use crate::audit::{self, LogEntry};
use crate::model::{Loaded, MASKED_SECRET};

/// Longest a fired command may run before it is killed.
pub const FIRE_TIMEOUT: Duration = Duration::from_secs(120);
/// How long an armed step stays armable before the operator must arm it again.
pub const ARM_TTL_MS: u64 = 120_000;
/// Captured output kept per stream. Anything past this is read and discarded.
pub const CAPTURE_CAP: usize = 64 * 1024;
/// The wording the UI shows for a host that is not authorized. Kept stable on purpose.
pub const NOT_AUTHORIZED: &str = "not authorized for live execution — showing command only";

/// Parameters whose value names a host the command will reach. Every backend's parameter list was
/// checked against this: `dc` is the bloodhound domain controller, a real target. The attacker-side
/// parameters (`lhost`, `lport`, `proxy_host`, `gophish_host`, `url`) are infrastructure, not targets.
const HOST_PARAMS: [&str; 5] = ["rhosts", "rhost", "target", "host", "dc"];
/// Graph node id prefixes that carry a host after the prefix (`service:<host>:<port>:<proto>`).
const NODE_PREFIXES: [&str; 6] = ["target:", "service:", "cred:", "access:", "hypothetical:foothold:", "hypothetical:access:"];

/// Whether one step can be fired, and why not when it cannot.
#[derive(Serialize, Clone, Debug, PartialEq)]
pub struct GateDto {
    /// The command the backend builds for this step, exactly as "Build command line" shows it.
    pub command: Option<String>,
    /// Every host the step touches, as recorded in the store.
    pub hosts: Vec<String>,
    /// True only when the step may be armed: a backend builds it, the command is plain argv, and
    /// every host it touches is authorized.
    pub fire_offered: bool,
    /// Plain-language reason when `fire_offered` is false. Empty otherwise.
    pub reason: String,
}

/// The result of evaluating one step. `argv` is present exactly when `dto.fire_offered` is true.
pub struct Evaluation {
    pub dto: GateDto,
    pub argv: Option<Vec<String>>,
}

/// A step that has been armed and is waiting for its confirm.
#[derive(Clone, Debug)]
pub struct Pending {
    pub token: u64,
    pub candidate: usize,
    pub step: usize,
    pub ability: String,
    pub command: String,
    pub argv: Vec<String>,
    pub hosts: Vec<String>,
    pub armed_at_ms: u64,
    pub generation: u64,
}

/// What `confirm` hands to the runner once every gate has passed and the audit record is written.
#[derive(Clone, Debug)]
pub struct Plan {
    pub candidate: usize,
    pub step: usize,
    pub ability: String,
    pub command: String,
    pub argv: Vec<String>,
    pub hosts: Vec<String>,
    pub generation: u64,
    pub engagement_id: Option<i64>,
    /// The step's destination node, used by "chain further" after a successful run.
    pub to_node: String,
    /// The credential values to mask in every audit record of this run. Captured at confirm, so
    /// `finish` masks even when the view was reloaded in between. Never used to build the argv.
    pub secrets: Vec<String>,
    /// The store file to write recognized facts into. Captured at confirm, like `secrets`.
    pub db_path: String,
}

/// Live progress of the one running command, so the UI can show the real pid and state.
#[derive(Default)]
pub struct Progress {
    pub pid: AtomicU32,
    pub running: AtomicBool,
    pub started_ms: std::sync::atomic::AtomicU64,
}

/// How often a running command reports its progress to the window.
pub const PROGRESS_INTERVAL: Duration = Duration::from_millis(250);

/// One message about a running fired command, pushed to the window over a Tauri channel. Nothing polls:
/// the backend sends `Started` once the real process exists, then a `Tick` each interval until it ends.
#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(tag = "event", content = "data", rename_all = "camelCase", rename_all_fields = "camelCase")]
pub enum FireEvent {
    Started { pid: u32, elapsed_ms: u64 },
    Tick { pid: u32, elapsed_ms: u64 },
}

/// Reports a running command's progress through `emit`, until `done` is set. Nothing is emitted before
/// the process has a pid, so the first message always carries the real one. Each later message is a `Tick`.
pub fn stream_progress(progress: &Progress, done: &AtomicBool, interval: Duration, mut emit: impl FnMut(FireEvent)) {
    let mut announced = false;
    loop {
        if progress.running.load(Ordering::SeqCst) {
            let pid = progress.pid.load(Ordering::SeqCst);
            if pid != 0 {
                let started = progress.started_ms.load(Ordering::SeqCst);
                let elapsed_ms = now_ms().saturating_sub(started);
                emit(if announced { FireEvent::Tick { pid, elapsed_ms } } else { FireEvent::Started { pid, elapsed_ms } });
                announced = true;
            }
        }
        if done.load(Ordering::SeqCst) {
            break;
        }
        thread::sleep(interval);
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum Exit {
    Code(i32),
    Signal,
    TimedOut,
    SpawnFailed(String),
}

#[derive(Debug, Clone)]
pub struct RunResult {
    pub exit: Exit,
    pub pid: Option<u32>,
    pub stdout: String,
    pub stderr: String,
    pub secs: f64,
}

/// A fire that succeeded and may be chained from. Set only by `finish`, for the generation it ran in.
#[derive(Clone, Debug)]
pub struct FiredOk {
    pub generation: u64,
    pub candidate: usize,
    pub step: usize,
    pub ability: String,
    pub to_node: String,
    pub to_label: String,
    /// What the run's output was parsed into and written to the store. Empty when nothing was
    /// recognized or written, in which case chaining assumes the step worked.
    pub recorded: Vec<String>,
}

/// What `finish` reports back: the audit record of the run, the facts written from its output, and
/// one plain-language sentence about what was recognized.
#[derive(Clone, Debug)]
pub struct Finished {
    pub entry: LogEntry,
    pub recorded: Vec<String>,
    pub note: String,
}

pub fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

/// Token for one arm. Unguessable enough for a local one-window confirm, and never reused in-process.
/// Odd and below 2^53, so it survives the trip through the webview unchanged.
pub fn next_token() -> u64 {
    use std::sync::atomic::AtomicU64;
    static COUNTER: AtomicU64 = AtomicU64::new(1);
    let n = COUNTER.fetch_add(1, Ordering::SeqCst);
    let nanos = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_nanos() as u64).unwrap_or(0);
    // Kept within 53 bits: the webview holds tokens as JavaScript numbers, which are exact only to 2^53.
    (nanos.rotate_left(17) ^ n.wrapping_mul(0x9E37_79B9_7F4A_7C15)) & ((1u64 << 53) - 1) | 1
}

// ---------- argv parsing ----------

/// Splits a command line into argv, the way a POSIX shell would for the plain subset it accepts,
/// and refuses anything the shell would interpret differently:
/// - Unquoted characters are limited to letters, digits and `-_./:=,+@%`. Whitespace separates.
/// - Single quotes are literal.
/// - Double quotes are literal except `$` and backtick, which are refused, and `\` before `"` or
///   `\` (other backslashes stay as they are).
/// - A first word containing `=` is refused, since a shell would read it as an assignment.
pub fn parse_argv(command: &str) -> Result<Vec<String>, String> {
    let mut out: Vec<String> = Vec::new();
    let mut cur = String::new();
    let mut in_word = false;
    let mut chars = command.chars().peekable();
    while let Some(c) = chars.next() {
        match c {
            '\'' => {
                in_word = true;
                loop {
                    match chars.next() {
                        Some('\'') => break,
                        Some(ch) => cur.push(ch),
                        None => return Err("unclosed single quote".into()),
                    }
                }
            }
            '"' => {
                in_word = true;
                loop {
                    match chars.next() {
                        Some('"') => break,
                        Some('$') | Some('`') => return Err("a `$` or backtick inside double quotes is expanded by the shell".into()),
                        Some('\\') => match chars.peek() {
                            Some(&n) if n == '"' || n == '\\' => {
                                cur.push(n);
                                chars.next();
                            }
                            _ => cur.push('\\'),
                        },
                        Some(ch) => cur.push(ch),
                        None => return Err("unclosed double quote".into()),
                    }
                }
            }
            c if c.is_whitespace() => {
                if in_word {
                    out.push(std::mem::take(&mut cur));
                    in_word = false;
                }
            }
            c if c.is_ascii_alphanumeric() || "-_./:=,+@%".contains(c) => {
                cur.push(c);
                in_word = true;
            }
            other => return Err(format!("the shell reads `{other}` outside quotes (a pipe, redirect, glob or expansion)")),
        }
    }
    if in_word {
        out.push(cur);
    }
    match out.first() {
        None => Err("the command is empty".into()),
        Some(first) if first.contains('=') => Err("the command starts with a variable assignment".into()),
        Some(_) => Ok(out),
    }
}

// ---------- host resolution ----------

/// The recorded host a graph node id belongs to, matched against the engagement's own host list.
/// The longest host that matches on a `:` boundary wins, so `10.0.0.1` never claims `10.0.0.10`.
pub fn host_of_node(node: &str, known: &[&str]) -> Option<String> {
    let rest = NODE_PREFIXES.iter().find_map(|p| node.strip_prefix(p))?;
    known
        .iter()
        .filter(|h| rest == **h || rest.starts_with(&format!("{h}:")))
        .max_by_key(|h| h.len())
        .map(|h| h.to_string())
}

/// The host names a parameter value points at. Schemes, paths, userinfo and ports are removed. A
/// CIDR or a list is split apart, so every element must be a recorded host on its own.
pub fn named_hosts(value: &str) -> Vec<String> {
    value
        .split(|c: char| c == ',' || c.is_whitespace())
        .filter(|s| !s.is_empty())
        .filter_map(|item| {
            let item = item.rsplit_once("://").map_or(item, |(_, rest)| rest);
            let item = item.split('/').next().unwrap_or("");
            let item = item.rsplit_once('@').map_or(item, |(_, host)| host);
            let host = if let Some(inner) = item.strip_prefix('[') {
                inner.split(']').next().unwrap_or("").to_string()
            } else if item.matches(':').count() == 1 {
                item.split(':').next().unwrap_or("").to_string()
            } else {
                item.to_string()
            };
            (!host.is_empty()).then_some(host)
        })
        .collect()
}

fn push_unique(v: &mut Vec<String>, s: String) {
    if !v.contains(&s) {
        v.push(s);
    }
}

/// Whether one recorded host is authorized. The loaded snapshot must say so. When `fresh` is set,
/// the store itself is read again, so an authorization removed after the load is honored.
fn check_host(view: &Loaded, host: &str, fresh: bool) -> Result<(), String> {
    let target = view
        .facts
        .targets
        .iter()
        .find(|t| t.host == host)
        .ok_or_else(|| "not a recorded target of this engagement".to_string())?;
    let Some(engagement) = view.engagement_id else {
        return Err("this is a legacy store with no engagement, so there is nothing to authorize against".into());
    };
    if !target.is_authorized() {
        return Err("Amban has it only as a discovered host, not an authorized target".into());
    }
    if !fresh {
        return Ok(());
    }
    match host_authorized_now(&view.db_path, engagement, host) {
        Ok(true) => Ok(()),
        Ok(false) => Err("the store no longer records this host as authorized".into()),
        Err(e) => Err(format!("could not re-check authorization in the store: {e}")),
    }
}

fn refusal(detail: &str) -> String {
    format!("{NOT_AUTHORIZED} ({detail})")
}

/// Step parameters whose value is a credential that the command line carries.
const SECRET_PARAMS: [&str; 3] = ["password", "hash", "api_key"];

/// Every credential value that must not reach the audit log: each secret the store holds for this
/// engagement, plus the secret-bearing parameters of the given step. The second part covers a
/// password the operator typed that is not a stored credential. `step` is `None` when there is no
/// step (a refusal with nothing armed), which leaves only the stored secrets.
pub fn secrets_for(view: &Loaded, step: Option<(usize, usize)>) -> Vec<String> {
    let mut out: Vec<String> = view.facts.credentials.iter().map(|c| c.secret.clone()).collect();
    if let Some((candidate, index)) = step {
        if let Some(st) = view.app.candidates.get(candidate).and_then(|c| c.steps.get(index)) {
            out.extend(SECRET_PARAMS.iter().filter_map(|key| st.params.get(key).map(str::to_string)));
        }
    }
    out
}

/// Replaces every occurrence of each secret in `text` with `MASKED_SECRET`. Empty secrets are skipped
/// (an empty pattern would match everywhere). Longer secrets go first, so a short secret inside a
/// longer one cannot leave the longer one's tail visible.
pub fn mask_secrets(secrets: &[String], text: &str) -> String {
    let mut ordered: Vec<&str> = secrets.iter().map(String::as_str).filter(|s| !s.is_empty()).collect();
    ordered.sort_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
    ordered.dedup();
    ordered.iter().fold(text.to_string(), |acc, s| acc.replace(s, MASKED_SECRET))
}

/// Evaluates one step against every gate. Pure apart from the fresh store read when `fresh` is set.
/// Used for display (`fresh = false`), and again at arm and confirm time (`fresh = true`).
pub fn evaluate(view: &Loaded, candidate: usize, step: usize, fresh: bool) -> Evaluation {
    let no_fire = |command: Option<String>, hosts: Vec<String>, reason: String| Evaluation {
        dto: GateDto { command, hosts, fire_offered: false, reason },
        argv: None,
    };
    let Some(op) = view.app.candidates.get(candidate) else {
        return no_fire(None, vec![], format!("no candidate #{candidate}"));
    };
    let Some(st) = op.steps.get(step) else {
        return no_fire(None, vec![], format!("no step {step} in candidate #{candidate}"));
    };
    let Some(backend) = backends::find(&st.ability) else {
        return no_fire(None, vec![], format!("'{}' has no registered backend, so there is no command to run", st.ability));
    };
    let command = match backend.build_command(&st.params) {
        Ok(c) => c,
        Err(e) => return no_fire(None, vec![], e),
    };
    let known: Vec<&str> = view.facts.targets.iter().map(|t| t.host.as_str()).collect();

    let mut hosts: Vec<String> = vec![];
    for node in [&st.from, &st.to] {
        match host_of_node(node, &known) {
            Some(h) => push_unique(&mut hosts, h),
            None => {
                return no_fire(
                    Some(command),
                    hosts,
                    refusal(&format!("the step's node {node} is not tied to a recorded host")),
                )
            }
        }
    }
    for key in HOST_PARAMS {
        let Some(value) = st.params.get(key) else { continue };
        for named in named_hosts(value) {
            match known.iter().find(|k| k.eq_ignore_ascii_case(&named)) {
                Some(h) => push_unique(&mut hosts, (*h).to_string()),
                None => {
                    return no_fire(
                        Some(command),
                        hosts,
                        refusal(&format!("parameter {key} names {named}, which is not a recorded host of this engagement")),
                    )
                }
            }
        }
    }

    let argv = match parse_argv(&command) {
        Ok(a) => a,
        Err(e) => {
            return no_fire(Some(command), hosts, format!("live fire does not run this command: {e}. Showing command only."))
        }
    };
    for host in &hosts {
        if let Err(why) = check_host(view, host, fresh) {
            return no_fire(Some(command.clone()), hosts.clone(), refusal(&format!("{host}: {why}")));
        }
    }
    Evaluation {
        dto: GateDto { command: Some(command), hosts, fire_offered: true, reason: String::new() },
        argv: Some(argv),
    }
}

fn refuse_record(view: &Loaded, audit_path: &Path, candidate: Option<usize>, step: Option<usize>, ability: &str, dto: &GateDto) -> Result<(), String> {
    let secrets = secrets_for(view, candidate.zip(step));
    let mut e = LogEntry::new("refused", now_ms());
    e.engagement_id = view.engagement_id;
    e.candidate = candidate;
    e.step = step;
    e.ability = ability.to_string();
    e.hosts = dto.hosts.clone();
    e.authorized = false;
    e.command = mask_secrets(&secrets, &dto.command.clone().unwrap_or_default());
    e.outcome = mask_secrets(&secrets, &dto.reason);
    audit::append(audit_path, &e)
}

/// Arms one step. A refused arm is still an attempt to fire, so it is recorded. Returns the token
/// the confirm must present, or the gate's reason when nothing may be armed.
pub fn arm(view: &mut Loaded, audit_path: &Path, candidate: usize, step: usize) -> Result<ArmReply, String> {
    let ability = view.app.candidates.get(candidate).and_then(|c| c.steps.get(step)).map(|s| s.ability.clone()).unwrap_or_default();
    let ev = evaluate(view, candidate, step, true);
    view.pending = None;
    let Some(argv) = ev.argv else {
        refuse_record(view, audit_path, Some(candidate), Some(step), &ability, &ev.dto)?;
        return Ok(ArmReply { armed: false, token: None, expires_at_ms: None, gate: ev.dto });
    };
    let now = now_ms();
    let token = next_token();
    view.pending = Some(Pending {
        token,
        candidate,
        step,
        ability,
        command: ev.dto.command.clone().unwrap_or_default(),
        argv,
        hosts: ev.dto.hosts.clone(),
        armed_at_ms: now,
        generation: view.generation,
    });
    Ok(ArmReply { armed: true, token: Some(token), expires_at_ms: Some(now + ARM_TTL_MS), gate: ev.dto })
}

/// Drops the armed step without firing it. Disarming is not an attempt, so nothing is recorded.
pub fn disarm(view: &mut Loaded) {
    view.pending = None;
}

/// Checks the confirm against the arm and against a fresh evaluation, and writes the `started`
/// record before returning a plan to run. Every refusal here is recorded.
pub fn confirm(view: &mut Loaded, audit_path: &Path, token: u64) -> Result<Plan, String> {
    let Some(p) = view.pending.take() else {
        let dto = GateDto { command: None, hosts: vec![], fire_offered: false, reason: "nothing is armed; arm a step first".into() };
        refuse_record(view, audit_path, None, None, "", &dto)?;
        return Err(dto.reason);
    };
    let refused_because = if p.token != token {
        Some("the confirm does not match the armed step".to_string())
    } else if now_ms().saturating_sub(p.armed_at_ms) > ARM_TTL_MS {
        Some("the arm expired before it was confirmed; arm the step again".to_string())
    } else if p.generation != view.generation {
        Some("the candidates were reloaded after this step was armed; arm it again".to_string())
    } else {
        let ev = evaluate(view, p.candidate, p.step, true);
        match (&ev.argv, ev.dto.command.as_deref()) {
            (Some(argv), Some(cmd)) if cmd == p.command && *argv == p.argv && ev.dto.hosts == p.hosts => None,
            (Some(_), _) => Some("the command changed since it was armed; arm the step again".to_string()),
            (None, _) => Some(ev.dto.reason.clone()),
        }
    };
    if let Some(reason) = refused_because {
        let dto = GateDto { command: Some(p.command.clone()), hosts: p.hosts.clone(), fire_offered: false, reason: reason.clone() };
        refuse_record(view, audit_path, Some(p.candidate), Some(p.step), &p.ability, &dto)?;
        return Err(reason);
    }

    let to_node = view.app.candidates[p.candidate].steps[p.step].to.clone();
    let secrets = secrets_for(view, Some((p.candidate, p.step)));
    let mut started = LogEntry::new("started", now_ms());
    started.engagement_id = view.engagement_id;
    started.candidate = Some(p.candidate);
    started.step = Some(p.step);
    started.ability = p.ability.clone();
    started.hosts = p.hosts.clone();
    started.authorized = true;
    started.command = mask_secrets(&secrets, &p.command);
    started.outcome = "running: the audit record is written before the process starts".into();
    audit::append(audit_path, &started)?;

    Ok(Plan {
        candidate: p.candidate,
        step: p.step,
        ability: p.ability,
        command: p.command,
        argv: p.argv,
        hosts: p.hosts,
        generation: view.generation,
        engagement_id: view.engagement_id,
        to_node,
        secrets,
        db_path: view.db_path.clone(),
    })
}

/// Runs the argv directly, with no shell, and captures what it prints. Polls the child so it can be
/// killed at `timeout`, and publishes its pid into `progress` while it runs.
pub fn run(argv: &[String], progress: &Progress, timeout: Duration) -> RunResult {
    let start = Instant::now();
    let mut cmd = Command::new(&argv[0]);
    cmd.args(&argv[1..]).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
    let mut child = match cmd.spawn() {
        Ok(c) => c,
        Err(e) => {
            return RunResult { exit: Exit::SpawnFailed(e.to_string()), pid: None, stdout: String::new(), stderr: String::new(), secs: 0.0 }
        }
    };
    let pid = child.id();
    progress.pid.store(pid, Ordering::SeqCst);
    progress.started_ms.store(now_ms(), Ordering::SeqCst);
    progress.running.store(true, Ordering::SeqCst);

    let (tx_out, rx_out) = mpsc::channel::<String>();
    let (tx_err, rx_err) = mpsc::channel::<String>();
    if let Some(out) = child.stdout.take() {
        thread::spawn(move || {
            let _ = tx_out.send(capture(out));
        });
    }
    if let Some(err) = child.stderr.take() {
        thread::spawn(move || {
            let _ = tx_err.send(capture(err));
        });
    }

    let exit = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status.code().map(Exit::Code).unwrap_or(Exit::Signal),
            Ok(None) => {}
            Err(e) => break Exit::SpawnFailed(format!("waiting on the process failed: {e}")),
        }
        if start.elapsed() >= timeout {
            let _ = child.kill();
            let _ = child.wait();
            break Exit::TimedOut;
        }
        thread::sleep(Duration::from_millis(50));
    };
    // A grandchild that kept a pipe open must not hang the caller, so the reads get a short grace.
    let stdout = rx_out.recv_timeout(Duration::from_secs(2)).unwrap_or_default();
    let stderr = rx_err.recv_timeout(Duration::from_secs(2)).unwrap_or_default();
    progress.running.store(false, Ordering::SeqCst);
    RunResult { exit, pid: Some(pid), stdout, stderr, secs: start.elapsed().as_secs_f64() }
}

/// Reads a stream to its end, keeping at most `CAPTURE_CAP` bytes. The rest is drained, so a chatty
/// child never blocks on a full pipe.
fn capture(mut stream: impl std::io::Read) -> String {
    let mut kept: Vec<u8> = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        match stream.read(&mut buf) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                if kept.len() < CAPTURE_CAP {
                    let room = CAPTURE_CAP - kept.len();
                    kept.extend_from_slice(&buf[..n.min(room)]);
                }
            }
        }
    }
    String::from_utf8_lossy(&kept).into_owned()
}

/// The plain-language result of a run.
pub fn outcome_text(run: &RunResult, argv0: &str) -> String {
    match &run.exit {
        Exit::Code(0) => format!("exited 0 after {:.2}s", run.secs),
        Exit::Code(c) => format!("exited {c} after {:.2}s", run.secs),
        Exit::Signal => format!("terminated by a signal after {:.2}s", run.secs),
        Exit::TimedOut => format!("timed out after {}s and was killed", FIRE_TIMEOUT.as_secs()),
        Exit::SpawnFailed(e) => format!("could not start {argv0}: {e}"),
    }
}

/// Records the outcome of a run in the audit log. A successful run is first parsed for the facts its
/// output proves (see `wbird::writeback`). Each recognized fact is written to the store, and the
/// write gets its own audit record. A step that succeeded is chainable from the same load. Its
/// chain is grounded in the store when facts were recorded, and assumed otherwise.
pub fn finish(view: Option<&mut Loaded>, audit_path: &Path, plan: &Plan, run: &RunResult) -> Result<Finished, String> {
    let ok = run.exit == Exit::Code(0);
    let at = now_ms();
    let parsed = if ok { wbird::writeback::parse_output(&plan.ability, &plan.argv, &run.stdout) } else { None };
    // The dumped hashes are secrets too: they are masked in every record of this run, as typed secrets are.
    let mut masks = plan.secrets.clone();
    if let Some(p) = &parsed {
        masks.extend(p.secrets.iter().cloned());
    }

    let mut e = LogEntry::new(if ok { "finished" } else { "error" }, at);
    e.engagement_id = plan.engagement_id;
    e.candidate = Some(plan.candidate);
    e.step = Some(plan.step);
    e.ability = plan.ability.clone();
    e.hosts = plan.hosts.clone();
    e.authorized = true;
    e.command = mask_secrets(&masks, &plan.command);
    e.ok = ok;
    e.exit_code = match run.exit {
        Exit::Code(c) => Some(c),
        _ => None,
    };
    e.pid = run.pid;
    // A tool can echo back what it was given, so the captured output is masked too.
    e.stdout = mask_secrets(&masks, &run.stdout);
    e.stderr = mask_secrets(&masks, &run.stderr);

    // The finished record is written before any store write, so the audit log reads in order. Its
    // outcome says what is about to happen. The reply's note carries the final result.
    let provisional = match &parsed {
        Some(p) if ok && !p.facts.is_empty() => format!("recognized {} fact(s) in its output, writing them to the store", p.facts.len()),
        _ => String::new(),
    };
    e.outcome = mask_secrets(&masks, &join_outcome(&outcome_text(run, &plan.argv[0]), &provisional));
    audit::append(audit_path, &e)?;

    let (recorded, note) = if !ok {
        (vec![], String::new())
    } else {
        match &parsed {
            None => (vec![], "fired successfully; this backend has no output parser, so chaining assumes the step worked".to_string()),
            Some(p) if p.facts.is_empty() => (
                vec![],
                format!("fired successfully; no new fact was recognized in its output ({}), so chaining assumes the step worked", p.note),
            ),
            Some(p) => match write_parsed(plan, audit_path, at, p, &masks)? {
                Ok(written) => {
                    let note = format!("recorded {} new fact(s) from its output in the store", written.len());
                    (written, note)
                }
                Err(why) => (vec![], format!("fired successfully; the recognized fact could not be written to the store ({why}), so chaining assumes the step worked")),
            },
        }
    };

    if let Some(v) = view {
        v.fired_ok = None;
        if ok && v.generation == plan.generation {
            v.fired_ok = Some(FiredOk {
                generation: plan.generation,
                candidate: plan.candidate,
                step: plan.step,
                ability: plan.ability.clone(),
                to_node: plan.to_node.clone(),
                to_label: crate::model::label_for(v, &plan.to_node),
                recorded: recorded.clone(),
            });
        }
    }
    Ok(Finished { entry: e, recorded, note })
}

/// Joins two clauses of an outcome with a semicolon, leaving out an empty one.
fn join_outcome(first: &str, second: &str) -> String {
    if second.is_empty() {
        first.to_string()
    } else {
        format!("{first}; {second}")
    }
}

/// Writes one run's parsed facts into the store, with its own audit record either way. The outer
/// `Result` is an audit failure, which stops the caller. The inner one is a store refusal, which
/// is reported and recorded as an error.
fn write_parsed(plan: &Plan, audit_path: &Path, at: u64, parsed: &wbird::writeback::Parsed, masks: &[String]) -> Result<Result<Vec<String>, String>, String> {
    let Some(engagement) = plan.engagement_id else {
        let why = "this is a legacy store with no engagement".to_string();
        append_fact_record(audit_path, plan, at, false, &why, masks)?;
        return Ok(Err(why));
    };
    let evidence = format!("wbird live fire of {} at audit {at}, candidate {} step {}: {}", plan.ability, plan.candidate, plan.step, parsed.note);
    // Some parsers (searchsploit) recognize facts from output whose command names no host; the facts
    // belong to the host the step fired against, so fall back to the plan's single target.
    let host = if parsed.host.is_empty() {
        plan.hosts.first().cloned().unwrap_or_default()
    } else {
        parsed.host.clone()
    };
    match wbird::writeback::record_facts(&plan.db_path, engagement, &host, &plan.ability, &parsed.facts, &evidence, (now_ms() / 1000) as i64) {
        Ok(written) => {
            let outcome = format!("wrote {} row(s) to the store: {}", written.len(), written.join("; "));
            append_fact_record(audit_path, plan, at, true, &outcome, masks)?;
            Ok(Ok(written))
        }
        Err(why) => {
            append_fact_record(audit_path, plan, at, false, &why, masks)?;
            Ok(Err(why))
        }
    }
}

fn append_fact_record(audit_path: &Path, plan: &Plan, at: u64, ok: bool, outcome: &str, masks: &[String]) -> Result<(), String> {
    let mut r = LogEntry::new(if ok { "recorded" } else { "error" }, now_ms().max(at));
    r.engagement_id = plan.engagement_id;
    r.candidate = Some(plan.candidate);
    r.step = Some(plan.step);
    r.ability = plan.ability.clone();
    r.hosts = plan.hosts.clone();
    r.authorized = true;
    r.ok = ok;
    r.outcome = mask_secrets(masks, outcome);
    audit::append(audit_path, &r)
}

/// The reply to an arm request: either an armed token with its expiry, or the reason it was refused.
#[derive(Serialize, Clone, Debug)]
pub struct ArmReply {
    pub armed: bool,
    pub token: Option<u64>,
    pub expires_at_ms: Option<u64>,
    pub gate: GateDto,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_commands_split_like_a_shell_would() {
        assert_eq!(parse_argv("nuclei -u https://10.10.11.5:443 -as -severity medium,high,critical -silent").unwrap(), vec![
            "nuclei", "-u", "https://10.10.11.5:443", "-as", "-severity", "medium,high,critical", "-silent"
        ]);
    }

    #[test]
    fn double_quotes_keep_spaces_and_semicolons_literal_as_the_shell_does() {
        let argv = parse_argv("msfconsole -q -x \"use exploit/x; set RHOSTS 10.0.0.5; run; exit\"").unwrap();
        assert_eq!(argv, vec!["msfconsole", "-q", "-x", "use exploit/x; set RHOSTS 10.0.0.5; run; exit"]);
        // a backslash-n stays two characters inside double quotes, as in POSIX sh
        assert_eq!(parse_argv("echo \"a\\nb\"").unwrap(), vec!["echo", "a\\nb"]);
    }

    #[test]
    fn shell_only_syntax_is_refused_not_guessed_at() {
        for cmd in [
            "echo -e \"1\\n1\\n\" | setoolkit",
            "searchsploit x > out.txt",
            "cat /etc/* ",
            "echo $HOME",
            "echo `id`",
            "curl a && rm -rf x",
            "echo ~root",
            "FOO=1 nuclei -u x",
        ] {
            assert!(parse_argv(cmd).is_err(), "must refuse: {cmd}");
        }
        assert!(parse_argv("   ").is_err());
        assert!(parse_argv("echo \"unclosed").is_err());
    }

    #[test]
    fn hosts_are_read_from_node_ids_on_a_boundary_only() {
        let known = ["10.0.0.1", "10.0.0.10", "::1"];
        assert_eq!(host_of_node("target:10.0.0.10", &known), Some("10.0.0.10".into()));
        assert_eq!(host_of_node("service:10.0.0.1:22:tcp", &known), Some("10.0.0.1".into()));
        assert_eq!(host_of_node("cred:10.0.0.10:admin:pw:with:colons", &known), Some("10.0.0.10".into()));
        assert_eq!(host_of_node("service:::1:22:tcp", &known), Some("::1".into()));
        assert_eq!(host_of_node("hypothetical:foothold:10.0.0.1", &known), Some("10.0.0.1".into()));
        assert_eq!(host_of_node("service:10.0.0.100:22:tcp", &known), None, "10.0.0.1 must not claim 10.0.0.100");
        assert_eq!(host_of_node("mystery:10.0.0.1", &known), None);
    }

    #[test]
    fn parameter_values_name_the_hosts_they_reach() {
        assert_eq!(named_hosts("https://10.0.0.5:8443/admin"), vec!["10.0.0.5"]);
        assert_eq!(named_hosts("user@host.example"), vec!["host.example"]);
        assert_eq!(named_hosts("10.0.0.5,10.0.0.6 10.0.0.7"), vec!["10.0.0.5", "10.0.0.6", "10.0.0.7"]);
        assert_eq!(named_hosts("[::1]:443"), vec!["::1"]);
        assert_eq!(named_hosts("10.0.0.0/24"), vec!["10.0.0.0"], "a CIDR names a range, which is refused unless it is a recorded host");
    }
}

#[cfg(test)]
mod gate_tests {
    //! The gate end to end on scratch stores: an authorized host arms and confirms, a discovered
    //! host never does, and every attempt, refused or not, lands in the audit log.

    use super::*;
    use crate::model::{self, LoadRequest};
    use rusqlite::{params, Connection};
    use std::sync::atomic::{AtomicU64, Ordering as O};

    const AUTH: &str = "10.10.11.5";
    const DISC: &str = "10.99.0.7";

    static N: AtomicU64 = AtomicU64::new(0);

    struct Scratch {
        dir: std::path::PathBuf,
    }
    impl Scratch {
        fn new(name: &str) -> Scratch {
            let dir = std::env::temp_dir().join(format!("wbird-fire-test-{}-{}-{name}", std::process::id(), N.fetch_add(1, O::SeqCst)));
            std::fs::create_dir_all(&dir).unwrap();
            Scratch { dir }
        }
        fn db(&self) -> String {
            self.dir.join("store.db").to_str().unwrap().to_string()
        }
        fn audit(&self) -> std::path::PathBuf {
            self.dir.join("audit.jsonl")
        }
    }
    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.dir);
        }
    }

    /// Engagement 1: AUTH authorized with an open ssh service, DISC recorded only as discovered.
    /// DISC is listed first (lower id) so a default chain would start on the discovered host.
    fn store(s: &Scratch) -> String {
        let db = s.db();
        let c = Connection::open(&db).unwrap();
        c.execute_batch(
            "CREATE TABLE engagements(id INTEGER PRIMARY KEY, label TEXT, created INTEGER, last_touched INTEGER);
             CREATE TABLE targets(id INTEGER PRIMARY KEY, engagement_id INTEGER NOT NULL REFERENCES engagements(id),
                 host TEXT NOT NULL, first_seen INTEGER, last_seen INTEGER, authorized_at INTEGER, UNIQUE(engagement_id, host));
             CREATE TABLE services(target_id INTEGER, port INTEGER, proto TEXT, state TEXT, name TEXT, canon TEXT,
                 product TEXT, version TEXT, extra TEXT, tunnel TEXT, fingerprint TEXT, scripts TEXT, last_seen INTEGER,
                 PRIMARY KEY(target_id, port, proto));
             CREATE TABLE credentials(target_id INTEGER, principal TEXT, secret TEXT, kind TEXT, source_rule TEXT, run_id INTEGER,
                 port INTEGER, proto TEXT, service TEXT, evidence TEXT, last_seen INTEGER, PRIMARY KEY(target_id, principal, secret));
             CREATE TABLE access_levels(target_id INTEGER, principal TEXT, level TEXT, source_rule TEXT, run_id INTEGER,
                 port INTEGER, proto TEXT, service TEXT, evidence TEXT, last_seen INTEGER, PRIMARY KEY(target_id, principal, level));
             INSERT INTO engagements(id, label, created, last_touched) VALUES (1, 'lab', 0, 0);
             INSERT INTO targets(id, engagement_id, host, authorized_at) VALUES (1, 1, '10.99.0.7', NULL);
             INSERT INTO targets(id, engagement_id, host, authorized_at) VALUES (2, 1, '10.10.11.5', 1700000000);
             INSERT INTO services(target_id, port, proto, state, canon, product, version) VALUES (2, 22, 'tcp', 'open', 'ssh', '', '');
             INSERT INTO services(target_id, port, proto, state, canon, product, version) VALUES (1, 445, 'tcp', 'open', 'smb', '', '');",
        )
        .unwrap();
        db
    }

    fn view_from(db: &str, from: Option<&str>, to: Option<&str>) -> Loaded {
        let req = LoadRequest { db_path: db.to_string(), engagement: Some(1), from: from.map(String::from), to: to.map(String::from), max_candidates: 50 };
        let (boot, view) = model::load(&req);
        assert!(boot.error.is_none(), "{:?}", boot.error);
        let mut view = view.expect("store loads");
        view.generation = 1;
        view
    }

    /// The candidate from the authorized host through its ssh service, whose first hop is the
    /// metasploit step: its `rhosts` param decides which host the command reaches.
    fn metasploit_candidate(view: &Loaded) -> usize {
        view.app
            .candidates
            .iter()
            .position(|c| c.steps.iter().any(|s| s.ability == "metasploit_exploit"))
            .expect("a metasploit candidate exists from the authorized host")
    }

    fn set(view: &mut Loaded, cand: usize, step: usize, field: &str, value: &str) {
        model::set_step_field(view, cand, step, field, value).expect("editable field");
    }

    fn good_msf(view: &mut Loaded, cand: usize, step: usize, rhosts: &str) {
        set(view, cand, step, "module", "exploit/x");
        set(view, cand, step, "rhosts", rhosts);
        set(view, cand, step, "enable_dangerous_actions", "true");
    }

    fn step_index(view: &Loaded, cand: usize) -> usize {
        view.app.candidates[cand].steps.iter().position(|s| s.ability == "metasploit_exploit").unwrap()
    }

    fn audit_kinds(path: &Path) -> Vec<String> {
        audit::read_all(path).unwrap().iter().rev().map(|e| e.kind.clone()).collect()
    }

    #[test]
    fn an_authorized_host_arms_and_confirms_into_an_exact_plan() {
        let s = Scratch::new("ok");
        let db = store(&s);
        let mut view = view_from(&db, Some(&format!("target:{AUTH}")), Some(&format!("hypothetical:access:{AUTH}")));
        let c = metasploit_candidate(&view);
        let st = step_index(&view, c);
        good_msf(&mut view, c, st, AUTH);

        let reply = arm(&mut view, &s.audit(), c, st).unwrap();
        assert!(reply.armed, "{:?}", reply.gate);
        assert!(reply.gate.fire_offered);
        assert_eq!(reply.gate.hosts, vec![AUTH.to_string()]);
        let token = reply.token.expect("armed step has a token");

        let plan = confirm(&mut view, &s.audit(), token).unwrap();
        assert_eq!(plan.argv[0], "msfconsole");
        assert_eq!(plan.argv[2], "-x");
        assert!(plan.argv[3].contains("set RHOSTS 10.10.11.5"), "{:?}", plan.argv);
        assert_eq!(plan.command, reply.gate.command.clone().unwrap(), "the executed command is the one shown");
        assert_eq!(audit_kinds(&s.audit()), vec!["started"], "the started record is written before the process starts");
    }

    #[test]
    fn a_discovered_only_host_is_refused_at_arm_and_the_refusal_is_recorded() {
        let s = Scratch::new("disc");
        let db = store(&s);
        let mut view = view_from(&db, Some(&format!("target:{DISC}")), Some(&format!("hypothetical:access:{DISC}")));
        let c = metasploit_candidate(&view);
        let st = step_index(&view, c);
        good_msf(&mut view, c, st, DISC);

        let reply = arm(&mut view, &s.audit(), c, st).unwrap();
        assert!(!reply.armed, "a discovered host must not arm");
        assert!(reply.token.is_none());
        assert!(!reply.gate.fire_offered);
        assert!(reply.gate.reason.starts_with(NOT_AUTHORIZED), "{}", reply.gate.reason);
        assert!(reply.gate.command.is_some(), "the dry-run command is still shown");
        assert!(view.pending.is_none());
        assert_eq!(audit_kinds(&s.audit()), vec!["refused"]);
        let rec = &audit::read_all(&s.audit()).unwrap()[0];
        assert!(!rec.authorized && !rec.ok);
        assert_eq!(rec.hosts, vec![DISC.to_string()]);
    }

    #[test]
    fn a_confirm_without_a_matching_token_is_refused_and_recorded() {
        let s = Scratch::new("token");
        let db = store(&s);
        let mut view = view_from(&db, Some(&format!("target:{AUTH}")), Some(&format!("hypothetical:access:{AUTH}")));
        let c = metasploit_candidate(&view);
        let st = step_index(&view, c);
        good_msf(&mut view, c, st, AUTH);
        let token = arm(&mut view, &s.audit(), c, st).unwrap().token.unwrap();

        assert!(confirm(&mut view, &s.audit(), token.wrapping_add(1)).is_err());
        assert_eq!(audit_kinds(&s.audit()), vec!["refused"]);
        assert!(view.pending.is_none(), "a failed confirm consumes the arm, so it cannot be retried");
    }

    #[test]
    fn a_confirm_with_nothing_armed_is_refused_and_recorded() {
        let s = Scratch::new("nothing");
        let db = store(&s);
        let mut view = view_from(&db, None, None);
        assert!(confirm(&mut view, &s.audit(), 42).is_err());
        assert_eq!(audit_kinds(&s.audit()), vec!["refused"]);
    }

    #[test]
    fn an_expired_arm_cannot_be_confirmed() {
        let s = Scratch::new("expired");
        let db = store(&s);
        let mut view = view_from(&db, Some(&format!("target:{AUTH}")), Some(&format!("hypothetical:access:{AUTH}")));
        let c = metasploit_candidate(&view);
        let st = step_index(&view, c);
        good_msf(&mut view, c, st, AUTH);
        let token = arm(&mut view, &s.audit(), c, st).unwrap().token.unwrap();
        view.pending.as_mut().unwrap().armed_at_ms = now_ms() - ARM_TTL_MS - 1_000;

        let err = confirm(&mut view, &s.audit(), token).unwrap_err();
        assert!(err.contains("expired"), "{err}");
        assert_eq!(audit_kinds(&s.audit()), vec!["refused"]);
    }

    #[test]
    fn a_revoked_authorization_stops_a_confirm_even_though_the_arm_passed() {
        let s = Scratch::new("revoke");
        let db = store(&s);
        let mut view = view_from(&db, Some(&format!("target:{AUTH}")), Some(&format!("hypothetical:access:{AUTH}")));
        let c = metasploit_candidate(&view);
        let st = step_index(&view, c);
        good_msf(&mut view, c, st, AUTH);
        let token = arm(&mut view, &s.audit(), c, st).unwrap().token.unwrap();

        Connection::open(&db).unwrap().execute("UPDATE targets SET authorized_at = NULL WHERE host = ?1", params![AUTH]).unwrap();
        let err = confirm(&mut view, &s.audit(), token).unwrap_err();
        assert!(err.contains("no longer records"), "{err}");
        assert_eq!(audit_kinds(&s.audit()), vec!["refused"]);
    }

    #[test]
    fn a_command_edited_after_arming_is_not_run_under_the_old_arm() {
        let s = Scratch::new("edited");
        let db = store(&s);
        let mut view = view_from(&db, Some(&format!("target:{AUTH}")), Some(&format!("hypothetical:access:{AUTH}")));
        let c = metasploit_candidate(&view);
        let st = step_index(&view, c);
        good_msf(&mut view, c, st, AUTH);
        let token = arm(&mut view, &s.audit(), c, st).unwrap().token.unwrap();

        set(&mut view, c, st, "module", "exploit/other");
        let err = confirm(&mut view, &s.audit(), token).unwrap_err();
        assert!(err.contains("changed since it was armed"), "{err}");
    }

    #[test]
    fn a_param_that_names_a_discovered_host_refuses_an_otherwise_authorized_step() {
        // The node is the authorized host, but the command's own RHOSTS points elsewhere.
        let s = Scratch::new("param-disc");
        let db = store(&s);
        let mut view = view_from(&db, Some(&format!("target:{AUTH}")), Some(&format!("hypothetical:access:{AUTH}")));
        let c = metasploit_candidate(&view);
        let st = step_index(&view, c);
        good_msf(&mut view, c, st, DISC);
        let reply = arm(&mut view, &s.audit(), c, st).unwrap();
        assert!(!reply.armed);
        assert!(reply.gate.reason.contains(DISC), "{}", reply.gate.reason);
    }

    #[test]
    fn a_bloodhound_dc_that_names_a_discovered_host_refuses_an_otherwise_authorized_step() {
        // The node is the authorized host. The step is switched to bloodhound, and its `dc` (the
        // domain controller the collector reaches) is what points at the discovered host.
        let s = Scratch::new("dc-disc");
        let db = store(&s);
        let mut view = view_from(&db, Some(&format!("target:{AUTH}")), Some(&format!("hypothetical:access:{AUTH}")));
        let c = metasploit_candidate(&view);
        let st = step_index(&view, c);
        set(&mut view, c, st, "ability", "bloodhound_rusthound_collect");
        set(&mut view, c, st, "domain", "corp.local");
        set(&mut view, c, st, "outdir", "/tmp/bh");
        set(&mut view, c, st, "username", "");
        set(&mut view, c, st, "password", "");

        // Control: with dc on the authorized host, the same step arms.
        set(&mut view, c, st, "dc", AUTH);
        assert!(arm(&mut view, &s.audit(), c, st).unwrap().armed, "the control must arm, or the refusal below proves nothing");

        set(&mut view, c, st, "dc", DISC);
        let reply = arm(&mut view, &s.audit(), c, st).unwrap();
        assert!(!reply.armed, "a dc on a discovered host must not arm");
        assert!(reply.gate.reason.contains(DISC), "{}", reply.gate.reason);
        assert!(reply.gate.reason.contains("discovered host"), "{}", reply.gate.reason);
    }

    #[test]
    fn a_param_that_names_an_unknown_host_is_refused() {
        let s = Scratch::new("param-unknown");
        let db = store(&s);
        let mut view = view_from(&db, Some(&format!("target:{AUTH}")), Some(&format!("hypothetical:access:{AUTH}")));
        let c = metasploit_candidate(&view);
        let st = step_index(&view, c);
        good_msf(&mut view, c, st, "192.0.2.200");
        let reply = arm(&mut view, &s.audit(), c, st).unwrap();
        assert!(!reply.armed);
        assert!(reply.gate.reason.contains("not a recorded host"), "{}", reply.gate.reason);
    }

    #[test]
    fn a_step_whose_command_needs_a_shell_is_dry_run_only() {
        let s = Scratch::new("shell");
        let db = store(&s);
        let mut view = view_from(&db, Some(&format!("target:{AUTH}")), Some(&format!("hypothetical:access:{AUTH}")));
        // set_spearphish builds `echo ... | setoolkit`: a pipe, which argv execution would misread.
        let c = view.app.candidates.iter().position(|c| c.steps[0].ability == "set_spearphish").expect("phishing candidate");
        set(&mut view, c, 0, "lhost", "10.0.0.2");
        set(&mut view, c, 0, "lport", "4444");
        let reply = arm(&mut view, &s.audit(), c, 0).unwrap();
        assert!(!reply.armed);
        assert!(reply.gate.command.as_deref().unwrap_or("").contains("setoolkit"));
        assert!(reply.gate.reason.contains("does not run this command"), "{}", reply.gate.reason);
    }

    #[test]
    fn a_legacy_store_without_an_engagement_is_never_armable() {
        let s = Scratch::new("legacy");
        let db = s.db();
        let c = Connection::open(&db).unwrap();
        c.execute_batch(
            "CREATE TABLE targets(id INTEGER PRIMARY KEY, host TEXT UNIQUE NOT NULL, first_seen INTEGER, last_seen INTEGER, authorized_at INTEGER);
             INSERT INTO targets(id, host, authorized_at) VALUES (1, '10.10.11.5', 1700000000);
             CREATE TABLE services(target_id INTEGER, port INTEGER, proto TEXT, state TEXT, name TEXT, canon TEXT, product TEXT, version TEXT);
             CREATE TABLE credentials(target_id INTEGER, principal TEXT, secret TEXT, kind TEXT, port INTEGER, proto TEXT, service TEXT);
             CREATE TABLE access_levels(target_id INTEGER, principal TEXT, level TEXT, port INTEGER, proto TEXT, service TEXT);
             INSERT INTO services(target_id, port, proto, state, canon, product, version) VALUES (1, 22, 'tcp', 'open', 'ssh', '', '');",
        )
        .unwrap();
        drop(c);
        let req = LoadRequest { db_path: db.clone(), engagement: None, from: Some(format!("target:{AUTH}")), to: Some(format!("hypothetical:access:{AUTH}")), max_candidates: 50 };
        let (_, view) = model::load(&req);
        let mut view = view.unwrap();
        view.generation = 1;
        let c = metasploit_candidate(&view);
        let st = step_index(&view, c);
        good_msf(&mut view, c, st, AUTH);
        let reply = arm(&mut view, &s.audit(), c, st).unwrap();
        assert!(!reply.armed);
        assert!(reply.gate.reason.contains("legacy store"), "{}", reply.gate.reason);
    }

    #[test]
    fn a_failed_run_is_recorded_and_never_marks_the_step_chainable() {
        let s = Scratch::new("finish-fail");
        let db = store(&s);
        let mut view = view_from(&db, Some(&format!("target:{AUTH}")), Some(&format!("hypothetical:access:{AUTH}")));
        let c = metasploit_candidate(&view);
        let st = step_index(&view, c);
        good_msf(&mut view, c, st, AUTH);
        let token = arm(&mut view, &s.audit(), c, st).unwrap().token.unwrap();
        let plan = confirm(&mut view, &s.audit(), token).unwrap();
        let failed = RunResult { exit: Exit::Code(3), pid: Some(4242), stdout: "out".into(), stderr: "bad".into(), secs: 0.1 };
        let e = finish(Some(&mut view), &s.audit(), &plan, &failed).unwrap().entry;
        assert_eq!(e.kind, "error");
        assert_eq!(e.exit_code, Some(3));
        assert_eq!(e.pid, Some(4242));
        assert_eq!(e.stderr, "bad");
        assert!(view.fired_ok.is_none());
        assert!(model::chain_request(&view, c, st).is_err(), "a failed step cannot be chained from");
        assert_eq!(audit_kinds(&s.audit()), vec!["started", "error"]);
    }

    #[test]
    fn a_successful_run_allows_chaining_only_in_the_same_load() {
        let s = Scratch::new("finish-ok");
        let db = store(&s);
        let mut view = view_from(&db, Some(&format!("target:{AUTH}")), Some(&format!("hypothetical:access:{AUTH}")));
        let c = metasploit_candidate(&view);
        let st = step_index(&view, c);
        good_msf(&mut view, c, st, AUTH);
        let token = arm(&mut view, &s.audit(), c, st).unwrap().token.unwrap();
        let plan = confirm(&mut view, &s.audit(), token).unwrap();
        let ok = RunResult { exit: Exit::Code(0), pid: Some(1), stdout: "fine".into(), stderr: String::new(), secs: 0.2 };
        let e = finish(Some(&mut view), &s.audit(), &plan, &ok).unwrap().entry;
        assert_eq!(e.kind, "finished");
        assert!(e.ok);

        let (req, basis) = model::chain_request(&view, c, st).expect("a successful step can be chained from");
        assert_eq!(req.from.as_deref(), view.app.candidates[c].steps[st].to.as_str().into());
        match basis {
            model::ChainBasis::Assumed(a) => assert_eq!(a.ability, "metasploit_exploit"),
            other => panic!("no fact was recognized, so the chain must be assumed: {other:?}"),
        }

        // A reload is a new generation: the old success no longer authorizes a chain.
        view.generation += 1;
        assert!(model::chain_request(&view, c, st).is_err());
    }

    /// Adds one stored credential on the authorized host, as Amban would record it.
    fn add_credential(db: &str, secret: &str) {
        Connection::open(db)
            .unwrap()
            .execute("INSERT INTO credentials(target_id, principal, secret, kind, port, proto, service) VALUES (2, 'admin', ?1, 'password', 445, 'tcp', 'smb')", params![secret])
            .unwrap();
    }

    /// Switches the metasploit step to netexec, aimed at `target` with `password` (a real operator edit).
    fn netexec_on(view: &mut Loaded, c: usize, st: usize, target: &str, password: &str) {
        set(view, c, st, "ability", "netexec_smb_auth_check");
        set(view, c, st, "target", target);
        set(view, c, st, "username", "admin");
        set(view, c, st, "password", password);
    }

    /// Every audit record's text fields, plus the raw file on disk, must be free of `secret`.
    fn assert_secret_absent_from_log(path: &Path, secret: &str) {
        for rec in audit::read_all(path).unwrap() {
            for field in [&rec.command, &rec.outcome, &rec.stdout, &rec.stderr] {
                assert!(!field.contains(secret), "raw secret in a {} record: {field}", rec.kind);
            }
        }
        let raw = std::fs::read_to_string(path).unwrap();
        assert!(!raw.contains(secret), "raw secret written to the audit file: {raw}");
    }

    #[test]
    fn a_stored_credential_is_masked_in_every_audit_record_of_a_fire() {
        let s = Scratch::new("mask-fire");
        let db = store(&s);
        add_credential(&db, "Stored-Pass-7f3");
        let mut view = view_from(&db, Some(&format!("target:{AUTH}")), Some(&format!("hypothetical:access:{AUTH}")));
        let secret = view.facts.credentials[0].secret.clone();
        assert_eq!(secret, "Stored-Pass-7f3");
        let c = metasploit_candidate(&view);
        let st = step_index(&view, c);

        // A refused arm (discovered host, same password) is recorded masked too.
        netexec_on(&mut view, c, st, DISC, &secret);
        assert!(!arm(&mut view, &s.audit(), c, st).unwrap().armed);

        netexec_on(&mut view, c, st, AUTH, &secret);
        let token = arm(&mut view, &s.audit(), c, st).unwrap().token.expect("the authorized step arms");
        let plan = confirm(&mut view, &s.audit(), token).unwrap();
        assert!(plan.argv.iter().any(|a| a.contains(&secret)), "the executed argv keeps the real password; only the log is masked");

        // A tool that echoes what it was given: a real child process prints the secret on both streams.
        let script = format!("echo 'nxc got {secret}'; echo 'failed {secret}' 1>&2");
        let echo: Vec<String> = vec!["sh".into(), "-c".into(), script];
        let out = run(&echo, &Progress::default(), Duration::from_secs(20));
        let fin = finish(Some(&mut view), &s.audit(), &plan, &out).unwrap().entry;
        assert_eq!(fin.kind, "finished");
        assert!(fin.stdout.contains(MASKED_SECRET) && fin.stderr.contains(MASKED_SECRET), "{fin:?}");

        assert_secret_absent_from_log(&s.audit(), &secret);
        let kinds = audit_kinds(&s.audit());
        assert_eq!(kinds, vec!["refused", "started", "finished"]);
        let records = audit::read_all(&s.audit()).unwrap();
        assert!(records.iter().all(|r| !r.command.is_empty() && r.command.contains(MASKED_SECRET)), "every record of this step carries the masked command");
    }

    #[test]
    fn a_typed_password_that_is_not_a_stored_credential_is_masked_too() {
        // Only the step's own password parameter carries this value: the store has no such credential.
        let s = Scratch::new("mask-typed");
        let db = store(&s);
        let typed = "Typed-Only-Pw-41";
        let mut view = view_from(&db, Some(&format!("target:{AUTH}")), Some(&format!("hypothetical:access:{AUTH}")));
        assert!(view.facts.credentials.iter().all(|c| c.secret != typed));
        let c = metasploit_candidate(&view);
        let st = step_index(&view, c);
        netexec_on(&mut view, c, st, AUTH, typed);
        let token = arm(&mut view, &s.audit(), c, st).unwrap().token.unwrap();
        let plan = confirm(&mut view, &s.audit(), token).unwrap();
        let echo: Vec<String> = vec!["sh".into(), "-c".into(), format!("echo {typed}")];
        finish(Some(&mut view), &s.audit(), &plan, &run(&echo, &Progress::default(), Duration::from_secs(20))).unwrap();

        assert_secret_absent_from_log(&s.audit(), typed);
        assert!(audit::read_all(&s.audit()).unwrap()[0].command.contains(MASKED_SECRET));
    }

    #[test]
    fn a_built_command_line_is_masked_in_its_build_record() {
        let s = Scratch::new("mask-build");
        let db = store(&s);
        add_credential(&db, "Built-Pass-22");
        let mut view = view_from(&db, Some(&format!("target:{AUTH}")), Some(&format!("hypothetical:access:{AUTH}")));
        let secret = view.facts.credentials[0].secret.clone();
        let c = metasploit_candidate(&view);
        let st = step_index(&view, c);
        netexec_on(&mut view, c, st, AUTH, &secret);

        let e = model::dispatch_step(&mut view, &s.audit(), c, st).unwrap();
        assert_eq!(e.kind, "built", "{e:?}");
        assert!(e.command.contains("nxc smb"), "{}", e.command);
        assert!(e.command.contains(MASKED_SECRET) && !e.command.contains(&secret), "{}", e.command);
        assert_secret_absent_from_log(&s.audit(), &secret);
    }

    #[test]
    fn mask_secrets_hides_every_occurrence_longest_first_and_skips_empty_secrets() {
        // "pass" inside "password1" must not leave "word1" behind, and an empty secret matches nothing.
        let secrets = vec!["pass".to_string(), "password1".to_string(), String::new()];
        assert_eq!(mask_secrets(&secrets, "x password1 y pass pass"), format!("x {m} y {m} {m}", m = MASKED_SECRET));
        assert_eq!(mask_secrets(&[], "unchanged"), "unchanged");
        assert_eq!(mask_secrets(&[String::new()], "unchanged"), "unchanged");
    }

    #[test]
    fn a_run_that_cannot_start_is_a_recorded_error_not_a_panic() {
        let s = Scratch::new("spawn");
        let progress = Progress::default();
        let r = run(&["/definitely/not/a/program-xyz".to_string()], &progress, Duration::from_secs(5));
        assert!(matches!(r.exit, Exit::SpawnFailed(_)), "{:?}", r.exit);
        assert!(!progress.running.load(Ordering::SeqCst));
        let _ = s;
    }

    #[test]
    fn a_real_subprocess_is_run_with_its_exit_code_and_captured_streams() {
        let progress = Progress::default();
        let argv: Vec<String> = ["sh", "-c", "echo hello-from-fire; echo oops 1>&2; exit 3"].iter().map(|s| s.to_string()).collect();
        let r = run(&argv, &progress, Duration::from_secs(20));
        assert_eq!(r.exit, Exit::Code(3));
        assert_eq!(r.stdout.trim(), "hello-from-fire");
        assert_eq!(r.stderr.trim(), "oops");
        assert!(r.pid.is_some());
        assert!(!progress.running.load(Ordering::SeqCst), "progress clears when the process is done");
    }

    #[test]
    fn a_run_past_its_timeout_is_killed_and_reported_as_timed_out() {
        let progress = Progress::default();
        let argv: Vec<String> = ["sleep", "30"].iter().map(|s| s.to_string()).collect();
        let started = Instant::now();
        let r = run(&argv, &progress, Duration::from_millis(400));
        assert_eq!(r.exit, Exit::TimedOut);
        assert!(started.elapsed() < Duration::from_secs(10), "the child must be killed, not waited on");
    }

    #[test]
    fn the_progress_stream_announces_the_real_pid_first_and_then_ticks_until_the_run_ends() {
        let progress = std::sync::Arc::new(Progress::default());
        let done = std::sync::Arc::new(AtomicBool::new(false));
        let argv: Vec<String> = ["sleep", "0.6"].iter().map(|s| s.to_string()).collect();
        let runner = {
            let (progress, done) = (progress.clone(), done.clone());
            std::thread::spawn(move || {
                let result = run(&argv, &progress, Duration::from_secs(20));
                done.store(true, Ordering::SeqCst);
                result
            })
        };
        let mut events = Vec::new();
        stream_progress(&progress, &done, Duration::from_millis(30), |e| events.push(e));
        let result = runner.join().unwrap();

        let pid = result.pid.expect("the child started");
        assert_eq!(result.exit, Exit::Code(0));
        assert!(events.len() >= 3, "a 0.6s run at 30ms intervals reports several times: {events:?}");
        match &events[0] {
            FireEvent::Started { pid: first, .. } => assert_eq!(*first, pid, "the first message names the real pid"),
            other => panic!("the first message must announce the process, got {other:?}"),
        }
        for e in &events[1..] {
            match e {
                FireEvent::Tick { pid: p, .. } => assert_eq!(*p, pid),
                other => panic!("every later message is a tick, got {other:?}"),
            }
        }
        let times: Vec<u64> = events
            .iter()
            .map(|e| match e {
                FireEvent::Started { elapsed_ms, .. } | FireEvent::Tick { elapsed_ms, .. } => *elapsed_ms,
            })
            .collect();
        assert!(times.windows(2).all(|w| w[0] <= w[1]), "elapsed time only grows: {times:?}");
    }

    #[test]
    fn a_progress_message_has_the_camel_case_shape_the_window_reads() {
        let started = serde_json::to_string(&FireEvent::Started { pid: 42, elapsed_ms: 7 }).unwrap();
        assert_eq!(started, r#"{"event":"started","data":{"pid":42,"elapsedMs":7}}"#);
        let tick = serde_json::to_string(&FireEvent::Tick { pid: 42, elapsed_ms: 9 }).unwrap();
        assert_eq!(tick, r#"{"event":"tick","data":{"pid":42,"elapsedMs":9}}"#);
    }

    #[test]
    fn a_chatty_child_is_drained_and_its_capture_is_capped() {
        let progress = Progress::default();
        let argv: Vec<String> = ["head", "-c", "200000", "/dev/zero"].iter().map(|s| s.to_string()).collect();
        let r = run(&argv, &progress, Duration::from_secs(20));
        assert_eq!(r.exit, Exit::Code(0), "a full pipe must not wedge the child");
        assert_eq!(r.stdout.len(), CAPTURE_CAP);
    }

    /// Counts the rows in one store table whose `source_rule` is a wbird rule.
    fn wbird_rows(db: &str, table: &str) -> i64 {
        Connection::open(db)
            .unwrap()
            .query_row(&format!("SELECT COUNT(*) FROM {table} WHERE source_rule LIKE 'wbird:%'"), [], |r| r.get(0))
            .unwrap()
    }

    /// Arms and confirms the netexec step against AUTH with `password`, then returns the plan.
    fn confirmed_netexec(view: &mut Loaded, audit: &Path, c: usize, st: usize, password: &str) -> Plan {
        netexec_on(view, c, st, AUTH, password);
        let token = arm(view, audit, c, st).unwrap().token.expect("the authorized step arms");
        confirm(view, audit, token).unwrap()
    }

    #[test]
    fn a_confirmed_nxc_login_is_written_to_the_store_and_the_chain_is_grounded() {
        let s = Scratch::new("write-nxc");
        let db = store(&s);
        let mut view = view_from(&db, Some(&format!("target:{AUTH}")), Some(&format!("hypothetical:access:{AUTH}")));
        let c = metasploit_candidate(&view);
        let st = step_index(&view, c);
        let plan = confirmed_netexec(&mut view, &s.audit(), c, st, "Hunt3r-Pass");
        assert_eq!(plan.db_path, db, "the plan carries the store it will write to");

        let out = RunResult {
            exit: Exit::Code(0),
            pid: Some(7),
            stdout: format!("SMB         {AUTH}      445    DC01             [+] admin:Hunt3r-Pass (Pwn3d!)\n"),
            stderr: String::new(),
            secs: 0.1,
        };
        let fin = finish(Some(&mut view), &s.audit(), &plan, &out).unwrap();
        assert!(fin.note.starts_with("recorded 2 new fact(s)"), "{}", fin.note);
        assert_eq!(fin.recorded.len(), 2);
        assert_eq!(wbird_rows(&db, "credentials"), 1);
        assert_eq!(wbird_rows(&db, "access_levels"), 1);
        assert_eq!(audit_kinds(&s.audit()), vec!["started", "finished", "recorded"]);

        let (_req, basis) = model::chain_request(&view, c, st).unwrap();
        assert!(matches!(basis, model::ChainBasis::Grounded(_)), "a recorded fact grounds the chain");
    }

    #[test]
    fn a_failed_nxc_login_writes_nothing_and_the_chain_stays_assumed() {
        let s = Scratch::new("write-nxc-fail");
        let db = store(&s);
        let mut view = view_from(&db, Some(&format!("target:{AUTH}")), Some(&format!("hypothetical:access:{AUTH}")));
        let c = metasploit_candidate(&view);
        let st = step_index(&view, c);
        let plan = confirmed_netexec(&mut view, &s.audit(), c, st, "Hunt3r-Pass");
        let out = RunResult {
            exit: Exit::Code(0),
            pid: Some(8),
            stdout: format!("SMB         {AUTH}      445    DC01             [-] admin:Hunt3r-Pass STATUS_LOGON_FAILURE\n"),
            stderr: String::new(),
            secs: 0.1,
        };
        let fin = finish(Some(&mut view), &s.audit(), &plan, &out).unwrap();
        assert!(fin.note.contains("no new fact was recognized"), "{}", fin.note);
        assert_eq!(wbird_rows(&db, "credentials"), 0);
        assert_eq!(wbird_rows(&db, "access_levels"), 0);
        let (_req, basis) = model::chain_request(&view, c, st).unwrap();
        assert!(matches!(basis, model::ChainBasis::Assumed(_)));
    }

    #[test]
    fn dumped_hashes_are_written_to_the_store_but_masked_in_the_audit_log() {
        let s = Scratch::new("write-dump");
        let db = store(&s);
        let mut view = view_from(&db, Some(&format!("target:{AUTH}")), Some(&format!("hypothetical:access:{AUTH}")));
        let c = metasploit_candidate(&view);
        let st = step_index(&view, c);
        set(&mut view, c, st, "ability", "impacket_secretsdump");
        set(&mut view, c, st, "target", AUTH);
        set(&mut view, c, st, "username", "admin");
        set(&mut view, c, st, "password", "Hunt3r-Pass");
        let token = arm(&mut view, &s.audit(), c, st).unwrap().token.expect("arms");
        let plan = confirm(&mut view, &s.audit(), token).unwrap();

        let nt = "8a4b77d52b1845bfe949ed1b9643bb18";
        let out = RunResult {
            exit: Exit::Code(0),
            pid: Some(9),
            stdout: format!("Administrator:500:aad3b435b51404eeaad3b435b51404ee:{nt}:::\n"),
            stderr: String::new(),
            secs: 0.1,
        };
        let fin = finish(Some(&mut view), &s.audit(), &plan, &out).unwrap();
        assert_eq!(wbird_rows(&db, "credentials"), 1, "the hash is a real fact in the store");
        let row: String = Connection::open(&db).unwrap().query_row("SELECT secret FROM credentials", [], |r| r.get(0)).unwrap();
        assert_eq!(row, nt);
        assert!(fin.entry.stdout.contains(MASKED_SECRET) && !fin.entry.stdout.contains(nt), "{}", fin.entry.stdout);
        assert_secret_absent_from_log(&s.audit(), nt);
    }

    /// Live proof against a real Amban store, run by hand. Set `WBIRD_E2E_DB` (the store),
    /// `WBIRD_E2E_ENGAGEMENT` (its id), `WBIRD_E2E_AUDIT` (a scratch audit file), `WBIRD_E2E_HOST` (an
    /// authorized host) and optionally `WBIRD_E2E_PASSWORD`. Put a harmless `nxc` stub first on PATH.
    /// Ignored by default so the normal test run stays offline.
    #[test]
    #[ignore = "needs WBIRD_E2E_* and a stub nxc on PATH; see the report"]
    fn e2e_real_store_fire_records_a_fact() {
        let env = |k: &str| std::env::var(k).unwrap_or_else(|_| panic!("set {k}"));
        let db = env("WBIRD_E2E_DB");
        let eid: i64 = env("WBIRD_E2E_ENGAGEMENT").parse().unwrap();
        let audit = std::path::PathBuf::from(env("WBIRD_E2E_AUDIT"));
        let host = env("WBIRD_E2E_HOST");
        let password = std::env::var("WBIRD_E2E_PASSWORD").unwrap_or_else(|_| "Hunt3r-Pass".into());
        let req = LoadRequest {
            db_path: db.clone(),
            engagement: Some(eid),
            from: Some(format!("target:{host}")),
            to: Some(format!("hypothetical:access:{host}")),
            max_candidates: 50,
        };
        let (_boot, view) = model::load_with(&req, model::ChainBasis::Fresh);
        let mut view = view.expect("the real store loads");
        view.generation = 1;
        let c = metasploit_candidate(&view);
        let st = step_index(&view, c);
        set(&mut view, c, st, "ability", "netexec_smb_auth_check");
        set(&mut view, c, st, "target", &host);
        set(&mut view, c, st, "username", "admin");
        set(&mut view, c, st, "password", &password);
        let token = arm(&mut view, &audit, c, st).unwrap().token.expect("the authorized step arms");
        let plan = confirm(&mut view, &audit, token).unwrap();
        let out = run(&plan.argv, &Progress::default(), FIRE_TIMEOUT);
        let fin = finish(Some(&mut view), &audit, &plan, &out).unwrap();
        println!("E2E exit={:?}", out.exit);
        println!("E2E stdout={:?}", out.stdout);
        println!("E2E note={}", fin.note);
        println!("E2E recorded={:?}", fin.recorded);
        let (_req, basis) = model::chain_request(&view, c, st).unwrap();
        println!("E2E basis={}", match &basis { model::ChainBasis::Grounded(_) => "grounded", model::ChainBasis::Assumed(_) => "assumed", model::ChainBasis::Fresh => "fresh" });
        // The chain reloads from the store, so the reloaded facts must carry the recorded credential.
        let (_, reloaded) = model::load_with(&req, model::ChainBasis::Grounded(model::GroundedStep {
            ability: plan.ability.clone(),
            from_label: String::new(),
            recorded: fin.recorded.clone(),
        }));
        let reloaded = reloaded.expect("the store reloads");
        let confirmed = reloaded.facts.credentials.iter().filter(|c| c.principal == "admin" && c.kind == "confirmed").count();
        println!("E2E reloaded confirmed admin credentials={confirmed}");
        assert!(!fin.recorded.is_empty() && confirmed >= 1 || out.stdout.contains("[-]"));
    }
}

