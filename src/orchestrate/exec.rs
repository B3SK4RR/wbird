//! The real [`Executor`]: spawns the command as a child process, enforces a timeout, and captures
//! bounded stdout/stderr. No shell — argv is run directly. Mirrors the GUI's `fire::run` so the
//! headless orchestrator behaves the same as the operator firing a step by hand.

use std::io::Read;
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use super::{Executor, RunOutcome};

/// Keep at most this many bytes of each stream, draining the rest so a chatty child never blocks.
const CAPTURE_CAP: usize = 256 * 1024;

/// Runs commands as real child processes.
#[derive(Debug, Default, Clone, Copy)]
pub struct ProcessExecutor;

impl Executor for ProcessExecutor {
    fn run(&self, argv: &[String], timeout: Duration) -> RunOutcome {
        let start = Instant::now();
        if argv.is_empty() {
            return RunOutcome { exit_code: None, stdout: String::new(), stderr: String::new(), secs: 0.0 };
        }
        let mut cmd = Command::new(&argv[0]);
        cmd.args(&argv[1..]).stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
        let mut child = match cmd.spawn() {
            Ok(c) => c,
            Err(e) => return RunOutcome { exit_code: None, stdout: String::new(), stderr: format!("could not start {}: {e}", argv[0]), secs: 0.0 },
        };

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

        let exit_code = loop {
            match child.try_wait() {
                Ok(Some(status)) => break status.code(),
                Ok(None) => {}
                Err(_) => break None,
            }
            if start.elapsed() >= timeout {
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
            thread::sleep(Duration::from_millis(50));
        };

        let stdout = rx_out.recv_timeout(Duration::from_secs(2)).unwrap_or_default();
        let stderr = rx_err.recv_timeout(Duration::from_secs(2)).unwrap_or_default();
        RunOutcome { exit_code, stdout, stderr, secs: start.elapsed().as_secs_f64() }
    }
}

fn capture(mut stream: impl Read) -> String {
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
