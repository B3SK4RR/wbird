//! The dispatch audit log: one JSON object per line, appended to a file outside Amban's store.
//! Every build, refusal, fire start and fire result is written here. Nothing in this module (or in
//! any command) removes or rewrites a line, and the window has no control that clears it.

use std::fs::OpenOptions;
use std::io::{BufRead, BufReader, Write};
use std::path::Path;

use serde::{Deserialize, Serialize};

/// One audit record. `kind` is one of `built`, `refused`, `started`, `finished`, `recorded`, `error`.
/// `recorded` is written when a store row was created from a fire's output, and it names the rows.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub struct LogEntry {
    /// Unix milliseconds when the event was recorded.
    pub at: u64,
    pub kind: String,
    pub engagement_id: Option<i64>,
    pub candidate: Option<usize>,
    pub step: Option<usize>,
    pub ability: String,
    /// Every host the step touches. Empty when the step could not be tied to a host.
    pub hosts: Vec<String>,
    /// True only when every host was authorized in Amban's store at the time of the event.
    pub authorized: bool,
    /// The exact command line (empty when the backend could not build one).
    pub command: String,
    pub ok: bool,
    /// Plain-language result: the reason for a refusal, the build error, or the run's result.
    pub outcome: String,
    pub exit_code: Option<i32>,
    pub pid: Option<u32>,
    /// Captured output, capped. Empty for events that did not run anything.
    pub stdout: String,
    pub stderr: String,
}

impl LogEntry {
    /// A record with only the fields every event has. Callers fill in what applies.
    pub fn new(kind: &str, at: u64) -> LogEntry {
        LogEntry {
            at,
            kind: kind.to_string(),
            engagement_id: None,
            candidate: None,
            step: None,
            ability: String::new(),
            hosts: vec![],
            authorized: false,
            command: String::new(),
            ok: false,
            outcome: String::new(),
            exit_code: None,
            pid: None,
            stdout: String::new(),
            stderr: String::new(),
        }
    }
}

/// Appends one record and syncs it to disk. Returns an error if the record could not be written,
/// and callers treat that as a reason not to act: an action is never taken without its record.
pub fn append(path: &Path, entry: &LogEntry) -> Result<(), String> {
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir).map_err(|e| format!("cannot create {}: {e}", dir.display()))?;
    }
    let mut line = serde_json::to_string(entry).map_err(|e| e.to_string())?;
    line.push('\n');
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .map_err(|e| format!("cannot open audit log {}: {e}", path.display()))?;
    file.write_all(line.as_bytes()).map_err(|e| format!("cannot write audit log {}: {e}", path.display()))?;
    file.sync_data().map_err(|e| format!("cannot sync audit log {}: {e}", path.display()))
}

/// Every record, newest first. A missing file is an empty log. A line that does not parse is
/// skipped rather than hiding the rest of the record.
pub fn read_all(path: &Path) -> Result<Vec<LogEntry>, String> {
    let file = match std::fs::File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(vec![]),
        Err(e) => return Err(format!("cannot read audit log {}: {e}", path.display())),
    };
    let mut out: Vec<LogEntry> = BufReader::new(file)
        .lines()
        .map_while(Result::ok)
        .filter_map(|line| serde_json::from_str::<LogEntry>(&line).ok())
        .collect();
    out.reverse();
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("wbird-audit-test-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        dir.join("audit.jsonl")
    }

    #[test]
    fn appends_are_kept_and_read_newest_first() {
        let path = scratch("order");
        let mut a = LogEntry::new("built", 1);
        a.ability = "first".into();
        let mut b = LogEntry::new("refused", 2);
        b.ability = "second".into();
        append(&path, &a).unwrap();
        append(&path, &b).unwrap();
        let all = read_all(&path).unwrap();
        assert_eq!(all.iter().map(|e| e.ability.as_str()).collect::<Vec<_>>(), vec!["second", "first"]);
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn a_missing_log_reads_as_empty_and_a_damaged_line_is_skipped() {
        let path = scratch("damaged");
        assert!(read_all(&path).unwrap().is_empty());
        append(&path, &LogEntry::new("built", 7)).unwrap();
        std::fs::OpenOptions::new().append(true).open(&path).unwrap().write_all(b"{not json\n").unwrap();
        let all = read_all(&path).unwrap();
        assert_eq!(all.len(), 1, "the good record must survive a damaged neighbour");
        let _ = std::fs::remove_dir_all(path.parent().unwrap());
    }

    #[test]
    fn append_refuses_to_pretend_when_the_path_is_unwritable() {
        // A directory is not a file we can append to: the error must come back, not be swallowed.
        let dir = std::env::temp_dir();
        assert!(append(&dir, &LogEntry::new("built", 1)).is_err());
    }
}
