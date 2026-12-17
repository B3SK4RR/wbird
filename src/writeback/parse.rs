//! Per-backend output parsers. Each one reads the captured stdout of a run that exited 0 and returns
//! only the facts whose success line it recognizes exactly. Anything ambiguous yields no fact.
//!
//! Signals, and why each one is trusted:
//! - `metasploit_exploit`: a line `[*] Meterpreter session N opened (LHOST:LPORT -> RHOST:RPORT) ...`
//!   or `[*] Command shell session N opened (...)`. The session's RHOST must equal the single host
//!   the fired command set with `set RHOSTS`, so a session to any other address is ignored.
//!   Unverified: the exact wording could not be checked against Metasploit source from this
//!   environment. The rule rejects anything that does not match, so a different wording yields no fact.
//! - `netexec_smb_auth_check`: a line containing `[+] ` followed by the exact `user:password` the
//!   command was given, optionally behind `DOMAIN\`. NetExec prints `[+]` for success and `[-]` for
//!   failure (checked in NetExec's `logger.py`). A `(Pwn3d!)` suffix marks local admin (format from
//!   the NetExec wiki). A `[-]` line never matches.
//! - `impacket_secretsdump`: a line `principal:rid:lmhash:nthash:::` with a decimal rid and two
//!   32-hex-digit hashes (format from the secretsdump documentation examples).
//! - `nuclei_scan`: finding lines `[template] [type] [severity] url`. Counted, not recorded: Amban's
//!   tables have no finding kind, and its `notes` table feeds its own product matching.

/// One fact recognized in a run's output, ready to be written.
#[derive(Debug, Clone, PartialEq)]
pub enum NewFact {
    /// A row for `credentials`. `secret` is the value the output confirmed or dumped.
    Credential {
        principal: String,
        secret: String,
        kind: String,
        port: Option<i64>,
        proto: Option<String>,
        service: Option<String>,
    },
    /// A row for `access_levels`.
    Access {
        principal: String,
        level: String,
        port: Option<i64>,
        proto: Option<String>,
        service: Option<String>,
    },
    /// A row for `findings` — an exploit candidate (searchsploit) or scan hit (nuclei). `r#ref` is
    /// a stable id for dedup (edb path, template-id); `cve` is set only when the source names one.
    Finding {
        source: String,
        r#ref: String,
        name: String,
        cve: Option<String>,
        severity: String,
        port: Option<i64>,
        proto: Option<String>,
        service: Option<String>,
    },
}

/// What a parser recognized in one run.
#[derive(Debug, Clone, PartialEq)]
pub struct Parsed {
    /// The recorded host the facts belong to. Empty when the command named none.
    pub host: String,
    pub facts: Vec<NewFact>,
    /// One plain-language sentence for the audit record and the UI.
    pub note: String,
    /// Values that must be masked wherever this run's output is written out (the dumped hashes).
    pub secrets: Vec<String>,
}

/// The parsed result for `ability`, or `None` when no parser exists for it. The honest
/// assumed-success path applies then.
pub fn parse_output(ability: &str, argv: &[String], stdout: &str) -> Option<Parsed> {
    match ability {
        "metasploit_exploit" => Some(parse_metasploit(argv, stdout)),
        "netexec_smb_auth_check" => Some(parse_netexec(argv, stdout)),
        "impacket_secretsdump" => Some(parse_secretsdump(argv, stdout)),
        "nuclei_scan" => Some(parse_nuclei(argv, stdout)),
        "searchsploit_lookup" => Some(parse_searchsploit(stdout)),
        _ => None,
    }
}

fn arg_after<'a>(argv: &'a [String], flag: &str) -> Option<&'a str> {
    let i = argv.iter().position(|a| a == flag)?;
    argv.get(i + 1).map(String::as_str)
}

fn no_facts(host: String, note: &str) -> Parsed {
    Parsed { host, facts: vec![], note: note.to_string(), secrets: vec![] }
}

// ---------- metasploit ----------

/// The one host the fired msfconsole command sets with `set RHOSTS` (read from the `-x` script).
fn msf_expected_host(argv: &[String]) -> Option<String> {
    let script = arg_after(argv, "-x")?;
    let rest = script.split_once("set RHOSTS ")?.1;
    let host = rest.split(';').next()?.trim();
    (!host.is_empty() && !host.contains(char::is_whitespace)).then(|| host.to_string())
}

/// `(session id, level, remote host)` from one `Meterpreter session` or `Command shell session` line.
fn msf_session_line(line: &str) -> Option<(u32, &'static str, &str)> {
    let body = line.trim().strip_prefix("[*]")?.trim_start();
    let (level, rest) = match (body.strip_prefix("Meterpreter session "), body.strip_prefix("Command shell session ")) {
        (Some(r), _) => ("meterpreter", r),
        (None, Some(r)) => ("shell", r),
        (None, None) => return None,
    };
    let (sid, rest) = rest.split_once(" opened (")?;
    let sid: u32 = sid.parse().ok()?;
    let inner = rest.split_once(')')?.0;
    let (_local, remote) = inner.split_once(" -> ")?;
    let rhost = remote.rsplit_once(':')?.0;
    Some((sid, level, rhost))
}

fn parse_metasploit(argv: &[String], stdout: &str) -> Parsed {
    let Some(host) = msf_expected_host(argv) else {
        return no_facts(String::new(), "the command names no single RHOSTS, so no session could be tied to a host");
    };
    let mut facts = vec![];
    for line in stdout.lines() {
        let Some((sid, level, rhost)) = msf_session_line(line) else { continue };
        if rhost != host {
            continue;
        }
        facts.push(NewFact::Access { principal: format!("session-{sid}"), level: level.to_string(), port: None, proto: None, service: None });
    }
    let note = if facts.is_empty() {
        format!("no session-opened line for {host} was recognized in its output")
    } else {
        format!("recognized {} session(s) on {host}", facts.len())
    };
    Parsed { host, facts, note, secrets: vec![] }
}

// ---------- netexec ----------

/// The text after `user:password` when `after` starts with exactly that pair (optionally behind
/// `DOMAIN\`), and the pair ends at a word boundary.
fn echoed_credential_rest<'a>(after: &'a str, user: &str, password: &str) -> Option<&'a str> {
    let cred = format!("{user}:{password}");
    let tail = if let Some(rest) = after.strip_prefix(&cred) {
        rest
    } else {
        let (domain, rest) = after.split_once('\\')?;
        if domain.is_empty() || domain.contains(char::is_whitespace) {
            return None;
        }
        rest.strip_prefix(&cred)?
    };
    (tail.is_empty() || tail.starts_with(char::is_whitespace) || tail.starts_with('(')).then_some(tail)
}

fn parse_netexec(argv: &[String], stdout: &str) -> Parsed {
    let host = argv.get(2).cloned().unwrap_or_default();
    let (Some(user), Some(password)) = (arg_after(argv, "-u"), arg_after(argv, "-p")) else {
        return no_facts(host, "the command has no -u and -p, so no login could be recognized");
    };
    for line in stdout.lines() {
        let Some(at) = line.find("[+] ") else { continue };
        let Some(tail) = echoed_credential_rest(&line[at + 4..], user, password) else { continue };
        // NetExec's columns are PROTO HOST PORT NAME, so the port is the third column when it is numeric.
        let port: Option<i64> = line[..at].split_whitespace().nth(2).and_then(|p| p.parse::<u16>().ok()).map(i64::from);
        let admin = tail.contains("(Pwn3d!)");
        let proto = Some("tcp".to_string());
        let service = Some("smb".to_string());
        let facts = vec![
            NewFact::Credential {
                principal: user.to_string(),
                secret: password.to_string(),
                kind: "confirmed".to_string(),
                port,
                proto: proto.clone(),
                service: service.clone(),
            },
            NewFact::Access {
                principal: user.to_string(),
                level: if admin { "admin" } else { "user" }.to_string(),
                port,
                proto,
                service,
            },
        ];
        let note = format!("NetExec confirmed {user} on {host}{}", if admin { " as local admin (Pwn3d!)" } else { "" });
        return Parsed { host, facts, note, secrets: vec![] };
    }
    no_facts(host, "NetExec printed no [+] line for the given username and password")
}

// ---------- secretsdump ----------

fn is_hex32(s: &str) -> bool {
    s.len() == 32 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// `(principal, nt hash)` from one `principal:rid:lmhash:nthash:::` line.
fn secretsdump_line(line: &str) -> Option<(&str, &str)> {
    let body = line.trim().strip_suffix(":::")?;
    let parts: Vec<&str> = body.split(':').collect();
    let [principal, rid, lm, nt] = parts.as_slice() else { return None };
    let valid = !principal.is_empty()
        && !principal.contains(char::is_whitespace)
        && rid.parse::<u32>().is_ok()
        && is_hex32(lm)
        && is_hex32(nt);
    valid.then_some((principal, nt))
}

fn parse_secretsdump(argv: &[String], stdout: &str) -> Parsed {
    // The target is the part after the last `@` in the final argument (`[dom/]user[:pw]@target`).
    let host = argv.last().and_then(|t| t.rsplit_once('@').map(|(_, h)| h.to_string())).unwrap_or_default();
    let mut facts: Vec<NewFact> = vec![];
    let mut secrets: Vec<String> = vec![];
    for line in stdout.lines() {
        let Some((principal, nt)) = secretsdump_line(line) else { continue };
        let seen = facts.iter().any(|f| {
            matches!(f, NewFact::Credential { principal: p, secret: s, .. } if p == principal && s == nt)
        });
        if seen {
            continue;
        }
        facts.push(NewFact::Credential {
            principal: principal.to_string(),
            secret: nt.to_string(),
            kind: "hash".to_string(),
            port: None,
            proto: None,
            service: None,
        });
        secrets.push(nt.to_string());
    }
    let note = if facts.is_empty() {
        "no NTLM hash line (principal:rid:lmhash:nthash:::) was recognized in its output".to_string()
    } else {
        format!("recognized {} NTLM hash line(s) from {host}", facts.len())
    };
    Parsed { host, facts, note, secrets }
}

// ---------- nuclei ----------

/// A finding is `[template] [type] [severity] url`: three bracketed fields, then one URL token.
fn nuclei_finding(line: &str) -> bool {
    let mut rest = line.trim();
    for _ in 0..3 {
        let Some(r) = rest.strip_prefix('[') else { return false };
        let Some((field, after)) = r.split_once(']') else { return false };
        if field.is_empty() {
            return false;
        }
        rest = after.strip_prefix(' ').unwrap_or("");
    }
    !rest.is_empty() && !rest.contains(char::is_whitespace)
}

/// `(template-id, severity)` from a line that already passed [`nuclei_finding`] (three `[...]`
/// fields then a target). Field 0 is the template id, field 2 the severity.
fn nuclei_tid_sev(line: &str) -> Option<(String, String)> {
    let mut rest = line.trim();
    let mut fields: [&str; 3] = [""; 3];
    for f in fields.iter_mut() {
        let r = rest.strip_prefix('[')?;
        let (field, after) = r.split_once(']')?;
        *f = field;
        rest = after.strip_prefix(' ').unwrap_or("");
    }
    Some((fields[0].to_string(), fields[2].to_string()))
}

/// True for a CVE id like `CVE-2021-23017`: `CVE-`, then a year, a hyphen, and digits.
fn is_cve(s: &str) -> bool {
    let Some(rest) = s.strip_prefix("CVE-") else { return false };
    let Some((year, num)) = rest.split_once('-') else { return false };
    year.len() == 4 && year.bytes().all(|b| b.is_ascii_digit()) && !num.is_empty() && num.bytes().all(|b| b.is_ascii_digit())
}

/// `(bare host, port)` from a nuclei `-u` value such as `https://10.129.2.223:443/x` or
/// `http://[::1]:8080`. Scheme and path are stripped; the port defaults from the scheme when the
/// value carries none (443 for https, 80 for http). Returns an empty host when nothing parses.
fn url_host_port(u: &str) -> (String, Option<i64>) {
    let (scheme, after) = match u.split_once("://") {
        Some((s, a)) => (s, a),
        None => ("", u),
    };
    let authority = after.split(['/', '?', '#']).next().unwrap_or("");
    let default_port = match scheme {
        "https" => Some(443),
        "http" => Some(80),
        _ => None,
    };
    // IPv6 literal: [::1]:443
    if let Some(rest) = authority.strip_prefix('[') {
        if let Some((host, tail)) = rest.split_once(']') {
            let port = tail.strip_prefix(':').and_then(|p| p.parse::<i64>().ok()).or(default_port);
            return (host.to_string(), port);
        }
    }
    match authority.rsplit_once(':') {
        Some((host, port)) if port.bytes().all(|b| b.is_ascii_digit()) && !port.is_empty() => {
            (host.to_string(), port.parse::<i64>().ok().or(default_port))
        }
        _ => (authority.to_string(), default_port),
    }
}

fn parse_nuclei(argv: &[String], stdout: &str) -> Parsed {
    let raw = arg_after(argv, "-u").or_else(|| argv.get(2).map(String::as_str)).unwrap_or_default();
    let (host, port) = url_host_port(raw);
    let mut facts = vec![];
    for line in stdout.lines().filter(|l| nuclei_finding(l)) {
        let Some((tid, severity)) = nuclei_tid_sev(line) else { continue };
        let cve = is_cve(&tid).then(|| tid.clone());
        let severity = if severity.is_empty() { "unknown".to_string() } else { severity };
        facts.push(NewFact::Finding {
            source: "nuclei".to_string(),
            r#ref: tid.clone(),
            name: tid,
            cve,
            severity,
            port,
            proto: Some("tcp".to_string()),
            service: None,
        });
    }
    let note = if facts.is_empty() {
        "nuclei printed no findings".to_string()
    } else {
        format!("recognized {} nuclei finding(s) on {host}", facts.len())
    };
    Parsed { host, facts, note, secrets: vec![] }
}

/// Reads searchsploit's `-j` JSON (the `RESULTS_EXPLOIT` array) into one finding per exploit. The
/// host is left empty here — searchsploit's command names no target — so the caller attaches each
/// finding to the host the step fired against. `ref` is the EDB-ID (stable); `cve` is the first
/// `CVE-...` in the entry's `Codes`, when it lists one.
fn parse_searchsploit(stdout: &str) -> Parsed {
    let mut facts = vec![];
    if let Ok(v) = serde_json::from_str::<serde_json::Value>(stdout) {
        if let Some(rows) = v.get("RESULTS_EXPLOIT").and_then(|r| r.as_array()) {
            for row in rows {
                let title = row.get("Title").and_then(|x| x.as_str()).unwrap_or("").trim();
                let path = row.get("Path").and_then(|x| x.as_str()).unwrap_or("").trim();
                let edb = row.get("EDB-ID").and_then(|x| x.as_str().map(str::to_string).or_else(|| x.as_i64().map(|n| n.to_string()))).unwrap_or_default();
                let reference = if !edb.is_empty() { format!("EDB-{edb}") } else { path.to_string() };
                if reference.is_empty() || title.is_empty() {
                    continue;
                }
                let codes = row.get("Codes").and_then(|x| x.as_str()).unwrap_or("");
                let cve = codes.split(';').map(str::trim).find(|c| is_cve(c)).map(str::to_string);
                facts.push(NewFact::Finding {
                    source: "searchsploit".to_string(),
                    r#ref: reference,
                    name: title.to_string(),
                    cve,
                    severity: "unknown".to_string(),
                    port: None,
                    proto: None,
                    service: None,
                });
            }
        }
    }
    let note = if facts.is_empty() {
        "searchsploit found no exploits (or its JSON could not be read)".to_string()
    } else {
        format!("recognized {} exploit candidate(s)", facts.len())
    };
    Parsed { host: String::new(), facts, note, secrets: vec![] }
}

#[cfg(test)]
mod tests;
