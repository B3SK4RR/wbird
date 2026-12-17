use super::*;

fn words(s: &str) -> Vec<String> {
    s.split_whitespace().map(str::to_string).collect()
}

/// The argv the metasploit adapter builds: `msfconsole -q -x "<script>"`, with the script as one element.
fn msf_argv(rhosts: &str) -> Vec<String> {
    vec![
        "msfconsole".into(),
        "-q".into(),
        "-x".into(),
        format!("use example/placeholder; set RHOSTS {rhosts}; set PAYLOAD generic/shell_reverse_tcp; run; exit"),
    ]
}

fn nxc_argv(user: &str, pw: &str) -> Vec<String> {
    words(&format!("nxc smb 10.10.11.5 -u {user} -p {pw}"))
}

fn secretsdump_argv(target: &str) -> Vec<String> {
    words(&format!("secretsdump.py CORP/admin:pw@{target}"))
}

// ---------- metasploit ----------

#[test]
fn msf_meterpreter_session_on_the_fired_host_is_recorded() {
    let out = "[*] Started reverse TCP handler on 10.10.11.2:4444\n\
               [*] Meterpreter session 1 opened (10.10.11.2:4444 -> 10.10.11.5:49159) at 2026-12-16 10:00:00 +0000\n";
    let p = parse_output("metasploit_exploit", &msf_argv("10.10.11.5"), out).unwrap();
    assert_eq!(p.host, "10.10.11.5");
    assert_eq!(
        p.facts,
        vec![NewFact::Access { principal: "session-1".into(), level: "meterpreter".into(), port: None, proto: None, service: None }]
    );
}

#[test]
fn msf_command_shell_session_becomes_a_shell_access() {
    let out = "[*] Command shell session 2 opened (10.10.11.2:4444 -> 10.10.11.5:50012) at 2026-12-16 10:00:01 +0000\n";
    let p = parse_output("metasploit_exploit", &msf_argv("10.10.11.5"), out).unwrap();
    assert_eq!(p.facts.len(), 1);
    assert!(matches!(&p.facts[0], NewFact::Access { principal, level, .. } if principal == "session-2" && level == "shell"));
}

#[test]
fn msf_session_to_a_different_address_is_ignored() {
    let out = "[*] Meterpreter session 1 opened (10.10.11.2:4444 -> 10.99.0.7:49159) at 2026-12-16 10:00:00 +0000\n";
    let p = parse_output("metasploit_exploit", &msf_argv("10.10.11.5"), out).unwrap();
    assert!(p.facts.is_empty(), "a session on another host must not be recorded");
}

#[test]
fn msf_exit_without_a_session_line_yields_no_fact() {
    let out = "[*] Started reverse TCP handler on 10.10.11.2:4444\n[*] Exploit completed, but no session was created.\n";
    let p = parse_output("metasploit_exploit", &msf_argv("10.10.11.5"), out).unwrap();
    assert!(p.facts.is_empty());
    assert!(p.note.contains("no session-opened line"), "{}", p.note);
}

#[test]
fn msf_garbled_session_line_yields_no_fact() {
    for bad in [
        "[*] Meterpreter session X opened (10.10.11.2:4444 -> 10.10.11.5:49159)",
        "[*] Meterpreter session 1 opened (10.10.11.2:4444 10.10.11.5:49159)",
        "Meterpreter session 1 opened (10.10.11.2:4444 -> 10.10.11.5:49159)",
        "[-] Meterpreter session 1 opened (10.10.11.2:4444 -> 10.10.11.5:49159)",
    ] {
        let p = parse_output("metasploit_exploit", &msf_argv("10.10.11.5"), bad).unwrap();
        assert!(p.facts.is_empty(), "must not record from: {bad}");
    }
}

#[test]
fn msf_command_with_no_single_rhosts_records_nothing() {
    let argv = vec!["msfconsole".into(), "-q".into(), "-x".into(), "use example/placeholder; run; exit".into()];
    let out = "[*] Meterpreter session 1 opened (10.10.11.2:4444 -> 10.10.11.5:49159) at 2026-12-16 10:00:00 +0000\n";
    let p = parse_output("metasploit_exploit", &argv, out).unwrap();
    assert!(p.facts.is_empty());
}

// ---------- netexec ----------

#[test]
fn nxc_confirmed_login_records_a_credential_and_an_access() {
    let out = "SMB         10.10.11.5      445    DC01             [+] CORP\\admin:Hunt3r-Pass\n";
    let p = parse_output("netexec_smb_auth_check", &nxc_argv("admin", "Hunt3r-Pass"), out).unwrap();
    assert_eq!(p.host, "10.10.11.5");
    assert_eq!(
        p.facts,
        vec![
            NewFact::Credential {
                principal: "admin".into(),
                secret: "Hunt3r-Pass".into(),
                kind: "confirmed".into(),
                port: Some(445),
                proto: Some("tcp".into()),
                service: Some("smb".into()),
            },
            NewFact::Access {
                principal: "admin".into(),
                level: "user".into(),
                port: Some(445),
                proto: Some("tcp".into()),
                service: Some("smb".into()),
            },
        ]
    );
}

#[test]
fn nxc_pwn3d_marks_local_admin() {
    let out = "SMB         10.10.11.5      445    DC01             [+] CORP\\admin:Hunt3r-Pass (Pwn3d!)\n";
    let p = parse_output("netexec_smb_auth_check", &nxc_argv("admin", "Hunt3r-Pass"), out).unwrap();
    assert!(p.facts.iter().any(|f| matches!(f, NewFact::Access { level, .. } if level == "admin")));
}

#[test]
fn nxc_failed_login_records_nothing() {
    let out = "SMB         10.10.11.5      445    DC01             [-] CORP\\admin:Hunt3r-Pass STATUS_LOGON_FAILURE\n";
    let p = parse_output("netexec_smb_auth_check", &nxc_argv("admin", "Hunt3r-Pass"), out).unwrap();
    assert!(p.facts.is_empty());
}

#[test]
fn nxc_success_for_a_different_user_or_password_is_not_taken_as_this_one() {
    let out = "SMB  10.10.11.5  445  DC01  [+] CORP\\admin2:Hunt3r-Pass\nSMB  10.10.11.5  445  DC01  [+] CORP\\admin:Other-Pass\n";
    let p = parse_output("netexec_smb_auth_check", &nxc_argv("admin", "Hunt3r-Pass"), out).unwrap();
    assert!(p.facts.is_empty(), "prefix or password mismatch must not match");
}

#[test]
fn nxc_empty_or_unrelated_output_records_nothing() {
    for out in ["", "[*] Enumerated shares\n", "SMB 10.10.11.5 445 DC01 [*] Windows 10\n"] {
        let p = parse_output("netexec_smb_auth_check", &nxc_argv("admin", "Hunt3r-Pass"), out).unwrap();
        assert!(p.facts.is_empty(), "no fact from: {out:?}");
    }
}

// ---------- secretsdump ----------

const NT_ADMIN: &str = "8a4b77d52b1845bfe949ed1b9643bb18";
const NT_GUEST: &str = "31d6cfe0d16ae931b73c59d7e0c089c0";
const LM_EMPTY: &str = "aad3b435b51404eeaad3b435b51404ee";

#[test]
fn secretsdump_hash_lines_become_hash_credentials() {
    let out = format!(
        "[*] Dumping local SAM hashes (uid:rid:lmhash:nthash)\n\
         Administrator:500:{LM_EMPTY}:{NT_ADMIN}:::\n\
         Guest:501:{LM_EMPTY}:{NT_GUEST}:::\n\
         [*] Cleaning up...\n"
    );
    let p = parse_output("impacket_secretsdump", &secretsdump_argv("10.10.11.5"), &out).unwrap();
    assert_eq!(p.host, "10.10.11.5");
    assert_eq!(p.facts.len(), 2);
    assert!(p.facts.contains(&NewFact::Credential {
        principal: "Administrator".into(),
        secret: NT_ADMIN.into(),
        kind: "hash".into(),
        port: None,
        proto: None,
        service: None,
    }));
    assert_eq!(p.secrets, vec![NT_ADMIN.to_string(), NT_GUEST.to_string()]);
}

#[test]
fn secretsdump_domain_prefixed_line_keeps_its_printed_principal() {
    let out = format!("CORP\\krbtgt:502:{LM_EMPTY}:{NT_GUEST}:::\n");
    let p = parse_output("impacket_secretsdump", &secretsdump_argv("10.10.11.5"), &out).unwrap();
    assert!(matches!(&p.facts[0], NewFact::Credential { principal, .. } if principal == "CORP\\krbtgt"));
}

#[test]
fn secretsdump_error_and_progress_lines_yield_no_fact() {
    let out = "[-] RemoteOperations failed: DCERPC Runtime Error: code: 0x5 - rpc_s_access_denied\n\
               Administrator:500:short:nothex:::\n\
               Administrator:notanumber:{LM}:{NT}:::\n";
    let out = out.replace("{LM}", LM_EMPTY).replace("{NT}", NT_ADMIN);
    let p = parse_output("impacket_secretsdump", &secretsdump_argv("10.10.11.5"), &out).unwrap();
    assert!(p.facts.is_empty());
    assert!(p.secrets.is_empty());
}

#[test]
fn secretsdump_duplicate_line_is_recorded_once() {
    let line = format!("Guest:501:{LM_EMPTY}:{NT_GUEST}:::\n");
    let out = format!("{line}{line}");
    let p = parse_output("impacket_secretsdump", &secretsdump_argv("10.10.11.5"), &out).unwrap();
    assert_eq!(p.facts.len(), 1);
}

// ---------- nuclei ----------

#[test]
fn nuclei_findings_become_findings_with_host_port_and_cve() {
    let out = "[CVE-2021-23017] [dns] [high] https://10.10.11.5:443\n[tech-detect:apache] [http] [info] https://10.10.11.5:443/\n";
    let argv = words("nuclei -u https://10.10.11.5:443 -as -severity medium,high,critical -silent");
    let p = parse_output("nuclei_scan", &argv, out).unwrap();
    assert_eq!(p.host, "10.10.11.5", "the bare host is pulled from the -u url, not the whole url");
    assert_eq!(p.facts.len(), 2);
    match &p.facts[0] {
        NewFact::Finding { source, r#ref, cve, severity, port, proto, .. } => {
            assert_eq!(source, "nuclei");
            assert_eq!(r#ref, "CVE-2021-23017");
            assert_eq!(cve.as_deref(), Some("CVE-2021-23017"), "a CVE template id becomes the finding's cve");
            assert_eq!(severity, "high");
            assert_eq!(*port, Some(443));
            assert_eq!(proto.as_deref(), Some("tcp"));
        }
        other => panic!("expected a finding, got {other:?}"),
    }
    match &p.facts[1] {
        NewFact::Finding { cve, r#ref, .. } => {
            assert_eq!(cve, &None, "a non-CVE template id carries no cve");
            assert_eq!(r#ref, "tech-detect:apache");
        }
        other => panic!("expected a finding, got {other:?}"),
    }
}

#[test]
fn nuclei_non_finding_lines_yield_no_facts() {
    let argv = words("nuclei -u https://10.10.11.5:443 -silent");
    let p = parse_output("nuclei_scan", &argv, "[INF] Current nuclei version\n\n").unwrap();
    assert!(p.facts.is_empty());
    assert!(p.note.contains("no findings"), "{}", p.note);
}

// ---------- searchsploit ----------

#[test]
fn searchsploit_json_becomes_exploit_candidate_findings() {
    let out = r#"{"SEARCH":"nginx","RESULTS_EXPLOIT":[
        {"Title":"Nginx (Debian) - 'logrotate' Local Privilege Escalation","EDB-ID":"40768","Path":"/x/40768.sh","Codes":"CVE-2016-1247"},
        {"Title":"Nginx 1.4.0 - Remote Overflow","EDB-ID":"32277","Path":"/x/32277.txt","Codes":""}
    ],"RESULTS_SHELLCODE":[]}"#;
    let p = parse_output("searchsploit_lookup", &words("searchsploit -j nginx"), out).unwrap();
    assert!(p.host.is_empty(), "searchsploit names no host; the caller supplies the step's host");
    assert_eq!(p.facts.len(), 2);
    match &p.facts[0] {
        NewFact::Finding { source, r#ref, name, cve, .. } => {
            assert_eq!(source, "searchsploit");
            assert_eq!(r#ref, "EDB-40768", "the stable ref is the EDB id");
            assert!(name.contains("logrotate"), "full untruncated title: {name}");
            assert_eq!(cve.as_deref(), Some("CVE-2016-1247"));
        }
        other => panic!("expected a finding, got {other:?}"),
    }
    match &p.facts[1] {
        NewFact::Finding { cve, .. } => assert_eq!(cve, &None, "empty Codes -> no cve"),
        other => panic!("expected a finding, got {other:?}"),
    }
}

#[test]
fn searchsploit_handles_garbage_output_without_panicking() {
    let p = parse_output("searchsploit_lookup", &words("searchsploit -j nginx"), "not json at all").unwrap();
    assert!(p.facts.is_empty());
}

// ---------- other backends ----------

#[test]
fn backends_without_a_parser_return_none() {
    for id in ["evilclippy_stomp", "evilginx2_launch", "gophish_launch_campaign", "hashcat_crack", "ligolo_agent_connect", "phishery_inject", "scarecrow_loader", "set_spearphish", "shellforge_mutate", "report_export", "bloodhound_rusthound_collect"] {
        assert!(parse_output(id, &[], "anything at all").is_none(), "{id}");
    }
}
