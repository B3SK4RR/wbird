use std::collections::{HashSet};
use petgraph::graph::NodeIndex;
use petgraph::visit::EdgeRef;

use crate::backends::AbilityParams;
use crate::graph::model::FactGraph;
use crate::coa::candidate::{Operation, OperationStep};
use crate::coa::risk_table::edge_risk;

/// Enumerates simple (loopless) paths from `from` to `to`, up to `max_depth` edges, skipping any
/// node id in `out_of_scope` entirely — even when it would be the cheapest route. Returns up to
/// `k` candidates as Operations, sorted by total_cost ascending.
pub fn generate_candidates(
    g: &FactGraph,
    from: &str,
    to: &str,
    out_of_scope: &HashSet<String>,
    max_depth: usize,
    k: usize,
) -> Vec<Operation> {
    let Some(start) = g.node_index(from) else { return vec![] };
    let Some(goal) = g.node_index(to) else { return vec![] };
    let mut results: Vec<Operation> = vec![];
    let mut visited: HashSet<NodeIndex> = HashSet::new();
    let mut path: Vec<OperationStep> = vec![];
    let search = Search { g, goal, out_of_scope };
    dfs(&search, start, max_depth, &mut visited, &mut path, &mut results);
    results.sort_by(|a, b| a.total_cost.partial_cmp(&b.total_cost).unwrap());
    results.truncate(k);
    results
}

/// The read-only inputs of one enumeration, shared by every recursive call of `dfs`.
struct Search<'a> {
    g: &'a FactGraph,
    goal: NodeIndex,
    out_of_scope: &'a HashSet<String>,
}

fn dfs(
    search: &Search,
    current: NodeIndex,
    depth_left: usize,
    visited: &mut HashSet<NodeIndex>,
    path: &mut Vec<OperationStep>,
    results: &mut Vec<Operation>,
) {
    let g = search.g;
    if current == search.goal && !path.is_empty() {
        results.push(Operation::from_steps(path.clone()));
        return;
    }
    if depth_left == 0 {
        return;
    }
    visited.insert(current);
    for edge in g.graph.edges(current) {
        let next = edge.target();
        let next_data = &g.graph[next];
        if search.out_of_scope.contains(&next_data.id) || visited.contains(&next) {
            continue;
        }
        let from_data = &g.graph[current];
        let (detection_risk, reversibility, blast_radius) = edge_risk(&edge.weight().ability);
        path.push(OperationStep {
            from: from_data.id.clone(),
            to: next_data.id.clone(),
            ability: edge.weight().ability.clone(),
            cost: edge.weight().cost,
            detection_risk,
            reversibility,
            blast_radius,
            params: default_params_for(g, &edge.weight().ability, &from_data.id),
        });
        dfs(search, next, depth_left - 1, visited, path, results);
        path.pop();
    }
    visited.remove(&current);
}

/// Real default parameters for one step, read from what the graph already knows about the node the
/// step starts from. A field is filled only when its value is fact-derivable (a host, a product and
/// version) or is the backend's own documented literal default. Anything engagement-specific (a
/// credential, a module choice, a phishing campaign name) stays absent, and so does every safety
/// gate such as `enable_dangerous_actions`: the operator supplies those. A field that cannot be
/// derived cleanly is left out, so the backend's existing "missing required param" error still names it.
pub fn default_params_for(g: &FactGraph, ability: &str, from: &str) -> AbilityParams {
    let mut params = AbilityParams::new();
    match ability {
        "metasploit_exploit" => {
            if let Some((host, _, _)) = service_or_target_parts(from) {
                params = params.with("rhosts", &host);
            }
        }
        "searchsploit_lookup" => {
            if let Some(fp) = g.service_fingerprints.get(from) {
                // Prefer the real product and version Amban recorded; fall back to the service name.
                let known: Vec<&str> = [fp.product.trim(), fp.version.trim()]
                    .into_iter()
                    .filter(|s| !s.is_empty())
                    .collect();
                let query = if known.is_empty() { fp.canon.trim().to_string() } else { known.join(" ") };
                if !query.is_empty() {
                    params = params.with("query", &query);
                }
            }
        }
        "nuclei_scan" => {
            if let (Some((host, Some(port), _)), Some(fp)) = (service_or_target_parts(from), g.service_fingerprints.get(from)) {
                let scheme = if fp.canon.to_lowercase().contains("https") { "https" } else { "http" };
                params = params.with("target", &format!("{scheme}://{host}:{port}"));
            }
        }
        // evilginx2's own documented layout: these are placeholders the operator can override.
        "evilginx2_launch" => {
            params = params.with("phishlets_dir", "./phishlets").with("config_dir", "./config");
        }
        // ScareCrow's own build_command already falls back to these literals when they are absent;
        // pre-filling them just makes the tool's real defaults visible in the GUI.
        "scarecrow_loader" => {
            params = params.with("loader", "dll").with("output_type", "dll");
        }
        // Post-access: `from` is `hypothetical:access:<host>` for these three.
        "impacket_secretsdump" => {
            if let Some(h) = hypothetical_host(from) {
                params = params.with("target", &h);
                // If recon or an earlier fired step wrote back a credential for this host, pre-fill
                // the account to dump as. The principal is not a secret (it already shows on the
                // credential node); the password/hash still stay blank for the operator.
                if let Some(user) = credential_principal_for(g, &h) {
                    params = params.with("username", &user);
                }
            }
        }
        "netexec_smb_auth_check" => {
            if let Some(h) = hypothetical_host(from) {
                params = params.with("target", &h);
                if let Some(user) = credential_principal_for(g, &h) {
                    params = params.with("username", &user);
                }
            }
            // password stays blank (it is a secret the operator supplies).
        }
        "ligolo_agent_connect" => {
            // ligolo-ng's own documented default listen/connect port.
            params = params.with("proxy_port", "11601");
            // proxy_host is the operator's own redirector IP, not a target fact — stays blank.
        }
        // `from` is `hypothetical:loot:<host>` for these two.
        "hashcat_crack" => {
            // hashcat's own build_command already falls back to this literal (NTLM) when absent;
            // pre-filling it just makes the tool's real default visible in the GUI, same rationale
            // as scarecrow above.
            params = params.with("mode", "1000");
            // hashfile/wordlist are engagement-specific — stay blank.
        }
        "bloodhound_rusthound_collect" => {
            // A literal path default, same rationale as evilginx2's `./phishlets`.
            params = params.with("outdir", "./bloodhound");
            // domain/dc/username/password aren't fact-derivable from the store — stay blank.
        }
        _ => {}
    }
    params
}

/// The principal (account name) of the first credential the graph holds for `host`, or `None`. The
/// principal is read from the credential node's label (`"principal (kind)"`), never from the node id,
/// so an IPv6 host or a colon in the secret can't corrupt it. It is not a secret.
fn credential_principal_for(g: &FactGraph, host: &str) -> Option<String> {
    let prefix = format!("cred:{host}:");
    let mut ids: Vec<&String> = g.index.keys().filter(|k| k.starts_with(&prefix)).collect();
    ids.sort();
    let ix = g.index.get(*ids.first()?)?;
    let label = &g.graph[*ix].label;
    Some(label.split(" (").next().unwrap_or(label).trim().to_string())
}

/// Host from a `hypothetical:<tier>:<host>` node id (the host may itself contain colons, e.g. IPv6).
fn hypothetical_host(id: &str) -> Option<String> {
    let rest = id.strip_prefix("hypothetical:")?;      // "<tier>:<host>"
    let (_, host) = rest.split_once(':')?;             // split off the tier, keep the rest as host
    if host.is_empty() { None } else { Some(host.to_string()) }
}

/// Splits a graph node id into `(host, port, proto)`. `service:<host>:<port>:<proto>` yields all
/// three; `target:<host>` yields the host alone (port and proto are `None`). Splitting from the
/// right keeps an IPv6 host, which itself contains colons, intact.
fn service_or_target_parts(id: &str) -> Option<(String, Option<i64>, Option<String>)> {
    if let Some(rest) = id.strip_prefix("service:") {
        let mut parts = rest.rsplitn(3, ':');
        let proto = parts.next()?;
        let port: i64 = parts.next()?.parse().ok()?;
        let host = parts.next()?;
        if host.is_empty() {
            return None;
        }
        return Some((host.to_string(), Some(port), Some(proto.to_string())));
    }
    let host = id.strip_prefix("target:")?;
    if host.is_empty() {
        return None;
    }
    Some((host.to_string(), None, None))
}

/// Keeps only non-dominated candidates: drops any Operation where another has total_cost <=,
/// total_detection_risk <=, min_reversibility >=, with at least one strict inequality.
pub fn pareto_front(candidates: &[Operation]) -> Vec<Operation> {
    candidates
        .iter()
        .filter(|a| {
            !candidates.iter().any(|b| {
                b.total_cost <= a.total_cost
                    && b.total_detection_risk <= a.total_detection_risk
                    && b.min_reversibility >= a.min_reversibility
                    && (b.total_cost < a.total_cost
                        || b.total_detection_risk < a.total_detection_risk
                        || b.min_reversibility > a.min_reversibility)
            })
        })
        .cloned()
        .collect()
}

/// The (from,to,ability) edges every candidate has to cross — empty if fewer than 2 candidates.
pub fn choke_points(candidates: &[Operation]) -> Vec<(String, String, String)> {
    if candidates.len() < 2 {
        return vec![];
    }
    let first = &candidates[0];
    first
        .steps
        .iter()
        .filter(|s| {
            candidates[1..].iter().all(|c| {
                c.steps.iter().any(|t| t.from == s.from && t.to == s.to && t.ability == s.ability)
            })
        })
        .map(|s| (s.from.clone(), s.to.clone(), s.ability.clone()))
        .collect()
}

/// v1 "derivation": the human-readable label the fact graph already carries for a node (built
/// from the literal Amban row that produced it) — not a full Datalog derivation engine, just
/// enough for an operator to see why a node exists.
pub fn derivation(g: &FactGraph, node_id: &str) -> Option<String> {
    g.node_index(node_id).map(|i| g.graph[i].label.clone())
}

/// Where a step's detection-risk and reversibility numbers came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RiskSource {
    /// The ability resolves to a registered backend, which declared these numbers itself.
    Backend,
    /// A synthetic edge that only restates an already-observed fact (`has_service`,
    /// `has_credential`, ...), scored from the generic bucket in `risk_table::edge_risk`.
    GenericBucket,
}

/// Everything a detail view needs to explain one step of a candidate, not just its numbers.
#[derive(Debug, Clone, PartialEq)]
pub struct StepDetail {
    pub index: usize,
    pub from: String,
    pub to: String,
    pub ability: String,
    /// The registered backend's display name, when `ability` resolves to one.
    pub backend_name: Option<&'static str>,
    pub risk_source: RiskSource,
    /// Operator-editable fields the backend declares, empty for a generic-bucket edge.
    pub editable_fields: Vec<&'static str>,
    /// Coarse backend category ("phishing", "vuln-scan", ...) for GUI grouping, `None` for a
    /// generic-bucket edge. Descriptive only: risk scoring and the planner never read it.
    pub category: Option<&'static str>,
    pub cost: f64,
    pub detection_risk: f64,
    pub reversibility: f64,
    pub blast_radius: f64,
    /// Fact label of the `from` node (`derivation`), when the node exists in the graph.
    pub from_derivation: Option<String>,
    /// Fact label of the `to` node (`derivation`), when the node exists in the graph.
    pub to_derivation: Option<String>,
    /// The step's current parameters (after any operator edits).
    pub params: crate::backends::AbilityParams,
    /// One readable sentence: where the step starts, what it does, and why its numbers are what
    /// they are. Built from the same fields above, so the text never disagrees with them.
    pub rationale: String,
}

/// The full explanation for one candidate: its totals, plus a [`StepDetail`] per step.
#[derive(Debug, Clone, PartialEq)]
pub struct CandidateDetail {
    pub total_cost: f64,
    pub total_detection_risk: f64,
    pub min_reversibility: f64,
    pub total_blast_radius: f64,
    pub steps: Vec<StepDetail>,
}

/// Full rationale for one candidate, built from the graph's own node labels and the backend
/// registry. Pure: it reads `g` and `candidate` and changes neither.
pub fn candidate_detail(g: &FactGraph, candidate: &Operation) -> CandidateDetail {
    CandidateDetail {
        total_cost: candidate.total_cost,
        total_detection_risk: candidate.total_detection_risk,
        min_reversibility: candidate.min_reversibility,
        total_blast_radius: candidate.total_blast_radius,
        steps: (0..candidate.steps.len()).filter_map(|i| step_detail(g, candidate, i)).collect(),
    }
}

/// Full rationale for one step of a candidate. `None` if `index` is past the last step.
pub fn step_detail(g: &FactGraph, candidate: &Operation, index: usize) -> Option<StepDetail> {
    let step = candidate.steps.get(index)?;
    let backend = crate::backends::find(&step.ability);
    let (risk_source, backend_name, editable_fields, category) = match &backend {
        Some(b) => (RiskSource::Backend, Some(b.name()), b.editable_fields().to_vec(), Some(b.category())),
        None => (RiskSource::GenericBucket, None, vec![], None),
    };
    let from_derivation = derivation(g, &step.from);
    let to_derivation = derivation(g, &step.to);
    let from_text = from_derivation.clone().unwrap_or_else(|| step.from.clone());
    let to_text = to_derivation.clone().unwrap_or_else(|| step.to.clone());
    let via = match backend_name {
        Some(name) => format!("{} ({name})", step.ability),
        None => format!("{} (an observed-fact edge, not a backend)", step.ability),
    };
    let basis = match risk_source {
        RiskSource::Backend => "the backend's own declared risk score",
        RiskSource::GenericBucket => "the generic bucket for an observed-fact edge",
    };
    let rationale = format!(
        "from {from_text} to {to_text} via {via}; detection risk {:.2}, reversibility {:.2} and blast radius {:.2} come from {basis}; step cost {:.2}",
        step.detection_risk, step.reversibility, step.blast_radius, step.cost
    );
    Some(StepDetail {
        index,
        from: step.from.clone(),
        to: step.to.clone(),
        ability: step.ability.clone(),
        backend_name,
        risk_source,
        editable_fields,
        category,
        cost: step.cost,
        detection_risk: step.detection_risk,
        reversibility: step.reversibility,
        blast_radius: step.blast_radius,
        from_derivation,
        to_derivation,
        params: step.params.clone(),
        rationale,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backends::Ability;
    use crate::graph::facts::{FactSet, Service, Target};
    use std::collections::HashSet;

    const HOST: &str = "10.10.11.5";

    fn fixture() -> FactGraph {
        let mut f = FactSet::default();
        f.targets.push(Target { id: 1, host: HOST.into(), authorized_at: Some(1) });
        f.services.push(Service { target_id: 1, port: 22, proto: "tcp".into(), canon: "ssh".into(), product: "OpenSSH".into(), version: "8.2".into() });
        f.services.push(Service { target_id: 1, port: 443, proto: "tcp".into(), canon: "https".into(), product: String::new(), version: String::new() });
        FactGraph::from_facts(&f)
    }

    /// The candidate whose final step is `ability` leaving `from`, so its params are the ones under test.
    fn last_step_params(g: &FactGraph, ability: &str, from: &str) -> AbilityParams {
        let cands = generate_candidates(
            g,
            &format!("target:{HOST}"),
            &format!("hypothetical:foothold:{HOST}"),
            &HashSet::new(),
            5,
            100,
        );
        cands
            .iter()
            .map(|c| c.steps.last().unwrap())
            .find(|s| s.ability == ability && s.from == from)
            .unwrap_or_else(|| panic!("no candidate ends with {ability} from {from}"))
            .params
            .clone()
    }

    #[test]
    fn post_access_steps_prefill_username_from_a_known_credential() {
        use crate::graph::facts::Credential;
        let mut f = FactSet::default();
        f.targets.push(Target { id: 1, host: HOST.into(), authorized_at: Some(1) });
        f.credentials.push(Credential {
            target_id: 1,
            principal: "CORP\\jsmith".into(),
            secret: "pw".into(),
            kind: "password".into(),
            port: Some(445),
            proto: Some("tcp".into()),
            service: Some("smb".into()),
        });
        let g = FactGraph::from_facts(&f);
        let from = format!("hypothetical:access:{HOST}");

        let nx = default_params_for(&g, "netexec_smb_auth_check", &from);
        assert_eq!(nx.get("target"), Some(HOST));
        assert_eq!(nx.get("username"), Some("CORP\\jsmith"), "a discovered account is pre-filled as the username");
        assert_eq!(nx.get("password"), None, "the secret still stays for the operator");

        let sd = default_params_for(&g, "impacket_secretsdump", &from);
        assert_eq!(sd.get("username"), Some("CORP\\jsmith"));
    }

    #[test]
    fn post_access_steps_leave_username_blank_without_a_credential() {
        let g = fixture(); // no credentials recorded
        let from = format!("hypothetical:access:{HOST}");
        let nx = default_params_for(&g, "netexec_smb_auth_check", &from);
        assert_eq!(nx.get("username"), None, "nothing is invented when no credential exists");
    }

    #[test]
    fn metasploit_gets_the_real_host_but_not_the_dangerous_gate() {
        let g = fixture();
        let p = last_step_params(&g, "metasploit_exploit", "service:10.10.11.5:22:tcp");
        assert_eq!(p.get("rhosts"), Some(HOST));
        assert_eq!(p.get("enable_dangerous_actions"), None, "a safety gate must never be pre-filled");
        assert_eq!(p.get("module"), None, "the exploit module is an operator choice, not a fact");
        // The backend still refuses to run without an operator-supplied gate (module supplied here
        // so the check reaches the gate rather than the earlier missing-module error).
        let with_module = p.clone().with("module", "exploit/windows/smb/ms17_010_eternalblue");
        let err = crate::backends::metasploit::Metasploit.build_command(&with_module).unwrap_err();
        assert!(err.contains("enable_dangerous_actions=true"), "{err}");
    }

    #[test]
    fn searchsploit_query_uses_product_and_version_then_falls_back_to_canon() {
        let g = fixture();
        let known = last_step_params(&g, "searchsploit_lookup", "service:10.10.11.5:22:tcp");
        assert_eq!(known.get("query"), Some("OpenSSH 8.2"));
        // No product or version recorded: the service name stands in.
        let bare = last_step_params(&g, "searchsploit_lookup", "service:10.10.11.5:443:tcp");
        assert_eq!(bare.get("query"), Some("https"));
    }

    #[test]
    fn nuclei_target_scheme_follows_the_service_canon() {
        let g = fixture();
        let p = last_step_params(&g, "nuclei_scan", "service:10.10.11.5:443:tcp");
        assert_eq!(p.get("target"), Some("https://10.10.11.5:443"));

        let mut f = FactSet::default();
        f.targets.push(Target { id: 1, host: HOST.into(), authorized_at: Some(1) });
        f.services.push(Service { target_id: 1, port: 80, proto: "tcp".into(), canon: "http".into(), product: String::new(), version: String::new() });
        let plain = FactGraph::from_facts(&f);
        let p = last_step_params(&plain, "nuclei_scan", "service:10.10.11.5:80:tcp");
        assert_eq!(p.get("target"), Some("http://10.10.11.5:80"));
    }

    #[test]
    fn literal_defaults_for_evilginx2_and_scarecrow() {
        let g = fixture();
        let ev = default_params_for(&g, "evilginx2_launch", &format!("target:{HOST}"));
        assert_eq!(ev.get("phishlets_dir"), Some("./phishlets"));
        assert_eq!(ev.get("config_dir"), Some("./config"));
        let sc = default_params_for(&g, "scarecrow_loader", "hypothetical:foothold:10.10.11.5");
        assert_eq!(sc.get("loader"), Some("dll"));
        assert_eq!(sc.get("output_type"), Some("dll"));
        assert_eq!(sc.get("input_shellcode"), None, "a payload is engagement-specific");
    }

    #[test]
    fn engagement_specific_phishing_params_stay_blank() {
        let g = fixture();
        for ability in ["set_spearphish", "gophish_launch_campaign", "phishery_inject", "shellforge_mutate", "evilclippy_stomp"] {
            let p = default_params_for(&g, ability, &format!("target:{HOST}"));
            assert_eq!(p, AbilityParams::new(), "{ability} must not invent a default");
        }
    }

    #[test]
    fn node_ids_split_from_the_right_so_ipv6_hosts_survive() {
        assert_eq!(service_or_target_parts("service:fe80::1:443:tcp"), Some(("fe80::1".to_string(), Some(443), Some("tcp".to_string()))));
        assert_eq!(service_or_target_parts("target:10.10.11.5"), Some(("10.10.11.5".to_string(), None, None)));
        assert_eq!(service_or_target_parts("service:10.10.11.5:notaport:tcp"), None);
        assert_eq!(service_or_target_parts("hypothetical:foothold:10.10.11.5"), None);
    }

    #[test]
    fn post_access_params_take_the_host_from_the_hypothetical_node_id() {
        let g = fixture();
        // Ordinary host.
        let p = default_params_for(&g, "impacket_secretsdump", &format!("hypothetical:access:{HOST}"));
        assert_eq!(p.get("target"), Some(HOST));
        assert_eq!(p.get("password"), None);
        assert_eq!(p.get("hash"), None);
        assert_eq!(p.get("username"), None);

        let p = default_params_for(&g, "netexec_smb_auth_check", &format!("hypothetical:access:{HOST}"));
        assert_eq!(p.get("target"), Some(HOST));
        assert_eq!(p.get("password"), None);
        assert_eq!(p.get("username"), None);

        // IPv6 host, including inside a hypothetical id, must survive the split intact.
        let p = default_params_for(&g, "impacket_secretsdump", "hypothetical:access:fe80::1");
        assert_eq!(p.get("target"), Some("fe80::1"));

        let p = default_params_for(&g, "hashcat_crack", &format!("hypothetical:loot:{HOST}"));
        assert_eq!(p.get("mode"), Some("1000"));
        assert_eq!(p.get("hashfile"), None);
        assert_eq!(p.get("wordlist"), None);

        let p = default_params_for(&g, "bloodhound_rusthound_collect", &format!("hypothetical:loot:{HOST}"));
        assert_eq!(p.get("outdir"), Some("./bloodhound"));
        assert_eq!(p.get("domain"), None);
        assert_eq!(p.get("dc"), None);
        assert_eq!(p.get("username"), None);
        assert_eq!(p.get("password"), None);

        let p = default_params_for(&g, "ligolo_agent_connect", &format!("hypothetical:access:{HOST}"));
        assert_eq!(p.get("proxy_port"), Some("11601"));
        assert_eq!(p.get("proxy_host"), None);
    }

    #[test]
    fn hypothetical_host_parses_tier_and_host_including_ipv6() {
        assert_eq!(hypothetical_host("hypothetical:access:10.10.11.5"), Some("10.10.11.5".to_string()));
        assert_eq!(hypothetical_host("hypothetical:loot:fe80::1"), Some("fe80::1".to_string()));
        assert_eq!(hypothetical_host("hypothetical:escalation:10.10.11.5"), Some("10.10.11.5".to_string()));
        assert_eq!(hypothetical_host("service:10.10.11.5:22:tcp"), None);
        assert_eq!(hypothetical_host("target:10.10.11.5"), None);
    }

    /// A full target-to-escalation path exists and actually contains a credential-access step
    /// (not just a direct pivot), and the direct ligolo pivot path also exists, proving both
    /// routes from access into escalation are reachable.
    #[test]
    fn full_chain_reaches_escalation_with_a_credential_step_and_a_direct_pivot() {
        let g = fixture();
        let cands = generate_candidates(
            &g,
            &format!("target:{HOST}"),
            &format!("hypothetical:escalation:{HOST}"),
            &HashSet::new(),
            5,
            10_000,
        );
        assert!(!cands.is_empty(), "there must be at least one path to escalation");

        let has_credential_step = cands.iter().any(|c| {
            c.steps.iter().any(|s| s.ability == "impacket_secretsdump" || s.ability == "netexec_smb_auth_check")
        });
        assert!(has_credential_step, "at least one candidate must loot credentials on the way to escalation");

        let has_direct_pivot = cands.iter().any(|c| c.steps.last().unwrap().ability == "ligolo_agent_connect");
        assert!(has_direct_pivot, "a direct access-to-escalation pivot via ligolo must also exist");
    }

    #[test]
    fn step_detail_carries_the_backend_category() {
        let g = fixture();
        let cands = generate_candidates(&g, &format!("target:{HOST}"), &format!("hypothetical:foothold:{HOST}"), &HashSet::new(), 5, 100);
        let phish = cands.iter().find(|c| c.steps[0].ability == "evilginx2_launch").unwrap();
        assert_eq!(step_detail(&g, phish, 0).unwrap().category, Some("phishing"));
        let observed = cands.iter().find(|c| c.steps[0].ability == "has_service").unwrap();
        assert_eq!(step_detail(&g, observed, 0).unwrap().category, None, "an observed-fact edge has no backend category");
    }
}
