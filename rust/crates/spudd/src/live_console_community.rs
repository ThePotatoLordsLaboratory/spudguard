//! One case as a sanitized **community learning case** for the console's "Share a Sanitized
//! Case" (Wave 35H-Wire), on [`super::UiCaseExport`] (`allow_case_export` with the site's
//! `allow_console_exports_and_verify`).
//!
//! The case is read exactly as the sanitized export reads it (the hot queue or the archive, within
//! the console reader's budget; a sealed case is not shared), with what the manager knows about it:
//! the lines' readings (line 1's choice, line 2's disposition, line 3's verdict and its words), the
//! owner's ruling (as asked, or the owner's own check of the case when none was given), and the
//! quarantine and repair that followed it, if any, from the engine's ledger. Everything then goes
//! through [`spud_cases::community_share`] with a fresh random 32-byte salt for every bundle, so
//! two bundles of one site cannot be linked, and with the site's own names (the enrolled machines,
//! the collector, the manager, the allowlist's machines and the network hosts) added to the
//! owner's extra private terms. The JSON and the Markdown are each checked again as bytes by the
//! scrubber and once more by the console's own check ([`spud_console::bridges::community_artifact_refusal`]):
//! anything private that survives refuses the bundle. Nothing is sent, stored or uploaded here.

use super::{bridge_error, gate};
use crate::live_console::LiveReader;
use crate::quarantine_engine::store as quarantine_store;
use spud_cases::community_share::{
    CommunityContributionKind, CommunityOwnerRuling, CommunityShareInput, MAX_FREE_TEXT_CHARS, build_community_batch_export,
    build_community_case, render_community_case_json, render_community_case_markdown,
};
use spud_cases::sanitized_export::{MAX_ITEMS, SanitizedExportInput};
use spud_console::bridges::{
    BridgeError, CommunityBatchExportArtifact, CommunityBatchExportRequest, CommunityExportArtifact, CommunityExportRequest,
};
use spud_proto::{Map, Value};
use spud_store::rusqlite::{Connection, OptionalExtension};

/// Shortest private term the scrub can strip: shorter ones would strip ordinary words, so a site
/// name or an owner's term that is shorter refuses the export (Astra R7 P1 #2).
const MIN_SITE_TERM_CHARS: usize = 3;
/// A case names more accounts or machines than the scrub takes ([`MAX_ITEMS`] of each): refused,
/// never cut (Astra R7 P1 #1).
const TOO_MANY_NAMES: &str = "community_export_too_many_names";
/// The owner's terms, the site's names and the case's machines are more than the scrub takes:
/// refused, never cut (Astra R7 P1 #1).
const TOO_MANY_TERMS: &str = "community_export_too_many_terms";
/// The allowlist or the network hosts exist but cannot be read: their names are unknown, so
/// nothing is shared (Astra R7 P1 #2).
const INVENTORY_UNREADABLE: &str = "community_site_inventory_unreadable";
/// A private term the scrub cannot strip (too short, a bare number): refused rather than left in
/// the text (Astra R7 P1 #2).
const UNSUPPORTED_TERM: &str = "community_unsupported_private_term";
/// Keys of an event whose value names an account.
const ACCOUNT_KEYS: [&str; 10] =
    ["user", "username", "user_name", "srcuser", "dstuser", "src_user", "dst_user", "target_user", "account", "login"];
/// Keys of an event whose value names a machine.
const HOST_KEYS: [&str; 9] =
    ["host", "hostname", "host_name", "agent_name", "manager_name", "manager_name_claim", "collector_id", "server", "machine"];


/// Every account and machine name the event marks as one, wherever it is in it.
fn marked_names(event: &Map, users: &mut Vec<String>, hosts: &mut Vec<String>) {
    for (key, value) in event {
        // `Some(true)`: an account; `Some(false)`: a machine.
        let account = if ACCOUNT_KEYS.contains(&key.as_str()) {
            Some(true)
        } else if HOST_KEYS.contains(&key.as_str()) {
            Some(false)
        } else {
            None
        };
        match value {
            Value::String(name) => keep_name(account, name, users, hosts),
            Value::Object(inner) => marked_names(inner, users, hosts),
            Value::Array(items) => {
                for item in items {
                    match item {
                        Value::String(name) => keep_name(account, name, users, hosts),
                        Value::Object(inner) => marked_names(inner, users, hosts),
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }
}

fn keep_name(account: Option<bool>, name: &str, users: &mut Vec<String>, hosts: &mut Vec<String>) {
    if name == "unspecified" || (name.trim().is_empty() && !name.chars().any(char::is_control)) {
        return;
    }
    match account {
        Some(true) => users.push(name.to_owned()),
        Some(false) => hosts.push(name.to_owned()),
        None => {}
    }
}

/// Unix seconds as `2027-01-15T08:00:00Z`.
fn utc(seconds: i64) -> String {
    let (day, rest) = (seconds.div_euclid(86_400), seconds.rem_euclid(86_400));
    format!("{}T{:02}:{:02}:{:02}Z", crate::brief_days::date(day), rest / 3600, rest % 3600 / 60, rest % 60)
}

fn seconds(value: Option<&Value>) -> Option<i64> {
    value.and_then(Value::as_f64).filter(|n| (0.0..=253_402_300_799.0).contains(n)).map(|n| n as i64)
}

/// The case's facts as the sanitized export reads them, and the machine names it marks (each a
/// private term besides the host label). Read through the integrity-checked case view in one
/// bounded get (avoiding redundant parses in batches). Neither list is ever cut: [`names_fit`]
/// refuses a case with too many (Astra R7 P1 #1).
fn export_input(queue: &spud_cases::queue::ReadOnlyQueue, _archive: bool, case_id: &str) -> crate::Result<(SanitizedExportInput, Vec<String>)> {
    let source = queue as &dyn spud_cases::CaseSource;
    let case = spud_cases::cases::bounded_get(source, case_id)?;
    let (created_row, updated_row): (Option<f64>, Option<f64>) = source
        .conn()
        .query_row("SELECT created, updated FROM events WHERE id=?1", [case_id], |r| Ok((r.get(0)?, r.get(1)?)))
        .optional()?
        .unwrap_or((None, None));
    let event = case.event.as_object().ok_or(crate::Error::new("invalid_case"))?;
    let empty = Map::new();
    let result = case.result.as_ref().and_then(Value::as_object).unwrap_or(&empty);
    let metadata = event.get("source_metadata").and_then(Value::as_object).unwrap_or(&empty);
    let text = |map: &Map, key: &str| map.get(key).and_then(Value::as_str).unwrap_or_default().to_owned();
    let from_f64 = |n: Option<f64>| n.filter(|n| (0.0..=253_402_300_799.0).contains(n)).map(|n| n as i64);
    let time = |row: Option<f64>, key: &str| from_f64(row).or_else(|| seconds(case.archive_record.as_ref()?.get(key)));

    let (mut users, mut hosts) = (Vec::new(), Vec::new());
    marked_names(event, &mut users, &mut hosts);
    for list in [&mut users, &mut hosts] {
        list.sort();
        list.dedup();
    }
    let host_label = [text(event, "collector_id"), text(metadata, "manager_name_claim")]
        .into_iter()
        .find(|h| !h.trim().is_empty() && h != "unspecified");

    let mut rule_codes: Vec<String> = match event.get("signature_id") {
        Some(Value::String(code)) => vec![code.clone()],
        Some(Value::Number(code)) => vec![code.to_string()],
        _ => Vec::new(),
    };
    rule_codes.extend(text(event, "category").split(',').map(|c| c.trim().to_owned()).filter(|c| !c.is_empty()));

    let mut summary_lines = Vec::new();
    for (label, key) in [("Detection", "signature"), ("Transport", "transport"), ("Action taken by the source", "action"), ("Source", "source_format")] {
        let value = text(event, key);
        if !value.is_empty() {
            summary_lines.push(format!("{label}: {value}"));
        }
    }
    for limitation in event.get("limitations").and_then(Value::as_array).into_iter().flatten() {
        summary_lines.extend(limitation.as_str().map(|l| format!("Limitation: {l}")));
    }
    let mut timeline_notes = Vec::new();
    let (created, updated) = (time(created_row, "created"), time(updated_row, "updated"));
    for (label, at) in [("Observed", seconds(event.get("observed_at"))), ("Case opened", created), ("Last updated", updated), ("Archived", seconds(case.archived_at.as_ref()))] {
        timeline_notes.extend(at.map(|at| format!("{label}: {}", utc(at))));
    }
    let verdict: Vec<String> = ["status", "reason", "summary_untrusted"].into_iter().map(|key| text(result, key)).filter(|t| !t.is_empty()).collect();
    let digest = text(event, "source_digest");
    let input = SanitizedExportInput {
        case_id: case_id.to_owned(),
        state: case.state.as_str().unwrap_or_default().to_owned(),
        severity: text(event, "detector_severity"),
        created_utc: created,
        updated_utc: updated,
        rule_codes,
        host_label,
        source_ips: ["src_ip", "dst_ip"].map(|key| text(event, key)).into_iter().filter(|a| !a.is_empty()).collect(),
        usernames: users,
        summary_lines,
        ai_verdict_summary: (!verdict.is_empty()).then(|| verdict.join("\n")),
        timeline_notes,
        evidence_digest: (digest.len() == 64 && digest.bytes().all(|b| b.is_ascii_hexdigit())).then(|| digest.to_ascii_lowercase()),
    };
    Ok((input, hosts))
}

/// Whether the case's accounts and machines fit the scrub, at most [`MAX_ITEMS`] of each. A case
/// with more is refused, never shared with a cut list: a name cut from the list would survive in
/// the case's text (Astra R7 P1 #1).
fn names_fit(export: &SanitizedExportInput, hosts: &[String]) -> bool {
    export.usernames.len() <= MAX_ITEMS && hosts.len() <= MAX_ITEMS
}

/// A code a line gave, if it is one: `[A-Za-z0-9_.-]{1,48}`.
fn line_code(code: Option<&str>) -> Option<String> {
    let code = code?.trim();
    let ok = (1..=48).contains(&code.len()) && code.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'));
    ok.then(|| code.to_owned())
}

/// What the lines read the case as: line 1's choice, line 2's disposition, line 3's verdict and
/// its words (scrubbed later like every text).
fn line_readings(reader: &LiveReader, case_id: &str) -> (Option<String>, Option<String>, Option<String>, Option<String>) {
    use spud_console::case_detail::CaseReview;
    use spud_console::live::{LiveReading, LiveSource};
    let line1 = match reader.case_front(case_id) {
        LiveReading::Available(Some(front)) => line_code(Some(&front.disposition.choice)),
        _ => None,
    };
    let line2 = match reader.case_review(case_id) {
        LiveReading::Available(CaseReview::Asked(attempt)) => attempt.answer.as_ref().filter(|a| !a.abstain).and_then(|a| line_code(Some(&a.disposition))),
        _ => None,
    };
    let (line3, line3_why) = match reader.case_action_round(case_id) {
        LiveReading::Available(Some(round)) if round.outcome == "verdict" => (
            line_code(round.disposition.as_deref()),
            round.summary.as_deref().map(|s| s.chars().take(MAX_FREE_TEXT_CHARS).collect::<String>()).filter(|s| !s.trim().is_empty()),
        ),
        _ => (None, None),
    };
    (line1, line2, line3, line3_why)
}

/// The owner's own ruling of the case, from their checks in the queue: a check that says the
/// model misread it names what it was. `Unruled` when there is none.
fn owner_check_ruling(c: &Connection, case_id: &str) -> spud_store::rusqlite::Result<CommunityOwnerRuling> {
    owner_check_ruling_in(c, case_id, has_table(c, "manager_owner_checks")?)
}

/// Whether the queue has the table `name`.
fn has_table(c: &Connection, name: &str) -> spud_store::rusqlite::Result<bool> {
    c.query_row("SELECT count(*)>0 FROM main.sqlite_master WHERE type='table' AND name=?1", [name], |r| r.get(0))
}

/// [`owner_check_ruling`], where it is known whether the table is `present`.
fn owner_check_ruling_in(c: &Connection, case_id: &str, present: bool) -> spud_store::rusqlite::Result<CommunityOwnerRuling> {
    if !present {
        return Ok(CommunityOwnerRuling::Unruled);
    }
    let sql = format!("SELECT wrong FROM manager_owner_checks WHERE case_id=?1 AND {} ORDER BY seq DESC LIMIT 1", crate::owner_checks::HUMAN_ONLY);
    let wrong: Option<Option<String>> = c.query_row(&sql, [case_id], |r| r.get(0)).optional()?;
    Ok(match wrong.flatten().as_deref() {
        Some("model_misread_routine") => CommunityOwnerRuling::SafeRoutine,
        Some("model_misread_worth_a_look") => CommunityOwnerRuling::NeedsLook,
        Some("model_misread_suspicious") => CommunityOwnerRuling::Suspicious,
        _ => CommunityOwnerRuling::Unruled,
    })
}

/// The quarantine and repair that followed the case, as codes and Line 3's own words: the newest
/// lease of the case in the engine's ledger, when the ledger is there. Never a lease id, a host,
/// an address or a time.
fn quarantine_outcome(reader: &LiveReader, case_id: &str) -> Option<String> {
    quarantine_outcome_in(quarantine_ledger(reader).as_ref()?, case_id)
}

/// The engine's ledger, when it is there.
fn quarantine_ledger(reader: &LiveReader) -> Option<quarantine_store::QuarantineStore> {
    let state = reader.state();
    if !state.join(quarantine_store::QUARANTINE_DB_FILE).exists() {
        return None;
    }
    quarantine_store::QuarantineStore::open(state).ok()
}

/// [`quarantine_outcome`], from a ledger already open.
fn quarantine_outcome_in(ledger: &quarantine_store::QuarantineStore, case_id: &str) -> Option<String> {
    let lease = ledger.latest_lease_for_case(case_id).ok()??;
    let mut text = format!(
        "Action playbook {} ({} mode) via a {} network host: quarantine {}.",
        lease.playbook_id,
        lease.mode.code(),
        lease.provider_kind,
        lease.state.code()
    );
    if let Some(session) = ledger.get_repair_session_for_lease(&lease.lease_id).ok().flatten() {
        let undo = session.undo_ids().len();
        text.push_str(&format!(
            " Line 3 session {} (stop: {}), {} exact-undo snapshot(s), release recommended: {}. {} {}",
            session.status,
            session.stop_code.as_deref().unwrap_or("none"),
            undo,
            session.recommend_release,
            session.summary,
            session.why
        ));
    }
    Some(text.chars().take(MAX_FREE_TEXT_CHARS).collect())
}

/// The site's own names, never to be shown: the enrolled machines, the collector and the manager,
/// the allowlist's machines and labels, and the network hosts' labels and endpoints' host names.
/// The allowlist and the network hosts are each empty when their file is missing; a file that is
/// there but cannot be read or checked refuses the export, rather than leave its names out
/// (Astra R7 P1 #2). The sensors' agent numbers are not names ([`is_agent_number`]).
fn site_terms(reader: &LiveReader) -> Result<Vec<String>, BridgeError> {
    let site = &reader.quarantine_site;
    let mut terms: Vec<String> = site.site_names.iter().chain(&site.protected_hosts).cloned().collect();
    // An agent number the site validated is a number; anything else it holds is checked as a name.
    terms.extend(site.agent_ids.iter().filter(|id| !is_agent_number(id)).cloned());
    let state = reader.state();
    let allowlist = quarantine_store::load_action_allowlist(state).map_err(|_| BridgeError(INVENTORY_UNREADABLE))?;
    terms.extend(allowlist.hosts.into_iter().map(|h| h.host_id));
    let hosts = quarantine_store::load_network_hosts(state).map_err(|_| BridgeError(INVENTORY_UNREADABLE))?;
    for host in hosts.hosts {
        terms.extend(crate::quarantine_engine::site_facts::endpoint_host(&host.endpoint).filter(|h| h.parse::<std::net::IpAddr>().is_err()));
        terms.push(host.label);
    }
    Ok(terms)
}

/// A sensor's agent number as the site file validates it: 3 to 8 ASCII digits. It is a number
/// the site hands out in order, not a name; no text scrub can strip it without stripping
/// ordinary figures, and refusing it would refuse every export of every site with a sensor.
fn is_agent_number(id: &str) -> bool {
    (3..=8).contains(&id.len()) && id.bytes().all(|b| b.is_ascii_digit())
}

/// The owner's terms and the site's, cleaned and checked, for one case: see [`clean_terms`]. More
/// than the scrub takes (it adds the case id to them) refuses the export, never cut (Astra R7
/// P1 #1).
fn private_terms(owner: &[String], site: Vec<String>) -> Result<Vec<String>, BridgeError> {
    let out = clean_terms(owner, site, &[])?;
    if out.len() >= MAX_ITEMS {
        return Err(BridgeError(TOO_MANY_TERMS));
    }
    Ok(out)
}

/// The owner's terms and the site's: trimmed, each once, none that is one of `known` already
/// (but for ASCII case), and all of them: never cut. Blank ones and SpudGuard's own words are not
/// private and are passed over; a bare address is kept (the scrub replaces it as an address).
/// Any other term the scrub cannot strip refuses the export ([`UNSUPPORTED_TERM`], Astra R7
/// P1 #2): shorter than [`MIN_SITE_TERM_CHARS`] characters, a bare number, or with a control
/// character. Before, such a term was left out, and the name it stood for stayed in the text.
fn clean_terms(owner: &[String], site: Vec<String>, known: &[String]) -> Result<Vec<String>, BridgeError> {
    let mut out: Vec<String> = Vec::new();
    for raw in owner.iter().cloned().chain(site) {
        // Check control characters BEFORE trimming so leading/trailing `\n`/`\r`/`\t` are refused
        // instead of silently stripped (Astra R8 P1 #2).
        if raw.chars().any(char::is_control) {
            return Err(BridgeError(UNSUPPORTED_TERM));
        }
        let term = raw.trim().to_owned();
        if term.is_empty() || SpudGuardWords::is_own(&term) {
            continue;
        }
        let address = term.parse::<std::net::IpAddr>().is_ok();
        let strippable = term.chars().count() >= MIN_SITE_TERM_CHARS && !term.bytes().all(|b| b.is_ascii_digit());
        if !address && !strippable {
            return Err(BridgeError(UNSUPPORTED_TERM));
        }
        let again = |t: &String| t.eq_ignore_ascii_case(&term);
        if !out.iter().any(again) && !known.iter().any(again) {
            out.push(term);
        }
    }
    Ok(out)
}

/// Words every bundle says of itself: never a private term, or the bundle would scrub its own
/// notice and refuse itself.
struct SpudGuardWords;

impl SpudGuardWords {
    fn is_own(term: &str) -> bool {
        ["spudguard", "localhost"].iter().any(|w| term.eq_ignore_ascii_case(w))
    }
}

/// How many values of each kind the scrub replaced, as the console's codes, the kinds it
/// replaced none of left out. They add up to the bundle's total; when a count cannot be told
/// exactly, no breakdown is given rather than one that does not add up (Wave 36A).
fn redaction_tallies(counts: &spud_cases::community_share::RedactionSummary) -> Vec<(String, usize)> {
    let kinds = [
        ("ip", counts.ip_addresses),
        ("mac", counts.mac_addresses),
        ("home_path", counts.user_paths),
        ("domain", counts.private_domains),
        ("email", counts.email_addresses),
        ("key", counts.credentials),
        ("known_name", counts.known_names),
        ("site_term", counts.site_terms),
        ("long_hex", counts.long_hex),
        ("timestamp", counts.timestamps),
        ("link", counts.links_defanged),
    ];
    let mut tallies = Vec::new();
    for (code, n) in kinds.into_iter().filter(|(_, n)| *n > 0) {
        let Ok(n) = usize::try_from(n) else { return Vec::new() };
        tallies.push((code.to_owned(), n));
    }
    let adds_up = usize::try_from(counts.total()).ok() == tallies.iter().try_fold(0usize, |sum, (_, n)| sum.checked_add(*n));
    if adds_up { tallies } else { Vec::new() }
}

/// One line about the bundle, from what is already scrubbed.
fn summary_line(bundle: &spud_cases::community_share::CommunityCaseBundle, kind: CommunityContributionKind) -> String {
    format!(
        "{} {} case {} ({} rule code(s)); {} value(s) removed",
        if bundle.severity.is_empty() { "unrated" } else { bundle.severity.as_str() },
        kind.label().to_ascii_lowercase(),
        bundle.case_pseudonym,
        bundle.rule_codes.len(),
        bundle.redaction_counts.total()
    )
}

fn checked_request(req: &CommunityExportRequest) -> Result<(CommunityContributionKind, CommunityOwnerRuling), BridgeError> {
    let id_ok = req.case_id.strip_prefix("evt-").is_some_and(|h| h.len() == 64 && h.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)));
    let kind = CommunityContributionKind::parse(&req.contribution_kind).filter(|_| spud_console::bridges::is_contribution_kind(&req.contribution_kind));
    let ruling = CommunityOwnerRuling::parse(&req.owner_ruling).filter(|_| spud_console::bridges::is_owner_ruling(&req.owner_ruling));
    let note_ok = req.operator_context.as_deref().is_none_or(|n| n.chars().count() <= spud_console::bridges::MAX_COMMUNITY_NOTE_CHARS);
    if req.extra_private_terms.iter().any(|t| t.chars().any(char::is_control)) {
        return Err(BridgeError(UNSUPPORTED_TERM));
    }
    let terms_ok = req.extra_private_terms.len() <= spud_console::bridges::MAX_COMMUNITY_TERMS
        && req.extra_private_terms.iter().all(|t| t.chars().count() <= spud_console::bridges::MAX_COMMUNITY_TERM_CHARS);
    match (id_ok, kind, ruling, note_ok && terms_ok) {
        (true, Some(kind), Some(ruling), true) => Ok((kind, ruling)),
        _ => Err(BridgeError("community_export_invalid_request")),
    }
}

/// The community bundle of one case. See the module documentation.
pub(super) fn community_case(reader: &LiveReader, req: &CommunityExportRequest) -> Result<CommunityExportArtifact, BridgeError> {
    use spud_console::live::{CaseStore, LiveReading, LiveSource};
    gate(reader.policy.allow_console_exports_and_verify, "console_exports_off").map_err(|e| bridge_error(&e))?;
    let (kind, asked_ruling) = checked_request(req)?;
    let archive = match reader.case(&req.case_id) {
        LiveReading::Available(None) => return Err(BridgeError("case_not_found")),
        LiveReading::Available(Some(case)) => match case.store {
            CaseStore::Hot => false,
            CaseStore::Archived => true,
            _ => return Err(BridgeError("case_export_sealed")),
        },
        LiveReading::Busy => return Err(BridgeError("store_busy")),
        LiveReading::Unavailable(code) => return Err(BridgeError(code)),
    };
    let (export, marked_hosts) = reader.read_case_queue(archive, |queue| export_input(queue, archive, &req.case_id)).map_err(BridgeError)?;
    // Refused before anything is built: never a cut list (Astra R7 P1 #1).
    if !names_fit(&export, &marked_hosts) {
        return Err(BridgeError(TOO_MANY_NAMES));
    }
    let mut site = site_terms(reader)?;
    site.extend(marked_hosts);
    let extra_private_terms = private_terms(&req.extra_private_terms, site)?;
    let (line1, line2, line3, line3_why) = line_readings(reader, &req.case_id);
    let owner_ruling = match asked_ruling {
        CommunityOwnerRuling::Unruled => reader
            .read(&reader.in_state(super::super::QUEUE), |c| owner_check_ruling(c, &req.case_id).map_err(Into::into))
            .unwrap_or(CommunityOwnerRuling::Unruled),
        given => given,
    };
    let input = CommunityShareInput {
        export,
        contribution_kind: kind,
        owner_ruling,
        spudguard_version: env!("CARGO_PKG_VERSION").to_owned(),
        os_family: None,
        line1_disposition: line1,
        line2_disposition: line2,
        line3_disposition: line3,
        line3_why,
        playbook_outcome: quarantine_outcome(reader, &req.case_id),
        operator_context: req.operator_context.clone().filter(|n| !n.trim().is_empty()),
        extra_private_terms,
    };
    // A new salt for every bundle: two bundles of one site are never linkable.
    let salt = spud_ai::util::fresh_salt().map_err(|_| BridgeError("no_randomness"))?;
    let refused = |e: spud_cases::error::CasesError| BridgeError(crate::Error::from(e).code());
    let bundle = build_community_case(&input, &salt).map_err(refused)?;
    let json = render_community_case_json(&input, &salt).map_err(refused)?;
    let markdown = render_community_case_markdown(&input, &salt).map_err(refused)?;
    let artifact = CommunityExportArtifact {
        json,
        markdown,
        bundle_sha256: bundle.bundle_sha256.clone(),
        redaction_total: usize::try_from(bundle.redaction_counts.total()).unwrap_or(usize::MAX),
        redaction_tallies: redaction_tallies(&bundle.redaction_counts),
        summary_line: summary_line(&bundle, kind),
        privacy_notice: bundle.privacy_notice.clone(),
        checklist: bundle.review_checklist.clone(),
    };
    // The console's own check, here as well: fail closed before anything is shown.
    match spud_console::bridges::community_artifact_refusal(&artifact) {
        Some(code) => Err(BridgeError(code)),
        None => Ok(artifact),
    }
}

// ------------------------------------------------------------------- the community batch (38B)

/// Cases read in one bounded read of the queue: each read is within the reader's budget, and a
/// chunk that runs out of time is read again a case at a time.
const BATCH_CHUNK: usize = 32;
/// Line 1's and line 2's readings, and the owner's, that make a case "suspicious or worth a look".
const LOOK_CODES: &str = "('suspicious','needs_review')";
const OWNER_LOOK_CODES: &str = "('model_misread_suspicious','model_misread_worth_a_look')";

impl super::UiCaseExport {
    /// Up to 5,000 of the newest cases that match `req.filter` (hot first, then archived ones,
    /// Wave 39D), as one sanitized community batch (Wave 38B). Read-only, opt-in, offered where the community share is
    /// (`allow_case_export` with the site's `allow_console_exports_and_verify`). See
    /// [`community_batch`].
    pub fn export_community_batch(&self, req: &CommunityBatchExportRequest) -> Result<CommunityBatchExportArtifact, BridgeError> {
        community_batch(&self.reader, req)
    }
}

fn checked_batch_request(req: &CommunityBatchExportRequest) -> Result<(), BridgeError> {
    use spud_console::bridges as b;
    if req.extra_private_terms.iter().any(|t| t.chars().any(char::is_control)) {
        return Err(BridgeError(UNSUPPORTED_TERM));
    }
    let terms_ok = req.extra_private_terms.len() <= b::MAX_COMMUNITY_TERMS
        && req.extra_private_terms.iter().all(|t| t.chars().count() <= b::MAX_COMMUNITY_TERM_CHARS);
    let ok = (1..=b::MAX_COMMUNITY_BATCH_CASES).contains(&req.limit) && b::is_batch_filter(&req.filter) && terms_ok;
    if ok { Ok(()) } else { Err(BridgeError("community_batch_invalid_request")) }
}

/// Case ids the hot queue's tables name for a filter decided by them, at most this many.
const NAMED_IDS_MAX: i64 = 50_000;

/// For a filter the hot queue's tables decide (`ruled`, `suspicious_or_look`): the queries that
/// name its cases (none: it matches nothing). `None` for a filter the event alone decides.
/// Owner rulings are the manager's own record of the owner's answers (`manager_owner_checks`,
/// read from `owner-answers.sqlite` by the manager); line 1 and line 2 are their tables in the
/// queue. A table this state does not have names nothing.
fn named_queries(c: &Connection, filter: &str) -> spud_store::rusqlite::Result<Option<Vec<String>>> {
    let table = |name: &str| -> spud_store::rusqlite::Result<bool> {
        c.query_row("SELECT count(*)>0 FROM main.sqlite_master WHERE type='table' AND name=?1", [name], |r| r.get(0))
    };
    let column = |t: &str, name: &str| -> spud_store::rusqlite::Result<bool> {
        c.query_row("SELECT count(*)>0 FROM pragma_table_info(?1) WHERE name=?2", [t, name], |r| r.get(0))
    };
    let human = crate::owner_checks::HUMAN_ONLY;
    Ok(match filter {
        "all" | "high_critical" => None,
        "ruled" if table("manager_owner_checks")? => Some(vec![format!("SELECT case_id FROM manager_owner_checks WHERE {human}")]),
        "suspicious_or_look" => {
            let mut any = Vec::new();
            if table("manager_front_answers")? {
                for col in ["d_choice", "c_choice"] {
                    if column("manager_front_answers", col)? {
                        any.push(format!("SELECT case_id FROM manager_front_answers WHERE {col} IN {LOOK_CODES}"));
                    }
                }
            }
            if table("manager_reviews")? && column("manager_reviews", "disposition")? && column("manager_reviews", "abstained")? {
                any.push(format!("SELECT case_id FROM manager_reviews WHERE coalesce(abstained,0)=0 AND disposition IN {LOOK_CODES}"));
            }
            if table("manager_owner_checks")? {
                any.push(format!("SELECT case_id FROM manager_owner_checks WHERE {human} AND wrong IN {OWNER_LOOK_CODES}"));
            }
            Some(any)
        }
        _ => Some(Vec::new()),
    })
}

/// The condition on an event's own body for a filter the event alone decides.
fn event_condition(filter: &str) -> &'static str {
    match filter {
        "all" => "1",
        "high_critical" => "lower(coalesce(json_extract(body,'$.detector_severity'),'')) IN ('high','critical')",
        _ => "0",
    }
}

/// The ids of the newest hot cases that match `filter`, at most `limit`: one bounded query; and
/// for a filter the queue's tables decide, the case ids they name (at most [`NAMED_IDS_MAX`]),
/// for the archive's read ([`archive_ids`]).
fn batch_ids(c: &Connection, filter: &str, limit: u32) -> spud_store::rusqlite::Result<(Vec<String>, Option<Vec<String>>)> {
    let queries = named_queries(c, filter)?;
    let condition = match &queries {
        None => event_condition(filter).to_owned(),
        Some(q) if q.is_empty() => "0".to_owned(),
        Some(q) => q.iter().map(|f| format!("id IN ({f})")).collect::<Vec<_>>().join(" OR "),
    };
    let sql = format!("SELECT id FROM events WHERE {condition} ORDER BY created DESC, id LIMIT ?1");
    let mut statement = c.prepare(&sql)?;
    let rows = statement.query_map([i64::from(limit)], |r| r.get::<_, String>(0))?;
    let hot = rows.collect::<spud_store::rusqlite::Result<Vec<String>>>()?;
    let named = match queries {
        None => None,
        Some(q) if q.is_empty() => Some(Vec::new()),
        Some(q) => {
            let sql = format!("SELECT DISTINCT case_id FROM ({}) LIMIT ?1", q.join(" UNION "));
            let mut statement = c.prepare(&sql)?;
            let rows = statement.query_map([NAMED_IDS_MAX], |r| r.get::<_, String>(0))?;
            Some(rows.collect::<spud_store::rusqlite::Result<Vec<String>>>()?)
        }
    };
    Ok((hot, named))
}

/// The ids of the newest archived cases (`shadow-archive.sqlite`, Wave 39D) that match `filter`,
/// at most `limit`, none of `skip`: by the event's own body, or among `named` (the hot queue's
/// tables keep the lines' and the owner's readings of archived cases too). The archive's events
/// keep no priority; they are ordered by when they were made, as the hot ones.
fn archive_ids(c: &Connection, filter: &str, named: Option<&[String]>, limit: u32, skip: &std::collections::BTreeSet<String>) -> spud_store::rusqlite::Result<Vec<String>> {
    let present: bool = c.query_row("SELECT count(*)>0 FROM main.sqlite_master WHERE type='table' AND name='events'", [], |r| r.get(0))?;
    if !present || limit == 0 {
        return Ok(Vec::new());
    }
    // Room for the hot cases left out again below.
    let want = i64::from(limit).saturating_add(i64::try_from(skip.len()).unwrap_or(i64::MAX));
    let rows: Vec<String> = match named {
        Some([]) => Vec::new(),
        Some(list) => {
            let ids = serde_json::to_string(list).unwrap_or_else(|_| "[]".to_owned());
            let mut statement =
                c.prepare("SELECT id FROM events WHERE id IN (SELECT value FROM json_each(?2)) ORDER BY created DESC, id LIMIT ?1")?;
            let found = statement.query_map(spud_store::rusqlite::params![want, ids], |r| r.get::<_, String>(0))?;
            found.collect::<spud_store::rusqlite::Result<Vec<String>>>()?
        }
        None => {
            let sql = format!("SELECT id FROM events WHERE {} ORDER BY created DESC, id LIMIT ?1", event_condition(filter));
            let mut statement = c.prepare(&sql)?;
            let found = statement.query_map([want], |r| r.get::<_, String>(0))?;
            found.collect::<spud_store::rusqlite::Result<Vec<String>>>()?
        }
    };
    Ok(rows.into_iter().filter(|id| !skip.contains(id)).take(usize::try_from(limit).unwrap_or(usize::MAX)).collect())
}

/// Line 2's answer of the case, when it gave one and did not abstain. `present`: whether the
/// queue has line 2's table.
fn line2_disposition(c: &Connection, case_id: &str, present: bool) -> spud_store::rusqlite::Result<Option<String>> {
    if !present {
        return Ok(None);
    }
    let found: Option<Option<String>> = c
        .query_row("SELECT disposition FROM manager_reviews WHERE case_id=?1 AND coalesce(abstained,0)=0", [case_id], |r| r.get(0))
        .optional()?;
    Ok(line_code(found.flatten().as_deref()))
}

/// What the lines and the owner said of one case, read with a connection already open.
#[derive(Default)]
struct Readings {
    line1: Option<String>,
    line2: Option<String>,
    line3: Option<String>,
    line3_why: Option<String>,
    ruling: CommunityOwnerRuling,
}

/// Which of the tables the readings come from the queue has: looked up once for a chunk of cases,
/// not once for every case.
#[derive(Clone, Copy)]
struct ReadingTables {
    reviews: bool,
    owner_checks: bool,
}

impl ReadingTables {
    fn of(c: &Connection) -> spud_store::rusqlite::Result<Self> {
        Ok(ReadingTables { reviews: has_table(c, "manager_reviews")?, owner_checks: has_table(c, "manager_owner_checks")? })
    }
}

fn readings_in(c: &Connection, case_id: &str, tables: ReadingTables) -> spud_store::rusqlite::Result<Readings> {
    let line1 = crate::front_store::case_front(c, case_id)?.and_then(|front| line_code(Some(&front.disposition.choice)));
    let (line3, line3_why) = match crate::action_store::case_round(c, case_id)? {
        Some(round) if round.outcome == "verdict" => (
            line_code(round.disposition.as_deref()),
            round.summary.as_deref().map(|s| s.chars().take(MAX_FREE_TEXT_CHARS).collect::<String>()).filter(|s| !s.trim().is_empty()),
        ),
        _ => (None, None),
    };
    let line2 = line2_disposition(c, case_id, tables.reviews)?;
    Ok(Readings { line1, line2, line3, line3_why, ruling: owner_check_ruling_in(c, case_id, tables.owner_checks)? })
}

/// The readings of `ids`, in one read when it fits the budget and a case at a time when it does
/// not. A case whose readings cannot be read is shared without them.
fn batch_readings(reader: &LiveReader, ids: &[String]) -> Vec<Readings> {
    let queue = reader.in_state(super::super::QUEUE);
    let one = |c: &Connection, id: &str| ReadingTables::of(c).and_then(|tables| readings_in(c, id, tables));
    let all = reader.read(&queue, |c| {
        let tables = ReadingTables::of(c)?;
        Ok(ids.iter().map(|id| readings_in(c, id, tables)).collect::<std::result::Result<Vec<_>, _>>()?)
    });
    match all {
        Ok(found) => found,
        Err(_) => ids.iter().map(|id| reader.read(&queue, |c| one(c, id).map_err(Into::into)).unwrap_or_default()).collect(),
    }
}

/// The export inputs of `ids` from the hot queue (or, with `archive`, the archive), in one read
/// when it fits the budget and a case at a time when it does not. A case that cannot be read is
/// left out.
fn batch_exports(reader: &LiveReader, ids: &[String], archive: bool) -> Vec<Option<(SanitizedExportInput, Vec<String>)>> {
    let all = reader.read_case_queue(archive, |queue| ids.iter().map(|id| export_input(queue, archive, id)).collect::<crate::Result<Vec<_>>>());
    match all {
        Ok(found) => found.into_iter().map(Some).collect(),
        Err(_) => ids.iter().map(|id| reader.read_case_queue(archive, |queue| export_input(queue, archive, id)).ok()).collect(),
    }
}

/// The scrub's totals as the console's codes, the kinds with none left out. They add up to the
/// total; when they cannot be told exactly, no breakdown is given.
fn batch_tallies(t: &spud_cases::community_share::CommunityBatchScrubTotals) -> Vec<(String, usize)> {
    let kinds = [
        ("ip", t.ip_addresses),
        ("mac", t.mac_addresses),
        ("home_path", t.home_paths),
        ("domain", t.private_domains),
        ("email", t.email_addresses),
        ("key", t.secrets_and_keys),
        ("known_name", t.hosts_and_accounts),
        ("site_term", t.extra_terms),
        ("long_hex", t.long_hex),
        ("timestamp", t.exact_times),
        ("link", t.links_defanged),
    ];
    let mut tallies = Vec::new();
    for (code, n) in kinds.into_iter().filter(|(_, n)| *n > 0) {
        let Ok(n) = usize::try_from(n) else { return Vec::new() };
        tallies.push((code.to_owned(), n));
    }
    let adds_up = usize::try_from(t.total).ok() == tallies.iter().try_fold(0usize, |sum, (_, n)| sum.checked_add(*n));
    if adds_up { tallies } else { Vec::new() }
}

/// Up to `req.limit` (at most 5,000) of the newest hot cases that match `req.filter`, and when
/// those are fewer, the newest archived ones (`shadow-archive.sqlite`, Wave 39D), as one
/// sanitized `.jsonl` batch. Every case is read and scrubbed as the single community share reads
/// and scrubs it (the site's own names added to the owner's extra words), with one fresh random
/// salt for the whole batch: a machine reads as one pseudonym across it, and two batches cannot
/// be linked. A case that still leaks is left out and counted; the assembled file is checked
/// again by the scrubber and by the console's own check. Cases are read a chunk at a time, each
/// read within the reader's budget, so a batch never holds the queue. Nothing is sent or kept.
pub(super) fn community_batch(reader: &LiveReader, req: &CommunityBatchExportRequest) -> Result<CommunityBatchExportArtifact, BridgeError> {
    gate(reader.policy.allow_console_exports_and_verify, "console_exports_off").map_err(|e| bridge_error(&e))?;
    checked_batch_request(req)?;
    let (ids, named) = reader
        .read(&reader.in_state(super::super::QUEUE), |c| batch_ids(c, &req.filter, req.limit).map_err(Into::into))
        .map_err(|fail| match fail {
            super::super::Fail::Busy => BridgeError("store_busy"),
            super::super::Fail::Missing => BridgeError("store_missing"),
            super::super::Fail::Unavailable(code) => BridgeError(code),
        })?;
    // Wave 39D: fewer hot cases than asked for: the newest archived ones that match fill the
    // rest, read the same way (an archive that is missing, busy or unreadable adds none).
    let room = req.limit.saturating_sub(u32::try_from(ids.len()).unwrap_or(u32::MAX));
    let archived: Vec<String> = if room > 0 {
        let skip: std::collections::BTreeSet<String> = ids.iter().cloned().collect();
        reader
            .read(&reader.in_state(super::super::ARCHIVE), |c| archive_ids(c, &req.filter, named.as_deref(), room, &skip).map_err(Into::into))
            .unwrap_or_default()
    } else {
        Vec::new()
    };
    if ids.is_empty() && archived.is_empty() {
        return Err(BridgeError("community_batch_empty"));
    }
    // The owner's words and the site's names, once for the whole batch: the scrub makes them into
    // names once, not once for every case. None is cut; more than the scrub takes refuses the
    // batch (`community_batch_input`) rather than leave one out. An inventory that cannot be read
    // or a term the scrub cannot strip refuses the whole batch (Astra R7 P1 #2).
    let shared = clean_terms(&req.extra_private_terms, site_terms(reader)?, &[])?;
    let ledger = quarantine_ledger(reader);
    let version = env!("CARGO_PKG_VERSION");
    // One chunk at a time: the inputs of a chunk are made only when the scrub reaches them.
    let chunks = ids.chunks(BATCH_CHUNK).map(|c| (c, false)).chain(archived.chunks(BATCH_CHUNK).map(|c| (c, true)));
    // Cases refused before the scrub: their names cannot all be stripped (more than the scrub
    // takes, or a machine name it cannot strip). Never shared, and counted with the cases left
    // out because something private survived (Astra R7 P1 #1, #2).
    let (mut refused, mut why) = (0usize, None);
    let inputs = chunks.flat_map(|(chunk, archive)| {
        let exports = batch_exports(reader, chunk, archive);
        let readings = batch_readings(reader, chunk);
        let mut made = Vec::with_capacity(chunk.len());
        for ((id, export), r) in chunk.iter().zip(exports).zip(readings) {
            let Some((export, marked_hosts)) = export else { continue };
            // Only the machines this case names that are not shared terms already, never cut.
            let own = if names_fit(&export, &marked_hosts) {
                clean_terms(&[], marked_hosts, &shared).and_then(|t| if t.len() < MAX_ITEMS { Ok(t) } else { Err(BridgeError(TOO_MANY_TERMS)) })
            } else {
                Err(BridgeError(TOO_MANY_NAMES))
            };
            let own = match own {
                Ok(own) => own,
                Err(e) => {
                    refused += 1;
                    why.get_or_insert(e);
                    continue;
                }
            };
            made.push(CommunityShareInput {
                export,
                // Each case carries the lines' readings and the owner's ruling side by side.
                contribution_kind: CommunityContributionKind::ModelFeedback,
                owner_ruling: r.ruling,
                spudguard_version: version.to_owned(),
                os_family: None,
                line1_disposition: r.line1,
                line2_disposition: r.line2,
                line3_disposition: r.line3,
                line3_why: r.line3_why,
                playbook_outcome: ledger.as_ref().and_then(|l| quarantine_outcome_in(l, id)),
                operator_context: None,
                extra_private_terms: own,
            });
        }
        made
    });
    // A new salt for every batch, shared by its cases.
    let salt = spud_ai::util::fresh_salt().map_err(|_| BridgeError("no_randomness"))?;
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| i64::try_from(d.as_secs()).unwrap_or(0));
    let batch = build_community_batch_export(inputs, &shared, &req.filter, now, &salt);
    // Every matching case refused before the scrub: say why, not that nothing matched.
    let batch = match (batch, why) {
        (Err(e), Some(why)) if e.code() == "community_batch_empty" => return Err(why),
        (batch, _) => batch.map_err(|e| BridgeError(crate::Error::from(e).code()))?,
    };
    let artifact = CommunityBatchExportArtifact {
        schema: spud_cases::community_share::COMMUNITY_BATCH_SCHEMA.to_owned(),
        case_count: batch.case_count(),
        skipped_leak_count: batch.skipped_leak_count().saturating_add(refused),
        filter: req.filter.clone(),
        scrub_totals: batch_tallies(&batch.header.scrub_totals),
        scrub_total: usize::try_from(batch.header.scrub_totals.total).unwrap_or(usize::MAX),
        byte_len: batch.byte_len,
        batch_sha256: batch.batch_sha256,
        preview_lines: batch.preview_lines,
        jsonl: batch.jsonl,
    };
    // The console's own check, here as well: fail closed before anything is shown.
    match spud_console::bridges::community_batch_artifact_refusal(&artifact) {
        Some(code) => Err(BridgeError(code)),
        None => Ok(artifact),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used, clippy::indexing_slicing, clippy::panic)]
mod live_console_community_tests {
    use super::*;
    use crate::live_console::Budget;
    use spud_console::bridges::community_batch_artifact_refusal;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    /// A documentation address (RFC 5737), assembled so the source holds none.
    fn doc_v4(a: u8, b: u8, c: u8, d: u8) -> String {
        format!("{a}.{b}.{c}.{d}")
    }

    struct Lab {
        _dir: tempfile::TempDir,
        state: std::path::PathBuf,
        site: crate::site::SiteConfig,
        manager: crate::runtime::Manager,
    }

    impl Lab {
        fn new() -> Self {
            Self::with_device("vault-box.example.test")
        }

        /// A lab whose one enrolled sensor (agent number `001`) is named `device`.
        fn with_device(device: &str) -> Self {
            let dir = tempfile::Builder::new().permissions(fs::Permissions::from_mode(0o700)).tempdir().unwrap();
            let root = dir.path().to_path_buf();
            let state = root.join("shadow-manager-batch");
            fs::create_dir_all(&state).unwrap();
            fs::set_permissions(&state, fs::Permissions::from_mode(0o700)).unwrap();
            let keys = root.join("keys");
            fs::create_dir_all(&keys).unwrap();
            fs::set_permissions(&keys, fs::Permissions::from_mode(0o700)).unwrap();
            let manager = crate::runtime::Manager::open_shadow_live(&state, spud_detect::Config::default()).unwrap();
            {
                let conn = manager.queue.0.db().conn();
                crate::review_store::prepare(conn).unwrap();
                crate::front_store::prepare(conn).unwrap();
                conn.execute_batch(crate::owner_checks::SCHEMA).unwrap();
            }
            let site = crate::site::SiteConfig::from_toml_str(&format!(
                "schema = 1\n[console_changes]\ninbox = {:?}\nmodel_keys_dir = {keys:?}\nallow_console_exports_and_verify = true\n\
                 [feeds.agents]\npath = {:?}\nack = {:?}\n[feeds.agents.devices.\"{}\"]\nagent_id = \"001\"\nname = {device:?}\n",
                root.join("changes.sqlite"),
                root.join("export.jsonl"),
                root.join("ack").join("consumer-ack.json"),
                "a1".repeat(32),
            ))
            .unwrap();
            Lab { _dir: dir, state, site, manager }
        }

        fn reader(&self) -> LiveReader {
            LiveReader::open(&self.state, Budget::default()).unwrap().with_site(&self.site)
        }

        /// A case in the hot queue with private things in it, `at` seconds old order.
        fn case(&self, n: u32, severity: &str, host: &str, at: f64) -> String {
            self.case_with(n, severity, host, at, |_| {})
        }

        /// [`Lab::case`], with the event changed by `change` before it is stored.
        fn case_with(&self, n: u32, severity: &str, host: &str, at: f64, change: impl FnOnce(&mut Map)) -> String {
            let case = format!("evt-{n:064x}");
            let secret = ["pass", "word=", "Synthetic", "Batch", &n.to_string()].concat();
            let token = ["ghp_", "abcdefghijklmnopqrstuvwxyz", "0123456789"].concat();
            let line = format!(
                "Unusual login by casey.example on {host} from {} mac {} key {secret} {token} file {}/casey.example/My Documents/x.txt mail ops@example.test",
                doc_v4(10, 20, 30, 40),
                ["aa", "bb", "cc", "dd", "ee", "0f"].join(":"),
                ["/ho", "me"].concat()
            );
            let mut e = Map::new();
            e.insert("event_id".into(), case.as_str().into());
            e.insert("source_format".into(), "wazuh-alert".into());
            e.insert("signature_id".into(), "100200".into());
            e.insert("signature".into(), line.as_str().into());
            e.insert("category".into(), "authentication".into());
            e.insert("detector_severity".into(), severity.into());
            e.insert("src_ip".into(), doc_v4(192, 0, 2, 50).into());
            e.insert("dst_ip".into(), doc_v4(203, 0, 113, 66).into());
            e.insert("hostname".into(), host.into());
            e.insert("collector_id".into(), host.into());
            e.insert("user".into(), "casey.example".into());
            change(&mut e);
            let value = Value::Object(e);
            let body = spud_proto::canonical::to_string(&value);
            let digest = spud_proto::digest::digest_value(&value).as_str().to_owned();
            self.manager
                .queue
                .0
                .db()
                .conn()
                .execute(
                    "INSERT INTO events(id,body,body_digest,priority,created,updated,state,attempts,result) VALUES(?1,?2,?3,0,?4,?4,'needs_review',0,NULL)",
                    spud_store::rusqlite::params![case, body, digest, at],
                )
                .unwrap();
            case
        }

        fn line2(&self, case: &str, disposition: &str) {
            self.manager
                .queue
                .0
                .db()
                .conn()
                .execute(
                    "INSERT INTO manager_reviews(case_id,kind,asked_at,answered_at,outcome,disposition,confidence,abstained,day) VALUES(?1,'review',1,2,'answered',?2,'high',0,0)",
                    spud_store::rusqlite::params![case, disposition],
                )
                .unwrap();
        }

        fn owner(&self, case: &str, actor: &str, wrong: Option<&str>) {
            self.manager
                .queue
                .0
                .db()
                .conn()
                .execute(
                    "INSERT INTO manager_owner_checks(at,day,taken,actor,case_id,about_rules,about_front,about_second,answer,wrong,has_note,shown_sha256,inbox_hash,counted) \
                     VALUES(1,0,1,?1,?2,'x','x','x','wrong',?3,0,'s','h',0)",
                    spud_store::rusqlite::params![actor, case, wrong],
                )
                .unwrap();
        }
    }

    fn request(limit: u32, filter: &str, terms: &[&str]) -> CommunityBatchExportRequest {
        CommunityBatchExportRequest { limit, filter: filter.to_owned(), extra_private_terms: terms.iter().map(|t| (*t).to_owned()).collect() }
    }

    fn ids_of(a: &CommunityBatchExportArtifact) -> Vec<String> {
        a.jsonl.lines().skip(1).map(|l| serde_json::from_str::<serde_json::Value>(l).unwrap()["case_pseudonym"].as_str().unwrap().to_owned()).collect()
    }

    #[test]
    fn a_batch_reads_the_newest_matching_cases_scrubs_every_one_and_salts_afresh() {
        let lab = Lab::new();
        let mut cases = Vec::new();
        for n in 0..8u32 {
            let severity = ["low", "medium", "high", "critical"][n as usize % 4];
            let host = if n % 2 == 0 { "atlas.example.test" } else { "vault-box.example.test" };
            cases.push(lab.case(n + 1, severity, host, 1_800_000_000.0 + f64::from(n)));
        }
        lab.line2(&cases[0], "suspicious");
        lab.line2(&cases[1], "expected_activity");
        lab.owner(&cases[2], "owner", Some("model_misread_worth_a_look"));
        lab.owner(&cases[3], "owner", Some("model_misread_routine"));
        lab.owner(&cases[4], "line3:advisor", Some("model_misread_suspicious"));
        let export = super::super::UiCaseExport::new(lab.reader());
        let terms = ["Pat Example"];

        let count = |filter: &str, limit: u32| {
            let a = export.export_community_batch(&request(limit, filter, &terms)).unwrap();
            assert_eq!(community_batch_artifact_refusal(&a), None, "{filter}");
            a
        };
        let all = count("all", 5_000);
        assert_eq!((all.case_count, all.skipped_leak_count, all.jsonl.lines().count()), (8, 0, 9));
        assert_eq!(count("all", 3).case_count, 3, "the newest three");
        assert_eq!(count("high_critical", 5_000).case_count, 4);
        // Ruled: the owner's own checks, never line 3's advisory rows.
        assert_eq!(count("ruled", 5_000).case_count, 2);
        // Suspicious or worth a look: line 2's suspicious and the owner's worth a look.
        assert_eq!(count("suspicious_or_look", 5_000).case_count, 2);

        // Nothing private of any case survives, in the file or its preview.
        let private = [
            "atlas",
            "vault-box",
            "example.test",
            "casey",
            "Pat Example",
            "Synthetic",
            "ghp_",
            "My Documents",
            "aa:bb",
            "@",
            "evt-",
            &doc_v4(10, 20, 30, 40),
            &doc_v4(192, 0, 2, 50),
            &doc_v4(203, 0, 113, 66),
        ];
        for text in std::iter::once(&all.jsonl).chain(&all.preview_lines) {
            for p in private {
                assert!(!text.contains(p), "{p} survived");
            }
        }
        for case in &cases {
            assert!(!all.jsonl.contains(case.as_str()));
        }
        assert!(all.scrub_total > 0 && all.scrub_totals.iter().map(|(_, n)| n).sum::<usize>() == all.scrub_total);
        // One machine, one pseudonym within the batch; two batches cannot be linked.
        let hosts = |a: &CommunityBatchExportArtifact| -> std::collections::BTreeSet<String> {
            a.jsonl.lines().skip(1).map(|l| serde_json::from_str::<serde_json::Value>(l).unwrap()["host_pseudonym"].as_str().unwrap().to_owned()).collect()
        };
        assert_eq!(hosts(&all).len(), 2);
        let again = count("all", 5_000);
        assert!(hosts(&all).is_disjoint(&hosts(&again)));
        assert_ne!(all.batch_sha256, again.batch_sha256);
        assert!(ids_of(&all).iter().all(|id| !ids_of(&again).contains(id)));

        // Fail closed: out-of-bounds requests, nothing matching, a site that allows no export.
        for bad in [request(0, "all", &[]), request(5_001, "all", &[]), request(10, "everything", &[])] {
            assert_eq!(export.export_community_batch(&bad).unwrap_err(), BridgeError("community_batch_invalid_request"));
        }
        let too_many: Vec<String> = (0..40).map(|i| format!("term-{i}")).collect();
        let too_many = CommunityBatchExportRequest { extra_private_terms: too_many, ..request(5, "all", &[]) };
        assert_eq!(export.export_community_batch(&too_many).unwrap_err(), BridgeError("community_batch_invalid_request"));
        let empty = Lab::new();
        let none = super::super::UiCaseExport::new(empty.reader());
        assert_eq!(none.export_community_batch(&request(10, "all", &[])).unwrap_err(), BridgeError("community_batch_empty"));
        let closed = crate::site::SiteConfig::from_toml_str("schema = 1\n").unwrap();
        let off = super::super::UiCaseExport::new(LiveReader::open(&lab.state, Budget::default()).unwrap().with_site(&closed));
        assert_eq!(off.export_community_batch(&request(10, "all", &[])).unwrap_err(), BridgeError("console_exports_off"));
    }

    /// Wave 39D: fewer hot cases than asked for, and the newest archived ones that match fill the
    /// rest, every one scrubbed as strictly as a hot one: addresses, hardware addresses, names,
    /// paths and secrets.
    #[test]
    fn a_batch_reads_the_hot_cases_then_the_archived_ones_and_scrubs_both() {
        let mut lab = Lab::new();
        let t0 = 1_800_000_000.0;
        let mut old = Vec::new();
        for n in 0..3u32 {
            let severity = if n == 0 { "high" } else { "low" };
            old.push(lab.case(n + 1, severity, "atlas.example.test", t0 + f64::from(n)));
        }
        let archived = lab.manager.retain(spud_proto::types::Timestamp::from_secs(1_800_007_200).unwrap(), 3600).unwrap();
        assert_eq!(archived, 3);
        let hot = [lab.case(10, "critical", "vault-box.example.test", t0 + 10_000.0), lab.case(11, "low", "vault-box.example.test", t0 + 10_001.0)];
        let export = super::super::UiCaseExport::new(lab.reader());
        let batch = |filter: &str, limit: u32| {
            let a = export.export_community_batch(&request(limit, filter, &[])).unwrap();
            assert_eq!(community_batch_artifact_refusal(&a), None, "{filter}");
            a
        };
        let all = batch("all", 5_000);
        assert_eq!((all.case_count, all.skipped_leak_count, all.jsonl.lines().count()), (5, 0, 6));
        // The hot cases first, then the newest archived one.
        assert_eq!(batch("all", 3).case_count, 3);
        assert_eq!(batch("all", 2).case_count, 2);
        // A filter holds in the archive as well: the hot critical case and the archived high one.
        assert_eq!(batch("high_critical", 5_000).case_count, 2);
        let private = [
            "atlas",
            "vault-box",
            "example.test",
            "casey",
            "Synthetic",
            "ghp_",
            "My Documents",
            "aa:bb",
            "@",
            "evt-",
            &doc_v4(10, 20, 30, 40),
            &doc_v4(192, 0, 2, 50),
            &doc_v4(203, 0, 113, 66),
        ];
        for text in std::iter::once(&all.jsonl).chain(&all.preview_lines) {
            for p in private {
                assert!(!text.contains(p), "{p} survived");
            }
        }
        for case in old.iter().chain(&hot) {
            assert!(!all.jsonl.contains(case.as_str()));
        }
        // Two machines, one from each store.
        let hosts: std::collections::BTreeSet<String> = all
            .jsonl
            .lines()
            .skip(1)
            .map(|l| serde_json::from_str::<serde_json::Value>(l).unwrap()["host_pseudonym"].as_str().unwrap().to_owned())
            .collect();
        assert_eq!(hosts.len(), 2);
    }

    fn single(case: &str, terms: &[&str]) -> CommunityExportRequest {
        CommunityExportRequest {
            case_id: case.to_owned(),
            contribution_kind: "true_attack".to_owned(),
            owner_ruling: "suspicious".to_owned(),
            operator_context: None,
            extra_private_terms: terms.iter().map(|t| (*t).to_owned()).collect(),
        }
    }

    /// `n` distinct made-up names, `prefix-000` onwards.
    fn names(prefix: &str, n: usize) -> Value {
        Value::Array((0..n).map(|i| Value::String(format!("{prefix}-{i:03}"))).collect())
    }

    /// Astra R7 P1 #1: a case naming more accounts or machines than the scrub takes, or more
    /// private terms in all, is refused, never shared with a cut list: single-case and batch.
    #[test]
    fn too_many_names_or_terms_refuse_the_export_never_cut_it() {
        let lab = Lab::new();
        let t0 = 1_800_000_000.0;
        let fine = lab.case(1, "high", "atlas.example.test", t0);
        let accounts = lab.case_with(2, "high", "atlas.example.test", t0 + 1.0, |e| {
            e.insert("user".into(), names("acct", MAX_ITEMS + 1));
        });
        let machines = lab.case_with(3, "high", "atlas.example.test", t0 + 2.0, |e| {
            e.insert("host".into(), names("machine", MAX_ITEMS + 1));
        });
        // 250 machines fit the list, but with the owner's ten terms and the site's names they are
        // more private terms than the scrub takes.
        let terms = lab.case_with(4, "high", "atlas.example.test", t0 + 3.0, |e| {
            e.insert("host".into(), names("machine", 250));
        });
        let reader = lab.reader();
        assert!(community_case(&reader, &single(&fine, &[])).is_ok());
        for case in [&accounts, &machines] {
            assert_eq!(community_case(&reader, &single(case, &[])).unwrap_err(), BridgeError(TOO_MANY_NAMES));
        }
        let ten: Vec<String> = (0..10).map(|i| format!("owner-term-{i}")).collect();
        let ten: Vec<&str> = ten.iter().map(String::as_str).collect();
        assert_eq!(community_case(&reader, &single(&terms, &ten)).unwrap_err(), BridgeError(TOO_MANY_TERMS));

        // The batch leaves the cases with too many names out and counts them; only the fine case
        // and the one whose machines fit the batch's own limit are shared.
        let export = super::super::UiCaseExport::new(lab.reader());
        let all = export.export_community_batch(&request(5_000, "all", &[])).unwrap();
        assert_eq!(community_batch_artifact_refusal(&all), None);
        assert_eq!((all.case_count, all.skipped_leak_count), (2, 2));
        for text in std::iter::once(&all.jsonl).chain(&all.preview_lines) {
            assert!(!text.contains("acct-") && !text.contains("machine-"), "a name survived");
        }
        // A batch of nothing but refused cases says why.
        // (With the case's own host, `MAX_ITEMS` machines: the list fits, the terms do not.)
        let only = Lab::new();
        only.case_with(5, "high", "atlas.example.test", t0, |e| {
            e.insert("host".into(), names("machine", MAX_ITEMS - 1));
        });
        let export = super::super::UiCaseExport::new(only.reader());
        assert_eq!(export.export_community_batch(&request(10, "all", &[])).unwrap_err(), BridgeError(TOO_MANY_TERMS));
    }

    /// Astra R7 P1 #2: an allowlist or a network-hosts file that is there but cannot be read or
    /// checked refuses both exports; a missing one is empty.
    #[test]
    fn an_unreadable_site_inventory_refuses_both_exports() {
        for file in [quarantine_store::ACTION_ALLOWLIST_FILE, quarantine_store::NETWORK_HOSTS_FILE] {
            for (bytes, mode) in [(&b"{ not json"[..], 0o600), (&b"{}"[..], 0o644)] {
                let lab = Lab::new();
                let case = lab.case(1, "high", "atlas.example.test", 1_800_000_000.0);
                let reader = lab.reader();
                assert!(community_case(&reader, &single(&case, &[])).is_ok(), "missing files are empty");
                let path = lab.state.join(file);
                fs::write(&path, bytes).unwrap();
                fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
                assert_eq!(community_case(&reader, &single(&case, &[])).unwrap_err(), BridgeError(INVENTORY_UNREADABLE), "{file} {mode:o}");
                let export = super::super::UiCaseExport::new(lab.reader());
                assert_eq!(export.export_community_batch(&request(10, "all", &[])).unwrap_err(), BridgeError(INVENTORY_UNREADABLE), "{file} {mode:o}");
            }
        }
    }

    /// Astra R7 P1 #2: a private term the scrub cannot strip (two letters, a bare number) refuses
    /// the export instead of being left out: an enrolled machine's name or the owner's term
    /// refuses both exports, a machine one case names refuses that case. The site's agent number
    /// (`001`) is a number, not a name, and refuses nothing; blank terms are passed over.
    #[test]
    fn a_private_term_the_scrub_cannot_strip_refuses_the_export() {
        let healthy = Lab::new();
        let case = healthy.case(1, "high", "atlas.example.test", 1_800_000_000.0);
        let reader = healthy.reader();
        assert!(community_case(&reader, &single(&case, &["  ", "spudguard"])).is_ok());
        let export = super::super::UiCaseExport::new(healthy.reader());
        assert_eq!(export.export_community_batch(&request(10, "all", &[" "])).unwrap().case_count, 1);
        for term in ["db", "404", "\natlas", "atlas\r", "at\tlas", "\x07"] {
            assert_eq!(community_case(&reader, &single(&case, &[term])).unwrap_err(), BridgeError(UNSUPPORTED_TERM), "{term:?}");
            assert_eq!(export.export_community_batch(&request(10, "all", &[term])).unwrap_err(), BridgeError(UNSUPPORTED_TERM), "{term:?}");
        }
        // An enrolled machine named so (short or bare-numeric).
        for device in ["db", "404"] {
            let lab = Lab::with_device(device);
            let case = lab.case(1, "high", "atlas.example.test", 1_800_000_000.0);
            assert_eq!(community_case(&lab.reader(), &single(&case, &[])).unwrap_err(), BridgeError(UNSUPPORTED_TERM), "{device:?}");
            let export = super::super::UiCaseExport::new(lab.reader());
            assert_eq!(export.export_community_batch(&request(10, "all", &[])).unwrap_err(), BridgeError(UNSUPPORTED_TERM), "{device:?}");
        }
        // Control characters (including leading/trailing before trim) in site/case names refuse both exports.
        for bad in ["\n", "\r", "\t", "\nbox01", "box01\r", "box\t01", "\x07"] {
            assert_eq!(clean_terms(&[], vec![bad.to_owned()], &[]).unwrap_err(), BridgeError(UNSUPPORTED_TERM), "{bad:?}");
            let ctrl = Lab::new();
            let c = ctrl.case(1, "high", bad, 1_800_000_000.0);
            assert_eq!(community_case(&ctrl.reader(), &single(&c, &[])).unwrap_err(), BridgeError(UNSUPPORTED_TERM), "{bad:?}");
            let export = super::super::UiCaseExport::new(ctrl.reader());
            assert_eq!(export.export_community_batch(&request(10, "all", &[])).unwrap_err(), BridgeError(UNSUPPORTED_TERM), "{bad:?}");
        }
        // A machine one case names: that case is refused alone, and counted in the batch.
        let lab = Lab::new();
        let fine = lab.case(1, "high", "atlas.example.test", 1_800_000_000.0);
        let short = lab.case(2, "high", "db", 1_800_000_001.0);
        let reader = lab.reader();
        assert!(community_case(&reader, &single(&fine, &[])).is_ok());
        assert_eq!(community_case(&reader, &single(&short, &[])).unwrap_err(), BridgeError(UNSUPPORTED_TERM));
        let export = super::super::UiCaseExport::new(lab.reader());
        let all = export.export_community_batch(&request(10, "all", &[])).unwrap();
        assert_eq!((all.case_count, all.skipped_leak_count), (1, 1));
        assert_eq!(community_batch_artifact_refusal(&all), None);
    }
}
