//! `spud-block-sign`: the attended, coordinator-side drill signer for the Stage A3 applier on
//! the disposable test machine (see `spud_execd::blockdrill`). Runs as the coordinator's own
//! account, never as root, opens no network connection and reads no environment. Every input
//! is a flag given exactly once; an unknown or repeated flag refuses the whole call.
//!
//! ```text
//! spud-block-sign keygen --key-id ID --key-out PATH --pub-out PATH
//! spud-block-sign check-profile --profile PATH --never PATH
//! spud-block-sign sign --key PATH --profile PATH --never PATH --step s1|c1|c2|s4|s2
//!     --address A --seconds N --request-id R --evidence-digest HEX --record-digest HEX
//!     --ttl SECONDS --used N [--case-id ID]
//! spud-block-sign check --pub PATH --profile PATH --line PATH [--step STEP]
//! ```
//!
//! `sign` prints exactly the request line on standard output and its facts as one
//! `spud-block-sign result=signed …` line on standard error. Every other command prints one
//! `spud-block-sign result=…` line on standard output. A refusal prints
//! `spud-block-sign result=<code>` on standard error and exits 2.
//!
//! `--used` is the number of signatures of this profile the attended tool has already made
//! (its ledger counts every one it made, delivered or not); `sign` refuses with
//! `drill_profile_signatures_used` once it reaches the profile's `max_signatures`. The private
//! key file's bytes are held in one zeroized buffer from the read to the parse.
#![forbid(unsafe_code)]
use spud_execd::blockdrill::{self as bd, FileMode};
use spud_proto::types::CaseId;
use spud_proto::{Rejected, Sha256Hex};
use spud_response::auto::standing::StandingKeyring;
use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use zeroize::Zeroizing;

const MAX_LINE_FILE: usize = spud_execd::blockapply::MAX_REQUEST_BYTES;

fn bad_args() -> Rejected {
    Rejected::new("arguments_invalid")
}

/// `--name value` pairs, each name from `allowed`, each at most once; `required` must be there.
fn flags(args: &[String], allowed: &[&str], required: &[&str]) -> Result<BTreeMap<String, String>, Rejected> {
    let mut out = BTreeMap::new();
    let mut it = args.iter();
    while let Some(name) = it.next() {
        let key = name.strip_prefix("--").ok_or_else(bad_args)?;
        if !allowed.contains(&key) {
            return Err(bad_args());
        }
        let value = it.next().ok_or_else(bad_args)?;
        if value.is_empty() || out.insert(key.to_owned(), value.clone()).is_some() {
            return Err(bad_args());
        }
    }
    if required.iter().any(|r| !out.contains_key(*r)) {
        return Err(bad_args());
    }
    Ok(out)
}

fn get<'a>(f: &'a BTreeMap<String, String>, k: &str) -> Result<&'a str, Rejected> {
    f.get(k).map(String::as_str).ok_or_else(bad_args)
}

fn path(f: &BTreeMap<String, String>, k: &str) -> Result<PathBuf, Rejected> {
    get(f, k).map(PathBuf::from)
}

fn uid() -> u32 {
    nix::unistd::geteuid().as_raw()
}

fn text_file(p: &Path, mode: FileMode, max: usize) -> Result<String, Rejected> {
    String::from_utf8(bd::read_owned_file(p, uid(), mode, max)?).map_err(|_| Rejected::new("file_not_text"))
}

/// The drill key: its file's bytes stay in one zeroized buffer (read without regrowing it), and
/// the text is a borrowed view of that buffer, never a copy.
fn private_key(p: &Path) -> Result<bd::DrillKey, Rejected> {
    let raw = Zeroizing::new(bd::read_owned_file(p, uid(), FileMode::Private, bd::MAX_FILE_BYTES)?);
    let text = std::str::from_utf8(raw.as_slice()).map_err(|_| Rejected::new("file_not_text"))?;
    bd::DrillKey::parse_private(text)
}

fn profile(f: &BTreeMap<String, String>) -> Result<bd::DrillProfile, Rejected> {
    bd::DrillProfile::parse(&text_file(&path(f, "profile")?, FileMode::NotWritableByOthers, bd::MAX_FILE_BYTES)?)
}

fn never(f: &BTreeMap<String, String>) -> Result<spud_response::auto::address::SiteAddresses, Rejected> {
    let text = text_file(&path(f, "never")?, FileMode::NotWritableByOthers, spud_execd::hostblock::MAX_NEVER_BYTES)?;
    spud_execd::hostblock::parse_never_file(&text)
}

fn now() -> Result<i64, Rejected> {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| Rejected::new("clock_before_epoch"))?
        .as_secs();
    i64::try_from(secs).map_err(|_| Rejected::new("clock_out_of_range"))
}

fn digest(f: &BTreeMap<String, String>, k: &str) -> Result<Sha256Hex, Rejected> {
    Sha256Hex::parse(get(f, k)?).map_err(|_| bad_args())
}

fn keygen(args: &[String]) -> Result<String, Rejected> {
    let f = flags(args, &["key-id", "key-out", "pub-out"], &["key-id", "key-out", "pub-out"])?;
    let key = bd::DrillKey::generate(get(&f, "key-id")?)?;
    let (key_out, pub_out) = (path(&f, "key-out")?, path(&f, "pub-out")?);
    if key_out == pub_out {
        return Err(bad_args());
    }
    bd::write_new_file(&key_out, key.encode_private().as_bytes(), uid(), 0o600)?;
    if let Err(e) = bd::write_new_file(&pub_out, key.public_line().as_bytes(), uid(), 0o600) {
        let _ = std::fs::remove_file(&key_out);
        return Err(e);
    }
    Ok(format!(
        "spud-block-sign result=generated key_id={} key_identity={}",
        key.key_id(),
        bd::key_identity(&key.verifying_key())
    ))
}

fn check_profile(args: &[String]) -> Result<String, Rejected> {
    let f = flags(args, &["profile", "never"], &["profile", "never"])?;
    let p = profile(&f)?;
    p.check_site(&never(&f)?)?;
    Ok(format!(
        "spud-block-sign result=profile_ok machine={} key_id={} not_before={} not_after={} drill_source={} \
         second_source={} refused_source={} max_signatures={}",
        p.machine, p.key_id, p.not_before, p.not_after, p.drill_source, p.second_source, p.refused_source, p.max_signatures
    ))
}

fn facts_line(result: &str, f: &bd::LineFacts) -> String {
    let steps: Vec<&str> = f.steps.iter().map(|s| s.code()).collect();
    format!(
        "spud-block-sign result={result} manifest_id={} auth={} key_id={} machine={} address={} seconds={} \
         signed_at={} not_after={} steps={}",
        f.manifest_id,
        f.digest,
        f.key_id,
        f.machine,
        f.address,
        f.seconds,
        f.signed_at,
        f.not_after,
        steps.join(",")
    )
}

fn sign(args: &[String]) -> Result<(String, String), Rejected> {
    const REQUIRED: [&str; 12] = [
        "key",
        "profile",
        "never",
        "step",
        "address",
        "seconds",
        "request-id",
        "evidence-digest",
        "record-digest",
        "ttl",
        "used",
        "case-id",
    ];
    let required = REQUIRED.get(..11).ok_or_else(bad_args)?;
    let f = flags(args, &REQUIRED, required)?;
    let p = profile(&f)?;
    p.check_site(&never(&f)?)?;
    let key = private_key(&path(&f, "key")?)?;
    let address = spud_response::auto::address::parse_strict(get(&f, "address")?).ok_or_else(bad_args)?;
    let seconds: u32 = get(&f, "seconds")?.parse().map_err(|_| bad_args())?;
    let ttl: i64 = get(&f, "ttl")?.parse().map_err(|_| bad_args())?;
    let used_text = get(&f, "used")?;
    let used: u32 = used_text.parse().map_err(|_| bad_args())?;
    if used.to_string() != used_text {
        return Err(bad_args());
    }
    let case_id = match f.get("case-id") {
        Some(c) => CaseId::parse(c).map_err(|_| bad_args())?,
        None => CaseId::new_v4(),
    };
    let req = bd::SignRequest {
        step: bd::Step::parse(get(&f, "step")?)?,
        address,
        seconds,
        case_id,
        request_id: get(&f, "request-id")?,
        evidence_digest: digest(&f, "evidence-digest")?,
        record_digest: digest(&f, "record-digest")?,
        now: now()?,
        ttl,
        used,
    };
    let signed = bd::sign_step(&p, &key, &req)?;
    Ok((signed.line, format!("{} step={}", facts_line("signed", &signed.facts), req.step.code())))
}

fn check(args: &[String]) -> Result<String, Rejected> {
    let f = flags(args, &["pub", "profile", "line", "step"], &["pub", "profile", "line"])?;
    let p = profile(&f)?;
    let ring = StandingKeyring::parse(&text_file(&path(&f, "pub")?, FileMode::NotWritableByOthers, 4096)?, &[])?;
    let line = bd::read_owned_file(&path(&f, "line")?, uid(), FileMode::NotWritableByOthers, MAX_LINE_FILE)?;
    let facts = bd::check_line(&line, &ring, &p, now()?)?;
    if let Some(s) = f.get("step")
        && !facts.steps.contains(&bd::Step::parse(s)?)
    {
        return Err(Rejected::new("drill_address_not_for_step"));
    }
    Ok(facts_line("line_ok", &facts))
}

fn run() -> Result<(String, Option<String>), Rejected> {
    let args: Vec<String> = std::env::args_os()
        .skip(1)
        .map(|a| a.into_string().map_err(|_| bad_args()))
        .collect::<Result<_, _>>()?;
    let (cmd, rest) = args.split_first().ok_or_else(bad_args)?;
    match cmd.as_str() {
        "keygen" => keygen(rest).map(|s| (s, None)),
        "check-profile" => check_profile(rest).map(|s| (s, None)),
        "sign" => sign(rest).map(|(line, facts)| (line, Some(facts))),
        "check" => check(rest).map(|s| (s, None)),
        _ => Err(bad_args()),
    }
}

fn main() -> ExitCode {
    if spud_sys::make_non_dumpable().is_err() {
        eprintln!("spud-block-sign result=non_dumpable_failed");
        return ExitCode::from(2);
    }
    if uid() == 0 {
        eprintln!("spud-block-sign result=refuses_root");
        return ExitCode::from(2);
    }
    match run() {
        Ok((out, facts)) => {
            let mut so = std::io::stdout().lock();
            // A signed line already ends in its newline; a result line gets one.
            let text = if out.ends_with('\n') { out } else { format!("{out}\n") };
            if so.write_all(text.as_bytes()).and_then(|()| so.flush()).is_err() {
                return ExitCode::from(2);
            }
            if let Some(f) = facts {
                eprintln!("{f}");
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("spud-block-sign result={}", e.code());
            ExitCode::from(2)
        }
    }
}
