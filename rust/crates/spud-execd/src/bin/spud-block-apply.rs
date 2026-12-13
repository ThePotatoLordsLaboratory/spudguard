//! `spud-block-apply`: root oneshot for Stage A3 `BlockAddress` (see `spud_execd::blockapply`).
//! Started by its path unit when a request appears in the spool; handles every waiting request
//! once and exits. Reads no environment and opens no network connection. Its only arguments are
//! `--breaker status|init|reset`, for root at a terminal, which handle no request.
#![forbid(unsafe_code)]
use spud_execd::blockapply as ba;
use spud_proto::Rejected;
use std::io::Write;
use std::path::Path;
use std::process::ExitCode;

/// The state blocks need: the state directory, the single-use journal, the day caps (pruned),
/// and the clock. Any failure here refuses every block and never stops an unblock.
fn open_state(custody: &ba::Custody) -> Result<(spud_execd::journal::NonceJournal, ba::DayCaps, i64), Rejected> {
    custody.check_dir(Path::new(ba::STATE_DIR), "state_custody")?;
    let nonces_dir = Path::new(ba::STATE_DIR).join("nonces");
    let caps_dir = Path::new(ba::STATE_DIR).join("caps");
    custody.check_dir(&nonces_dir, "state_custody")?;
    let nonces = spud_execd::journal::NonceJournal::open(&nonces_dir)?;
    let caps = ba::DayCaps::open(&caps_dir, custody)?;
    let now = now()?;
    caps.prune(now.div_euclid(86_400))?;
    Ok((nonces, caps, now))
}

fn now() -> Result<i64, Rejected> {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(|_| Rejected::new("clock_before_epoch"))?
        .as_secs();
    i64::try_from(secs).map_err(|_| Rejected::new("clock_out_of_range"))
}

fn run() -> Result<Vec<ba::Outcome>, Rejected> {
    if std::env::args_os().len() != 1 {
        return Err(Rejected::new("no_arguments_accepted"));
    }
    if nix::unistd::geteuid().as_raw() != 0 {
        return Err(Rejected::new("root_required"));
    }
    let custody = ba::Custody::ROOT;
    // The spool first: a spool that fails custody is never read, whatever else is wrong. It is
    // the only failure that stops an unblock.
    custody.check_dir(Path::new(ba::SPOOL_DIR), "spool_custody")?;
    let mut opened = open_state(&custody);
    let time_trusted = now().is_ok_and(ba::read_time_trusted);
    // A machine without its identity or keys can still unblock: those failures refuse every
    // block (an empty key ring verifies nothing) but never stop an unblock.
    let machine = ba::read_machine().unwrap_or_default();
    let keys = ba::read_keys().unwrap_or_default();
    let never = ba::read_never_list();
    let state = match opened.as_mut() {
        Ok((nonces, caps, started)) => Ok(ba::BlockState { started: *started, clock: Box::new(now), nonces, caps }),
        Err(e) => Err(*e),
    };
    let mut ctx = ba::Context {
        machine: &machine,
        switch: spud_execd::hostblock::read_switch(),
        keys: &keys,
        time_trusted,
        never: &never,
        state,
    };
    // Each outcome reaches the journal the moment it is known, not at the end of the run.
    let mut emit = |o: &ba::Outcome| {
        let mut out = std::io::stdout().lock();
        let _ = writeln!(out, "{}", o.line());
        let _ = out.flush();
    };
    let mut gate = ba::read_breaker();
    let backend = &mut ba::BlockNftProcess;
    ba::run_spool_guarded(Path::new(ba::SPOOL_DIR), &custody, &mut ctx, backend, &mut emit, gate.as_mut())
}

fn main() -> ExitCode {
    if spud_sys::make_non_dumpable().is_err() {
        eprintln!("spud-block-apply result=non_dumpable_failed");
        return ExitCode::from(2);
    }
    let mut args = std::env::args_os().skip(1);
    if let (Some("--breaker"), Some(verb), None) =
        (args.next().as_deref().and_then(|s| s.to_str()), args.next(), args.next())
    {
        return match ba::console_breaker(verb.to_str().unwrap_or_default()) {
            Ok(line) => {
                println!("{line}");
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("spud-block-apply result={}", e.code());
                ExitCode::from(2)
            }
        };
    }
    match run() {
        Ok(outcomes) => {
            // Any request entry still left in the spool (an unblock kept for retry or a failed
            // discard): wait before exiting, so the path unit (which starts the next run as soon
            // as this one ends while a `*.req` entry remains) retries every two seconds and stays
            // under its trigger and start limits.
            if outcomes.iter().any(|o| o.kept) {
                std::thread::sleep(std::time::Duration::from_millis(ba::RETRY_BACKOFF_MS));
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("spud-block-apply result={}", e.code());
            ExitCode::from(2)
        }
    }
}
