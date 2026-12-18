//! The SpudGuard manager: bounded replay, the live manager with optional advisory model review
//! and opt-in quarantine that starts in Trial, and the loopback operator console.
#![forbid(unsafe_code)]
use clap::{Parser, Subcommand};
use spud_proto::{Value, types::Timestamp};
use spudd::{
    Error, Result,
    fixture::PinnedFixture,
    runtime::{InferenceUnavailable, Manager, ModelFixture, ReadView},
    site::SiteConfig,
};
use std::{path::PathBuf, process::ExitCode};

#[derive(Parser)]
#[command(name = "spudd", version, about = "SpudGuard manager: optional advisory model review; opt-in quarantine, starts in Trial")]
struct Args {
    #[command(subcommand)]
    command: Option<Command>,
    #[arg(long)]
    shadow: bool,
    #[arg(long, requires = "shadow")]
    input: Option<PathBuf>,
    #[arg(long, requires = "shadow")]
    output: Option<PathBuf>,
    #[arg(long, requires = "shadow")]
    models: Option<PathBuf>,
    /// Prior alerts (a directory laid out like --input) that warm detection state. Repeatable,
    /// replayed in the order given. Their events update first-seen and history state but are
    /// excluded from the report's events and from every comparison.
    #[arg(long, requires = "shadow")]
    warmup: Vec<PathBuf>,
    /// Durable detection-state file (SQLite via spud-store, created 0600 in a private directory).
    /// Restored at start, saved in batches, flushed at the end. A missing, torn or corrupt file
    /// is an explicit, counted cold start.
    #[arg(long, requires = "shadow")]
    state: Option<PathBuf>,
    /// JSON lines of known first-seen tuples ({"decoder":"sudo","srcuser":..,"location":..} or
    /// {"decoder":"ossec","location":..,"extra_data":..}) imported before the run.
    #[arg(long, requires = "shadow")]
    seed_first_seen: Option<PathBuf>,
    /// Save state after this many events (default 256).
    #[arg(long, requires = "state", default_value_t = 256)]
    state_save_events: u32,
    /// Save state after this many processing seconds (default 30).
    #[arg(long, requires = "state", default_value_t = 30)]
    state_save_secs: u64,
    /// Private site configuration (TOML; file 0600 in a 0700 directory). Without it nothing
    /// site-specific is bound: no routine bindings, so every event goes to review.
    #[arg(long, global = true)]
    site: Option<PathBuf>,
    /// Collector label for normalization. Defaults to the site file's collector.
    #[arg(long, global = true)]
    collector: Option<String>,
    #[arg(long, default_value_t = 1793664000)]
    now: i64,
}
#[derive(Subcommand)]
enum Command {
    /// What an SSH forced command runs for the harness door's driver: move frames between
    /// standard input and output and the door's socket, nothing else. Reads no settings and no
    /// state; ends when either side closes, or after a fixed time.
    DoorRelay {
        /// The door's socket (`[review.action.door] socket`).
        #[arg(long)]
        socket: PathBuf,
    },
    /// Confined forced-command SSH helper for Line 3 inspection/repair and (only with
    /// `--allow-nft`) verified `nftables` quarantine. Reads `SSH_ORIGINAL_COMMAND` and bounded
    /// standard input; writes one canonical JSON object to standard output.
    RepairDoor {
        /// Owner-only (`0700`) directory for exact-undo snapshots (absolute, no symlinks, no `..`).
        #[arg(long)]
        vault: PathBuf,
        /// Root filesystem for confined Line 3 operations (`/` on a live host).
        #[arg(long, default_value = "/")]
        root: PathBuf,
        /// Explicitly allow `spudguard-network-host nft <quarantine|release|status>`.
        #[arg(long)]
        allow_nft: bool,
        /// Path to `nft` binary (absolute, no `..`).
        #[arg(long, default_value = spudd::quarantine_engine::drivers::DEFAULT_NFT_PROGRAM)]
        nft_program: PathBuf,
        /// Override `SSH_ORIGINAL_COMMAND` for deterministic offline testing.
        #[arg(long, allow_hyphen_values = true)]
        command: Option<String>,
    },
    /// Inspect, prepare or verify an offline replacement for one serving slot.
    ModelSwap {
        #[command(subcommand)]
        operation: spudd::model_swap::Operation,
    },
    /// Check live health once, without opening manager databases.
    WatchHealth {
        #[arg(long)]
        health: PathBuf,
        #[arg(long)]
        config: PathBuf,
        /// Page for sustained loss of manager health or repeated restarts. Suppress the daily phone brief.
        #[arg(long, conflicts_with = "test_message")]
        emergency_only: bool,
        /// Send the fixed test alert through the notify publisher; read no health file.
        #[arg(long)]
        test_message: bool,
    },
    /// Rehearse upgrading on a backup of live state (see `rehearse`).
    RehearseUpgrade {
        #[arg(long)]
        state: PathBuf,
        #[arg(long)]
        site: PathBuf,
        #[arg(long)]
        scratch: PathBuf,
        #[arg(long, default_value_t = 3)]
        polls: u32,
    },
    /// Drop old backup snapshots beyond the newest N (see `backup_prune`).
    PruneBackups {
        #[arg(long)]
        out: PathBuf,
        #[arg(long)]
        keep: u32,
        #[arg(long)]
        apply: bool,
    },
    /// Run one bounded advisory review pass over existing durable replay state.
    Tick {
        #[arg(long)]
        state: PathBuf,
        #[arg(long)]
        models: Option<PathBuf>,
        /// Trusted operator SSH connection TOML, separate from model profiles.
        #[arg(long)]
        ssh_gate: Option<PathBuf>,
        /// Separately generated qualification receipts, required for custom active profiles.
        #[arg(long)]
        qualifications: Option<PathBuf>,
        #[arg(long, default_value = "")]
        fixture_set: String,
        #[arg(long, default_value_t = 1)]
        steps: u32,
    },
    /// Check operator-import integrity using an independent digest and source label.
    Replay {
        #[arg(long)]
        state: PathBuf,
        #[arg(long)]
        fixture: PathBuf,
        #[arg(long)]
        fixture_sha256: String,
        #[arg(long)]
        collector: String,
        #[arg(long)]
        now: i64,
        #[arg(long, default_value_t = 10)]
        steps: u32,
        /// Explicit model reply FIXTURE; never real inference.
        #[arg(long, requires = "model_sha256")]
        model_reply: Option<PathBuf>,
        #[arg(long, requires = "model_reply")]
        model_sha256: Option<String>,
    },
    /// Follow a live alert file. Publication and model review require separate opt-ins.
    Follow {
        /// The model service for advisory review: a qualified single-profile configuration.
        /// Calls are made only when the site file's `[review]` also sets `max_per_hour` and
        /// `permit_file`; otherwise none.
        #[arg(long)]
        models: Option<PathBuf>,
        #[arg(long, requires = "models")]
        ssh_gate: Option<PathBuf>,
        #[arg(long, requires = "models")]
        qualifications: Option<PathBuf>,
        #[arg(long, default_value = "")]
        fixture_set: String,
        #[arg(long, default_value_t = 30)]
        review_spacing_seconds: u32,
        /// Moved to the site file (`[review] max_per_hour`); refused here so that two budgets
        /// can never disagree.
        #[arg(long, hide = true)]
        review_max_per_hour: Option<u32>,
        #[arg(long, default_value_t = 900)]
        review_max_wait_seconds: u32,
        /// The alert file to follow, opened read-only (absolute path).
        #[arg(long)]
        source: PathBuf,
        /// Explicit real publication opt-in using a private notification config.
        #[arg(long)]
        publication_config: Option<PathBuf>,
        /// Private state directory named shadow-manager-*, empty on first use.
        #[arg(long)]
        state: PathBuf,
        /// Where to begin when there is no saved position: beginning or end.
        #[arg(long, default_value = "beginning")]
        start: String,
        /// Milliseconds to wait after a poll that found nothing (100..=60000).
        #[arg(long, default_value_t = 2000)]
        poll_ms: u64,
        /// Stop after this many polls. Without it, run until SIGINT or SIGTERM.
        #[arg(long)]
        polls: Option<u64>,
        /// Hours a finished case stays in the hot queue (1..=720).
        #[arg(long, default_value_t = 6)]
        hot_hours: i64,
        /// Pause reading when PSI cpu `some avg60` reaches this whole percent (1..=100).
        #[arg(long)]
        pause_cpu_pressure: Option<u8>,
        /// Pause reading when PSI memory `some avg60` reaches this whole percent (1..=100).
        #[arg(long)]
        pause_memory_pressure: Option<u8>,
        /// Pause reading when PSI io `some avg60` reaches this whole percent (1..=100).
        #[arg(long)]
        pause_io_pressure: Option<u8>,
    },
    /// Serve the operator console over a running live-shadow state directory: read-only unless
    /// sign-in and opt-in features are configured
    /// (see `live_console`). Loopback only; the bind address and token file come from the
    /// console config. The manager is never written to or kept waiting.
    Console {
        #[arg(long)]
        state: PathBuf,
        #[arg(long)]
        config: PathBuf,
    },
    /// Mint one sign-in ticket for the live console's phone sign-in (its `operator_store` in the
    /// console config), lasting ten minutes, and print it. Run over SSH as the console's account.
    /// Opens only the operator store (making its folder owner-only if missing); listens on nothing.
    ConsoleTicket {
        #[arg(long)]
        config: PathBuf,
        /// What to call the device this ticket signs in (1 to 40 characters): Settings lists the
        /// signed-in devices by these names. Without it: "device".
        #[arg(long)]
        label: Option<String>,
        /// Also draw the sign-in page's address as a QR code, with the address, the device's name
        /// and how long the ticket lasts. The ticket itself is never in the code.
        #[arg(long)]
        qr: bool,
    },
    /// Set up what unlocks the console's admin settings: with `--admin-key` a key (made with
    /// `--generate`, else read from standard input), or with `--totp` the secret of an
    /// authenticator app. Puts it in the file the console config names for it, owner-only, and
    /// says it once. Never over another without `--force`.
    #[command(group = clap::ArgGroup::new("what").required(true))]
    ConsoleAdminInit {
        #[arg(long)]
        config: PathBuf,
        /// A new authenticator secret, in `admin_totp_file`.
        #[arg(long, group = "what")]
        totp: bool,
        /// With `--totp`: also draw it as a QR code.
        #[arg(long, requires = "totp")]
        qr: bool,
        /// A new admin key, its hash in `admin_key_file`.
        #[arg(long, group = "what")]
        admin_key: bool,
        /// With `--admin-key`: make the key instead of reading one.
        #[arg(long, requires = "admin_key")]
        generate: bool,
        /// Replace the one there is.
        #[arg(long)]
        force: bool,
        /// Mint a fresh WebAuthn registration challenge for enrolling a YubiKey or passkey.
        #[arg(long, group = "what")]
        passkey_challenge: bool,
        /// Verify and pin a WebAuthn registration JSON file into `admin_passkeys_file`.
        #[arg(long, group = "what")]
        passkey_register_file: Option<PathBuf>,
        /// With `--passkey-register-file`: the challenge printed by `--passkey-challenge`.
        #[arg(long, requires = "passkey_register_file")]
        passkey_challenge_value: Option<String>,
        /// With `--passkey-register-file`: short unique id for this key (e.g. `yubikey-1`).
        #[arg(long, requires = "passkey_register_file")]
        passkey_id: Option<String>,
        /// With `--passkey-register-file`: human label shown on `/settings/passkey`.
        #[arg(long, requires = "passkey_register_file")]
        passkey_label: Option<String>,
        /// With `--passkey-register-file`: `hardware_key` (default) or `synced_passkey`.
        #[arg(long, requires = "passkey_register_file", default_value = "hardware_key")]
        passkey_kind: String,
    },
    /// End every sign-in of the live console (a lost phone). Opens only the operator store.
    ConsoleSignOutEverywhere {
        #[arg(long)]
        config: PathBuf,
    },
    /// Back up a live-shadow state directory while the manager runs (see `live_backup`).
    BackupLive {
        #[arg(long)]
        state: PathBuf,
        /// Destination directory; sealed parts already in it are not copied again.
        #[arg(long)]
        out: PathBuf,
        /// Longest wait to get into the consistent read; nothing is held while waiting.
        #[arg(long, default_value_t = 2000)]
        lock_wait_ms: u64,
        #[arg(long, default_value_t = 1000)]
        max_hold_ms: u64,
        /// Tries of the consistent read in this run; each is bounded as one is, with a pause
        /// between them for the manager to commit what waited.
        #[arg(long, default_value_t = 3)]
        hold_attempts: u32,
        /// Copy the queue, ledgers, archive and catalog only while their consistent read is held,
        /// as builds before 2026-11-26 did, instead of before it with only what changed copied in it.
        #[arg(long)]
        no_pre_copy: bool,
    },
    /// Write the decisions about sensor records observed in `[--from, --to)` (seconds since the
    /// epoch) as JSON lines to standard output. Read-only. Reads the hot evidence store only:
    /// decisions about records already sealed into parts are not listed (`agent-evidence` prints
    /// those with their records).
    AgentDecisions {
        #[arg(long)]
        state: PathBuf,
        #[arg(long)]
        from: i64,
        #[arg(long)]
        to: i64,
    },
    /// Write what the action classes would have done (shadow only; nothing ever acts) about cases
    /// decided in `[--from, --to)` (seconds since the epoch, the time decided), as JSON lines:
    /// the action and its target, for how long, the evidence digests, the decider and the undo
    /// that would have been scheduled. Read-only.
    ShadowActions {
        #[arg(long)]
        state: PathBuf,
        #[arg(long)]
        from: i64,
        #[arg(long)]
        to: i64,
    },
    /// Write the sensor records the manager stored in `[--from, --to)` (seconds since the epoch, the
    /// time it stored them), from the evidence store and from sealed parts, as JSON lines to
    /// standard output, each saying where it came from and with its decision. Read-only.
    /// `--device` keeps one device; `--digest` finds one record by its sha256 (a kept record through
    /// a small index). An expired ordinary part in the window is one line saying what it held.
    AgentEvidence {
        #[arg(long)]
        state: PathBuf,
        #[arg(long)]
        device: Option<String>,
        #[arg(long)]
        from: i64,
        #[arg(long)]
        to: i64,
        #[arg(long)]
        digest: Option<String>,
    },
    /// List every routine binding of the site with its kind, identifier and machine, and how
    /// often it matched sensor records today and in the last `--days` days (default 7, at most
    /// 35), as JSON lines. Bindings that never matched are listed too. Read-only.
    RoutineBindings {
        #[arg(long)]
        state: PathBuf,
        #[arg(long)]
        site: PathBuf,
        #[arg(long, default_value_t = 7)]
        days: i64,
    },
    /// Print the daily brief of one UTC day (default: yesterday) of a live state directory: what
    /// needs a person, what happened, deciding without a person, housekeeping, and the day
    /// before. JSON (`spudguard.daily-brief.v1`), plain words with `--text` (followed by the
    /// model's advisory digest of the day when `model-digest` stored an answer), or with `--digest`
    /// the stall checker's daily phone message for it. Read-only.
    /// `--checker-days` names the stall checker's day file (`<state_file>.days`) to include the
    /// messages it sent that day.
    DailyBrief {
        #[arg(long)]
        state: PathBuf,
        #[arg(long)]
        site: PathBuf,
        #[arg(long)]
        day: Option<String>,
        #[arg(long, conflicts_with = "digest")]
        text: bool,
        /// Print the stall checker's daily phone message for that day's brief instead (title, an
        /// empty line, body), so it can be read before `daily_digest_hour` is set.
        #[arg(long)]
        digest: bool,
        #[arg(long)]
        checker_days: Option<PathBuf>,
    },
    /// Ask a language model for a short plain-words summary of one day's brief (advisory only;
    /// see `model_digest`) and store it in `model-digests/YYYY-MM-DD.json` in the state directory,
    /// where `daily-brief --text` shows it under the brief. The day is the brief's UTC day, by
    /// default yesterday. A busy or absent model is tried again inside `--budget-seconds`, then
    /// recorded as `no_model_answer` (exit 0). Prints one JSON line of numbers and codes; with
    /// `--dry-run`, first the exact request body, and calls and writes nothing. Exits non-zero
    /// only for a local fault (state, settings).
    ModelDigest {
        #[arg(long)]
        state: PathBuf,
        #[arg(long)]
        site: PathBuf,
        /// The model's chat-completions address: a literal local IP (`http://127.0.0.1:PORT/v1`).
        #[arg(long)]
        endpoint: String,
        /// The model name to ask for.
        #[arg(long)]
        model: String,
        #[arg(long)]
        day: Option<String>,
        /// At least 4000: a thinking model given less can answer with nothing.
        #[arg(long, default_value_t = 6000)]
        max_tokens: u32,
        /// low, medium or xhigh.
        #[arg(long, default_value = "low")]
        reasoning_effort: String,
        /// The whole time allowed, from the first call to giving up (60..=14400).
        #[arg(long, default_value_t = 1200)]
        budget_seconds: u64,
        #[arg(long)]
        dry_run: bool,
    },
    /// Tell the manager beforehand about one file change on one machine (for example an
    /// upgrade of the manager program): the record of exactly that path and new content hash,
    /// stored within `--valid-seconds` (at most 900), is decided as usual and marked
    /// `announced`. Writes an owner-only note in the state directory; at most 64 live notes.
    /// A symbolic link has no content hash: announce it with `--link-target TARGET` (the
    /// absolute target the link will hold) in place of `--sha256`; exactly one of the two.
    AnnounceChange {
        #[arg(long)]
        state: PathBuf,
        #[arg(long)]
        asset: String,
        #[arg(long)]
        path: String,
        #[arg(long, required_unless_present = "link_target", conflicts_with = "link_target")]
        sha256: Option<String>,
        #[arg(long)]
        link_target: Option<String>,
        #[arg(long)]
        valid_seconds: u64,
        #[arg(long)]
        reason: String,
    },
    /// Record one check of the coordinator (the operator who runs this system day to day) about a
    /// case, in the coordinator's own inbox (`[checks] coordinator_inbox` of the site file, or
    /// `--inbox`): `--answer right`, or `--answer wrong --wrong CODE` with one of the console's
    /// codes (`needed_me`, `did_not_need_me`, `model_misread_routine`, `model_misread_worth_a_look`,
    /// `model_misread_suspicious`, `model_misread_cannot_tell`, `action_wrong`), and a short reason
    /// (at most 200 characters). Chained like the owner's inbox; never written to the owner's.
    RecordCheck {
        /// The site file naming the coordinator's inbox.
        #[arg(long, required_unless_present = "inbox", conflicts_with = "inbox")]
        site: Option<PathBuf>,
        /// The coordinator's inbox itself.
        #[arg(long)]
        inbox: Option<PathBuf>,
        #[arg(long)]
        case: String,
        #[arg(long)]
        answer: String,
        #[arg(long)]
        wrong: Option<String>,
        #[arg(long)]
        reason: String,
    },
    /// Record one look of the coordinator at a row of Needs you that is not a case, in the
    /// coordinator's second inbox (`[checks] coordinator_looks_inbox`): `--about group --day DAY
    /// --machine NAME --rule RULE` (a would-be group), `--about change --day DAY --machine NAME
    /// --path PATH --record N` (one unmatched change), or `--about brief-row --day DAY --kind
    /// high_cases|announcement_mismatches` (a day's row of the stored brief); machine, rule, path
    /// and record exactly as the page shows them. `--show` (without an answer) prints the row as
    /// it is now, read-only from the manager's stores in `--state`: its mark and count (one JSON
    /// line). With `--answer`, `--mark M` names the mark the look was made against, copied from the
    /// row as it was shown; the look is refused (`look_row_changed`) when the row's mark now is
    /// another, and a row that cannot be found is refused. Answers and reason as `record-check`.
    RecordLook {
        /// The site file naming the inbox and the machines.
        #[arg(long)]
        site: PathBuf,
        /// The row looks' inbox itself (default: the site's).
        #[arg(long)]
        inbox: Option<PathBuf>,
        /// The manager's live state directory.
        #[arg(long)]
        state: PathBuf,
        /// `group`, `change` or `brief-row`.
        #[arg(long)]
        about: String,
        /// The day, `YYYY-MM-DD` (UTC).
        #[arg(long)]
        day: String,
        #[arg(long)]
        machine: Option<String>,
        #[arg(long)]
        rule: Option<String>,
        #[arg(long)]
        path: Option<String>,
        /// A change's own record.
        #[arg(long)]
        record: Option<i64>,
        #[arg(long)]
        kind: Option<String>,
        /// Print the row as it is now and record nothing.
        #[arg(long)]
        show: bool,
        /// The row's mark the look was made against.
        #[arg(long)]
        mark: Option<String>,
        #[arg(long)]
        answer: Option<String>,
        #[arg(long)]
        wrong: Option<String>,
        #[arg(long)]
        reason: Option<String>,
    },
    /// Tell the manager beforehand that one machine's sensor is about to be restarted (installed,
    /// upgraded, reconfigured): the conditions such a restart latches on the sensor (its file
    /// watch's loss, delivery failing around the start) first and last seen within
    /// `--valid-seconds` (at most 900) plus 300 seconds are shown as "restarted as announced" and
    /// not counted as faults in the daily brief and its message. The sensor's own flag is not
    /// changed. Writes an owner-only note in the state directory; at most 64 live entries.
    AnnounceRestart {
        #[arg(long)]
        state: PathBuf,
        #[arg(long)]
        asset: String,
        #[arg(long)]
        valid_seconds: u64,
        #[arg(long)]
        reason: String,
    },
    /// Tell the manager the owner is away until `--until` (`YYYY-MM-DDTHH:MM:SSZ`, or a date for
    /// the start of that day, UTC) or for `--hours`, at most 30 days; or, with `--back`, that the
    /// owner is back now (every period still running ends). While away, the plays that are more
    /// sensitive then raise their outcome (shadow only). Away only raises: it can never lower,
    /// close or excuse anything. Writes an owner-only note in the state directory.
    AnnounceAway {
        #[arg(long)]
        state: PathBuf,
        #[arg(long, conflicts_with_all = ["hours", "back"])]
        until: Option<String>,
        #[arg(long, conflicts_with = "back")]
        hours: Option<u64>,
        #[arg(long)]
        back: bool,
        #[arg(long)]
        reason: String,
    },
    /// Announce a coming settings change of one kind (`gateway_settings` or `storage`) for a
    /// window, so a gateway settings change in it is listed daily, not told now (shadow only;
    /// never closes anything). `--done` ends the kind's running windows now. Writes an
    /// owner-only note in the state directory.
    AnnounceSettings {
        #[arg(long)]
        state: PathBuf,
        #[arg(long)]
        kind: String,
        #[arg(long, conflicts_with_all = ["hours", "done"])]
        until: Option<String>,
        #[arg(long, conflicts_with = "done")]
        hours: Option<u64>,
        #[arg(long)]
        done: bool,
        #[arg(long)]
        reason: String,
    },
    /// Check a snapshot. `--full` also re-checks every sealed part, record by record.
    VerifyBackup {
        #[arg(long)]
        snapshot: PathBuf,
        #[arg(long)]
        full: bool,
    },
    /// Offline, with the manager stopped: archive every case receipt the queue holds (line 1's
    /// forward attachments, not-screened rows and staged rows) to the state's receipt archive,
    /// check that none is left, and with `--drop-triggers` drop the four receipt triggers. For
    /// a full legacy restore (docs/OPERATIONS.md, "Case receipts: rollback").
    ReceiptDrain {
        #[arg(long)]
        state: PathBuf,
        #[arg(long)]
        drop_triggers: bool,
    },
    /// Restore a snapshot into a new state directory named shadow-manager-*.
    RestoreLive {
        #[arg(long)]
        snapshot: PathBuf,
        #[arg(long)]
        state: PathBuf,
    },
    /// Accept enrolled sensors on the address in the gateway configuration.
    Gateway {
        #[arg(long)]
        config: PathBuf,
    },
    /// Enroll a device from a local request file. Prints the request binding and writes nothing
    /// unless `--confirm` is exactly that device id.
    GatewayEnroll {
        #[arg(long)]
        config: PathBuf,
        #[arg(long)]
        request: PathBuf,
        #[arg(long)]
        confirm: Option<String>,
        /// Require the SHA-256 printed for the reviewed request file.
        #[arg(long, requires = "confirm", value_name = "HEX")]
        request_sha256: Option<String>,
    },
    /// Add source floors to active enrollments. Stop and runtime-mask the gateway unit
    /// (systemctl mask --runtime), and verify it is inactive with no main process before
    /// running. Keep it masked through recovery and until the command completes.
    /// Apply as root. Run no other registry command while a floors change is unfinished.
    /// With the gateway stopped, run `install -d -m 0700 -o root -g root <registry directory>.floors-audit`.
    /// If a configured path has a dangling symbolic link, fix the configured path first.
    /// If a foreign staging entry blocks the command, keep the gateway masked and registry writers excluded,
    /// verify and move the entry outside its directory while preserving the directory and audit,
    /// and rerun the same confirmed request.
    /// On floor_audit_directory or floor_audit_identity after an interrupted run, restore the original directory
    /// (the same inode) with mode 0700, since a newly created directory cannot recover the recorded identity.
    /// On floor_cleanup_is_input, move the named input to a path outside the command's private temporary names,
    /// then run again.
    GatewayAddFloors {
        #[arg(long)]
        config: PathBuf,
        /// Private JSON request with a devices array. Each entry has device, sources
        /// (name to low|medium|high|critical), and an optional expected_sha256 for preview.
        #[arg(long)]
        request: PathBuf,
        /// Apply the exact reviewed request. Every entry must include expected_sha256
        /// matching the current row_sha256 printed by preview.
        #[arg(long, value_name = "HEX")]
        request_sha256: Option<String>,
        #[arg(long, hide = true)]
        store_worker: bool,
    },
    /// Revoke a device. The running gateway picks the change up without a restart.
    GatewayRevoke {
        #[arg(long)]
        config: PathBuf,
        #[arg(long)]
        device: String,
    },
    /// List enrolled and revoked devices. Status, last contact, and record counts only.
    GatewayDevices {
        #[arg(long)]
        config: PathBuf,
    },
    /// Qualify one model profile for the manager's review (see `qualify`): ask it every case of
    /// a fixture set, inside the same permit and hourly budget as review (shared with the running
    /// manager through its state directory), one call at a time, and write the receipt to
    /// `--qualifications` only when every must-pass case passed and the bounds hold. Resumable:
    /// stop it at any time and start it again; a case with an answer is never asked again.
    /// Prints progress as JSON lines of numbers and codes. A busy store is waited out however
    /// long it lasts (one `store_busy` line when the wait starts, one when it ends). Runs until the run is over, or with
    /// `--once` makes at most one call and exits. With `--report FILE` or `--report-to-state`
    /// (instead of `--qualifications`) it asks every case, past a must-pass failure, inside the
    /// same permit and budget, writes the report to FILE and/or the state directory (owner-only)
    /// and prints it; no receipt is touched. A qualifying run keeps its report in the state too.
    QualifyModel {
        /// The live state directory (`shadow-manager-*`) of the manager that will review.
        #[arg(long)]
        state: PathBuf,
        /// The manager's site file: `[review]` gives the budget, the permit and the version.
        #[arg(long)]
        site: PathBuf,
        /// The model configuration the manager is started with.
        #[arg(long)]
        models: PathBuf,
        #[arg(long)]
        ssh_gate: Option<PathBuf>,
        /// The profile to qualify; by default the one profile of the `investigate` role.
        #[arg(long)]
        profile: Option<String>,
        /// The fixture set (`spudguard.verdict-eval.v1`).
        #[arg(long)]
        fixtures: PathBuf,
        /// The receipt file the manager reads with `--qualifications`. Refused with `--report`.
        #[arg(long)]
        qualifications: Option<PathBuf>,
        /// Report mode: ask every case and write the report (`spudguard.qualification-report.v1`)
        /// here, owner-only; never a receipt.
        #[arg(long)]
        report: Option<PathBuf>,
        /// Keep the report in the state directory too (`qualification/latest-report.json`,
        /// owner-only, the one before kept as `previous-report.json`), where the console reads
        /// it. A report run on its own or beside `--report`; a qualifying run always keeps its
        /// report there.
        #[arg(long)]
        report_to_state: bool,
        #[arg(long, default_value_t = 30)]
        spacing_seconds: u32,
        /// Forget this run's answers and start it again.
        #[arg(long)]
        restart: bool,
        #[arg(long)]
        once: bool,
    },
    /// Refresh the file the console's `/notifications/backlog` page shows: where each notification
    /// in a running manager's outbox stands. Reads the outbox read-only while the manager runs and
    /// replaces `--output` whole, owner-only. Sends nothing. The one printed line holds numbers and
    /// a digest only.
    NotificationBacklogRefresh {
        /// The live state directory (`shadow-manager-*`).
        #[arg(long)]
        state: PathBuf,
        /// The file to make or replace (absolute, in a private directory outside the state): the
        /// console's `notification_backlog_input`.
        #[arg(long)]
        output: PathBuf,
    },
    /// Export the cases a running manager holds, from the last `--days` days, as an unlabelled
    /// evaluation set (see `review_export`): each case's seed, the evidence exactly as the
    /// reviewer would be shown it, what the rules concluded, and a few facts for the person who
    /// labels it. At most `--max` cases, `--per-rule` per rule and `--per-machine` per machine.
    /// Reads the stores read-only while the manager runs; writes only the new owner-only file
    /// `--out` (refused if it exists). The file holds lab data; the one printed line holds
    /// numbers and codes only.
    ExportReviewCases {
        /// The live state directory (`shadow-manager-*`).
        #[arg(long)]
        state: PathBuf,
        /// The manager's site file: machine names and facts, and the review contract version.
        #[arg(long)]
        site: PathBuf,
        /// The new file to write (absolute, in a private directory outside the state).
        #[arg(long)]
        out: PathBuf,
        #[arg(long)]
        max: u32,
        #[arg(long, default_value_t = spudd::review_export::DEFAULT_DAYS)]
        days: i64,
        #[arg(long, default_value_t = spudd::review_export::DEFAULT_PER_RULE)]
        per_rule: u32,
        #[arg(long, default_value_t = spudd::review_export::DEFAULT_PER_MACHINE)]
        per_machine: u32,
        /// Most cases from our own sensors of one shape: the same rule, machine, accounts and
        /// command (evidence version 2).
        #[arg(long, default_value_t = spudd::review_export::DEFAULT_PER_SHAPE)]
        per_shape: u32,
        /// The evidence version written, 1 or 2 (default: the site's `[review] evidence_version`).
        #[arg(long, value_parser = clap::value_parser!(u8).range(1..=2))]
        evidence_version: Option<u8>,
    },
    /// Read metadata/counts from an already initialized offline state directory.
    Query {
        #[arg(long)]
        state: PathBuf,
        #[arg(long, default_value_t = 100)]
        limit: u32,
    },
    /// Write a separate derived explanation sidecar for an existing shadow report.
    /// Offline only: reads inputs read-only, never modifies originals, and runs no models,
    /// detectors, network, notifications or actions.
    ReplayExplain {
        #[arg(long)]
        report: PathBuf,
        #[arg(long)]
        annotations: Option<PathBuf>,
        #[arg(long)]
        output: PathBuf,
    },
    /// Analyze exported `spudd agent-decisions` JSONL for bounded ordered findings and write
    /// a separate private report. Offline only: reads input read-only, opens no databases,
    /// never alters live event timing, and creates no cases, model calls or actions.
    AgentSequences {
        #[arg(long)]
        input: PathBuf,
        #[arg(long)]
        output: PathBuf,
    },
    /// Queue a bounded sensor black-box pull request for an enrolled device into the gateway's
    /// pull inbox directory and record it in `agent-evidence.sqlite`.
    PullBlackbox {
        /// Manager state directory containing `agent-evidence.sqlite`.
        #[arg(long)]
        state: PathBuf,
        /// Gateway pull inbox directory (`[pull_inbox_dir]`).
        #[arg(long)]
        inbox: PathBuf,
        /// 64-hex enrolled device id.
        #[arg(long)]
        device: String,
        /// Case or incident identifier label for audit correlation.
        #[arg(long)]
        case_id: String,
        /// Window start (ms since Unix epoch).
        #[arg(long)]
        from_ms: i64,
        /// Window end (ms since Unix epoch).
        #[arg(long)]
        to_ms: i64,
        /// Comma-separated allowed sources (`net,audit,journal,fim`).
        #[arg(long, default_value = "net,audit,journal,fim")]
        sources: String,
        /// Maximum records to stage/upload.
        #[arg(long, default_value_t = 1024)]
        max_records: i64,
        /// Maximum bytes to stage/upload.
        #[arg(long, default_value_t = 2_097_152)]
        max_bytes: i64,
        /// Ticket time-to-live in seconds (60..=86400).
        #[arg(long, default_value_t = 1800)]
        ttl_seconds: u64,
    },
    /// Show the last reported black-box storage for each sensor, including used space and
    /// capacity, fill, segments, state, mode and the newest spot audit. Opens the store read-only
    /// and writes nothing.
    BlackboxStorage {
        /// Manager state directory containing `agent-evidence.sqlite`.
        #[arg(long)]
        state: PathBuf,
        /// One JSON document instead of the table.
        #[arg(long)]
        json: bool,
    },
    /// Queue a read-only black-box spot audit: a bounded pull of the last window from a sensor
    /// chosen at random (never-audited and least recently audited first) or from one named
    /// sensor. The manager checks and scans what comes back; nothing on the sensor is cleared.
    BlackboxAudit {
        /// Manager state directory containing `agent-evidence.sqlite`.
        #[arg(long)]
        state: PathBuf,
        /// Gateway pull inbox directory.
        #[arg(long)]
        pull_inbox: PathBuf,
        /// Choose the sensor at random from the operating system's random source.
        #[arg(long, conflicts_with = "device", required_unless_present = "device")]
        random: bool,
        /// 64-hex enrolled device id.
        #[arg(long)]
        device: Option<String>,
        /// The window pulled, ending now (60..=3600).
        #[arg(long, default_value_t = 1800)]
        window_seconds: u64,
        /// Maximum records to stage/upload.
        #[arg(long, default_value_t = 1024)]
        max_records: i64,
        /// Maximum bytes to stage/upload.
        #[arg(long, default_value_t = 2_097_152)]
        max_bytes: i64,
        /// Ticket time-to-live in seconds (60..=86400).
        #[arg(long, default_value_t = 1800)]
        ttl_seconds: u64,
        /// With --random: a sensor's newest storage report must be at most this old (60..=86400).
        #[arg(long, default_value_t = 600)]
        max_heartbeat_age_seconds: u64,
        /// With --random: skip sensors pulled or audited within this many seconds (0: none).
        #[arg(long, default_value_t = 0)]
        cooldown_seconds: u64,
    },
    /// Make the manager's black-box clear key in the state directory if there is none (0600)
    /// and print its public key and key id for each sensor's local `clear_key` setting. The
    /// private half is never printed. Also starts the manager's heartbeat checkpoint record.
    BlackboxClearKey {
        /// Manager state directory.
        #[arg(long)]
        state: PathBuf,
    },
    /// Issue ONE signed ticket that clears a sensor's sealed black-box segments from its
    /// oldest through `--through-segment`, after every check passes. `--dry-run` prints the
    /// checks and issues nothing. In this build every clear is refused
    /// (`clear_unavailable_unproven`): the proof that a range is safe to clear is not built yet.
    ClearBlackbox {
        /// Manager state directory (clear key and `agent-evidence.sqlite`).
        #[arg(long)]
        state: PathBuf,
        /// Gateway pull inbox directory (`[pull_inbox_dir]`).
        #[arg(long)]
        inbox: PathBuf,
        /// 64-hex enrolled device id.
        #[arg(long)]
        device: String,
        /// Last sealed segment to clear.
        #[arg(long)]
        through_segment: i64,
        /// Print the checks; issue nothing.
        #[arg(long)]
        dry_run: bool,
        /// Ticket lifetime in seconds (60..=3600).
        #[arg(long, default_value_t = 900)]
        lifetime_seconds: i64,
        /// The range may not reach into this many newest hours (at least 1).
        #[arg(long, default_value_t = 24)]
        keep_newest_hours: i64,
    },
    /// Set (`--reason`) or release (`--release`) an operator hold on a sensor's black box.
    /// A held box is never cleared.
    BlackboxHold {
        /// Manager state directory containing `agent-evidence.sqlite`.
        #[arg(long)]
        state: PathBuf,
        /// 64-hex enrolled device id.
        #[arg(long)]
        device: String,
        /// Why the box is held.
        #[arg(long, conflicts_with = "release", required_unless_present = "release")]
        reason: Option<String>,
        /// Release the hold.
        #[arg(long)]
        release: bool,
    },
}

/// Open the manager's existing evidence store read-write (never creates it).
fn open_evidence(state: &std::path::Path) -> Result<spud_store::Db> {
    spud_store::fs::check_private_dir(state).map_err(|e| Error::new(e.code()))?;
    let db_path = state.join(spudd::agent_feed::EVIDENCE_DB);
    if !db_path.try_exists()? {
        return Err(Error::new("agent_store_missing"));
    }
    spud_store::open_rw(
        &spud_store::DbPath::new(&db_path).map_err(|e| Error::new(e.code()))?,
        &spud_store::OpenOptions::rust_owned(),
    )
    .map_err(|e| Error::new(e.code()))
}
fn run(args: Args) -> Result<()> {
    let site = match &args.site {
        Some(path) => SiteConfig::load(path).inspect_err(|e| eprintln!("spudd: {e}"))?,
        None => SiteConfig::unconfigured(),
    };
    if args.shadow {
        if args.command.is_some() {
            return Err(Error::new("shadow_arguments"));
        }
        let input = args.input.ok_or(Error::new("shadow_input_required"))?;
        let output = args.output.ok_or(Error::new("shadow_output_required"))?;
        let now = Timestamp::from_secs(args.now).map_err(|e| Error::new(e.code()))?;
        let collector = args.collector.as_deref().unwrap_or(site.collector_id());
        if collector.is_empty() {
            return Err(Error::new("collector_required"));
        }
        let options = spudd::shadow::ShadowOptions {
            warmups: args.warmup,
            state: args.state,
            seed_first_seen: args.seed_first_seen,
            save_policy: spudd::detect_state::SavePolicy {
                max_events: args.state_save_events,
                max_interval_secs: args.state_save_secs,
            },
        };
        let offline_intel = spudd::opt_in_intel::OfflineIntel::open(site.intel(), now.as_f64() as i64);
        let intel_lookup: &dyn spud_intel::IntelLookup = match offline_intel.as_deref() {
            Some(intel) => intel,
            None => &spud_intel::NoIntel,
        };
        let report = spudd::shadow::run_with_options(
            &input,
            &output,
            args.models.as_deref(),
            collector,
            &site,
            now,
            intel_lookup,
            &options,
        )?;
        println!(
            "spudd: shadow_report_written events={} differences={} rejected_lines={} warmup_events={}",
            report.events.len(),
            report.differences.len(),
            report.rejected_lines.len(),
            report.warmup_events
        );
        if let Some(state) = &report.state {
            println!(
                "spudd: detect_state restored={} cold_start={} cold_starts_total={} corrupt_cold_starts_total={} saves={} save_failures={}",
                state.restored,
                state.cold_start_code.unwrap_or("none"),
                state.cold_starts_total,
                state.corrupt_cold_starts_total,
                state.saves,
                state.save_failures
            );
        }
        return Ok(());
    }
    let output = match args.command.ok_or(Error::new("offline_arguments_required"))? {
        Command::DoorRelay { socket } => return door_relay(&socket),
        Command::RepairDoor { .. } => return Err(Error::new("shadow_arguments")),
        Command::Gateway { config } => {
            let cfg = spudd::gateway_listen::Config::load(&config)?;
            spudd::gateway_listen::run_with_site(cfg, &site)?;
            print_work();
            return Ok(());
        }
        Command::GatewayEnroll { config, request, confirm, request_sha256 } => {
            return spudd::gateway_listen::gateway_enroll_with_request_sha256(
                &config,
                &request,
                confirm.as_deref(),
                request_sha256.as_deref(),
            );
        }
        Command::GatewayAddFloors { config, request, request_sha256, store_worker } => {
            if store_worker {
                return spudd::gateway_listen::gateway_add_floors_store_worker(&config);
            }
            return spudd::gateway_listen::gateway_add_floors(&config, &request, request_sha256.as_deref());
        }
        Command::GatewayRevoke { config, device } => return spudd::gateway_listen::gateway_revoke(&config, &device),
        Command::GatewayDevices { config } => {
            println!("{}", spudd::gateway_listen::gateway_devices(&config)?);
            return Ok(());
        }
        Command::BackupLive { state, out, lock_wait_ms, max_hold_ms, hold_attempts, no_pre_copy } => {
            use std::time::Duration;
            // The manager's writer waits 3 s for the store. The copy may never hold it that long.
            if !(1..=10_000).contains(&lock_wait_ms)
                || !(1..=2_500).contains(&max_hold_ms)
                || !(1..=5).contains(&hold_attempts)
            {
                return Err(Error::new("backup_arguments"));
            }
            let options = spudd::live_backup::BackupOptions {
                lock_wait: Duration::from_millis(lock_wait_ms),
                max_hold: Duration::from_millis(max_hold_ms),
                hold_attempts,
                pre_copy: !no_pre_copy,
                ..spudd::live_backup::BackupOptions::new(wall_clock()?.as_f64() as i64)
            };
            match spudd::live_backup::backup_live_attempt(&state, &out, &options) {
                Ok(report) => serde_json::to_value(report).map_err(|_| Error::new("output_encoding"))?,
                Err(stopped) => {
                    // Where it stopped, on a line of its own (names, phases and milliseconds
                    // only); the last line stays `spudd: <code>`.
                    if let Ok(line) = serde_json::to_string(&stopped.detail()) {
                        eprintln!("spudd: backup_stopped {line}");
                    }
                    return Err(stopped.error);
                }
            }
        }
        Command::Console { state, config } => return spudd::live_console::run_with_site(&state, &config, &site),
        Command::ConsoleTicket { config, label, qr } => {
            let clock = spud_console::api::system_clock();
            if qr {
                let colour = std::io::IsTerminal::is_terminal(&std::io::stdout());
                print!("{}", spudd::live_console::ticket_sheet(&config, clock, label.as_deref(), colour)?.as_str());
            } else {
                println!("{}", spudd::live_console::mint_ticket_for(&config, clock, label.as_deref())?.as_str());
            }
            return Ok(());
        }
        Command::ConsoleAdminInit {
            config,
            totp,
            qr,
            admin_key: _,
            generate,
            force,
            passkey_challenge,
            passkey_register_file,
            passkey_challenge_value,
            passkey_id,
            passkey_label,
            passkey_kind,
        } => {
            if passkey_challenge {
                print!("{}", spudd::live_console::admin_init_passkey_challenge(&config)?);
            } else if let Some(reg_file) = passkey_register_file {
                let ch = passkey_challenge_value.as_deref().ok_or(Error::new("passkey_challenge_value_required"))?;
                let id = passkey_id.as_deref().ok_or(Error::new("passkey_id_required"))?;
                let label = passkey_label.as_deref().unwrap_or(id);
                print!("{}", spudd::live_console::admin_init_passkey_register(&config, &reg_file, ch, id, label, &passkey_kind)?);
            } else {
                let colour = std::io::IsTerminal::is_terminal(&std::io::stdout());
                print!("{}", spudd::live_console::admin_init(&config, totp, qr, generate, force, colour)?.as_str());
            }
            return Ok(());
        }
        Command::ConsoleSignOutEverywhere { config } => {
            let ended = spudd::live_console::sign_out_everywhere(&config, spud_console::api::system_clock())?;
            println!("spudd: console_signed_out_everywhere sessions={ended}");
            return Ok(());
        }
        Command::AgentDecisions { state, from, to } => {
            let stdout = std::io::stdout();
            let mut out = std::io::BufWriter::new(stdout.lock());
            spudd::agent_decide::export_decisions(&state, from, to, &mut out)?;
            return Ok(());
        }
        Command::ShadowActions { state, from, to } => {
            let stdout = std::io::stdout();
            let mut out = std::io::BufWriter::new(stdout.lock());
            spudd::actions::export_shadow_actions(&state, from, to, &mut out)?;
            return Ok(());
        }
        Command::AgentEvidence { state, device, from, to, digest } => {
            let stdout = std::io::stdout();
            let mut out = std::io::BufWriter::new(stdout.lock());
            let query = spudd::agent_age::Query { device, from, to, digest };
            spudd::agent_age::export_evidence(&state, &query, &mut out)?;
            return Ok(());
        }
        Command::RoutineBindings { state, site, days } => {
            let site = SiteConfig::load(&site).map_err(|e| Error::new(e.code))?;
            let stdout = std::io::stdout();
            let mut out = std::io::BufWriter::new(stdout.lock());
            spudd::agent_decide::report_bindings(&state, &site, days, wall_clock()?.as_f64() as i64, &mut out)?;
            return Ok(());
        }
        Command::DailyBrief { state, site, day, text, digest, checker_days } => {
            let site = SiteConfig::load(&site).map_err(|e| Error::new(e.code))?;
            let stdout = std::io::stdout();
            let mut out = std::io::BufWriter::new(stdout.lock());
            spudd::daily_brief::run(
                &state,
                &site,
                day.as_deref(),
                if digest {
                    spudd::daily_brief::Form::Digest
                } else if text {
                    spudd::daily_brief::Form::Text
                } else {
                    spudd::daily_brief::Form::Json
                },
                checker_days.as_deref(),
                wall_clock()?.as_f64(),
                &mut out,
            )?;
            return Ok(());
        }
        Command::ModelDigest {
            state,
            site,
            endpoint,
            model,
            day,
            max_tokens,
            reasoning_effort,
            budget_seconds,
            dry_run,
        } => {
            if !(60..=14_400).contains(&budget_seconds) {
                return Err(Error::new("model_digest_budget"));
            }
            let site = SiteConfig::load(&site).map_err(|e| Error::new(e.code))?;
            let options = spudd::model_digest::Options {
                endpoint,
                model,
                day,
                max_tokens,
                reasoning_effort,
                pacing: spudd::model_digest::Pacing::daily(std::time::Duration::from_secs(budget_seconds)),
                dry_run,
            };
            let stdout = std::io::stdout();
            let mut out = std::io::BufWriter::new(stdout.lock());
            spudd::model_digest::run(&state, &site, &options, wall_clock()?.as_f64(), &mut out)?;
            return Ok(());
        }
        Command::NotificationBacklogRefresh { state, output } => {
            let done = spudd::live_console::refresh_notification_backlog(&state, &output, wall_clock()?.as_f64())?;
            println!("{done}");
            return Ok(());
        }
        Command::ExportReviewCases { state, site, out, max, days, per_rule, per_machine, per_shape, evidence_version } => {
            let site = SiteConfig::load(&site).map_err(|e| Error::new(e.code))?;
            let options = spudd::review_export::ExportOptions {
                max,
                days,
                per_rule,
                per_machine,
                per_shape,
                now: wall_clock()?.as_f64() as i64,
                evidence_version: evidence_version.and_then(|n| spud_ai::evidence_v2::EvidenceVersion::from_number(i64::from(n))),
            };
            let report = spudd::review_export::export_review_cases(&state, &site, &out, &options)?;
            println!("{}", report.line());
            return Ok(());
        }
        Command::QualifyModel {
            state,
            site,
            models,
            ssh_gate,
            profile,
            fixtures,
            qualifications,
            report,
            report_to_state,
            spacing_seconds,
            restart,
            once,
        } => {
            let site = SiteConfig::load(&site).map_err(|e| Error::new(e.code))?;
            let options = spudd::qualify::Options {
                state,
                models,
                ssh_gate,
                profile,
                fixtures,
                qualifications,
                report,
                report_to_state,
                spacing_seconds,
                restart,
            };
            return qualify(&options, &site, once);
        }
        Command::RecordCheck { site, inbox, case, answer, wrong, reason } => {
            let inbox = match (inbox, site) {
                (Some(inbox), _) => inbox,
                (None, Some(site)) => {
                    let site = SiteConfig::load(&site).map_err(|e| Error::new(e.code))?;
                    site.checks().coordinator_inbox.clone().ok_or_else(|| Error::new("checks_no_coordinator_inbox"))?
                }
                (None, None) => return Err(Error::new("checks_no_coordinator_inbox")),
            };
            // The owner's inbox is refused by its format: a check is never written as the owner's.
            let check = spudd::checks::NewCheck { case_id: case, answer, wrong, reason };
            let seq = spudd::checks::record(&inbox, &check, wall_clock()?.as_f64())?;
            println!("{}", serde_json::json!({"recorded": seq, "by": spudd::checks::COORDINATOR}));
            return Ok(());
        }
        Command::RecordLook {
            site, inbox, state, about, day, machine, rule, path, record, kind, show, mark, answer, wrong, reason,
        } => {
            use spudd::row_looks::{NewLook, Subject};
            let site = SiteConfig::load(&site).map_err(|e| Error::new(e.code))?;
            let day = spudd::brief_days::parse_date(&day).ok_or_else(|| Error::new("look_day_invalid"))?;
            let subject = match (about.as_str(), machine, rule, path, record, kind) {
                ("group", Some(machine), Some(rule), None, None, None) => Subject::Group { day, machine, rule },
                ("change", Some(machine), None, Some(path), Some(record), None) => Subject::Change { day, machine, path, record },
                ("brief-row", None, None, None, None, Some(kind)) => Subject::BriefRow { day, kind },
                _ => return Err(Error::new("look_subject_invalid")),
            };
            if !subject.valid() {
                return Err(Error::new("look_subject_invalid"));
            }
            let devices = site.feeds().agents.as_ref().map(|a| a.devices.clone()).unwrap_or_default();
            if show {
                if mark.is_some() || answer.is_some() || wrong.is_some() || reason.is_some() {
                    return Err(Error::new("look_show_records_nothing"));
                }
                let row = spudd::row_looks::row_now(&state, &devices, &subject)?;
                println!("{}", row.to_json(&subject));
                return Ok(());
            }
            let inbox = inbox
                .or_else(|| site.checks().coordinator_looks_inbox.clone())
                .ok_or_else(|| Error::new("checks_no_coordinator_looks_inbox"))?;
            let answer = answer.ok_or_else(|| Error::new("look_answer_missing"))?;
            let reason = reason.ok_or_else(|| Error::new("look_reason_missing"))?;
            let seen = mark.ok_or_else(|| Error::new("look_mark_missing"))?;
            let row = spudd::row_looks::row_now(&state, &devices, &subject)?;
            let look = NewLook { subject, answer, wrong, reason };
            let seq = spudd::row_looks::record(&inbox, &look, &seen, &row, wall_clock()?.as_f64())?;
            println!(
                "{}",
                serde_json::json!({"recorded": seq, "by": spudd::checks::COORDINATOR, "mark": row.mark, "count": row.count})
            );
            return Ok(());
        }
        Command::AnnounceChange { state, asset, path, sha256, link_target, valid_seconds, reason } => {
            let now = wall_clock()?.as_f64() as i64;
            if let Some(link_target) = link_target {
                let request = spudd::announce::LinkRequest {
                    asset: &asset,
                    path: &path,
                    link_target: &link_target,
                    valid_seconds,
                    reason: &reason,
                };
                let live = spudd::announce::announce_link(&state, &request, now)?;
                println!("{}", serde_json::json!({"announced": true, "live_announcements": live, "link": true}));
                return Ok(());
            }
            let request = spudd::announce::Request {
                asset: &asset,
                path: &path,
                sha256: sha256.as_deref().unwrap_or_default(),
                valid_seconds,
                reason: &reason,
            };
            let live = spudd::announce::announce(&state, &request, now)?;
            println!("{}", serde_json::json!({"announced": true, "live_announcements": live}));
            return Ok(());
        }
        Command::AnnounceRestart { state, asset, valid_seconds, reason } => {
            let request = spudd::announce_restart::Request { asset: &asset, valid_seconds, reason: &reason };
            let live = spudd::announce_restart::announce(&state, &request, wall_clock()?.as_f64() as i64)?;
            println!(
                "{}",
                serde_json::json!({"announced": true, "live_restart_announcements": live,
                                   "grace_seconds": spudd::announce_restart::GRACE_SECONDS})
            );
            return Ok(());
        }
        Command::AnnounceAway { state, until, hours, back, reason } => {
            use spudd::announce_away::{Request, announce, parse_until};
            let now = wall_clock()?.as_f64() as i64;
            let request = match (until, hours, back) {
                (_, _, true) => Request::Back { reason: &reason },
                (Some(text), None, false) => Request::Until {
                    until: parse_until(&text).ok_or(Error::new("announce_away_until"))?,
                    reason: &reason,
                },
                (None, Some(h), false) => Request::Until {
                    until: now.saturating_add(i64::try_from(h.saturating_mul(3_600)).unwrap_or(i64::MAX)),
                    reason: &reason,
                },
                _ => return Err(Error::new("announce_away_until")),
            };
            let written = announce(&state, request, now)?;
            println!(
                "{}",
                serde_json::json!({"announced": true, "away": written.away_until.is_some(),
                                   "away_until": written.away_until, "periods": written.periods})
            );
            return Ok(());
        }
        Command::AnnounceSettings { state, kind, until, hours, done, reason } => {
            use spudd::announce_settings::{Request, announce};
            let now = wall_clock()?.as_f64() as i64;
            let request = match (until, hours, done) {
                (_, _, true) => Request::Done { kind: &kind, reason: &reason },
                (Some(text), None, false) => Request::Until {
                    kind: &kind,
                    until: spudd::announce_away::parse_until(&text).ok_or(Error::new("announce_settings_until"))?,
                    reason: &reason,
                },
                (None, Some(h), false) => Request::Until {
                    kind: &kind,
                    until: now.saturating_add(i64::try_from(h.saturating_mul(3_600)).unwrap_or(i64::MAX)),
                    reason: &reason,
                },
                _ => return Err(Error::new("announce_settings_until")),
            };
            let written = announce(&state, request, now)?;
            println!(
                "{}",
                serde_json::json!({"announced": true, "kind": kind, "open_until": written.open_until,
                                   "windows": written.windows})
            );
            return Ok(());
        }
        Command::VerifyBackup { snapshot, full } => {
            serde_json::to_value(spudd::live_backup::verify_snapshot(&snapshot, full)?)
                .map_err(|_| Error::new("output_encoding"))?
        }
        Command::PullBlackbox {
            state,
            inbox,
            device,
            case_id,
            from_ms,
            to_ms,
            sources,
            max_records,
            max_bytes,
            ttl_seconds,
        } => {
            if !(60..=86_400).contains(&ttl_seconds) {
                return Err(Error::new("pull_ticket_ttl"));
            }
            let dev_id = spud_wire::ids::DeviceId::parse(&device).map_err(|e| Error::new(e.code()))?;
            let dev_str = dev_id.to_string();
            let now_ms = (wall_clock()?.as_f64() * 1000.0).floor() as i64;
            let ttl_ms = i64::try_from(ttl_seconds.saturating_mul(1000)).unwrap_or(1_800_000);
            let digest = spud_proto::digest::sha256_hex(
                format!("{dev_str}:{case_id}:{from_ms}:{to_ms}:{now_ms}").as_bytes(),
            );
            let pull_id = format!("pull-{}", digest.as_str().get(..16).unwrap_or("0"));
            let sources: Vec<String> =
                sources.split(',').map(str::trim).filter(|s| !s.is_empty()).map(str::to_owned).collect();
            let ticket = spudd::blackbox_pull::PullTicket {
                schema: spudd::blackbox_pull::PULL_TICKET_SCHEMA.to_owned(),
                device: dev_str,
                request: spud_wire::msg::BlackboxPullRequest {
                    pull_id,
                    case_id,
                    from_ms,
                    to_ms,
                    sources,
                    max_records,
                    max_bytes,
                    expires_ms: 0,
                },
                created_ms: now_ms,
                expires_ms: now_ms.saturating_add(ttl_ms),
                origin: "manual".to_owned(),
            };
            ticket.validate()?;
            spud_store::fs::check_private_dir(&state).map_err(|e| Error::new(e.code()))?;
            let db_path = state.join(spudd::agent_feed::EVIDENCE_DB);
            if !db_path.try_exists()? {
                return Err(Error::new("agent_store_missing"));
            }
            let db = spud_store::open_rw(
                &spud_store::DbPath::new(&db_path).map_err(|e| Error::new(e.code()))?,
                &spud_store::OpenOptions::rust_owned(),
            )
            .map_err(|e| Error::new(e.code()))?;
            // H5: settle expired pending pulls first, so one never blocks the sensor for good.
            spudd::blackbox_pull::publish_pending(db.conn(), &inbox, now_ms)?;
            let ticket_path = spudd::blackbox_pull::enqueue_pull(db.conn(), &inbox, &ticket, now_ms)?;
            println!(
                "{}",
                serde_json::json!({
                    "schema": ticket.schema,
                    "pull_id": ticket.request.pull_id,
                    "device": ticket.device,
                    "case_id": ticket.request.case_id,
                    "ticket_path": ticket_path,
                    "expires_ms": ticket.expires_ms,
                })
            );
            return Ok(());
        }
        Command::BlackboxStorage { state, json } => {
            spud_store::fs::check_private_dir(&state).map_err(|e| Error::new(e.code()))?;
            let devices = site.feeds().agents.as_ref().map(|a| a.devices.clone()).unwrap_or_default();
            // Read-only as the export opens the store (immutable when the manager is stopped: no
            // side file is made), the view and the newest audit in one read transaction.
            let view = spudd::blackbox_pull::audit::read_storage_view(&state, &devices)?;
            let (rows, last) = (view.sensors, view.last_audit);
            if json {
                println!(
                    "{}",
                    serde_json::json!({"schema": "spudguard.blackbox.storage.v1", "sensors": rows, "last_audit": last})
                );
            } else {
                println!("{:<16}  {:<20}  {:>15}  {:>4}  {:>8}  {:<17}  {:<18}  last_audit", "device", "label", "used/cap MiB", "%", "segments", "state", "mode");
                for r in &rows {
                    let audit = match (&r.last_audit_status, r.last_audit_ms) {
                        (Some(status), Some(ms)) => format!("{status} {} ({} findings)", spudd::blackbox_pull::audit::utc_day(ms).unwrap_or_default(), r.last_audit_findings),
                        _ => "never".to_owned(),
                    };
                    println!(
                        "{:<16}  {:<20}  {:>15}  {:>4}  {:>8}  {:<17}  {:<18}  {audit}{}{}",
                        r.device.get(..16).unwrap_or(&r.device),
                        r.label.as_deref().unwrap_or("-"),
                        format!("{}/{}", r.used_mib, r.cap_mib),
                        r.fill_percent,
                        r.segments,
                        r.state,
                        r.mode,
                        if r.held { " [held]" } else { "" },
                        if r.pending_pull { " [pull pending]" } else { "" },
                    );
                }
            }
            return Ok(());
        }
        Command::BlackboxAudit {
            state,
            pull_inbox,
            random,
            device,
            window_seconds,
            max_records,
            max_bytes,
            ttl_seconds,
            max_heartbeat_age_seconds,
            cooldown_seconds,
        } => {
            if !(60..=3_600).contains(&window_seconds) {
                return Err(Error::new("spot_audit_window"));
            }
            if !(60..=86_400).contains(&ttl_seconds) {
                return Err(Error::new("pull_ticket_ttl"));
            }
            if !(60..=86_400).contains(&max_heartbeat_age_seconds) || cooldown_seconds > 604_800 {
                return Err(Error::new("spot_audit_bounds"));
            }
            let target = match (random, device) {
                (true, None) => spudd::blackbox_pull::audit::Target::Random,
                (false, Some(d)) => spudd::blackbox_pull::audit::Target::Device(d),
                _ => return Err(Error::new("spot_audit_target")),
            };
            let ms = |s: u64| i64::try_from(s.saturating_mul(1000)).unwrap_or(i64::MAX);
            let req = spudd::blackbox_pull::audit::SpotAuditRequest {
                inbox_dir: pull_inbox,
                window_ms: ms(window_seconds),
                max_records,
                max_bytes,
                sources: spud_wire::limits::PULL_ALLOWED_SOURCES.iter().map(|s| (*s).to_owned()).collect(),
                ttl_ms: ms(ttl_seconds),
                max_heartbeat_age_ms: ms(max_heartbeat_age_seconds),
                cooldown_ms: ms(cooldown_seconds),
            };
            let now_ms = (wall_clock()?.as_f64() * 1000.0).floor() as i64;
            let devices = site.feeds().agents.as_ref().map(|a| a.devices.clone()).unwrap_or_default();
            // Every argument (inbox path and its distance from the state directory, records,
            // bytes, the device id) is checked before the store is opened or the inbox written;
            // then pending tickets are published again (H5) and the audit queued.
            let started = spudd::blackbox_pull::audit::cli_spot_audit(&state, &req, &target, &devices, now_ms)?;
            println!("{}", serde_json::to_value(&started).map_err(|_| Error::new("output_encoding"))?);
            return Ok(());
        }
        Command::BlackboxClearKey { state } => {
            let (public_key, key_id) = spudd::blackbox_clear::make_key(&state)?;
            // Checkpoints are kept from now on (the side tables exist), when a store exists.
            if let Ok(db) = open_evidence(&state) {
                spudd::blackbox_pull::ensure_side_tables(db.conn())?;
            }
            println!(
                "{}",
                serde_json::json!({ "public_key": public_key, "key_id": key_id, "key_file": spudd::blackbox_clear::CLEAR_KEY_FILE })
            );
            return Ok(());
        }
        Command::ClearBlackbox { state, inbox, device, through_segment, dry_run, lifetime_seconds, keep_newest_hours } => {
            if !(60..=3_600).contains(&lifetime_seconds) {
                return Err(Error::new("clear_lifetime"));
            }
            let keep_newest_ms = keep_newest_hours.saturating_mul(3_600_000);
            if keep_newest_ms < spudd::blackbox_clear::MIN_KEEP_NEWEST_MS {
                return Err(Error::new("clear_keep_newest"));
            }
            let req = spudd::blackbox_clear::ClearRequest {
                device: spud_wire::ids::DeviceId::parse(&device).map_err(|e| Error::new(e.code()))?,
                through_segment,
                lifetime_ms: lifetime_seconds * 1000,
                keep_newest_ms,
                heartbeat_max_age_ms: spudd::blackbox_clear::DEFAULT_HEARTBEAT_MAX_AGE_MS,
                checkpoint_gap_ms: spudd::blackbox_clear::DEFAULT_CHECKPOINT_GAP_MS,
            };
            let db = open_evidence(&state)?;
            let now_ms = (wall_clock()?.as_f64() * 1000.0).floor() as i64;
            let (plan, ticket) = if dry_run {
                let key_id = spudd::blackbox_clear::key_id(&state)?;
                (spudd::blackbox_clear::check(db.conn(), &req, &key_id, now_ms)?, None)
            } else {
                spudd::blackbox_clear::issue(db.conn(), &state, &inbox, &req, now_ms)?
            };
            let checks: Vec<_> = plan
                .checks
                .iter()
                .map(|c| serde_json::json!({ "check": c.name, "passed": c.passed, "refusal": (!c.passed).then_some(c.code) }))
                .collect();
            println!(
                "{}",
                serde_json::json!({
                    "dry_run": dry_run,
                    "passed": plan.passed(),
                    "checks": checks,
                    "issued": ticket.as_ref().map(|t| serde_json::json!({
                        "request_id": t.body.request_id,
                        "ticket_no": t.body.ticket_no,
                        "box_epoch": t.body.box_epoch,
                        "from_segment": t.body.from_segment,
                        "through_segment": t.body.through_segment,
                        "expires_ms": t.body.expires_ms,
                    })),
                })
            );
            if !dry_run && ticket.is_none() {
                return Err(Error::new(plan.checks.iter().find(|c| !c.passed).map_or("clear_refused", |c| c.code)));
            }
            return Ok(());
        }
        Command::BlackboxHold { state, device, reason, release } => {
            let dev = spud_wire::ids::DeviceId::parse(&device).map_err(|e| Error::new(e.code()))?;
            let db = open_evidence(&state)?;
            let now_ms = (wall_clock()?.as_f64() * 1000.0).floor() as i64;
            let reason = if release { None } else { reason };
            spudd::blackbox_clear::set_hold(db.conn(), &dev, reason.as_deref(), now_ms)?;
            println!("{}", serde_json::json!({ "device": dev.to_string(), "held": !release }));
            return Ok(());
        }
        Command::ReceiptDrain { state, drop_triggers } => {
            spudd::live_front::drain_receipts(&state, drop_triggers, wall_clock()?.as_f64())?
        }
        Command::RestoreLive { snapshot, state } => {
            serde_json::to_value(spudd::live_backup::restore_snapshot(&snapshot, &state)?)
                .map_err(|_| Error::new("output_encoding"))?
        }
        Command::WatchHealth { health, config, test_message, emergency_only } => {
            if !test_message && !health.is_absolute() {
                return Err(Error::new("watch_absolute_path"));
            }
            return spudd::watch_health::run_with_policy(
                &health, &config, wall_clock()?.as_f64() as u64, test_message, emergency_only,
            );
        }
        Command::RehearseUpgrade { state, site, scratch, polls } => {
            // The output always ends with one JSON line, a refusal before the rehearsal included.
            let named = site.file_name().and_then(|n| n.to_str()).map(str::to_owned);
            let report = match (SiteConfig::load(&site), spudd::rehearse::wall_now()) {
                (Err(e), _) => spudd::rehearse::RehearseReport::refused(e.code, named),
                (_, Err(e)) => spudd::rehearse::RehearseReport::refused(e.code(), None),
                (Ok(site), Ok(now)) => spudd::rehearse::rehearse_upgrade(&state, &site, &scratch, polls, now),
            };
            println!("{}", serde_json::to_string(&report).map_err(|_| Error::new("output_encoding"))?);
            if report.status != "ok" {
                return Err(Error::new(report.reason.unwrap_or("rehearse_failed")));
            }
            return Ok(());
        }
        Command::PruneBackups { out, keep, apply } => {
            let report = spudd::backup_prune::prune_backups(&out, keep, apply, spudd::backup_prune::wall_now())?;
            println!("{}", serde_json::to_string(&report).map_err(|_| Error::new("output_encoding"))?);
            return Ok(());
        }
        Command::Follow {
            source,
            models,
            ssh_gate,
            qualifications,
            fixture_set,
            review_spacing_seconds,
            review_max_per_hour,
            review_max_wait_seconds,
            publication_config,
            state,
            start,
            poll_ms,
            polls,
            hot_hours,
            pause_cpu_pressure,
            pause_memory_pressure,
            pause_io_pressure,
        } => {
            if review_max_per_hour.is_some() {
                eprintln!("spudd: the review budget is set in the site file: [review] max_per_hour");
                return Err(Error::new("review_budget_in_site_file"));
            }
            let collector = args.collector.as_deref().unwrap_or(site.collector_id());
            let start = match start.as_str() {
                "beginning" => spudd::follow::Start::Beginning,
                "end" => spudd::follow::Start::End,
                _ => return Err(Error::new("follow_start")),
            };
            if !(100..=60_000).contains(&poll_ms) || !(1..=720).contains(&hot_hours) {
                return Err(Error::new("follow_arguments"));
            }
            let pressure = {
                let limits = spudd::pressure::PressureLimits {
                    cpu: pause_cpu_pressure,
                    memory: pause_memory_pressure,
                    io: pause_io_pressure,
                };
                if limits.any_set() {
                    limits.validate()?;
                    Some(spudd::pressure::PressureSettings { limits, proc_dir: PathBuf::from("/proc/pressure") })
                } else {
                    None
                }
            };
            let options = spudd::live::LiveOptions {
                review: models.map(|models| spudd::live_review::ReviewConfig {
                    models,
                    ssh_gate,
                    qualifications,
                    fixture_set,
                    budget: spudd::live_review::Budget {
                        spacing_seconds: review_spacing_seconds,
                        // Replaced by `[review] max_per_hour` when the reviewer starts.
                        max_per_hour: site.review().max_per_hour.max(1),
                        max_wait_seconds: review_max_wait_seconds,
                    },
                }),
                source,
                publication: {
                    let publication = match publication_config {
                        Some(path) => spudd::publication::Publication::Publish(spudd::publication::load_config(&path)?),
                        None => spudd::publication::Publication::RecordOnly,
                    };
                    // A site that says live and no phone service to send with: not started.
                    spudd::publication::check_role(site.publication_role(), &publication)?;
                    publication
                },
                state,
                start,
                hot_seconds: hot_hours * 3600,
                headroom_events: spudd::live::DEFAULT_HEADROOM_EVENTS,
                seal_batch_records: spudd::live::DEFAULT_SEAL_BATCH_RECORDS,
                pressure,
            };
            return follow(options, &site, collector, poll_ms, polls);
        }
        Command::Replay { state, fixture, fixture_sha256, collector, now, steps, model_reply, model_sha256 } => {
            let now = Timestamp::from_secs(now).map_err(|e| Error::new(e.code()))?;
            if !(1..=spudd::runtime::MAX_STEPS).contains(&steps) {
                return Err(Error::new("invalid_step_budget"));
            }
            let fixture = PinnedFixture::load(&fixture, &fixture_sha256, &collector)?;
            let mut model: Box<dyn spud_ai::inference::transport::InferenceTransport> =
                match (model_reply, model_sha256) {
                    (Some(path), Some(hash)) => Box::new(ModelFixture::load(&path, &hash)?),
                    (None, None) => Box::new(InferenceUnavailable),
                    _ => return Err(Error::new("model_fixture_arguments")),
                };
            let mut manager = Manager::open(&state)?.with_enrollment(site.enrollment().clone());
            let ack = manager.replay(&fixture, now)?;
            let mut detection = manager.detection_review()?;
            let review = manager.review(model.as_mut(), &mut detection, now, steps)?;
            serde_json::json!({"schema": spudd::VERSION,"ack":ack,"review":review,
                "health": manager.health()?, "outbox":manager.outbox(100)?,
                "real_publication_verified":false,"phone_delivery_verified":false,"execution":"none"})
        }
        Command::Tick { state, models, ssh_gate, qualifications, fixture_set, steps } => {
            use spud_ai::{
                inference::router::HttpReview,
                profiles::{Config, Qualifications, Registry, Role},
            };
            if !(1..=spudd::runtime::MAX_STEPS).contains(&steps) {
                return Err(Error::new("invalid_step_budget"));
            }
            let models = models.ok_or(Error::new("http_model_not_configured"))?;
            let config = Config::load(&models)?;
            let receipts = match qualifications {
                Some(path) => Qualifications::load(&path)?,
                None => Qualifications::default(),
            };
            let registry = Registry::new(config, &receipts, &fixture_set)?;
            let gate = ssh_gate.as_deref().map(spud_ai::inference::ssh_process::GateConnection::load).transpose()?;
            // The gate's pinned host keys and its identity file are checked before this run uses them.
            if let Some(gate) = &gate {
                spudd::model_permit::GateFiles::of(gate).check().map_err(Error::new)?;
            }
            let mut model = HttpReview::with_gate(registry, Role::Investigate, rustls::RootCertStore::empty(), gate)?;
            for warning in model.health_warnings() {
                eprintln!("spudd: {warning}");
            }
            // Never initialize new state from a timer invocation.
            ReadView::open(&state)?;
            let mut manager = Manager::open(&state)?.with_enrollment(site.enrollment().clone());
            let seconds = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_err(|_| Error::new("invalid_clock"))?
                .as_secs();
            let now = Timestamp::from_secs(i64::try_from(seconds).map_err(|_| Error::new("invalid_clock"))?)
                .map_err(|e| Error::new(e.code()))?;
            let mut detection = manager.detection_review()?;
            let review = manager.review(&mut model, &mut detection, now, steps)?;
            // Each finish commits synchronously to the existing durable queue.
            println!(
                "{}",
                serde_json::json!({"schema": spudd::VERSION, "review": review,
                "execution": "none", "publication": "none"})
            );
            if review.incomplete > 0 {
                return Err(Error::new("inference_unavailable"));
            }
            return Ok(());
        }
        Command::Query { state, limit } => {
            // Refuse creation for the read-only command; Manager::open only resumes marker state.
            if !state.join("OFFLINE-ONLY").try_exists()? {
                return Err(Error::new("offline_state_missing"));
            }
            let manager = ReadView::open(&state)?;
            let cases = manager.cases(i64::from(limit))?;
            // CLI emits only digests, codes, severity and counts, never source/model text.
            let cases: Vec<Value> = cases
                .get("cases")
                .and_then(Value::as_array)
                .into_iter()
                .flatten()
                .map(|c| {
                    Value::Object(
                        ["event_id", "state", "attempts", "detector_severity"]
                            .into_iter()
                            .filter_map(|key| c.get(key).map(|v| (key.to_owned(), v.clone())))
                            .collect(),
                    )
                })
                .collect();
            serde_json::json!({"schema":spudd::VERSION,"offline_only":true,"cases":cases,
                "outbox":manager.outbox(limit)?,"detection":manager.detection(limit)?,"wire_health":manager.verified_health()?,"execution":"none"})
        }
        Command::ModelSwap { operation } => spudd::model_swap::run(operation)?,
        Command::ReplayExplain { report, annotations, output } => {
            let sidecar = spudd::replay_explain::run(&report, annotations.as_deref(), &output)?;
            println!("{}", sidecar.status_line());
            return Ok(());
        }
        Command::AgentSequences { input, output } => {
            let report = spudd::agent_sequences::run(&input, &output)?;
            println!("{}", report.status_line());
            return Ok(());
        }
    };
    println!("{}", serde_json::to_string(&output).map_err(|_| Error::new("output_encoding"))?);
    Ok(())
}
fn wall_clock() -> Result<Timestamp> {
    Timestamp::now().map_err(|e| Error::new(e.code()))
}
/// Seconds between steps while no call is possible.
const QUALIFY_WAIT_SECONDS: u64 = 20;

/// Run a qualification until it is over (or one step with `once`), printing progress.
fn qualify(options: &spudd::qualify::Options, site: &SiteConfig, once: bool) -> Result<()> {
    use spudd::qualify::{Qualifier, Step};
    let now = || wall_clock().map(|t| t.as_f64());
    // One line when a wait for a busy store starts and one when the store is used again.
    let watch: spudd::qualify::StoreWatch = Box::new(|change| match change {
        spudd::qualify::StoreWait::Waiting => {
            println!("{}", serde_json::json!({"qualify": "waiting", "reason": "store_busy"}));
        }
        spudd::qualify::StoreWait::Through { waited_seconds } => {
            println!("{}", serde_json::json!({"qualify": "waited", "reason": "store_busy", "waited_seconds": waited_seconds}));
        }
    });
    let mut run = Qualifier::open_watched(options, site, now()?, watch)?;
    println!("{}", serde_json::json!({"qualify": "open", "fixture_set": run.fixture_set(), "calls_needed": run.calls_needed()}));
    let mut last_wait: Option<&'static str> = None;
    loop {
        let t = now()?;
        match run.step(t)? {
            Step::Done(judgement) => {
                let passed = judgement.pass.is_some();
                println!("{}", spudd::qualify::describe(&judgement, run.fixture_set()));
                return if passed { Ok(()) } else { Err(Error::new("qualification_failed")) };
            }
            Step::Reported(report) => {
                let t = &report.totals;
                println!(
                    "{}",
                    serde_json::json!({"qualify": "reported", "fixture_set": run.fixture_set(), "receipt_written": false,
                                       "asked": t.asked, "answered": t.answered, "passed": t.passed, "failed": t.failed,
                                       "would_have_passed": report.would_have_passed})
                );
                print!("{}", report.render_text());
                return Ok(());
            }
            Step::Asked { ask, got, kept } => {
                last_wait = None;
                let progress = run.progress(now()?)?;
                println!(
                    "{}",
                    serde_json::json!({"qualify": "asked", "case_number": ask.position + 1, "version": ask.version.number(),
                                       "answer": got, "kept": kept, "progress": progress})
                );
                if once {
                    return Ok(());
                }
            }
            Step::NotAsked { ask, reason } => {
                last_wait = None;
                println!("{}", serde_json::json!({"qualify": "not_asked", "case_number": ask.position + 1,
                                                   "version": ask.version.number(), "reason": reason}));
                if once {
                    return Ok(());
                }
            }
            Step::Waiting("store_busy") => {
                // Told once by the watch above; the reason waited for before is told again after.
                last_wait = None;
                if once {
                    return Ok(());
                }
                std::thread::sleep(run.store_pause());
            }
            Step::Waiting(reason) => {
                if last_wait != Some(reason) || once {
                    let progress = run.progress(t)?;
                    println!("{}", serde_json::json!({"qualify": "waiting", "reason": reason, "progress": progress}));
                    last_wait = Some(reason);
                }
                if once {
                    return Ok(());
                }
                std::thread::sleep(std::time::Duration::from_secs(QUALIFY_WAIT_SECONDS));
            }
        }
    }
}

/// `spudd door-relay`: frames between standard input and output and the door's socket, until
/// either side closes. The whole process ends after `door_relay::LIFE_SECONDS` whatever it is
/// waiting for.
fn door_relay(socket: &std::path::Path) -> Result<()> {
    use spudd::live_action::door_relay::{LIFE_SECONDS, relay};
    std::thread::Builder::new().name("spudd-relay-life".into()).spawn(|| {
        std::thread::sleep(std::time::Duration::from_secs(LIFE_SECONDS));
        eprintln!("spudd: door_relay life_limit");
        std::process::exit(3);
    })?;
    let (mut input, mut output) = (std::io::stdin().lock(), std::io::stdout().lock());
    match relay(socket, &mut input, &mut output) {
        Ok(_) => Ok(()),
        Err(error) => {
            eprintln!("spudd: door_relay {error}");
            std::process::exit(2);
        }
    }
}

/// Poll until told to stop. Upkeep runs every 30 seconds and whenever the store is full.
/// Door requests answered in one turn of the loop, at most (one connection sends one at a time).
const DOOR_REQUESTS_PER_TURN: usize = 4;

fn follow(
    options: spudd::live::LiveOptions,
    site: &SiteConfig,
    collector: &str,
    poll_ms: u64,
    polls: Option<u64>,
) -> Result<()> {
    use std::time::{Duration, Instant};
    use tokio::signal::unix::{SignalKind, signal};
    let state = options.state.clone();
    let mut live = spudd::live::Live::open(options, site, collector, wall_clock()?)?;
    let runtime = live.build_runtime()?;
    live.note_poll_ms(poll_ms);
    // The harness door's socket, only with its settings: its thread moves frames, and the
    // requests are answered here, in this loop.
    live.start_door_transport();
    let door_wake = live.door_wake();
    let outcome: Result<()> = runtime.block_on(async {
        let mut terminate = signal(SignalKind::terminate())?;
        let mut interrupt = signal(SignalKind::interrupt())?;
        let mut last_upkeep: Option<Instant> = None;
        let mut done = 0u64;
        loop {
            let report = live.poll(wall_clock()?)?;
            live.door_pump(wall_clock()?, DOOR_REQUESTS_PER_TURN)?;
            // A pause for want of room is followed by upkeep at once, because upkeep is what makes
            // room. A pause for host pressure is not: then upkeep keeps its half-minute rhythm.
            let needs_room = report.paused && !live.standing_back();
            if needs_room || last_upkeep.is_none_or(|at| at.elapsed() >= Duration::from_secs(30)) {
                live.upkeep(wall_clock()?)?;
                last_upkeep = Some(Instant::now());
            }
            done = done.saturating_add(1);
            if polls.is_some_and(|limit| done >= limit) {
                return Ok(());
            }
            let wait = if report.idle || report.paused { poll_ms } else { 0 };
            let door = async {
                match &door_wake {
                    Some(wake) => wake.notified().await,
                    None => std::future::pending().await,
                }
            };
            // An answer can arrive between normal polls. Keep the original poll deadline:
            // collecting it neither polls inputs nor starts another review or upkeep pass.
            let delay = tokio::time::sleep(Duration::from_millis(wait));
            tokio::pin!(delay, door);
            loop {
                tokio::select! {biased;
                    _ = terminate.recv() => return Ok(()),
                    _ = interrupt.recv() => return Ok(()),
                    _ = live.wait_for_front_answer() => live.collect_front_answer(wall_clock()?)?,
                    _ = &mut door => break,
                    _ = &mut delay => break,
                }
            }
        }
    });
    // Save detection state and a last health record even when the loop stopped on an error.
    let closed = live.upkeep(wall_clock()?).and_then(|_| live.close(wall_clock()?));
    outcome?;
    closed?;
    println!("spudd: follow_stopped health={}", spudd::live::health_path(&state).display());
    print_work();
    Ok(())
}
/// One line with this process's own work counters, for measurement ([`spud_wire::meter`]).
fn print_work() {
    if let Ok(line) = serde_json::to_string(&spud_wire::meter::snapshot()) {
        println!("spudd: work {line}");
    }
}
fn main() -> ExitCode {
    if let Some(exit) = spud_console::network_reader_entry() {
        return exit;
    }
    let args = match Args::try_parse() {
        Ok(args) => args,
        Err(e) if matches!(e.kind(), clap::error::ErrorKind::DisplayHelp | clap::error::ErrorKind::DisplayVersion) => {
            print!("{e}");
            return ExitCode::SUCCESS;
        }
        Err(_) => {
            eprintln!("spudd: offline_arguments_required");
            return ExitCode::from(2);
        }
    };
    if !args.shadow
        && let Some(Command::RepairDoor { vault, root, allow_nft, nft_program, command }) = args.command
    {
        let cfg = spudd::quarantine_engine::repair_door::RepairDoorConfig {
            vault,
            root,
            allow_nft,
            nft_program,
            command,
        };
        return spudd::quarantine_engine::repair_door::run_cli(&cfg);
    }
    match run(args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("spudd: {}", e.code());
            ExitCode::from(2)
        }
    }
}
