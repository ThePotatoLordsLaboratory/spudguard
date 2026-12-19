//! Every setting the manager runs with, written for the console (`settings.json` in the live
//! state directory) and read back by the console's reader ([`read`]).
//!
//! The console is a separate process and must not open the site file, so the manager writes
//! what it runs with: at start, and again whenever what it would write differs from what it last
//! wrote (or the file is gone). Like `health.json` the file is replaced by renaming a finished
//! file into place, owner-only, so a reader sees the old file or the new one, never half of one.
//!
//! What it lists ([`snapshot`]): every setting of the site file the manager reads, the options of
//! the command that started it, the numbers built into this build that decide what it does, and
//! the stall checker's settings, which live in the checker's own file and are only named here
//! ("set in the stall checker's file"). Each setting is grouped as the console's Settings page
//! groups them ([`spud_console::settings::Group`]) and carries a stable id, its key where it is
//! kept, a plain name, one or two plain sentences, the value and the default in words, whether
//! they differ, what is allowed, whether a change needs a restart (every setting here does: the
//! manager reads them once when it starts), whether it is one of the common ones (four outside
//! the models), whether it is a closing or action switch (off, in trial or for real) and a
//! caution where a wrong value is dangerous.
//!
//! **A secret is never written.** A setting marked secret is written as `"set"` or `null`, never
//! its value or the file it is kept in; the reader turns any value of a secret into "set" again.
//! The manager reads no secret itself here: the phone service's topic and token are files only
//! the sending step opens.

use crate::Result;
use serde_json::{Value as Json, json};
use spud_console::live::LiveReading;
pub use spud_console::settings::Settings;
use spud_console::settings::{Acting, Group, GroupSettings, ModelLine, Place, SETTINGS_NOT_SUPPLIED, Setting, Value};
use std::path::{Path, PathBuf};

/// The file in the live state directory.
pub const SETTINGS_FILE: &str = "settings.json";
/// Its schema.
pub const SCHEMA: &str = "spudguard.manager-settings.v1";
/// Largest file the reader takes.
pub const MAX_FILE_BYTES: u64 = 512 * 1024;
/// Most settings the reader takes.
pub const MAX_SETTINGS: usize = 1024;
/// Named machines listed one by one, at most (the agents input names at most 64).
pub const MAX_MACHINES: usize = 64;
/// The longest text written for one value, name or sentence.
const MAX_TEXT: usize = 300;
/// The build's commit, when the build sets `SPUDGUARD_BUILD_COMMIT`. No dependency: only the
/// compiler's own `option_env!`.
pub const BUILD_COMMIT: Option<&str> = option_env!("SPUDGUARD_BUILD_COMMIT");

/// What the manager was started with besides the site file.
#[derive(Clone, Debug, Default)]
pub struct Started {
    /// The alert file followed (`--source`).
    pub source: Option<PathBuf>,
    /// `--start`: `"beginning"` or `"end"`.
    pub start: Option<&'static str>,
    /// `--poll-ms`.
    pub poll_ms: Option<u64>,
    /// `--hot-hours`, in seconds.
    pub hot_seconds: Option<i64>,
    /// The pressure limits (`--pause-*-pressure`), whole percent.
    pub pressure: [Option<u8>; 3],
    /// The model service's options (`--models` and the ones that need it).
    pub review: Option<StartedReview>,
    /// The phone service (`--publication-config`), when real messages are sent.
    pub phone: Option<StartedPhone>,
}

/// The model service's command-line options.
#[derive(Clone, Debug, Default)]
pub struct StartedReview {
    pub models: PathBuf,
    pub ssh_gate: Option<PathBuf>,
    pub qualifications: Option<PathBuf>,
    pub fixture_set: String,
    pub spacing_seconds: u32,
    pub max_wait_seconds: u32,
}

/// What the manager knows of the phone service: never the topic or the token, only whether
/// their files are named.
#[derive(Clone, Debug, Default)]
pub struct StartedPhone {
    pub server: String,
    pub topic_set: bool,
    pub token_set: bool,
    pub host_labels: bool,
}

impl Started {
    /// From the live loop's options.
    pub fn of(options: &crate::live::LiveOptions) -> Self {
        let phone = match &options.publication {
            crate::publication::Publication::RecordOnly => None,
            crate::publication::Publication::Publish(config) => Some(StartedPhone {
                server: config.server.clone(),
                topic_set: !config.topic_file.as_os_str().is_empty(),
                token_set: config.token_file.is_some(),
                host_labels: config.brief_host_labels,
            }),
        };
        let pressure =
            options.pressure.as_ref().map(|p| [p.limits.cpu, p.limits.memory, p.limits.io]).unwrap_or_default();
        Started {
            source: Some(options.source.clone()),
            start: Some(match options.start {
                crate::follow::Start::Beginning => "beginning",
                crate::follow::Start::End => "end",
            }),
            poll_ms: None,
            hot_seconds: Some(options.hot_seconds),
            pressure,
            review: options.review.as_ref().map(|r| StartedReview {
                models: r.models.clone(),
                ssh_gate: r.ssh_gate.clone(),
                qualifications: r.qualifications.clone(),
                fixture_set: r.fixture_set.clone(),
                spacing_seconds: r.budget.spacing_seconds,
                max_wait_seconds: r.budget.max_wait_seconds,
            }),
            phone,
        }
    }
}

// ------------------------------------------------------------------- words

fn cut(text: &str) -> String {
    let plain: String = text.chars().map(|c| if c.is_control() { ' ' } else { c }).collect();
    if plain.chars().count() <= MAX_TEXT {
        return plain;
    }
    let mut out: String = plain.chars().take(MAX_TEXT - 1).collect();
    out.push('…');
    out
}

fn plural(n: u64, one: &str, many: &str) -> String {
    if n == 1 { format!("1 {one}") } else { format!("{n} {many}") }
}

/// Seconds in the largest whole unit: "15 minutes", "6 hours", "7 days", "45 seconds".
pub fn seconds_words(s: u64) -> String {
    if s != 0 && s.is_multiple_of(86_400) {
        plural(s / 86_400, "day", "days")
    } else if s != 0 && s.is_multiple_of(3_600) {
        plural(s / 3_600, "hour", "hours")
    } else if s != 0 && s.is_multiple_of(60) {
        plural(s / 60, "minute", "minutes")
    } else {
        plural(s, "second", "seconds")
    }
}

/// Bytes in the largest whole binary unit: "8 GiB", "64 MiB", "512 bytes".
pub fn bytes_words(b: u64) -> String {
    const UNITS: [(u64, &str); 4] = [(1 << 40, "TiB"), (1 << 30, "GiB"), (1 << 20, "MiB"), (1 << 10, "KiB")];
    for (size, unit) in UNITS {
        if b != 0 && b.is_multiple_of(size) {
            return format!("{} {unit}", b / size);
        }
    }
    plural(b, "byte", "bytes")
}

fn millis_words(ms: u64) -> String {
    if ms.is_multiple_of(1000) { seconds_words(ms / 1000) } else { format!("{:.1} seconds", ms as f64 / 1000.0) }
}

fn on_off(on: bool) -> &'static str {
    if on { "on" } else { "off" }
}

fn path_words(p: &Path) -> String {
    p.to_string_lossy().into_owned()
}

fn words(text: impl AsRef<str>) -> Value {
    Value::Words(cut(text.as_ref()))
}

// --------------------------------------------------------------- a setting

/// One setting being built. Every flag starts at the manager's usual: in the site file, a
/// restart to change, not common, not secret, not a switch.
struct S(Setting);

impl S {
    fn new(id: &str, key: &str, name: &str, what: &str) -> Self {
        S(Setting {
            id: id.to_owned(),
            key: cut(key),
            place: Place::SiteFile,
            name: cut(name),
            what: cut(what),
            value: Value::NotSet,
            default: Value::NotSet,
            differs: false,
            allowed: None,
            restart: true,
            common: false,
            caution: None,
            secret: false,
            acting: None,
            line: None,
            change: None,
            last_change: None,
        })
    }
    fn place(mut self, place: Place) -> Self {
        self.0.place = place;
        self
    }
    /// The value and default in words; differs when the words differ.
    fn value(mut self, value: Value, default: Value) -> Self {
        self.0.differs = value != default;
        self.0.value = value;
        self.0.default = default;
        self
    }
    /// Value and default for a built-in number: never differs.
    fn fixed(self, text: impl AsRef<str>) -> Self {
        let v = words(text);
        self.place(Place::BuiltIn).value(v.clone(), v)
    }
    fn allowed(mut self, text: &str) -> Self {
        self.0.allowed = Some(cut(text));
        self
    }
    fn common(mut self) -> Self {
        self.0.common = true;
        self
    }
    fn caution(mut self, text: &str) -> Self {
        self.0.caution = Some(cut(text));
        self
    }
    fn secret(mut self) -> Self {
        self.0.secret = true;
        self
    }
    fn acting(mut self, acting: Acting) -> Self {
        self.0.acting = Some(acting);
        self
    }
    fn line(mut self, line: ModelLine) -> Self {
        self.0.line = Some(line);
        self
    }
    fn done(self) -> Setting {
        self.0
    }
}

fn opt_path(p: Option<&Path>) -> Value {
    p.map_or(Value::NotSet, |p| words(path_words(p)))
}

fn opt_secs(value: Option<u64>, default: u64) -> (Value, Value) {
    (words(seconds_words(value.unwrap_or(default))), words(seconds_words(default)))
}

// --------------------------------------------------------------- the list

/// Every setting the manager runs with, in the console's groups.
pub fn snapshot(site: &crate::site::SiteConfig, started: &Started) -> Settings {
    let groups = vec![
        GroupSettings { group: Group::Machines, settings: machines(site) },
        GroupSettings { group: Group::Inputs, settings: inputs(site, started) },
        GroupSettings { group: Group::Cases, settings: cases(site) },
        GroupSettings { group: Group::Models, settings: models(site, started) },
        GroupSettings { group: Group::Actions, settings: actions(site) },
        GroupSettings { group: Group::Messages, settings: messages(site, started) },
        GroupSettings { group: Group::Keeping, settings: keeping(site, started) },
        GroupSettings { group: Group::Access, settings: access(site) },
        GroupSettings { group: Group::Display, settings: Vec::new() },
        GroupSettings { group: Group::About, settings: about(site) },
    ];
    Settings { groups }
}

fn machines(site: &crate::site::SiteConfig) -> Vec<Setting> {
    let agents = site.feeds().agents.as_ref();
    let devices: Vec<&crate::agent_decide::DeviceName> =
        agents.map(|a| a.devices.values().collect()).unwrap_or_default();
    let mut out = vec![
        S::new(
            "machines.collector",
            "[collector] id",
            "Collector name",
            "The name the older system's alerts carry for this site. The manager reads only alerts that carry it.",
        )
        .value(if site.collector_id().is_empty() { Value::NotSet } else { words(site.collector_id()) }, Value::NotSet)
        .caution("A wrong name makes the manager pass over every alert of the older system.")
        .done(),
        S::new(
            "machines.manager_name",
            "[collector] manager",
            "Older manager's name",
            "The name of the older system's manager, as its alerts give it.",
        )
        .value(if site.manager_name().is_empty() { Value::NotSet } else { words(site.manager_name()) }, Value::NotSet)
        .done(),
        S::new(
            "machines.older_hosts",
            "[[host]]",
            "Machines named for the older alerts",
            "Plain names for the machines the older system reports on, used in cases and the daily brief.",
        )
        .value(words(plural(site.host_count() as u64, "machine", "machines")), words("none"))
        .done(),
    ];
    let names: Vec<&str> = devices.iter().map(|d| d.name.as_str()).collect();
    let sensors = if names.is_empty() {
        words("none")
    } else {
        words(format!("{}: {}", plural(names.len() as u64, "machine", "machines"), names.join(", ")))
    };
    out.push(
        S::new(
            "machines.sensors",
            "[feeds.agents.devices]",
            "Machines with sensors",
            "The machines whose sensors deliver records, each by the name your site file gives it.",
        )
        .value(sensors, words("none"))
        .common()
        .done(),
    );
    let protected = devices.iter().filter(|d| d.protected).count() as u64;
    out.push(
        S::new(
            "machines.protected",
            "[feeds.agents.devices] protected",
            "Protected machines",
            "A case on a protected machine is never closed without you, whatever the closing rules say.",
        )
        .value(words(plural(protected, "machine", "machines")), words("0 machines"))
        .caution("Taking the mark off a machine lets its cases close without you.")
        .done(),
    );
    if let Some(agents) = agents {
        for (device, d) in agents.devices.iter().take(MAX_MACHINES) {
            let role = d.role.as_deref().unwrap_or("not given");
            let mut value = format!(
                "agent {}, role {role}, {}, {}",
                d.agent_id,
                if d.protected { "protected" } else { "not protected" },
                if d.address.is_some() { "address given" } else { "no address" }
            );
            // Said only when held, so the value of a machine that is not held stays as before.
            if let Some(reason) = d.held.as_deref().filter(|r| crate::agent_decide::held_reason_ok(r)) {
                value.push_str(&format!(", held back on purpose ({reason})"));
            }
            out.push(
                S::new(&format!("machines.device.{}", d.agent_id), &format!("[feeds.agents.devices.\"{device}\"]"),
                    &format!("Machine {}", d.name), "How the site file names this machine's sensor, what kind of machine it is and whether it is protected.")
                    .value(words(value), words(format!("agent {}, role not given, not protected, no address", d.agent_id)))
                    .done(),
            );
        }
    }
    let (v, def) =
        opt_secs(agents.and_then(|a| a.silent_after_seconds), crate::agent_watch::DEFAULT_SILENT_AFTER_SECONDS);
    out.push(
        S::new(
            "machines.silent_after",
            "[feeds.agents] silent_after_seconds",
            "Quiet before a sensor counts as silent",
            "How long a named machine's sensor may deliver nothing before the stall checker tells you.",
        )
        .value(if agents.is_some() { v } else { Value::NotSet }, def)
        .allowed("5 minutes to 7 days")
        .done(),
    );
    let fold = agents.map(|a| a.fold.unwrap_or(true));
    out.push(
        S::new("machines.fold", "[feeds.agents] fold", "Fold related records into one case",
            "Records of one machine that belong together become one case. Off: every record that reaches an alerting rule is its own case.")
            .value(fold.map_or(Value::NotSet, |f| words(on_off(f))), words("on"))
            .allowed("on or off")
            .done(),
    );
    let (v, def) = opt_secs(agents.and_then(|a| a.reorder_seconds), crate::agent_decide::DEFAULT_REORDER_SECONDS);
    out.push(
        S::new(
            "machines.reorder",
            "[feeds.agents] reorder_seconds",
            "Wait for late records",
            "How long a record waits for older records of the same machine before the rules judge it.",
        )
        .value(if agents.is_some() { v } else { Value::NotSet }, def)
        .allowed(&format!("0 to {}", seconds_words(crate::agent_decide::MAX_REORDER_SECONDS)))
        .done(),
    );
    let rules = site.routine().rules();
    let bindings = (rules.session.len()
        + rules.admin_ssh.len()
        + rules.admin_sudo.len()
        + rules.audit_host.len()
        + rules.service_sudo.len()
        + usize::from(rules.integration.is_some())) as u64;
    out.push(
        S::new("machines.routine", "[routine]", "Routine bindings",
            "Exact accounts, addresses, commands and fingerprints you approved as routine. What matches one is kept as routine, not shown as a case.")
            .value(words(plural(bindings, "binding", "bindings")), words("0 bindings"))
            .caution("A binding wider than meant hides real activity as routine.")
            .done(),
    );
    out
}

fn input_path(id: &str, key: &str, name: &str, what: &str, path: Option<&Path>) -> Setting {
    S::new(id, key, name, what).value(opt_path(path), Value::NotSet).allowed("an absolute path, or not set").done()
}

fn inputs(site: &crate::site::SiteConfig, started: &Started) -> Vec<Setting> {
    let feeds = site.feeds();
    let agents = feeds.agents.as_ref();
    let mut out = vec![
        S::new("inputs.alerts", "--source", "The older system's alert file",
            "The alert file the manager follows, opened read-only.")
            .place(Place::CommandLine)
            .value(opt_path(started.source.as_deref()), Value::NotSet)
            .done(),
        S::new("inputs.start", "--start", "Where reading begins the first time",
            "On a new state, read the alert file from its beginning or only what comes after the start.")
            .place(Place::CommandLine)
            .value(started.start.map_or(Value::NotSet, words), words("beginning"))
            .allowed("beginning or end")
            .done(),
        S::new("inputs.poll", "--poll-ms", "Wait after a quiet read",
            "How long the manager waits before reading again when nothing new came in.")
            .place(Place::CommandLine)
            .value(started.poll_ms.map_or(Value::NotSet, |ms| words(millis_words(ms))), words("2 seconds"))
            .allowed("0.1 to 60 seconds")
            .done(),
        input_path("inputs.sensors", "[feeds.agents] path", "Sensor records",
            "The gateway's export of the sensors' records. Absent: no sensor records are read.", agents.map(|a| a.path.as_path())),
        input_path("inputs.sensors_ack", "[feeds.agents] ack", "Where the manager confirms sensor records",
            "The file in which the manager tells the gateway how far it has stored.", agents.map(|a| a.ack.as_path())),
        S::new("inputs.sensors_max_records", "[feeds.agents] max_records", "Sensor records kept before reading pauses",
            "Reading sensor records pauses, and you are told, when the store holds this many.")
            .value(
                agents.map_or(Value::NotSet, |a| words(a.max_records.unwrap_or(crate::agent_feed::DEFAULT_MAX_RECORDS).to_string())),
                words(crate::agent_feed::DEFAULT_MAX_RECORDS.to_string()),
            )
            .done(),
        S::new("inputs.sensors_max_bytes", "[feeds.agents] max_bytes", "Sensor store size before reading pauses",
            "Reading sensor records pauses, and you are told, when the store is this large.")
            .value(
                agents.map_or(Value::NotSet, |a| words(bytes_words(a.max_bytes.unwrap_or(crate::agent_feed::DEFAULT_MAX_BYTES)))),
                words(bytes_words(crate::agent_feed::DEFAULT_MAX_BYTES)),
            )
            .done(),
        input_path("inputs.router", "[feeds.unifi] path", "Router events",
            "The router's event file, read as an extra input. Absent: not read.", feeds.unifi.as_ref().map(|i| i.path.as_path())),
        input_path("inputs.storage", "[feeds.truenas] path", "Storage audit events",
            "The storage server's audit file, read as an extra input. Absent: not read.", feeds.truenas.as_ref().map(|i| i.path.as_path())),
        S::new("inputs.storage_endpoints", "[feeds.truenas] endpoints", "Storage addresses named",
            "The storage server's own addresses, so its events are told apart.")
            .value(
                feeds.truenas.as_ref().map_or(Value::NotSet, |n| words(plural(n.endpoints.len() as u64, "address", "addresses"))),
                Value::NotSet,
            )
            .done(),
        input_path("inputs.flow", "[feeds.flow] path", "Network flow alerts",
            "The flow collector's alert file, read as an extra input. Absent: not read.", feeds.flow.as_ref().map(|i| i.path.as_path())),
        S::new("inputs.new_path_start", "[feeds.*] new_path_start", "Where a file an input never read begins",
            "When the router, storage or flow input is pointed at a file it never read: from the first line (the default), or from the file's current end so that what is already in it is not admitted again. A file an input read before always continues where it stopped.")
            .value(
                {
                    let at_end: Vec<&str> = [
                        ("router", feeds.unifi.as_ref().and_then(|i| i.new_path_start.as_deref())),
                        ("storage", feeds.truenas.as_ref().and_then(|i| i.new_path_start.as_deref())),
                        ("flow", feeds.flow.as_ref().and_then(|i| i.new_path_start.as_deref())),
                        ("router settings", feeds.gateway_settings.as_ref().and_then(|i| i.new_path_start.as_deref())),
                        ("storage inventory", feeds.truenas_inventory.as_ref().and_then(|i| i.new_path_start.as_deref())),
                        ("storage audit", feeds.truenas_middleware.as_ref().and_then(|i| i.new_path_start.as_deref())),
                        ("DNS counters", feeds.dns_counters.as_ref().and_then(|i| i.new_path_start.as_deref())),
                        ("storage audit context", feeds.truenas_audit_context.as_ref().and_then(|i| i.new_path_start.as_deref())),
                        ("gateway context", feeds.gateway_context.as_ref().and_then(|i| i.new_path_start.as_deref())),
                    ]
                    .into_iter()
                    .filter(|(_, v)| *v == Some("end"))
                    .map(|(n, _)| n)
                    .collect();
                    if at_end.is_empty() { words("from the first line") } else { words(format!("from the end: {}", at_end.join(", "))) }
                },
                words("from the first line"),
            )
            .allowed("beginning or end, per input")
            .done(),
        input_path("inputs.netsensor", "[feeds.netsensor] path", "Network sensor records",
            "The network sensor's records, kept as context for one machine's cases. Absent: not read.", feeds.netsensor.as_ref().map(|n| n.path.as_path())),
        input_path("inputs.gateway_settings", "[feeds.gateway_settings] path", "Router settings records",
            "The router's daily settings read: a change of forwards, UPnP, WAN IPv6, intrusion mode or remote management is judged by the playbooks in shadow. Absent: not read.",
            feeds.gateway_settings.as_ref().map(|i| i.path.as_path())),
        input_path("inputs.truenas_inventory", "[feeds.truenas_inventory] path", "Storage inventory records",
            "The storage server's hourly inventory: snapshot tasks gone, snapshots older than their schedule and free space jumps, judged in shadow. Absent: not read.",
            feeds.truenas_inventory.as_ref().map(|i| i.path.as_path())),
        input_path("inputs.truenas_middleware", "[feeds.truenas_middleware] path", "Storage audit records",
            "The storage server's sign-ins and watched calls (deletes, users, keys, settings), judged in shadow. Absent: not read.",
            feeds.truenas_middleware.as_ref().map(|i| i.path.as_path())),
        input_path("inputs.dns_counters", "[feeds.dns_counters] path", "DNS counters records",
            "Hourly DNS counts per machine (no names); an hour far over the machine's learned high is listed daily, in shadow. Absent: not read.",
            feeds.dns_counters.as_ref().map(|i| i.path.as_path())),
        input_path("inputs.truenas_audit_context", "[feeds.truenas_audit_context] path", "Storage audit context records",
            "Who did each storage audit event (account, program, address) and how often it repeats, shown beside the event; it closes and rates nothing. Absent: not read.",
            feeds.truenas_audit_context.as_ref().map(|i| i.path.as_path())),
        input_path("inputs.gateway_context", "[feeds.gateway_context] path", "Gateway event context records",
            "Whether a firewall block looks like a late reply between our own machines, and the gateway's own title for a class we do not name, shown beside the event; nothing is dropped or rated. Absent: not read.",
            feeds.gateway_context.as_ref().map(|i| i.path.as_path())),
        S::new("inputs.geoip_dir", "[geoip] dir", "Offline GeoIP databases (.mmdb)",
            "A local folder of MaxMind-format databases (city or country, and ASN) read once and read-only, so the defender lines see the country, city and network owner of every address beside the built-in scope, IANA RIR and port tables. No lookup ever leaves this machine. Absent: the built-in tables alone.")
            .value(words(site.geoip().describe()), words("Not configured (built-in IP scope, IANA RIR & port tables active; zero network lookups)"))
            .allowed("an absolute path, or not set")
            .done(),
    ];
    out.push(
        S::new("inputs.stale_after", "[feeds.*] stale_after_seconds", "Inputs counted stale after",
            "How long each file input may go without new data before health, the stall checker and the daily brief say it is not being watched. Not set: that input is not judged for freshness.")
            .value(
                {
                    let limits: Vec<String> = [
                        ("router", feeds.unifi.as_ref().and_then(|i| i.stale_after_seconds)),
                        ("storage", feeds.truenas.as_ref().and_then(|i| i.stale_after_seconds)),
                        ("flow", feeds.flow.as_ref().and_then(|i| i.stale_after_seconds)),
                        ("agents", feeds.agents.as_ref().and_then(|i| i.stale_after_seconds)),
                        ("network sensor", feeds.netsensor.as_ref().and_then(|i| i.stale_after_seconds)),
                        ("router settings", feeds.gateway_settings.as_ref().and_then(|i| i.stale_after_seconds)),
                        ("storage inventory", feeds.truenas_inventory.as_ref().and_then(|i| i.stale_after_seconds)),
                        ("storage audit", feeds.truenas_middleware.as_ref().and_then(|i| i.stale_after_seconds)),
                        ("DNS counters", feeds.dns_counters.as_ref().and_then(|i| i.stale_after_seconds)),
                        ("storage audit context", feeds.truenas_audit_context.as_ref().and_then(|i| i.stale_after_seconds)),
                        ("gateway context", feeds.gateway_context.as_ref().and_then(|i| i.stale_after_seconds)),
                    ]
                    .into_iter()
                    .filter_map(|(n, v)| v.map(|v| format!("{n} {}", seconds_words(v))))
                    .collect();
                    if limits.is_empty() { words("not set") } else { words(limits.join(", ")) }
                },
                words("not set"),
            )
            .allowed(&format!(
                "{} to {} seconds, per input",
                crate::feeds::MIN_FEED_STALE_AFTER_SECONDS,
                crate::feeds::MAX_FEED_STALE_AFTER_SECONDS
            ))
            .done(),
    );
    out.push(
        S::new("inputs.receiver_health", "[feeds.*] receiver_health", "Inputs judged quiet by their receiver",
            "For the router, storage or flow input: the file its receiver publishes about itself. Past its limit, an input whose receiver runs and heard something within the limit is quiet, not stale. Not set: judged by its own file alone.")
            .value(
                {
                    let named: Vec<&str> = [
                        ("router", feeds.unifi.as_ref().is_some_and(|i| i.receiver_health.is_some())),
                        ("storage", feeds.truenas.as_ref().is_some_and(|i| i.receiver_health.is_some())),
                        ("flow", feeds.flow.as_ref().is_some_and(|i| i.receiver_health.is_some())),
                    ]
                    .into_iter()
                    .filter(|(_, set)| *set)
                    .map(|(n, _)| n)
                    .collect();
                    if named.is_empty() { words("not set") } else { words(named.join(", ")) }
                },
                words("not set"),
            )
            .allowed("the receiver's published file, beside stale_after_seconds")
            .done(),
    );
    let f = site.freshness();
    out.push(
        S::new("inputs.status_files", "[[freshness.status]]", "Status files and their maximum ages",
            "Status files the manager depends on, each with the age past which it is out of date. One may be the storage collector's health record, whose credentials' days left join the dates below.")
            .value(words(plural(f.status.len() as u64, "file", "files")), words(plural(0, "file", "files")))
            .allowed(&format!("at most {}", crate::freshness::MAX_STATUS))
            .done(),
    );
    out.push(
        S::new("inputs.dated_items", "[[freshness.expiry]]", "Dates when credentials run out",
            "Credentials, certificates and tokens with the date they run out. Listed in the daily brief from 30 days before, a warning from 14, told now from 3.")
            .value(words(plural(f.expiry.len() as u64, "item", "items")), words(plural(0, "item", "items")))
            .allowed(&format!("at most {}", crate::freshness::MAX_EXPIRY))
            .done(),
    );
    out.push(
        S::new("inputs.jobs", "[[freshness.job]]", "Declared jobs and how often they run",
            "Jobs such as backups, each with its period and a file its run rewrites. Overdue when the file did not change within the period and its grace (6 hours unless set).")
            .value(words(plural(f.job.len() as u64, "job", "jobs")), words(plural(0, "job", "jobs")))
            .allowed(&format!("at most {}", crate::freshness::MAX_JOBS))
            .done(),
    );
    out.push(input_path("inputs.dns", "[feeds.dns] snapshot", "DNS server summary",
        "The DNS receiver's summary snapshot (dns-context.json): query counts per address and claims of which device held it, shown as context only. Absent: not read.",
        feeds.dns.as_ref().map(|d| d.snapshot.as_path())));
    if let Some(d) = &feeds.dns {
        out.push(
            S::new(
                "inputs.dns_stale_after",
                "[feeds.dns] stale_after_seconds",
                "DNS summary counted stale after",
                "A summary older than this is shown as stale, in health and in a case's evidence.",
            )
            .value(
                words(seconds_words(d.stale_after_seconds)),
                words(seconds_words(crate::dns_context::DEFAULT_STALE_AFTER_SECONDS)),
            )
            .allowed(&format!(
                "{} to {} seconds",
                crate::dns_context::MIN_STALE_AFTER_SECONDS,
                crate::dns_context::MAX_STALE_AFTER_SECONDS
            ))
            .done(),
        );
    }
    if let Some(n) = &feeds.netsensor {
        out.push(
            S::new(
                "inputs.netsensor_records",
                "[feeds.netsensor] max_records",
                "Network sensor records kept",
                "The most network sensor records kept as context.",
            )
            .value(
                words(n.max_records.unwrap_or(crate::net_context::DEFAULT_MAX_RECORDS).to_string()),
                words(crate::net_context::DEFAULT_MAX_RECORDS.to_string()),
            )
            .allowed(&format!("1 to {}", crate::net_context::MAX_MAX_RECORDS))
            .done(),
        );
        out.push(
            S::new(
                "inputs.netsensor_bytes",
                "[feeds.netsensor] max_bytes",
                "Network sensor text kept",
                "The most text of network sensor records kept as context.",
            )
            .value(
                words(bytes_words(n.max_bytes.unwrap_or(crate::net_context::DEFAULT_MAX_BYTES))),
                words(bytes_words(crate::net_context::DEFAULT_MAX_BYTES)),
            )
            .allowed(&format!("1 MiB to {}", bytes_words(crate::net_context::MAX_MAX_BYTES)))
            .done(),
        );
    }
    if !feeds.netsensors.is_empty() {
        out.push(
            S::new(
                "inputs.netsensors_extra",
                "[[feeds.netsensors]]",
                "Additional network sensors",
                "Extra per-host network sensor record streams read beside [feeds.netsensor], each with its own cursor.",
            )
            .value(words(plural(feeds.netsensors.len() as u64, "sensor", "sensors")), words("0 sensors"))
            .allowed(&format!("at most {}", crate::net_context::MAX_EXTRA_NETSENSORS))
            .done(),
        );
    }
    let mut alert_sensors: Vec<String> = Vec::new();
    let mut default_sensors: Vec<String> = Vec::new();
    if let Some(n) = feeds.netsensor.as_ref() {
        alert_sensors.push(format!("primary ({}): {}", n.agent_id, if n.enable_alerts { "on" } else { "off" }));
        default_sensors.push(format!("primary ({}): off", n.agent_id));
    }
    for n in &feeds.netsensors {
        alert_sensors.push(format!("{}: {}", n.agent_id, if n.enable_alerts { "on" } else { "off" }));
        default_sensors.push(format!("{}: off", n.agent_id));
    }
    if !alert_sensors.is_empty() {
        out.push(
            S::new(
                "inputs.netsensor_alerts",
                "[feeds.netsensor] / [[feeds.netsensors]] enable_alerts",
                "Network sensor wire anomaly alerts",
                "Promotes outdated encryption, sudden probe bursts, failed DNS lookup spikes, and HTTP proxy tunnels into cases per configured network sensor.",
            )
            .value(words(alert_sensors.join("; ")), words(default_sensors.join("; ")))
            .allowed("true or false, per network sensor")
            .done(),
        );
    }
    let drift_promoted: Vec<&str> = [
        ("router settings", feeds.gateway_settings.as_ref().is_some_and(|i| i.promote_high_impact_to_cases)),
        ("DNS counters", feeds.dns_counters.as_ref().is_some_and(|i| i.promote_high_impact_to_cases)),
    ]
    .into_iter()
    .filter(|(_, on)| *on)
    .map(|(n, _)| n)
    .collect();
    if !drift_promoted.is_empty() {
        out.push(
            S::new(
                "inputs.record_feed_promotion",
                "[feeds.*] promote_high_impact_to_cases",
                "Unannounced drift promoted to cases",
                "Promotes unannounced router security changes and DNS lookup spikes from observation records into cases instead of leaving them shadow-only.",
            )
            .value(words(drift_promoted.join(", ")), words("off"))
            .allowed("true or false, per record feed")
            .done(),
        );
    }
    let flow = site.flow();
    out.push(
        S::new(
            "inputs.flow_networks",
            "[flow] network",
            "Networks the flow detector knows",
            "Your networks by name, in the order the flow detector matches them.",
        )
        .value(words(plural(flow.network.len() as u64, "network", "networks")), words("0 networks"))
        .done(),
    );
    out.push(
        S::new(
            "inputs.flow_admins",
            "[flow] admins",
            "Administrator workstations",
            "Addresses of the machines you administer from, which the flow detector expects to reach everything.",
        )
        .value(words(plural(flow.admins.len() as u64, "address", "addresses")), words("0 addresses"))
        .caution("An address listed here that is not yours is trusted by the flow detector.")
        .done(),
    );
    out.push(
        S::new(
            "inputs.flow_gateway_subnets",
            "[flow] gateway_subnets",
            "Networks behind the flow exporter",
            "What the gateway that exports flows routes between. Empty: coverage of a pair is not known.",
        )
        .value(words(plural(flow.gateway_subnets.len() as u64, "network", "networks")), words("0 networks"))
        .done(),
    );
    if !flow.dns_servers.is_empty() {
        out.push(
            S::new(
                "inputs.flow_dns_servers",
                "[flow] dns_servers",
                "Authorized local DNS servers",
                "Internal DNS resolvers excluded from rogue-DNS and DoH/DoT bypass detection.",
            )
            .value(words(plural(flow.dns_servers.len() as u64, "server", "servers")), words("0 servers"))
            .done(),
        );
    }
    if flow.detect_doh_dot_bypass {
        out.push(
            S::new(
                "inputs.flow_doh_dot_bypass",
                "[flow] detect_doh_dot_bypass",
                "Encrypted & rogue DNS bypass detection",
                "Flags LAN hosts querying public DoH/DoT resolvers or external port-53 servers instead of your local DNS servers.",
            )
            .value(words("on"), words("off"))
            .allowed("true or false")
            .done(),
        );
    }
    if flow.detect_c2_beaconing {
        out.push(
            S::new(
                "inputs.flow_c2_beaconing",
                "[flow] detect_c2_beaconing",
                "Periodic C2 beaconing detection",
                "Flags internal hosts contacting an external destination at suspiciously regular intervals.",
            )
            .value(words("on"), words("off"))
            .allowed("true or false")
            .done(),
        );
    }
    let names = ["cpu", "memory", "io"];
    let plain = ["processor", "memory", "disk"];
    for ((name, plain), limit) in names.iter().zip(plain).zip(started.pressure) {
        out.push(
            S::new(&format!("inputs.pause_{name}"), &format!("--pause-{name}-pressure"), &format!("Pause reading under {plain} pressure"),
                &format!("Reading pauses while the host's {plain} pressure (the share of the last minute spent waiting) is at least this. Not set: never paused for it."))
                .place(Place::CommandLine)
                .value(limit.map_or(Value::NotSet, |p| words(format!("{p}%"))), Value::NotSet)
                .allowed("1% to 100%, or not set")
                .done(),
        );
    }
    out
}

/// The closing classes in plain words: code, name, what it closes.
const CLOSING: [(&str, &str, &str); 4] = [
    (
        "site_binding",
        "Close what matched a site binding",
        "Closes as clean a case that matched, exactly, a routine binding you approved.",
    ),
    (
        "repeat_of_closed",
        "Close a repeat of a case already handled",
        "Closes as clean a case that repeats one judged in the last week: same machine, rule and addresses, no more severe.",
    ),
    (
        "model_expected",
        "Close what a model called expected",
        "Closes as clean a low case every reviewing model called expected activity with high confidence. Not before a model passes its check.",
    ),
    (
        "unreviewed_after_a_day",
        "Close what nobody looked at in a day",
        "Closes as incomplete, never as clean, a low or medium case nobody reviewed within a day.",
    ),
];

/// Sensor cases' mode in words, as the Settings page says it.
pub(crate) fn cases_mode_words(mode: crate::agent_decide::CasesMode) -> &'static str {
    match mode {
        crate::agent_decide::CasesMode::Off => "off: sensor records are kept as evidence only",
        crate::agent_decide::CasesMode::Shadow => "in trial: decided and recorded, no case made",
        crate::agent_decide::CasesMode::On => "on: cases are made and you are told",
    }
}

fn cases(site: &crate::site::SiteConfig) -> Vec<Setting> {
    let agents = site.feeds().agents.as_ref();
    let mode = agents.map_or(crate::agent_decide::CasesMode::Off, |a| a.cases);
    let mode_words = cases_mode_words(mode);
    let mut out = vec![
        S::new(
            "cases.from_sensors",
            "[feeds.agents] cases",
            "Cases from sensor records",
            "Whether the sensors' records are judged by the rules and made into cases.",
        )
        .value(words(mode_words), words("off: sensor records are kept as evidence only"))
        .allowed("off, shadow (trial) or on")
        .caution("On makes cases from every sensor and sends phone messages for them.")
        .done(),
    ];
    for (code, name, what) in CLOSING {
        out.push(
            S::new(&format!("cases.closing.{code}"), &format!("closing class {code}"), name, what)
                .fixed(CLOSING_TRIAL)
                .acting(Acting::Trial)
                .caution("For real, it closes cases without you. A class goes live only by its own evidence and a new build.")
                .done(),
        );
    }
    out.push(
        S::new("cases.go_live_floor", "closing go-live floor", "Decisions a closing rule needs before it may go live",
            "A closing rule stays in trial until it has made at least this many would-close decisions, besides its days and your agreed samples.")
            .fixed(format!("{} decisions", crate::closing::GO_LIVE_MIN_WOULD_CLOSE))
            .done(),
    );
    let caps = site.closing();
    out.push(
        S::new("cases.closing.cap_per_machine", "[closing] max_per_machine_per_day", "Closings a day on one machine",
            "Past this many would-close decisions on one machine in a day, the rest would be held for you. In trial it is counted and shown in the brief; it closes nothing.")
            .value(words(caps.max_per_machine_per_day.to_string()), words(crate::closing_caps::DEFAULT_PER_MACHINE.to_string()))
            .allowed(&format!("1 to {}", crate::closing_caps::MAX_CAP))
            .done(),
    );
    out.push(
        S::new("cases.closing.cap_per_pattern", "[closing] max_per_pattern_per_day", "Closings a day of one rule",
            "Past this many would-close decisions of one rule, on any machine, in a day, the rest would be held for you. In trial it is counted and shown in the brief; it closes nothing.")
            .value(words(caps.max_per_pattern_per_day.to_string()), words(crate::closing_caps::DEFAULT_PER_PATTERN.to_string()))
            .allowed(&format!("1 to {}", crate::closing_caps::MAX_CAP))
            .done(),
    );
    out.push(
        S::new("cases.closing.daily_sample", "closing daily sample", "Would-closes set aside for you each day",
            "Each day a few of the day's would-close decisions are chosen at random for a person to check. The draw is recorded; a day with nothing to draw says so.")
            .fixed(format!("{} a day", spud_cases::autoclose::policy::SAMPLES_PER_DAY))
            .done(),
    );
    let checks = site.checks();
    let on = |b: bool| if b { "on" } else { "off" };
    out.push(
        S::new("cases.checks.count_owner", "[checks] count_owner", "Your checks count towards a closing going live",
            "Whether your answers in the console about a would-close the daily sample drew count towards that closing going live. An answer that disagrees always counts against, whatever this says.")
            .value(words(on(checks.count_owner)), words("off"))
            .allowed("on or off")
            .done(),
    );
    out.push(
        S::new("cases.checks.count_coordinator", "[checks] count_coordinator", "The coordinator's checks count towards a closing going live",
            "Whether the coordinator's checks (recorded with spudd record-check) count, and only for the closings named below. Each week a few are set aside for you to confirm; one you disagree with stops the coordinator's checks counting for that closing until you lift it.")
            .value(words(on(checks.count_coordinator)), words("off"))
            .allowed("on or off")
            .done(),
    );
    out.push(
        S::new("cases.checks.coordinator_classes", "[checks] coordinator_classes", "Closings the coordinator's checks may count for",
            "Only the lowest-risk closing may be named: unreviewed_after_a_day (closes as incomplete, never as clean). The others are refused.")
            .value(
                if checks.coordinator_classes.is_empty() { words("none") } else { words(checks.coordinator_classes.join(", ")) },
                words("none"),
            )
            .allowed("none, or unreviewed_after_a_day")
            .done(),
    );
    out.push(
        S::new(
            "cases.checks.coordinator_inbox",
            "[checks] coordinator_inbox",
            "The coordinator's check inbox",
            "Where spudd record-check writes the coordinator's checks. It is never the console's inbox.",
        )
        .value(opt_path(checks.coordinator_inbox.as_deref()), Value::NotSet)
        .done(),
    );
    out.push(
        S::new("cases.checks.coordinator_looks_inbox", "[checks] coordinator_looks_inbox", "The coordinator's look inbox for rows",
            "Where spudd record-look writes the coordinator's looks at rows that are not cases (would-be groups, unmatched changes, a day's rows of the brief). Not set: no such look is read. A manager older than 2026-11-28 refuses a site file that has it: take it out before going back.")
            .value(opt_path(checks.coordinator_looks_inbox.as_deref()), Value::NotSet)
            .done(),
    );
    out.push(
        S::new(
            "cases.checks.brake_sample",
            "[checks] brake_sample_per_week",
            "The coordinator's checks you confirm each week",
            "How many of the coordinator's counted checks are set aside each week for you to confirm.",
        )
        .value(words(checks.brake_sample().to_string()), words(crate::checks::DEFAULT_BRAKE_SAMPLE.to_string()))
        .allowed(&format!("1 to {}", crate::checks::MAX_BRAKE_SAMPLE))
        .done(),
    );
    // Detection the owner turned on: listed only then, so a site without it is as before.
    let detection = site.detection();
    if detection.enable_agentic_correlation {
        out.push(
            S::new("cases.detection.agentic", "[detection] enable_agentic_correlation", "Cases from machine-speed behaviour",
                "Makes a case when one address tries many services or consoles within seconds, or turns failed logins into a further step within minutes. Evidence only: nothing is blocked.")
                .value(words("on"), words("off"))
                .allowed("true or false")
                .done(),
        );
    }
    if detection.enable_internal_canary_alerts {
        out.push(
            S::new("cases.detection.canary", "[detection] enable_internal_canary_alerts", "Alerts from planted decoys",
                "Makes a high case when a decoy file or port a sensor watches is touched by anything not declared harmless. Evidence only: nothing is blocked.")
                .value(words("on"), words("off"))
                .allowed("true or false")
                .done(),
        );
    }
    if detection.enable_cross_source_chains {
        out.push(
            S::new("cases.detection.chains", "[detection] enable_cross_source_chains", "Cases from the steps of an intrusion",
                "Makes or raises a case when sensor records from one machine show steps of an intrusion, such as an odd login, a program and a change, within half an hour. Evidence only: nothing is blocked.")
                .value(words("on"), words("off"))
                .allowed("true or false")
                .done(),
        );
    }
    if detection.enable_ingest_burst_rollup {
        out.push(
            S::new("cases.detection.rollup", "[detection] enable_ingest_burst_rollup", "Exact counts of a flood",
                "Counts bursts of sensor records in the health record, serious ones apart. It only counts: no record or case is folded, held back or dropped.")
                .value(words("on"), words("off"))
                .allowed("true or false")
                .done(),
        );
    }
    if detection.enable_shell_ast {
        out.push(
            S::new(
                "cases.detection.shell_ast",
                "[detection] enable_shell_ast",
                "Structured shell pipeline inspection",
                "Inspects structured sudo and audit execve commands for obfuscated or multi-stage attack pipelines. Evidence only: nothing is blocked.",
            )
            .value(words("on"), words("off"))
            .allowed("true or false")
            .done(),
        );
    }
    // Offline threat briefs and posture files, the same: whether one is named, never where it is kept.
    let briefs = [
        (
            "cases.intel.threat_brief",
            "[intel] threat_brief_manifest",
            "Offline threat brief",
            &site.intel().threat_brief_manifest,
            "A reviewed bundle of published advisories the manager reads at start. Context only: it decides nothing and blocks nothing.",
        ),
        (
            "cases.intel.early_signal",
            "[intel] early_signal_manifest",
            "Offline early signals",
            &site.intel().early_signal_manifest,
            "A bundle of unconfirmed reports the manager reads at start, always marked unverified. Context only: it decides nothing and blocks nothing.",
        ),
        (
            "cases.intel.posture_pack",
            "[intel] posture_pack",
            "Offline posture pack",
            &site.intel().posture_pack,
            "Your own statement of what one machine should look like, read only by an offline posture check. Advice only: it decides nothing and changes nothing.",
        ),
        (
            "cases.intel.posture_snapshot",
            "[intel] posture_snapshot",
            "Offline posture snapshot",
            &site.intel().posture_snapshot,
            "An export of what that machine did look like, read only by an offline posture check. Nothing is probed, and nothing is decided or changed.",
        ),
        (
            "cases.intel.ip_list",
            "[intel] ip_list_manifest",
            "Offline IP/CIDR threat list",
            &site.intel().ip_list_manifest,
            "A reviewed IPv4/IPv6 CIDR list checked bidirectionally against inbound and outbound addresses. Context only: it decides nothing and blocks nothing.",
        ),
    ];
    for (id, key, name, path, what) in briefs {
        if path.is_some() {
            out.push(S::new(id, key, name, what).value(words("configured"), Value::NotSet).done());
        }
    }
    if !site.intel().ip_list_manifests.is_empty() {
        out.push(
            S::new(
                "cases.intel.ip_lists",
                "[intel] ip_list_manifests",
                "Additional offline IP/CIDR threat lists",
                "Extra reviewed IPv4/IPv6 CIDR threat lists checked bidirectionally against inbound and outbound addresses. Context only: they decide nothing and block nothing.",
            )
            .value(words(plural(site.intel().ip_list_manifests.len() as u64, "list", "lists")), words("0 lists"))
            .done(),
        );
    }
    // The AI layers in shadow, the same: listed only when on.
    let layers = site.ai_layers();
    if layers.enable_hybrid_line1_guard {
        out.push(
            S::new("cases.ai_layers.line1_guard", "[ai_layers] enable_hybrid_line1_guard", "Fixed checks before line 1",
                "Sends a case line 1 may never excuse straight past it, and stops asking line 1 when later looks keep finding it wrong. It can only withhold a routine call, never make one.")
                .value(words("on"), words("off"))
                .allowed("true or false")
                .done(),
        );
    }
    if layers.enable_scenario_playbooks_shadow {
        out.push(
            S::new("cases.ai_layers.scenario_playbooks", "[ai_layers] enable_scenario_playbooks_shadow", "Scenario playbooks (shadow)",
                "Records what the scenario catalogue would say about each case line 2 looked at. For the record only: nothing is proposed, approved or done.")
                .value(words("on"), words("off"))
                .allowed("true or false")
                .done(),
        );
    }
    out.extend(playbooks(site));
    out
}

/// The playbooks per alert type (`[playbooks]`, [`crate::playbook`]): always in trial here.
fn playbooks(site: &crate::site::SiteConfig) -> Vec<Setting> {
    use crate::playbook::Origin;
    let c = site.playbooks();
    let trial =
        "in trial: each ended case's would-be outcome is recorded and counted, nothing closed, sent or carried out";
    vec![
        S::new("cases.playbooks", "[playbooks] mode", "Playbooks per alert type",
            "What the manager would do with each type of alert (close as routine, list daily, tell now), recorded beside each case's real end.")
            .value(words(if c.on { trial } else { "off: nothing is recorded" }), words(trial))
            .allowed("shadow (trial) or off")
            .done(),
        S::new("cases.playbook_entries", "[[playbooks.entry]]", "Playbook entries",
            "The built-in entries, those the site file made stricter and those it added. A site entry can only make a built-in one stricter.")
            .value(
                words(format!(
                    "{} built in, {} made stricter, {} added",
                    c.count(Origin::BuiltIn),
                    c.count(Origin::SiteStricter),
                    c.count(Origin::SiteAdded)
                )),
                words(format!("{} built in, 0 made stricter, 0 added", crate::playbook::built_in().len())),
            )
            .allowed(&format!("at most {} site entries", crate::playbook::MAX_SITE_ENTRIES))
            .done(),
        S::new("cases.playbook_schedules", "[[playbooks.schedule]]", "Declared schedules",
            "Jobs you declare, with their two endpoints and service or their machine, and a daily or weekly window in UTC. A playbook check is yes only inside one.")
            .value(words(plural(c.schedules.len() as u64, "schedule", "schedules")), words(plural(0, "schedule", "schedules")))
            .allowed(&format!("at most {}", crate::playbook::MAX_SCHEDULES))
            .done(),
        S::new("cases.playbook_open_services", "[playbooks] open_services", "Services open to the internet on purpose",
            "Address, port and transport of each service you keep open; a listed address touching one of them is what the first playbook can call routine.")
            .value(words(plural(c.open_services.len() as u64, "service", "services")), words(plural(0, "service", "services")))
            .allowed(&format!("at most {}", crate::playbook::MAX_OPEN_SERVICES))
            .done(),
        S::new("cases.playbook_game_service", "[playbooks] game_service", "Game service whose forward may be paused",
            "One of the services open on purpose. When an internet-edge play would tell you now about traffic to it, a proposal to pause its port forward is recorded. Nothing is carried out.")
            .value(
                c.game_service.map_or(Value::NotSet, |g| words(format!("{}:{}/{}", g.address, g.port, if g.tcp { "tcp" } else { "udp" }))),
                Value::NotSet,
            )
            .allowed("one of the open services, or not set")
            .done(),
        S::new("cases.playbook_one_tap", "[playbooks] one_tap", "Proposals pre-approved as one tap",
            "Proposal kinds you approved beforehand as a single tap when they come. Recorded with the proposal; nothing is carried out in this build.")
            .value(
                if c.one_tap.is_empty() { words("none") } else { words(c.one_tap.iter().cloned().collect::<Vec<_>>().join(", ")) },
                words("none"),
            )
            .allowed(&format!("of: {}", crate::playbook::ONE_TAP_KINDS.join(", ")))
            .done(),
        S::new("cases.owner_facts", "[owner_facts]", "The owner's fact sheet",
            "Machines and accounts that accept keys only, your own key fingerprints and your VPN peers. Playbook checks read them; a list you did not write answers unknown, never no.")
            .value(
                {
                    let (k, o, v) = site.owner_facts().counts();
                    let part = |n: Option<usize>, what: &str| n.map_or(format!("{what} not written"), |n| format!("{what} {n}"));
                    words(format!("{}, {}, {}", part(k, "key-only machines"), part(o, "owner keys"), part(v, "VPN peers")))
                },
                words("key-only machines not written, owner keys not written, VPN peers not written"),
            )
            .allowed(&format!("at most {} of each", crate::owner_facts::MAX_ENTRIES))
            .done(),
        S::new("cases.owner_away", "spudd announce-away", "Owner away",
            "Say you are away until a time with `spudd announce-away --state DIR --until TIME --reason TEXT` (or `--hours N`; `--back` ends it). While away, an accepted login is told now instead of listed daily. Away only raises: it never lowers, closes or excuses anything.")
            .place(Place::CommandLine)
            .value(words("set with the command, read from the state directory"), words("not away"))
            .allowed("at most 30 days ahead")
            .done(),
        S::new("cases.playbook_storage_pairs", "[[playbooks.storage_pair]]", "Declared storage pairs",
            "A storage server and one client whose storage traffic is expected, with its storage ports, the direction allowed and a daily count cap. A content signature on such a pair, inside a declared schedule, is what the storage playbook can call routine; never on a management port.")
            .value(words(plural(c.storage_pairs.len() as u64, "pair", "pairs")), words(plural(0, "pair", "pairs")))
            .allowed(&format!("at most {}, one per two addresses", crate::playbook::MAX_STORAGE_PAIRS))
            .done(),
    ]
}

/// What every closing class does in this build: the mode in force is always trial.
const CLOSING_TRIAL: &str = "in trial: decided and recorded, nothing closed";

/// The big model's budget, listed only where it can be changed from the console
/// ([`crate::console_changes`]): without that it is the second line's. It starts at the site
/// file's number and may be set anywhere from 0 to [`crate::live_review::MAX_PER_HOUR`].
pub(crate) fn big_per_hour(site: &crate::site::SiteConfig) -> Option<Setting> {
    let start = site.review().max_per_hour;
    crate::console_changes::model_control::has_slot(site, spud_console::model_control::Slot::Big).then(|| {
        S::new(spud_console::changes::BIG_PER_HOUR, "[review] max_per_hour", "The big model: calls an hour",
            "How many calls the big model may make in any hour. 0: it is never asked. Optional guardrail against runaway API bills or GPU overload: set up to 3,600 calls an hour anytime.")
            .value(words(start.to_string()), words(start.to_string()))
            .allowed(&format!("0 to {}", crate::live_review::MAX_PER_HOUR))
            .line(ModelLine::Big)
            .done()
    })
}

fn models(site: &crate::site::SiteConfig, started: &Started) -> Vec<Setting> {
    let r = site.review();
    let review = started.review.as_ref();
    let second = |s: S| s.line(ModelLine::Second);
    let mut out = vec![
        second(S::new("models.second.max_per_hour", "[review] max_per_hour", "Second line: calls an hour",
            "How many cases the reviewing model may be asked about in any hour. 0: it is never asked. Optional guardrail against runaway API bills or GPU overload: set up to 3,600 calls an hour anytime."))
            .value(words(if r.max_per_hour == 0 { "0 (off)".to_owned() } else { r.max_per_hour.to_string() }), words("0 (off)"))
            .allowed(&format!("0 to {}", crate::live_review::MAX_PER_HOUR))
            .common()
            .done(),
        second(S::new("models.second.service", "--models", "Second line: the model service",
            "The setup file of the reviewing model the manager may ask. Not set: no model is asked."))
            .place(Place::CommandLine)
            .value(review.map_or(Value::NotSet, |v| words(path_words(&v.models))), Value::NotSet)
            .done(),
        second(S::new("models.second.gate", "--ssh-gate", "Second line: the model host's gate",
            "How the manager reaches the model host over SSH, with its pinned host key."))
            .place(Place::CommandLine)
            .value(review.and_then(|v| v.ssh_gate.as_deref()).map_or(Value::NotSet, |p| words(path_words(p))), Value::NotSet)
            .done(),
        second(S::new("models.second.qualifications", "--qualifications", "Second line: check receipts",
            "The receipts of the checks a model setup passed. A setup without one is not used for review."))
            .place(Place::CommandLine)
            .value(review.and_then(|v| v.qualifications.as_deref()).map_or(Value::NotSet, |p| words(path_words(p))), Value::NotSet)
            .done(),
        second(S::new("models.second.fixture_set", "--fixture-set", "Second line: the check set named",
            "The name of the check set the receipts must be for."))
            .place(Place::CommandLine)
            .value(review.map_or(Value::NotSet, |v| if v.fixture_set.is_empty() { Value::NotSet } else { words(&v.fixture_set) }), Value::NotSet)
            .done(),
        second(S::new("models.second.spacing", "--review-spacing-seconds", "Second line: time between calls",
            "The least time between two calls to the reviewing model."))
            .place(Place::CommandLine)
            .value(review.map_or(Value::NotSet, |v| words(seconds_words(u64::from(v.spacing_seconds)))), words("30 seconds"))
            .done(),
        second(S::new("models.second.max_wait", "--review-max-wait-seconds", "Second line: longest wait for review",
            "How long a case may wait for the reviewing model before it goes on without a review."))
            .place(Place::CommandLine)
            .value(review.map_or(Value::NotSet, |v| words(seconds_words(u64::from(v.max_wait_seconds)))), words("15 minutes"))
            .done(),
        second(S::new("models.second.call_seconds", "[review] call_seconds", "Second line: longest call",
            "The longest one model call may take. A setup that allows more is not used."))
            .value(words(seconds_words(r.call_seconds)), words(seconds_words(spud_ai::inference::router::SINGLE_CALL_SECONDS)))
            .allowed("5 seconds to 5 minutes")
            .done(),
        second(S::new("models.second.permit_file", "[review] permit_file", "Quiet-host permit",
            "The model host's permit file: a model is asked only while the shared host says it is quiet."))
            .value(opt_path(r.permit_file.as_deref()), Value::NotSet)
            .done(),
        second(S::new("models.second.permit_age", "[review] permit_max_age_seconds", "Oldest permit accepted",
            "A permit older than this is not believed."))
            .value(words(seconds_words(r.permit_max_age_seconds)), words(seconds_words(crate::model_permit::DEFAULT_MAX_AGE_SECONDS)))
            .allowed("30 seconds to 15 minutes")
            .done(),
        second(S::new("models.second.quiet", "[review] quiet_seconds", "How long the host must be quiet",
            "How long the shared model host must have been quiet before the manager may ask."))
            .value(words(seconds_words(r.quiet_seconds)), words(seconds_words(crate::model_permit::DEFAULT_QUIET_SECONDS)))
            .allowed("0 to 1 hour")
            .done(),
        second(S::new("models.second.verdict_version", "[review] verdict_version", "Answer form asked",
            "Which form of answer the reviewing model is asked for: 1, the first, or 2, with a reading of the rule and a proposal."))
            .value(words(r.verdict_version.to_string()), words("1"))
            .allowed("1 or 2")
            .done(),
        second(S::new("models.second.mode", "[review] mode", "What the second line's answers are",
            "qualified: only a model that passed its check is asked, and its answer may count. advice: a model that has not passed is asked, and its answers are shown as advice with no power at all."))
            .value(words(r.mode.code()), words("qualified"))
            .allowed("qualified or advice")
            .done(),
        second(S::new("models.second.quiet_only", "[review] quiet_only", "Second line: only when the host is quiet",
            "Whether the second line waits for the quiet-host permit. Off is allowed only in advice, for a model on a server of its own; every other limit stays."))
            .value(words(on_off(r.quiet_only)), words("on"))
            .allowed("on, or off in advice only")
            .done(),
        second(S::new("models.second.evidence_version", "[review] evidence_version", "Evidence shown",
            "Which evidence the model is shown: 1, the first, or 2, the full document with real facts. 2 needs answer form 2."))
            .value(words(r.evidence_version.to_string()), words("1"))
            .allowed("1 or 2")
            .done(),
        second(S::new("models.second.instruction_version", "[review] instruction_version", "Instruction version",
            "Which instruction the second line's model is given with the full document: 1, the first, or 2, the text measured as r1s. 2 needs evidence 2."))
            .value(words(r.instruction_version.to_string()), words("1"))
            .allowed("1 or 2")
            .done(),
        second(S::new("models.second.use_rule_assessment", "[review] use_rule_assessment", "Use the model's reading of the rule",
            "Whether the model's reading of the rule may count as disagreeing with it. This build records it only."))
            .value(words(on_off(r.use_rule_assessment)), words("off"))
            .allowed("off (on is refused by this build)")
            .done(),
        second(S::new("models.second.use_proposals", "[review] use_proposals", "Give the model's proposals to the actions",
            "Whether a model's proposal reaches the action step. This build records it only."))
            .value(words(on_off(r.use_proposals)), words("off"))
            .allowed("off (on is refused by this build)")
            .done(),
    ];
    // The daily check cases: only when a section is set, so a site without them lists exactly
    // what it listed before.
    let checks = |id: &str, key: &str, line: &str, c: &crate::model_checks::CheckSection| {
        [
            S::new(&format!("{id}.set_file"), &format!("{key} set_file"), &format!("{line}: daily check cases"),
                "The file of fixed cases asked of this model once a day, each once, only while the shared host is quiet. A check case is never a real case and decides nothing.")
                .value(opt_path(c.set_file.as_deref()), Value::NotSet)
                .allowed(&format!("at most {} cases, evidence version 2", crate::model_checks::MAX_CASES)),
            S::new(&format!("{id}.after_hour_utc"), &format!("{key} after_hour_utc"), &format!("{line}: check cases may go first from"),
                "Before this hour of the day (UTC) a check case is asked only when no real case waits; from it, check and real cases take turns.")
                .value(words(format!("{:02}:00 UTC", c.after_hour_utc)), words(format!("{:02}:00 UTC", crate::model_checks::DEFAULT_AFTER_HOUR)))
                .allowed("0 to 23"),
        ]
    };
    if let Some(c) = &r.canary {
        out.extend(checks("models.second.canary", "[review.canary]", "Second line", c).map(|s| second(s).done()));
    }
    let front = r.front.as_ref();
    let line1 = |s: S| s.line(ModelLine::Front);
    out.push(
        line1(S::new("models.front.mode", "[review.front] mode", "Front line",
            "Whether the front line, a decision model, is asked about every case the rules leave open. In trial it records what it would have cleared and clears nothing."))
            .value(front.and_then(|f| f.mode.as_deref()).map_or(words("off"), |m| words(if m == crate::live_front::MODE_TRIAL { "in trial" } else { m })), words("off"))
            .allowed("off (absent) or trial")
            .common()
            .done(),
    );
    if let Some(f) = front {
        out.push(
            line1(S::new("models.front.max_per_hour", "[review.front] max_per_hour", "Front line: calls an hour",
                "How many cases the front line may be asked about in any hour. Optional guardrail against runaway API bills or GPU overload: set up to 3,600 calls an hour anytime."))
                .value(words(f.max_per_hour.to_string()), words(crate::live_front::DEFAULT_MAX_PER_HOUR.to_string()))
                .allowed(&format!("1 to {}", crate::live_front::MAX_PER_HOUR))
                .done(),
        );
        out.push(
            line1(S::new("models.front.thresholds", "[review.front] thresholds_file", "Front line: its bounds",
                "A file of bounds for how sure the front line must be. Not set: the library's starting bounds. A file cannot loosen them."))
                .value(opt_path(f.thresholds_file.as_deref()), Value::NotSet)
                .done(),
        );
        out.push(
            line1(S::new(
                "models.front.quiet_only",
                "[review.front] quiet_only",
                "Front line: only when the host is quiet",
                "Whether the front line waits for the quiet-host permit, as the second line does.",
            ))
            .value(words(on_off(f.quiet_only)), words(on_off(crate::live_front::DEFAULT_QUIET_ONLY)))
            .allowed("on or off")
            .done(),
        );
        out.push(
            line1(S::new("models.front.case_receipts", "[review.front] capture_case_receipts", "Front line: case receipts",
                "Whether a small private receipt is kept for each case the front line passes on, for the case route to read."))
                .value(words(on_off(f.capture_case_receipts)), words("off"))
                .allowed("on or off")
                .done(),
        );
        out.push(
            line1(S::new("models.front.not_screened", "[review.front] not_screened_min_severity", "Front line: receipts for cases it could not ask about",
                "From this severity up, a case the front line drops unasked (budget, permit, gate files, waited too long, or in fault) gets a receipt too. Not set: none."))
                .value(f.not_screened_min_severity.as_deref().map_or(Value::NotSet, words), Value::NotSet)
                .allowed("low, medium, high or critical")
                .done(),
        );
        out.push(
            line1(S::new("models.front.receipt_keep_hours", "[review.front] case_receipt_keep_hours", "Front line: hours a receipt stays",
                "After this many hours a receipt is written to the archive file in the state directory and leaves the queue. Not set: never."))
                .value(f.case_receipt_keep_hours.map_or(Value::NotSet, |h| words(h.to_string())), Value::NotSet)
                .allowed(&format!("1 to {}", crate::live_front::receipt::MAX_KEEP_HOURS))
                .done(),
        );
        if let Some(c) = &f.canary {
            out.extend(
                checks("models.front.canary", "[review.front.canary]", "Front line", c).map(|s| line1(s).done()),
            );
        }
    }
    let action = r.action.as_ref();
    let line3 = |s: S| s.line(ModelLine::Big);
    out.push(
        line3(S::new("models.big.mode", "[review.action] mode", "Big model",
            "Whether the big model is asked when an action is on the table. In trial it records whether it and the second line agree, and what would have been done; it does nothing."))
            .value(action.map_or(words("off"), |_| words("in trial")), words("off"))
            .allowed("off (absent) or trial")
            .done(),
    );
    if let Some(a) = action {
        out.push(
            line3(S::new("models.big.max_rounds_per_day", "[review.action] max_rounds_per_day", "Big model: rounds a day",
                "How many times a day the big model may be asked. Each round also takes a place in the second line's hourly share."))
                .value(words(a.max_rounds_per_day.to_string()), words(crate::live_action::DEFAULT_MAX_ROUNDS_PER_DAY.to_string()))
                .allowed(&format!("1 to {}", crate::live_action::MAX_ROUNDS_PER_DAY))
                .done(),
        );
        out.push(
            line3(S::new(
                "models.big.call_seconds",
                "[review.action] call_seconds",
                "Big model: longest answer",
                "The longest one question to the big model may take, in seconds.",
            ))
            .value(words(a.call_seconds.to_string()), words(crate::live_action::DEFAULT_CALL_SECONDS.to_string()))
            .allowed(&format!("5 to {}", spud_ai::inference::router::MAX_ACTION_CALL_SECONDS))
            .done(),
        );
        out.push(
            line3(S::new("models.big.load_wait_seconds", "[review.action] load_wait_seconds", "Big model: longest round",
                "The longest a whole round may take, loading the model included, in seconds. A round still running then is recorded as timed out."))
                .value(words(a.load_wait_seconds.to_string()), words(crate::live_action::DEFAULT_LOAD_WAIT_SECONDS.to_string()))
                .allowed(&format!("the longest answer to {}", crate::live_action::MAX_LOAD_WAIT_SECONDS))
                .done(),
        );
        out.push(
            line3(S::new("models.big.use_line2_proposals", "[review.action] use_line2_proposals", "Big model: use the second line's proposals",
                "Whether the action the second line proposes may start a big-model round and count when the two are compared. Off: the second line's proposals are only recorded, and a round starts only when the action step itself would act."))
                .value(words(on_off(a.use_line2_proposals)), words("off"))
                .allowed("on or off")
                .done(),
        );
        // The harness door, only when it drives line 3: without it the snapshot is as before.
        if let Some(d) = &a.door {
            out.extend(door_settings(d).into_iter().map(|s| line3(s).done()));
        }
    }
    out
}

/// The harness door's settings (`[review.action] driver = "door"`, `[review.action.door]`).
fn door_settings(d: &crate::live_action::door::DoorSection) -> Vec<S> {
    use spud_ai::door::Bounds;
    let n = |v: u32| words(v.to_string());
    vec![
        S::new("models.big.driver", "[review.action] driver", "Big model: who asks it",
            "Who drives the big model. The door: an outside loop driver asks its own model through a narrow door on the manager, and the manager's own round does not run. Either way nothing is done.")
            .value(words("the door"), words("the manager's own round"))
            .allowed("round (absent) or door"),
        S::new("models.big.door.mode", "[review.action.door] mode", "Big model door",
            "The door answers and records only, in trial. It performs nothing.")
            .value(words("in trial"), words("in trial"))
            .allowed("trial"),
        S::new("models.big.door.max_calls", "[review.action.door] max_calls", "Big model door: calls a session",
            "How many calls one session of the loop driver may make.")
            .value(n(d.max_calls), n(Bounds::DEFAULT.calls))
            .allowed(&format!("1 to {}", Bounds::CEILING.calls)),
        S::new("models.big.door.max_looks", "[review.action.door] max_looks", "Big model door: look-ups a session",
            "How many look-ups of the case's evidence one session may make.")
            .value(n(d.max_looks), n(Bounds::DEFAULT.looks))
            .allowed(&format!("1 to {}", Bounds::CEILING.looks)),
        S::new("models.big.door.max_proposals", "[review.action.door] max_proposals", "Big model door: proposals a session",
            "How many actions one session may propose.")
            .value(n(d.max_proposals), n(Bounds::DEFAULT.proposals))
            .allowed(&format!("1 to {}", Bounds::CEILING.proposals)),
        S::new("models.big.door.max_undos", "[review.action.door] max_undos", "Big model door: undo requests a session",
            "How many undo requests one session may make.")
            .value(n(d.max_undos), n(Bounds::DEFAULT.undos))
            .allowed(&format!("1 to {}", Bounds::CEILING.undos)),
        S::new("models.big.door.session_seconds", "[review.action.door] session_seconds", "Big model door: longest session",
            "The longest one session may last, in seconds, from the case it is handed.")
            .value(n(d.session_seconds), n(Bounds::DEFAULT.wall_s))
            .allowed(&format!("1 to {}", Bounds::CEILING.wall_s)),
        S::new("models.big.door.idle_seconds", "[review.action.door] idle_seconds", "Big model door: longest quiet",
            "The longest quiet between two calls of a session, in seconds. A session quiet for longer ends.")
            .value(n(d.idle_seconds), n(Bounds::DEFAULT.idle_s))
            .allowed(&format!("1 to {}", Bounds::CEILING.idle_s)),
        S::new("models.big.door.max_sessions_per_hour", "[review.action.door] max_sessions_per_hour", "Big model door: sessions an hour",
            "How many sessions may start in one hour. The rounds a day of the big model hold too.")
            .value(n(d.max_sessions_per_hour), n(crate::live_action::door::DEFAULT_MAX_SESSIONS_PER_HOUR))
            .allowed(&format!("1 to {}", crate::live_action::door::MAX_SESSIONS_PER_HOUR)),
        S::new("models.big.door.socket", "[review.action.door] socket", "Big model door: its socket",
            "Where the outside loop driver reaches the door: a socket in a folder of the manager's own that nobody else may write to. Absent: no socket, and nothing outside the manager can reach the door.")
            .value(words(d.socket.as_deref().and_then(|p| p.to_str()).unwrap_or("none")), words("none"))
            .allowed("an absolute path, with peer_uid"),
        S::new("models.big.door.peer_uid", "[review.action.door] peer_uid", "Big model door: who may call",
            "The one user id the socket accepts, checked by the kernel for every connection: the relay's account. Never root, nobody or the manager's own user.")
            .value(words(d.peer_uid.map_or_else(|| "none".to_owned(), |u| u.to_string())), words("none"))
            .allowed("a user id, with socket"),
    ]
}

/// The action classes in plain words.
const ACTIONS: [(&str, &str, &str); 5] = [
    (
        "block_address",
        "Block one outside address",
        "Blocks one outside address at one machine's own firewall for fifteen minutes, after many failed logins from it.",
    ),
    ("restrict_guest", "Restrict a guest machine", "Limits what one guest machine may reach, until you answer."),
    ("isolate_guest", "Isolate a guest machine", "Cuts one guest machine off from the network, until you answer."),
    (
        "collect_evidence",
        "Collect evidence",
        "Copies evidence from a machine for a case. It changes nothing on the machine.",
    ),
    (
        "exact_undo_fix",
        "Apply a fix with an exact undo",
        "Applies a fix that has an exact undo, only on a machine on its list.",
    ),
];

fn actions(site: &crate::site::SiteConfig) -> Vec<Setting> {
    let agents_on = site.feeds().agents.as_ref().is_some_and(|a| a.cases != crate::agent_decide::CasesMode::Off);
    let a = site.actions();
    let mut out = Vec::new();
    for (code, name, what) in ACTIONS {
        let off = a.is_off_code(code);
        let (value, acting) = if !agents_on {
            ("off: actions are decided only for cases from sensor records", Acting::Off)
        } else if off {
            ("off: switched off in the site file", Acting::Off)
        } else {
            ("in trial: decided and recorded, nothing done", Acting::Trial)
        };
        out.push(
            S::new(&format!("actions.{code}"), "[actions] off", name, what)
                .value(words(value), words("in trial: decided and recorded, nothing done"))
                .allowed("in trial, or off by naming it in [actions] off")
                .acting(acting)
                .caution("For real, it changes your machines without asking first. Every action class stays in trial in this build.")
                .done(),
        );
        let eligible = a.eligible_count(code);
        out.push(
            S::new(
                &format!("actions.{code}.eligible"),
                &format!("[actions.eligible] {code}"),
                &format!("{name}: machines it may name"),
                "The machines this action may ever be decided for. Not given: none.",
            )
            .value(eligible.map_or(Value::NotSet, |n| words(plural(n as u64, "machine", "machines"))), Value::NotSet)
            .done(),
        );
    }
    for (key, name, what, caution) in [
        (
            "own_networks",
            "Your own networks",
            "Addresses inside them are never outside addresses.",
            Some("A network of yours left out lets its addresses be treated as outside."),
        ),
        ("gateways", "Gateways", "Never blocked.", None),
        ("name_servers", "Name servers", "Never blocked.", None),
        ("time_sources", "Time sources", "Never blocked.", None),
        (
            "notification_route",
            "The phone messages' route",
            "Never blocked, so messages still reach you.",
            Some("Leaving the route out could block your own messages."),
        ),
        ("management", "Management networks", "Never blocked.", None),
        ("approved_machines", "Approved machines", "Never blocked. Each named machine's own address is added.", None),
        (
            "owner_addresses",
            "Your addresses",
            "Never blocked. Addresses you logged in from in the last day are added.",
            Some("Leaving yours out could block you."),
        ),
    ] {
        let count = a.list_count(key);
        let mut s = S::new(&format!("actions.list.{key}"), &format!("[actions] {key}"), name, what)
            .value(count.map_or(Value::NotSet, |n| words(plural(n as u64, "entry", "entries"))), Value::NotSet);
        if let Some(c) = caution {
            s = s.caution(c);
        }
        out.push(s.done());
    }
    out
}

fn watch_file(id: &str, key: &str, name: &str, what: &str, default: &str) -> S {
    S::new(id, key, name, what)
        .place(Place::WatchFile)
        .value(words("set in the stall checker's file (the manager does not read it)"), words(default))
}

fn messages(site: &crate::site::SiteConfig, started: &Started) -> Vec<Setting> {
    let phone = started.phone.as_ref();
    let role = site.publication_role();
    let mut out = vec![
        S::new("messages.role", "[publication] role", "Whose messages these are",
            "Trial: messages are titled as a trial's and say they are a test. Live: they are the system's real alarms, and new high or critical cases from the gateway, the storage servers and the flow collector send one too. Live needs the phone service.")
            .value(words(role.code()), words("trial"))
            .allowed("trial or live")
            .done(),
        S::new("messages.phone", "--publication-config", "Phone messages",
            "Whether cases that need you are sent to your phone. Off: they are recorded and marked as would have been sent.")
            .place(Place::CommandLine)
            .value(words(if phone.is_some() { "sent to your phone" } else { "recorded only, not sent" }), words("recorded only, not sent"))
            .common()
            .done(),
        S::new("messages.server", "server (in the phone service's file)", "Phone message service",
            "The address of the service that carries the messages to your phone.")
            .place(Place::CommandLine)
            .value(phone.map_or(Value::NotSet, |p| words(&p.server)), Value::NotSet)
            .done(),
        S::new("messages.topic", "topic_file (in the phone service's file)", "Phone message topic",
            "The private topic your phone listens on. Kept in its own file.")
            .place(Place::CommandLine)
            .value(if phone.is_some_and(|p| p.topic_set) { words("set") } else { Value::NotSet }, Value::NotSet)
            .secret()
            .done(),
        S::new("messages.token", "token_file (in the phone service's file)", "Phone message access token",
            "The token that lets the manager post to the service, if it needs one.")
            .place(Place::CommandLine)
            .value(if phone.is_some_and(|p| p.token_set) { words("set") } else { Value::NotSet }, Value::NotSet)
            .secret()
            .done(),
        S::new("messages.host_labels", "brief_host_labels (in the phone service's file)", "Name machines in messages",
            "Whether messages name your machines and rules. Refused for a public service.")
            .place(Place::CommandLine)
            .value(phone.map_or(Value::NotSet, |p| words(on_off(p.host_labels))), words("off"))
            .done(),
        watch_file("messages.daily", "daily_digest_hour", "The daily message",
            "The hour (UTC) from which one message a day, built from yesterday's brief, is sent. Absent: none.", "none")
            .common()
            .done(),
        watch_file("messages.stale_after", "max_age_seconds", "Manager silent after",
            "How old the manager's health record may be before the stall checker tells you.", "3 minutes")
            .done(),
        watch_file("messages.repeat", "repeat_seconds", "Repeat a trouble message after",
            "How long the stall checker waits before telling you again about the same trouble.", "6 hours")
            .done(),
        watch_file("messages.behind", "max_bytes_behind", "Reading behind by",
            "How far behind the alert file the manager may fall before the stall checker tells you.", "16 MiB")
            .done(),
    ];
    for s in &mut out {
        if s.place == Place::WatchFile {
            // Not known here, so never "changed from the default".
            s.differs = false;
        }
    }
    out
}

fn keeping(site: &crate::site::SiteConfig, started: &Started) -> Vec<Setting> {
    let agents = site.feeds().agents.as_ref();
    let hot = started.hot_seconds.and_then(|s| u64::try_from(s).ok());
    let (hot_days, hot_default) =
        (agents.map(|a| a.hot_days.unwrap_or(crate::agent_age::DEFAULT_HOT_DAYS)), crate::agent_age::DEFAULT_HOT_DAYS);
    let keep = agents.map(|a| a.keep_ordinary_days.unwrap_or(crate::agent_age::DEFAULT_KEEP_ORDINARY_DAYS));
    let room = agents.map(|a| a.archive_max_bytes.unwrap_or(crate::agent_age::DEFAULT_ARCHIVE_MAX_BYTES));
    vec![
        S::new("keeping.hot_hours", "--hot-hours", "Finished cases in the quick store",
            "How long a finished case stays in the quick store before it moves to the archive. Nothing is deleted.")
            .place(Place::CommandLine)
            .value(hot.map_or(Value::NotSet, |s| words(seconds_words(s))), words("6 hours"))
            .allowed("1 hour to 30 days")
            .done(),
        S::new("keeping.seal_batch", "built in", "Cases sealed into one part",
            "Archived cases are sealed into unchangeable parts of this many.")
            .fixed(format!("{} cases", crate::live::DEFAULT_SEAL_BATCH_RECORDS))
            .done(),
        S::new("keeping.headroom", "built in", "Room kept free in the case store",
            "Reading pauses unless this many case slots stay free, so the store is never filled to its last row.")
            .fixed(format!("{} cases", crate::live::DEFAULT_HEADROOM_EVENTS))
            .done(),
        S::new("keeping.sensor_hot_days", "[feeds.agents] hot_days", "Sensor records before sealing",
            "Days a sensor record stays in the evidence store before it is sealed into a part.")
            .value(hot_days.map_or(Value::NotSet, |d| words(seconds_words(d * 86_400))), words(seconds_words(hot_default * 86_400)))
            .allowed("1 to 90 days")
            .done(),
        S::new("keeping.evidence_days", "[feeds.agents] keep_ordinary_days", "How long evidence is kept",
            "Days an ordinary part of sensor records is kept before its file is removed. Parts kept for a case never expire.")
            .value(keep.map_or(Value::NotSet, |d| words(seconds_words(d * 86_400))), words(seconds_words(crate::agent_age::DEFAULT_KEEP_ORDINARY_DAYS * 86_400)))
            .allowed("30 to 36,500 days")
            .common()
            .caution("Shorter removes evidence you may need later; removed parts cannot be brought back.")
            .done(),
        S::new("keeping.archive_room", "[feeds.agents] archive_max_bytes", "Room for sealed sensor records",
            "Sealing stops, and you are told, when the sealed parts take this much room. Nothing is deleted to make room.")
            .value(room.map_or(Value::NotSet, |b| words(bytes_words(b))), words(bytes_words(crate::agent_age::DEFAULT_ARCHIVE_MAX_BYTES)))
            .allowed("64 MiB to 1 TiB")
            .done(),
        S::new("keeping.closing_days", "built in", "Closing decisions kept",
            "Days the closing step keeps its decisions and day counts.")
            .fixed(seconds_words(u64::try_from(crate::closing::KEEP_DAYS).unwrap_or(0) * 86_400))
            .done(),
    ]
}

fn access(site: &crate::site::SiteConfig) -> Vec<Setting> {
    vec![
        S::new("access.owner_answers", "[owner_answers] inbox", "Where the manager reads your answers",
            "The console's answer inbox, read by the manager as your checks on cases. Not set: your answers are not read. It must be the console's answer_inbox.")
            .value(opt_path(site.owner_answers().inbox.as_deref()), Value::NotSet)
            .done(),
        S::new("access.desk_target", "[console] desk_target", "Response desk test target",
            "The one machine the offline console's response desk may be tested against. Not set: the desk is unavailable.")
            .value(if site.console().desk_target.is_some() { words("set") } else { Value::NotSet }, Value::NotSet)
            .done(),
        S::new("access.console", "the console's own file", "Console sign-in",
            "Sign-in, the answer inbox and the console's address are set in the console's own file, read when the console starts.")
            .fixed("set in the console's file")
            .place(Place::ConsoleFile)
            .done(),
    ]
}

fn about(site: &crate::site::SiteConfig) -> Vec<Setting> {
    vec![
        S::new("about.manager_version", "built in", "The manager's version", "The version of the manager program running.")
            .fixed(env!("CARGO_PKG_VERSION"))
            .done(),
        S::new("about.manager_commit", "built in", "The manager's commit", "The source commit this manager was built from, when the build recorded it.")
            .fixed(BUILD_COMMIT.map_or_else(|| "not recorded at build time".to_owned(), cut))
            .done(),
        S::new("about.site_file", "--site", "The site file read", "The SHA-256 of the site file the manager read when it started. Not set: it runs without one and binds nothing.")
            .place(Place::CommandLine)
            .value(site.source_sha256().map_or(Value::NotSet, words), Value::NotSet)
            .done(),
        S::new("about.site_schema", "schema", "Site file version", "The only site file version this build reads.")
            .fixed(crate::site::SCHEMA.to_string())
            .done(),
    ]
}

/// The console's own settings for "Sign-in and access", added by the console's reader to what the
/// manager writes: phone sign-in, the answer inbox, the public name, and the lengths built in.
/// Paths are named only by whether they are set.
pub fn console_access(sign_in: Option<&spud_console::phone::SignInSettings>) -> Vec<Setting> {
    let file = |s: S| s.place(Place::ConsoleFile);
    let set = |on: bool| if on { words("set") } else { Value::NotSet };
    let inbox = sign_in.is_some_and(|s| s.answer_inbox.is_some());
    vec![
        file(S::new("access.sign_in", "operator_store", "Phone sign-in",
            "Whether a device may sign in with a one-use ticket instead of the bearer token through the SSH tunnel."))
            .value(words(if sign_in.is_some() { "on" } else { "off: the bearer token through the tunnel only" }), words("off: the bearer token through the tunnel only"))
            .allowed("an operator store in a private folder, or not set")
            .done(),
        file(S::new("access.answer_inbox", "answer_inbox", "Answers from the console",
            "Whether \"this was right\" and \"this was wrong\" can be recorded on a case. Needs phone sign-in."))
            .value(words(if inbox { "on" } else { "off" }), words("off"))
            .done(),
        file(S::new("access.change_inbox", "change_inbox", "Changing settings from the console",
            "Whether the daily message's hour and the two model lines' hourly budgets can be changed here. The manager checks each change and puts it back if it does not settle; it reads them only with [console_changes] in its site file. Needs phone sign-in."))
            .value(words(if sign_in.is_some_and(|s| s.change_inbox.is_some()) { "on" } else { "off" }), words("off"))
            .done(),
        file(S::new("access.public_host", "public_host", "Name for a private route",
            "One more name the console answers to, reached over HTTPS by a private route you choose. Adds no listener."))
            .value(set(sign_in.is_some_and(|s| s.public_host.is_some())), Value::NotSet)
            .caution("Only a route that only you can use: the console then answers whoever reaches that name.")
            .done(),
        S::new("access.ticket", "spudd console-ticket", "How long a sign-in ticket lasts",
            "A ticket from the manager's machine must be typed on the device within this time, once.")
            .fixed(seconds_words(crate::live_console::TICKET_SECONDS as u64))
            .done(),
        S::new("access.view_days", "built in", "How long a signed-in device may look",
            "A device stays signed in this long, unless signed out, on the public name and on the loopback route alike.")
            .fixed(if spud_console::phone::LOCAL_VIEW_SECONDS == spud_console::phone::VIEW_SECONDS {
                seconds_words(spud_console::phone::VIEW_SECONDS as u64)
            } else {
                format!(
                    "{} ({} on the loopback route)",
                    seconds_words(spud_console::phone::VIEW_SECONDS as u64),
                    seconds_words(spud_console::phone::LOCAL_VIEW_SECONDS as u64)
                )
            })
            .done(),
        S::new("access.answer_hours", "built in", "How recent a sign-in an answer needs",
            "Recording an answer, changing a setting or using Admin Mode needs a sign-in within this time: the whole sign-in, until you sign out.")
            .fixed(seconds_words(spud_console::phone::ANSWER_SECONDS as u64))
            .done(),
        S::new("access.answers_counted", "built in", "Answers count towards a closing going live",
            "Whether an answer given in the console counts as an agreed sample for a closing rule. You have not decided this yet.")
            .fixed("no: recorded, not counted")
            .done(),
    ]
}

// ------------------------------------------------------------ the file

fn place_code(p: Place) -> &'static str {
    match p {
        Place::SiteFile => "site_file",
        Place::WatchFile => "watch_file",
        Place::CommandLine => "command_line",
        Place::BuiltIn => "built_in",
        Place::Browser => "browser",
        Place::ConsoleFile => "console_file",
    }
}

fn place_of(code: &str) -> Option<Place> {
    Some(match code {
        "site_file" => Place::SiteFile,
        "watch_file" => Place::WatchFile,
        "command_line" => Place::CommandLine,
        "built_in" => Place::BuiltIn,
        "console_file" => Place::ConsoleFile,
        _ => return None,
    })
}

fn acting_code(a: Acting) -> &'static str {
    match a {
        Acting::Off => "off",
        Acting::Trial => "trial",
        Acting::ForReal => "for_real",
    }
}

fn acting_of(code: &str) -> Option<Acting> {
    Some(match code {
        "off" => Acting::Off,
        "trial" => Acting::Trial,
        "for_real" => Acting::ForReal,
        _ => return None,
    })
}

fn line_code(l: ModelLine) -> &'static str {
    match l {
        ModelLine::Front => "front",
        ModelLine::Second => "second",
        ModelLine::Big => "big",
    }
}

fn line_of(code: &str) -> Option<ModelLine> {
    Some(match code {
        "front" => ModelLine::Front,
        "second" => ModelLine::Second,
        "big" => ModelLine::Big,
        _ => return None,
    })
}

/// A value as written: a secret only as `"set"` or `null`.
fn value_json(v: &Value, secret: bool) -> Json {
    match (v, secret) {
        (Value::NotSet, _) => Json::Null,
        (Value::Words(_), true) => json!("set"),
        (Value::Words(w), false) => json!(w),
    }
}

fn setting_json(s: &Setting) -> Json {
    let mut out = json!({
        "id": s.id, "key": s.key, "place": place_code(s.place), "name": s.name, "what": s.what,
        "value": value_json(&s.value, s.secret), "default": value_json(&s.default, s.secret),
        "differs": s.differs, "allowed": s.allowed, "restart": s.restart, "common": s.common,
        "caution": s.caution, "secret": s.secret,
        "acting": s.acting.map(acting_code), "line": s.line.map(line_code),
    });
    // Only for a setting changeable from the console ([`crate::console_changes`]), so a file of a
    // manager without the change inbox is exactly as before. Never on a secret.
    if let (Some(map), false) = (out.as_object_mut(), s.secret) {
        if let Some(c) = &s.change {
            map.insert("change".into(), json!({"current": c.current, "min": c.min, "max": c.max}));
        }
        if let Some(l) = &s.last_change {
            map.insert(
                "last_change".into(),
                json!({"seq": l.seq, "asked_at": l.asked_at, "decided_at": l.decided_at, "from": l.from, "to": l.to, "outcome": l.outcome}),
            );
        }
    }
    out
}

/// What the console may change of a setting, as the file says it; anything not whole is left out.
fn change_of(v: Option<&Json>) -> Option<spud_console::settings::Changeable> {
    let v = v?;
    let code =
        |k: &str| v.get(k).and_then(Json::as_str).filter(|c| spud_console::changes::is_old_code(c)).map(str::to_owned);
    let n = |k: &str| v.get(k).and_then(Json::as_u64).and_then(|n| u32::try_from(n).ok());
    Some(spud_console::settings::Changeable { current: code("current")?, min: n("min")?, max: n("max")? })
}

/// The newest change asked for from the console, as the file says it: of the setting `id`, whose
/// values are numbers, or, for the two operating modes, that mode's codes.
fn last_change_of(id: &str, v: Option<&Json>) -> Option<spud_console::settings::LastChange> {
    let v = v?;
    let mode = spud_console::changes::mode_of_settings_id(id);
    let fits = |c: &str| match mode {
        Some(setting) => spud_console::changes::is_mode_code(setting, c),
        None => spud_console::changes::is_old_code(c),
    };
    let code = |k: &str| v.get(k).and_then(Json::as_str).filter(|c| fits(c)).map(str::to_owned);
    let outcome = v.get("outcome").and_then(Json::as_str).filter(|o| {
        (1..=64).contains(&o.len())
            && o.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b':')
    })?;
    Some(spud_console::settings::LastChange {
        seq: v.get("seq").and_then(Json::as_u64)?,
        asked_at: v.get("asked_at").and_then(Json::as_i64)?,
        decided_at: v.get("decided_at").and_then(Json::as_i64),
        from: code("from")?,
        to: code("to")?,
        outcome: outcome.to_owned(),
    })
}

/// The file's content without its time: what is compared to decide whether to write again.
pub fn content(settings: &Settings) -> Json {
    let groups: Vec<Json> = settings
        .groups
        .iter()
        .map(|g| json!({"group": g.group.id(), "settings": g.settings.iter().map(setting_json).collect::<Vec<_>>()}))
        .collect();
    json!({"schema": SCHEMA, "build": format!("spudd {}", env!("CARGO_PKG_VERSION")), "groups": groups})
}

/// Keeps `settings.json` in step with what the manager runs with.
#[derive(Debug)]
pub struct Keeper {
    path: PathBuf,
    settings: Settings,
    /// The content last written, to write only when it changes.
    written: Option<Json>,
    /// What the console may change of the models and layers ([`crate::console_changes::model_control`]), only
    /// with `[console_changes] inbox`; without it the file is exactly as before.
    model_control: Option<Json>,
    written_at: Option<f64>,
    write_failures: u64,
}

impl Keeper {
    /// For a state directory; nothing is written until [`Keeper::keep`].
    pub fn new(state: &Path, settings: Settings) -> Self {
        Keeper {
            path: state.join(SETTINGS_FILE),
            settings,
            written: None,
            model_control: None,
            written_at: None,
            write_failures: 0,
        }
    }

    /// Replace the settings (a later write follows them).
    pub fn set(&mut self, settings: Settings) {
        self.settings = settings;
    }

    /// Replace what the console may change of the models and layers.
    pub fn set_model_control(&mut self, control: &spud_console::model_control::ModelControl) {
        self.model_control = serde_json::to_value(control).ok();
    }

    /// The settings it writes.
    pub fn settings(&self) -> &Settings {
        &self.settings
    }

    /// Write the file if what it would hold differs from what was last written, or the file is
    /// gone. A failure is counted and tried again at the next call; it never stops the manager.
    pub fn keep(&mut self, now: f64) {
        let mut content = content(&self.settings);
        if let (Some(control), Some(map)) = (&self.model_control, content.as_object_mut()) {
            map.insert("model_control".into(), control.clone());
        }
        let present = std::fs::symlink_metadata(&self.path).is_ok();
        if present && self.written.as_ref() == Some(&content) {
            return;
        }
        let mut file = content.clone();
        if let Some(map) = file.as_object_mut() {
            map.insert("written_at".into(), json!(now));
        }
        let wrote = (|| -> Result<()> {
            let bytes = serde_json::to_vec(&file).map_err(|_| crate::Error::new("settings_encoding"))?;
            if !self.path.try_exists()? {
                spud_store::fs::create_private_file_excl(&self.path)?;
            }
            spud_store::fs::write_private_file_atomic(&self.path, &bytes)?;
            spud_wire::meter::bump(spud_wire::meter::Meter::FileRewrites);
            Ok(())
        })();
        match wrote {
            Ok(()) => {
                self.written = Some(content);
                self.written_at = Some(now);
            }
            Err(_) => self.write_failures = self.write_failures.saturating_add(1),
        }
    }

    /// For the health record.
    pub fn health(&self) -> Json {
        json!({"written_at": self.written_at, "write_failures": self.write_failures, "count": self.settings.count()})
    }
}

// ------------------------------------------------------------ the reader

fn text(v: &Json, key: &str) -> Option<String> {
    v.get(key).and_then(Json::as_str).filter(|t| !t.is_empty()).map(cut)
}

fn value_of(v: Option<&Json>, secret: bool) -> Option<Value> {
    match v {
        None | Some(Json::Null) => Some(Value::NotSet),
        Some(Json::String(_)) if secret => Some(Value::Words("set".to_owned())),
        Some(Json::String(w)) => Some(Value::Words(cut(w))),
        Some(_) => None,
    }
}

fn setting_of(v: &Json) -> Option<Setting> {
    let flag = |key: &str| v.get(key).and_then(Json::as_bool);
    let secret = flag("secret")?;
    let id = text(v, "id")?;
    let last_change = if secret { None } else { last_change_of(&id, v.get("last_change")) };
    Some(Setting {
        id,
        key: text(v, "key")?,
        place: place_of(v.get("place")?.as_str()?)?,
        name: text(v, "name")?,
        what: text(v, "what")?,
        value: value_of(v.get("value"), secret)?,
        default: value_of(v.get("default"), secret)?,
        differs: flag("differs")?,
        allowed: text(v, "allowed"),
        restart: flag("restart")?,
        common: flag("common")?,
        caution: text(v, "caution"),
        secret,
        acting: v.get("acting").and_then(Json::as_str).and_then(acting_of),
        line: v.get("line").and_then(Json::as_str).and_then(line_of),
        change: if secret { None } else { change_of(v.get("change")) },
        last_change,
    })
}

/// The settings in a file's JSON. `None` when it is not of this schema. Unknown groups and
/// settings that are not whole are left out; at most [`MAX_SETTINGS`].
pub fn parse(file: &Json) -> Option<Settings> {
    if file.get("schema").and_then(Json::as_str) != Some(SCHEMA) {
        return None;
    }
    let mut out = Settings::default();
    let mut taken = 0usize;
    for g in file.get("groups")?.as_array()? {
        let Some(group) = g.get("group").and_then(Json::as_str).and_then(Group::from_id) else { continue };
        let mut settings = Vec::new();
        for s in g.get("settings").and_then(Json::as_array).map(Vec::as_slice).unwrap_or_default() {
            if taken >= MAX_SETTINGS {
                break;
            }
            if let Some(setting) = setting_of(s) {
                settings.push(setting);
                taken += 1;
            }
        }
        out.groups.push(GroupSettings { group, settings });
    }
    Some(out)
}

/// The console's read: `settings.json` whole, owner-only, bounded, never through a link. Missing:
/// "not supplied"; anything else that cannot be read: "unreadable".
pub fn read(state: &Path) -> LiveReading<Settings> {
    match read_file(state).map(|file| parse(&file)) {
        Ok(Some(settings)) => LiveReading::Available(settings),
        Ok(None) => LiveReading::Unavailable("settings_unreadable"),
        Err(code) => LiveReading::Unavailable(code),
    }
}

/// What the console may change of the models and layers, from the same file.
pub fn read_model_control(state: &Path) -> LiveReading<spud_console::model_control::ModelControl> {
    use spud_console::model_control::{ModelControl, NOT_SUPPLIED};
    let file = match read_file(state) {
        Ok(file) if file.get("schema").and_then(Json::as_str) == Some(SCHEMA) => file,
        Ok(_) => return LiveReading::Unavailable("settings_unreadable"),
        Err(SETTINGS_NOT_SUPPLIED) => return LiveReading::Unavailable(NOT_SUPPLIED),
        Err(code) => return LiveReading::Unavailable(code),
    };
    match file.get("model_control") {
        None => LiveReading::Unavailable(NOT_SUPPLIED),
        Some(v) => {
            ModelControl::from_json(v).map_or(LiveReading::Unavailable("settings_unreadable"), LiveReading::Available)
        }
    }
}

fn read_file(state: &Path) -> std::result::Result<Json, &'static str> {
    use spud_store::{StoreError, fs::ModeRule, fs::read_private_file_bounded};
    let bytes = match read_private_file_bounded(&state.join(SETTINGS_FILE), MAX_FILE_BYTES, ModeRule::OwnerOnly) {
        Ok(bytes) => bytes,
        Err(StoreError::Missing) => return Err(SETTINGS_NOT_SUPPLIED),
        Err(_) => return Err("settings_unreadable"),
    };
    serde_json::from_slice::<Json>(&bytes).map_err(|_| "settings_unreadable")
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::indexing_slicing, clippy::panic)]
#[path = "settings_snapshot_tests.rs"]
mod tests;
