//! A made-up list of every setting a manager has, for the Settings page's tests and preview
//! (`views::settings`). Made-up values only: example names, documentation addresses and example
//! paths. The keys and places follow where the manager keeps each setting today (its site file,
//! the health checker's settings file, the command that starts it, and the rules built into the
//! build), so the page can be judged against the real list.

use crate::settings::{Acting, Group, GroupSettings, ModelLine, Place, Setting, Settings, Value};

/// The secret setting of the list: its value is made up and must never reach a page.
pub const SECRET_ID: &str = "messages.service_key";
/// The value the secret setting carries, so a test can look for it.
pub const SECRET_VALUE: &str = "made-up-secret-value-never-shown";

struct S(Setting);

fn s(id: &str, place: Place, key: &str, name: &str, what: &str, value: &str, default: &str) -> S {
    let words = |w: &str| if w.is_empty() { Value::NotSet } else { Value::Words(w.to_owned()) };
    S(Setting {
        id: id.into(),
        key: key.into(),
        place,
        name: name.into(),
        what: what.into(),
        differs: value != default,
        value: words(value),
        default: words(default),
        allowed: None,
        restart: matches!(place, Place::SiteFile | Place::CommandLine | Place::WatchFile),
        common: false,
        caution: None,
        secret: false,
        acting: None,
        line: None,
        change: None,
        last_change: None,
    })
}

impl S {
    fn allowed(mut self, a: &str) -> Self {
        self.0.allowed = Some(a.into());
        self
    }
    fn caution(mut self, c: &str) -> Self {
        self.0.caution = Some(c.into());
        self
    }
    fn common(mut self) -> Self {
        self.0.common = true;
        self
    }
    fn secret(mut self) -> Self {
        self.0.secret = true;
        self
    }
    fn acting(mut self, a: Acting) -> Self {
        self.0.acting = Some(a);
        self
    }
    fn line(mut self, l: ModelLine) -> Self {
        self.0.line = Some(l);
        self
    }
    fn no_restart(mut self) -> Self {
        self.0.restart = false;
        self
    }
}

fn group(group: Group, settings: Vec<S>) -> GroupSettings {
    GroupSettings { group, settings: settings.into_iter().map(|s| s.0).collect() }
}

use Place::{BuiltIn, CommandLine, SiteFile, WatchFile};

/// The made-up list: every group, more than sixty settings, some changed from their defaults,
/// one secret, several with a caution.
pub fn demo() -> Settings {
    let trial = "off, in trial, or for real";
    Settings {
        groups: vec![
            group(Group::Machines, vec![
                s("machines.named", SiteFile, "[feeds.agents.devices]", "Sensors named", "The machines your site file names, each by the sensor on it. A record from a sensor that is not named is kept as evidence, but no case names its machine.", "6 named", "none named").common(),
                s("machines.protected", SiteFile, "[feeds.agents.devices.*] protected", "Machines marked protected", "A case on a protected machine is never closed by itself.", "2 of 6: nas-01 and build-02", "none")
                    .caution("Taking the mark off a machine lets the rules close its cases without you."),
                s("machines.roles", SiteFile, "[feeds.agents.devices.*] role", "Machines with a role", "What kind of machine each one is, as the model is told: a server, a person's computer, a storage machine and so on.", "5 of 6", "none")
                    .allowed("workstation, server, guest, hypervisor, storage, gateway or manager"),
                s("machines.addresses", SiteFile, "[feeds.agents.devices.*] address", "Machines with an address", "The address each machine is known by, so routine bindings that name an address can match.", "4 of 6", "none"),
                s("machines.silent_after", SiteFile, "[feeds.agents] silent_after_seconds", "A sensor counts as silent after", "How long a named machine may send nothing before the system says its sensor is silent.", "15 minutes", "15 minutes")
                    .allowed("5 minutes to 7 days"),
                s("machines.cases", SiteFile, "[feeds.agents] cases", "Cases from sensor records", "Whether the sensors' records become cases, or are kept as evidence only.", "on", "off")
                    .allowed("off (evidence only), trial (decided and recorded, no case made), on"),
                s("machines.fold", SiteFile, "[feeds.agents] fold", "Fold related records into one case", "Related records of one machine become one case instead of many.", "yes", "yes").allowed("yes or no"),
                s("machines.reorder", SiteFile, "[feeds.agents] reorder_seconds", "Wait for late records", "How long a record waits for older records of the same machine before the rules judge it.", "20 seconds", "20 seconds")
                    .allowed("0 to 300 seconds"),
                s("machines.collector", SiteFile, "[collector] id", "This collector's label", "The label stamped on records the manager reads from its own alert file.", "collector.example.test", "")
                    .caution("A wrong label makes the manager refuse every record from the alert file."),
                s("machines.manager_name", SiteFile, "[collector] manager", "The manager's name in alerts", "The name every alert must carry to be read.", "manager.example.test", ""),
                s("machines.enrolled", SiteFile, "[[host]]", "Older sensors enrolled", "Machines watched by the older sensors, named by their number.", "8 enrolled", "none"),
            ]),
            group(Group::Inputs, vec![
                s("inputs.source", CommandLine, "--source", "The alert file followed", "The file of alerts the manager reads, from its start to its end, without changing it.", "/var/lib/example/alerts.json", ""),
                s("inputs.start", CommandLine, "--start", "Where to begin with no saved place", "Where the manager starts reading when it has never read the file before.", "beginning", "beginning").allowed("beginning or end"),
                s("inputs.poll", CommandLine, "--poll-ms", "Wait after a read that found nothing", "How long the manager waits before it looks at the file again.", "2 seconds", "2 seconds").allowed("0.1 to 60 seconds"),
                s("inputs.sensors", SiteFile, "[feeds.agents] path", "Sensor records", "The file the sensors' records arrive in.", "/var/lib/example/gateway/export.jsonl", ""),
                s("inputs.sensors_ack", SiteFile, "[feeds.agents] ack", "Where the manager says what it has read", "The file the manager writes, so the sensors' gateway knows what it may drop.", "/var/lib/example/ack/consumer-ack.json", ""),
                s("inputs.router", SiteFile, "[feeds.unifi] path", "Router records", "The router's records, read as cases.", "", ""),
                s("inputs.storage", SiteFile, "[feeds.truenas] path", "Storage records", "The storage machine's audit records, read as cases.", "/var/lib/example/storage-audit.jsonl", ""),
                s("inputs.storage_endpoints", SiteFile, "[feeds.truenas] endpoints", "Storage machines listed", "Which storage machines the audit records may come from.", "2 listed", "none"),
                s("inputs.flow", SiteFile, "[feeds.flow] path", "Network flow alerts", "The flow collector's alerts, each one a case.", "/var/lib/example/flow/alerts.jsonl", ""),
                s("inputs.netsensor", SiteFile, "[feeds.netsensor] path", "Network sensor records", "What the network sensor saw, kept beside a machine's cases. Never cases themselves.", "/var/lib/example/netsensor/records.jsonl", ""),
                s("inputs.netsensor_machine", SiteFile, "[feeds.netsensor] agent_id", "The machine the network sensor runs on", "Its records are shown beside this machine's cases.", "build-02", ""),
                s("inputs.pause_cpu", CommandLine, "--pause-cpu-pressure", "Pause reading when the processor is busy", "The manager stops reading for a while when the machine is this busy, so it never adds to the load.", "", "").allowed("1 to 100 percent, or not set"),
                s("inputs.pause_memory", CommandLine, "--pause-memory-pressure", "Pause reading when memory is short", "The same, for memory.", "60 percent", "").allowed("1 to 100 percent, or not set"),
                s("inputs.pause_io", CommandLine, "--pause-io-pressure", "Pause reading when the disk is busy", "The same, for the disk.", "", "").allowed("1 to 100 percent, or not set"),
            ]),
            group(Group::Cases, vec![
                s("closing.site_binding", BuiltIn, "closing rule site_binding", "Close what matches one of your routine bindings", "A case that matches one of your exact routine bindings closes without you.", "in trial", "in trial")
                    .acting(Acting::Trial).allowed(trial).no_restart()
                    .caution("For real, cases of this kind close without you. A rule goes for real only after its trial is passed."),
                s("closing.repeat_of_closed", BuiltIn, "closing rule repeat_of_closed", "Close repeats of a case already handled", "A case that repeats one already handled closes without you.", "in trial", "in trial")
                    .acting(Acting::Trial).allowed(trial).no_restart(),
                s("closing.model_expected", BuiltIn, "closing rule model_expected", "Close low cases a model found expected", "A low case the model calls expected activity closes without you.", "in trial", "in trial")
                    .acting(Acting::Trial).allowed(trial).no_restart(),
                s("closing.unreviewed", BuiltIn, "closing rule unreviewed_after_a_day", "End low and medium cases not looked at within a day", "Such a case ends as incomplete, so it is never counted as checked.", "in trial", "in trial")
                    .acting(Acting::Trial).allowed(trial).no_restart(),
                s("closing.repeat_window", BuiltIn, "REPEAT_WINDOW_SECS", "How long a repeat counts as one", "Within this time, the same case again is a repeat.", "7 days", "7 days").allowed("1 hour to 7 days"),
                s("closing.unreviewed_after", BuiltIn, "UNREVIEWED_AFTER_SECS", "Not looked at after", "When a low or medium case counts as not looked at.", "1 day", "1 day").allowed("up to 30 days"),
                s("closing.trial_days", BuiltIn, "GO_LIVE_SHADOW_DAYS", "Days of trial before a rule may go for real", "A rule must spend this long in trial first.", "14 days", "14 days").allowed("up to 365 days"),
                s("closing.trial_decisions", BuiltIn, "GO_LIVE_MIN_WOULD_CLOSE", "Decisions a rule needs before it may go for real", "How many cases it must have decided in trial.", "500", "500"),
                s("closing.agreed_checks", BuiltIn, "GO_LIVE_MIN_AGREED_SAMPLES", "Your checks a rule needs", "How many of your checks must have agreed with it, with none against.", "10", "10"),
                s("closing.samples", BuiltIn, "SAMPLES_PER_DAY", "Checks asked of you each day", "How many closings a day you are asked to check.", "5", "5").allowed("up to 20"),
                s("closing.tripwire", BuiltIn, "TRIPWIRE_MULTIPLE", "Stop a rule that closes far more than usual", "A rule that closes this many times its usual number goes back to trial.", "3 times its usual", "3 times its usual"),
                s("cases.hot_hours", CommandLine, "--hot-hours", "How long a finished case stays in the working store", "After this it moves to the archive, where it is still shown.", "6 hours", "6 hours").allowed("1 to 720 hours"),
            ]),
            group(Group::Models, vec![
                s("review.max_per_hour", SiteFile, "[review] max_per_hour", "Model review", "Whether the models read cases, and how many calls an hour they may take.", "on, at most 20 calls an hour", "off")
                    .allowed("off, or 1 to 3,600 calls an hour")
                    .caution("The model host is shared. Too many calls slow it for everything else on it."),
                s("review.permit", SiteFile, "[review] permit_file", "The permit to use the model host", "A call is made only while a fresh permit says the host may be used.", "/var/lib/example/model-permit.json", ""),
                s("review.permit_age", SiteFile, "[review] permit_max_age_seconds", "Oldest permit taken", "A permit older than this counts as none.", "3 minutes", "3 minutes").allowed("30 seconds to 15 minutes"),
                s("review.quiet", SiteFile, "[review] quiet_seconds", "Quiet time the host needs first", "How long the model host must have been idle before a call.", "3 minutes", "3 minutes").allowed("0 to 60 minutes"),
                s("review.call_seconds", SiteFile, "[review] call_seconds", "Longest one call may take", "A call that takes longer is stopped and counts as no answer.", "45 seconds", "30 seconds").allowed("5 to 300 seconds"),
                s("review.spacing", CommandLine, "--review-spacing-seconds", "Time between calls", "The least time between two calls.", "30 seconds", "30 seconds"),
                s("review.max_wait", CommandLine, "--review-max-wait-seconds", "Longest a case waits for its turn", "A case that waits longer ends as it would without a model.", "15 minutes", "15 minutes"),
                s("review.verdict_version", SiteFile, "[review] verdict_version", "Answer form asked for", "Which form of answer the model is asked to give.", "2", "1").allowed("1 or 2"),
                s("review.evidence_version", SiteFile, "[review] evidence_version", "Evidence form shown", "Which form of evidence the model is shown. Form 2 needs answer form 2.", "2", "1").allowed("1 or 2"),
                s("review.rule_assessment", SiteFile, "[review] use_rule_assessment", "Let the model's reading of the rule count", "Whether the model saying the rule misread the evidence may keep a case open.", "no", "no")
                    .allowed("no (this build refuses yes)"),
                s("review.proposals", SiteFile, "[review] use_proposals", "Give the model's proposals to the action step", "Whether a model's proposal may start an action.", "no", "no")
                    .allowed("no (this build refuses yes)")
                    .caution("A proposal must never act by itself. This build refuses yes."),
                s("models.front", CommandLine, "--models", "Front line model", "The model that reads each case first.", "Example-2B (made-up), checked", "").line(ModelLine::Front),
                s("models.front_gate", CommandLine, "--ssh-gate", "Front line: the route to the model host", "The restricted route the calls take.", "set up", "").line(ModelLine::Front),
                s("models.front_checks", CommandLine, "--qualifications", "Front line: its check results", "The file that says the model passed its checks.", "/var/lib/example/qualifications", "").line(ModelLine::Front),
                s("models.second", SiteFile, "[review.second]", "Second line model", "A second opinion on the cases the front line is unsure about.", "", "").line(ModelLine::Second),
            ]),
            group(Group::Actions, vec![
                s("actions.block_address", SiteFile, "[actions] off: block_address", "Block one outside address", "At the machine's own firewall, for fifteen minutes.", "in trial", "in trial")
                    .acting(Acting::Trial).allowed("off or in trial (this build has no for real)")
                    .caution("Blocking a wrong address can cut a machine off from something it needs."),
                s("actions.restrict_guest", SiteFile, "[actions] off: restrict_guest", "Restrict one virtual machine's network", "For at most thirty minutes.", "in trial", "in trial").acting(Acting::Trial).allowed("off or in trial"),
                s("actions.isolate_guest", SiteFile, "[actions] off: isolate_guest", "Isolate one virtual machine", "For at most thirty minutes.", "off", "in trial").acting(Acting::Off).allowed("off or in trial"),
                s("actions.collect_evidence", SiteFile, "[actions] off: collect_evidence", "Collect read-only evidence", "From a virtual machine already held.", "in trial", "in trial").acting(Acting::Trial).allowed("off or in trial"),
                s("actions.exact_undo_fix", SiteFile, "[actions] off: exact_undo_fix", "A fix with an exact undo", "Such as stopping a service. Recorded only, never done.", "in trial", "in trial").acting(Acting::Trial).allowed("off or in trial"),
                s("actions.own_networks", SiteFile, "[actions] own_networks", "Your own networks", "Addresses inside them never count as outside.", "2 ranges: 192.0.2.0/24 and 198.51.100.0/24", "not set")
                    .caution("Without them no address counts as outside, so nothing would ever be blocked; a range left out could let one of your own machines be blocked."),
                s("actions.never", SiteFile, "[actions] gateways, name_servers, time_sources, notification_route", "Addresses never blocked", "The router, name servers, time sources and the phone message route.", "1 gateway, 2 name servers, 1 time source, 1 message route", "none"),
                s("actions.management", SiteFile, "[actions] management", "Management networks", "Networks no action may ever touch.", "1 range", "none"),
                s("actions.approved", SiteFile, "[actions] approved_machines", "Approved machines", "Machines no action may ever touch.", "3", "none"),
                s("actions.owner", SiteFile, "[actions] owner_addresses", "Your own addresses", "Never blocked, with any address that logged in over SSH in the last day.", "1 listed", "none"),
                s("actions.eligible_block", SiteFile, "[actions.eligible] block_address", "Machines blocking may name", "The machines whose firewall may block an address.", "2 machines", "none"),
            ]),
            group(Group::Messages, vec![
                s("messages.phone", CommandLine, "--publication-config", "Phone messages", "Whether messages are sent to your phone, or wait in the outbox.", "not sent; they wait in the outbox", "not sent; they wait in the outbox").common(),
                s(SECRET_ID, WatchFile, "[notify] token", "The message service's key", "What the health checker signs in to the message service with.", SECRET_VALUE, "").secret(),
                s("messages.daily", WatchFile, "daily_digest_hour", "Daily message", "When the one daily message is sent, built from the manager's latest brief.", "14:00 UTC (08:00 Central time)", "not sent").common().allowed("an hour of the day, or not set"),
                s("messages.old_after", WatchFile, "max_age_seconds", "Health record counts as old after", "After this, a message says the manager may have stopped.", "3 minutes", "3 minutes"),
                s("messages.repeat", WatchFile, "repeat_seconds", "Repeat a trouble message after", "The same trouble is told again only after this long.", "6 hours", "6 hours"),
                s("messages.behind", WatchFile, "max_bytes_behind", "Behind the alert file before a message", "How far the manager may fall behind before you are told.", "16 MB", "16 MB"),
            ]),
            group(Group::Keeping, vec![
                s("keeping.evidence", SiteFile, "[feeds.agents] keep_ordinary_days", "How long evidence is kept", "Ordinary sealed evidence is removed after this. Evidence a case keeps never expires.", "90 days", "90 days")
                    .common().allowed("30 days to 100 years")
                    .caution("A shorter time removes old evidence for good at the next upkeep."),
                s("keeping.hot_days", SiteFile, "[feeds.agents] hot_days", "Sensor records in the working store", "Days a record stays there before it is sealed into a part.", "7 days", "7 days").allowed("1 to 90 days"),
                s("keeping.archive_room", SiteFile, "[feeds.agents] archive_max_bytes", "Room for sealed evidence", "When sealed evidence reaches this size, sealing stops. Nothing is deleted to make room.", "8 GB", "8 GB").allowed("64 MB to 1 TB"),
                s("keeping.max_records", SiteFile, "[feeds.agents] max_records", "Sensor records before the input pauses", "Reading pauses when the store holds this many.", "2,000,000", "2,000,000"),
                s("keeping.max_bytes", SiteFile, "[feeds.agents] max_bytes", "Sensor store size before the input pauses", "Reading pauses when the store is this large.", "1 GB", "1 GB"),
                s("keeping.net_records", SiteFile, "[feeds.netsensor] max_records", "Network sensor records kept", "The oldest are dropped beyond this.", "100,000", "100,000").allowed("1 to 1,000,000"),
                s("keeping.net_bytes", SiteFile, "[feeds.netsensor] max_bytes", "Network sensor text kept", "The oldest are dropped beyond this.", "32 MB", "32 MB").allowed("1 MB to 256 MB"),
                s("keeping.closings", BuiltIn, "closing ledger KEEP_DAYS", "Closing decisions kept", "How long each decision about closing a case is kept.", "35 days", "35 days"),
                s("keeping.briefs", BuiltIn, "daily brief days", "Daily briefs kept", "One brief a day is kept for this long.", "90 days", "90 days"),
                s("keeping.seal_batch", BuiltIn, "DEFAULT_SEAL_BATCH_RECORDS", "Records sealed at once", "How many records one sealing step takes.", "2,000", "2,000"),
            ]),
            group(Group::Access, vec![
                s("access.bind", SiteFile, "console config: bind", "Where the console listens", "The console answers only on this machine.", "this machine only, port 8080", "this machine only")
                    .caution("The console refuses any address but this machine's own."),
                s("access.token", SiteFile, "console config: token_file", "The console's access key", "What a browser must send to open the console.", "set up", "").secret(),
                s("access.phone", BuiltIn, "sign-in", "Sign-in on a phone", "Signing in from a phone, and answering from it, work on the live console once its sign-in settings are set.", "not set up", "not set up"),
                s("access.route", SiteFile, "private route", "A private route from away", "How the console is reached from outside the home network.", "none", "none"),
            ]),
            group(Group::About, vec![
                s("about.manager", BuiltIn, "built in", "The manager's version", "The version of the manager program running.", "0.9.0 (made-up)", "0.9.0 (made-up)"),
                s("about.build", BuiltIn, "built in", "Build", "Which build of the source it is.", "a1b2c3d (made-up)", "a1b2c3d (made-up)"),
                s("about.site_digest", SiteFile, "the site file", "The site file's fingerprint", "A fingerprint of the site file the manager read when it started.", "sha256 3f9a…c21e (made-up)", ""),
                s("about.site_schema", SiteFile, "schema", "Site file form", "The form of the site file this build reads.", "1", "1"),
                s("about.evidence", BuiltIn, "built in", "Evidence forms this build can show", "The forms of evidence the models can be shown.", "1 and 2", "1 and 2"),
            ]),
        ],
    }
}

/// What a made-up manager lets the console choose: a qualified second line, a model named by its
/// address on the front line, and nothing for the big model.
pub fn demo_model_control() -> crate::model_control::ModelControl {
    use crate::model_control::{CustomModel, ModelControl, Profile, Selection, Slot, SlotNow, Switch, Takes};
    let switch = |on| Switch { on, available: true, last: None };
    let slot = |slot, selection: Selection, mode: &str, model: &str| SlotNow {
        slot,
        available: true,
        selection: selection.code(),
        mode: mode.to_owned(),
        model: Some(model.to_owned()),
        endpoint: None,
        per_hour: Some(20),
        key_set: false,
        key_sha256_prefix: None,
        last: None,
    };
    let custom = CustomModel {
        endpoint: "http://[::1]:8000/v1".to_owned(),
        model: "example-front-model".to_owned(),
        key_sha256: None,
        plain_http: false,
        allow_external: false,
    };
    ModelControl {
        takes: Takes { model_changes: true, layer_toggles: true, external_models: true, model_keys: true },
        paused: switch(false),
        line1_guard: switch(true),
        playbooks: switch(false),
        profiles: vec![
            Profile { id: "example-second".to_owned(), slots: vec![Slot::Second], qualified: true },
            Profile { id: "example-second-small".to_owned(), slots: vec![Slot::Second], qualified: false },
        ],
        slots: vec![
            SlotNow { key_set: true, key_sha256_prefix: Some("abcd1234".to_owned()), ..slot(Slot::Front, Selection::Custom(custom), "advice", "example-front-model") },
            slot(Slot::Second, Selection::Default, "qualified", "example-second"),
            SlotNow { available: false, model: None, per_hour: None, ..slot(Slot::Big, Selection::Default, "off", "") },
        ],
        oauth_providers: Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_made_up_list_is_full_and_realistic() {
        let d = demo();
        assert!(d.count() >= 60, "{}", d.count());
        // Every group the manager supplies has settings (Display is the console's own).
        for g in Group::ALL.into_iter().filter(|g| *g != Group::Display) {
            assert!(!d.of(g).is_empty(), "{g:?}");
        }
        let all: Vec<&Setting> = Group::ALL.into_iter().flat_map(|g| d.of(g)).collect();
        assert!(all.iter().filter(|s| s.differs).count() >= 5);
        assert_eq!(all.iter().filter(|s| s.id == SECRET_ID && s.secret).count(), 1);
        assert!(all.iter().filter(|s| s.caution.is_some()).count() >= 3);
        // Ids are unique; a setting differs exactly when its value is not its default.
        let mut ids: Vec<&str> = all.iter().map(|s| s.id.as_str()).collect();
        ids.sort_unstable();
        ids.dedup();
        assert_eq!(ids.len(), all.len());
        for s in &all {
            assert_eq!(s.differs, s.value != s.default, "{}", s.id);
        }
    }
}
