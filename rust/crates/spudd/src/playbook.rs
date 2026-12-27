//! Playbooks: what to do per alert type, as typed and versioned data
//! (`docs/PLAYBOOKS-AND-NORMAL-TRAFFIC.md`, piece 2). This module is pure: the catalogue, its
//! validation, recognising a case, the checks and the outcome. Recording it in shadow is
//! [`crate::playbook_shadow`]; nothing here changes how a case ends.
//!
//! **The catalogue.** The built-in entries ([`built_in`]) are compiled in and validated by the
//! same code as the site file's, at start-up. The site file's `[playbooks]` section may add
//! entries (new ids, matched only when no built-in entry matches) and may make a built-in entry
//! stricter, never looser ([`EntrySpec`]): raise its outcomes, add check groups, add escalations,
//! mark it never excused, or give it a proposal it has none of. Its recognition, its checks and
//! its proposal can not be changed; an override names the built-in version it was written
//! against (`stricter_than`), so a new build whose entry changed refuses the old override rather
//! than apply it to something else.
//!
//! **An entry** recognises a case by its input (`sources`), its rule id (`rules`, exact, or
//! `families`, a closed list of id sets compiled here), optionally the network zone and ports;
//! asks only checks of the fixed catalogue ([`Check`]), each answering yes, no or unknown with a
//! fixed reason code; and gives one outcome ([`Outcome`]): `pass` when every `require` group has
//! a yes, else `otherwise`, raised to `now` by any `escalate` condition met. `inform` checks are
//! only recorded. An optional `propose` names a verb of the remediation catalogue
//! (`spud_remediate::catalogue::Verb`), recorded as a proposal only.
//!
//! **Rules held by validation and evaluation alike:**
//! - *Unknown never closes.* `otherwise` can not be `close_routine`, and `close_routine` needs at
//!   least one `require` group, so only yes answers can reach it.
//! - *Never-excused types* ([`never_excused`]) can never get `close_routine`; an outcome that
//!   would be is lowered to `daily` and the reason says why. An entry recognising a rule that is
//!   never excused by itself ([`NEVER_EXCUSED_RULES`]) may not name `close_routine` at all.
//! - *A case no entry matches is unchanged*: nothing is recorded for it but a count.
//! - *A declared window never closes a never-excused type* (the cap above), *and elsewhere lowers
//!   an outcome one step only*: an entry with `in_declared_window` among its `require` checks may
//!   not have `pass` more than one step below `otherwise`. A window longer than four hours must be
//!   marked as signed by the owner in the site file.
//!
//! **Version 2 of the built-in entries** (2026-11-20, the playbook research's corrections): the
//! gateway's signatures are judged by family ([`Family`], numbers compiled in
//! [`crate::playbook_signatures`]); only an exploit signature or one of an unknown family is never
//! excused for being a gateway detection; address-list signatures from the gateway reach the two
//! listed-address entries; the storage content entry asks for a declared storage pair
//! (`[[playbooks.storage_pair]]`), a declared window, a fresh gateway input and a daily count cap,
//! never on a management port; a unit name alone never closes a unit change nor counts as its
//! author; SSH guessing is judged by the source's network role; root shells, defence tools, key,
//! trust, login-module and library-preload changes are never excused. Every built-in entry moved to
//! version 2, so a site override written against version 1 is refused.
use crate::closing::RecordFacts;
use serde::Deserialize;
use spud_proto::{Map, Value, types::Severity};
use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr};

/// Site entries at most.
pub const MAX_SITE_ENTRIES: usize = 32;
/// Rule ids of one entry at most.
pub const MAX_RULES: usize = 64;
/// `require` groups of one entry at most, and checks in one group.
pub const MAX_GROUPS: usize = 8;
pub const MAX_GROUP_CHECKS: usize = 8;
/// `escalate` conditions and `inform` checks of one entry at most.
pub const MAX_ESCALATE: usize = 8;
pub const MAX_INFORM: usize = 8;
/// Distinct checks one entry asks at most (so a record's answers stay small).
pub const MAX_CHECKS: usize = 6;
/// Declared schedules and open services at most.
pub const MAX_SCHEDULES: usize = 64;
pub const MAX_OPEN_SERVICES: usize = 256;
/// Ports of one entry's recognition or one schedule at most.
pub const MAX_PORTS: usize = 16;
/// The longest window of `repeats_within`, and its largest count.
pub const MAX_WINDOW_SECONDS: u32 = 86_400;
pub const MAX_REPEAT_COUNT: u32 = 1_000;
/// The built-in entries' version. A site override names it (`stricter_than`).
pub const BUILT_IN_VERSION: u32 = 2;
/// Declared storage pairs at most, and the largest daily cap of one.
pub const MAX_STORAGE_PAIRS: usize = 32;
pub const MAX_PAIR_PER_DAY: u32 = 1_000;
/// The longest declared window, in minutes, that needs no owner's signature in the site file.
pub const MAX_UNSIGNED_WINDOW_MINUTES: u32 = 240;
/// The window `within_pair_cap` counts a declared pair's cases in: a day either side.
pub const PAIR_CAP_WINDOW: u32 = 86_400;
/// Unit file names the project's own deployment uses.
pub const OWN_UNIT_PREFIXES: [&str; 3] = ["spudguard-", "spudd-", "spud-"];
/// Directories a unit file is read from: system units, and the units of every user.
pub const UNIT_DIRS: [&str; 6] = [
    "/etc/systemd/system/",
    "/usr/lib/systemd/system/",
    "/lib/systemd/system/",
    "/etc/systemd/user/",
    "/usr/lib/systemd/user/",
    "/lib/systemd/user/",
];
/// A user's own unit folder, under `/root` or `/home/name`.
pub const USER_UNIT_DIR: &str = "/.config/systemd/user/";
/// Ports of the storage services: rpcbind, NetBIOS, SMB, rsync, NFS and iSCSI. The backup
/// server's web port (8007) is a management port, not a storage one.
pub const STORAGE_PORTS: [u16; 6] = [111, 139, 445, 873, 2049, 3260];
/// Management ports a storage excuse never covers, even on a declared pair: SSH, web, the
/// hypervisor's and the backup server's web ports.
pub const MANAGEMENT_PORTS: [u16; 4] = [22, 443, 8006, 8007];
/// Rules that are never excused by themselves: a root shell with no session (100743), a login
/// that succeeded after failures (40112), the audit service stopped unexpectedly (80704) or its
/// settings changed (80705), and a trust setting changed (`sg-trust-change-v1`).
pub const NEVER_EXCUSED_RULES: [&str; 5] = ["100743", "40112", "80704", "80705", "sg-trust-change-v1"];
/// A defence tool stopped or failed: the old system's agent stopped (506), the audit service
/// failed to start (80702), a sensor's own defence failure (`sg-defender-failure-v1`).
pub const DEFENCE_TOOL_RULES: [&str; 3] = ["506", "80702", "sg-defender-failure-v1"];
/// A defence tool stopped unexpectedly (80704) or its settings changed (80705): never excused.
pub const DEFENCE_TOOL_NEVER_RULES: [&str; 2] = ["80704", "80705"];
/// Rules of persistence (a service unit, an account or a trust change).
pub const PERSISTENCE_RULES: [&str; 4] =
    ["100766", "sg-service-persistence-v1", "sg-account-change-v1", "sg-trust-change-v1"];
/// Rules that say an address is on a threat list: the flow collector's type and the old system's
/// rule for the same alert.
pub const LISTED_RULES: [&str; 2] = ["threat_intel_contact", "100709"];
/// The manager's own rules for the sensor's secret-path read watches ([`crate::agent_native`]):
/// a decoy read, a read by a program not declared for the path, a read under the watch whose
/// path could not be placed, and a declared reader that switched identity.
pub const SECRET_DECOY_RULE: &str = "sg-secret-decoy-read-v1";
pub const SECRET_TOUCH_RULE: &str = "sg-secret-path-touch-v1";
pub const SECRET_UNRESOLVED_RULE: &str = "sg-secret-path-unresolved-v1";
pub const UID_CHANGE_RULE: &str = "sg-uid-change-v1";
/// The three secret-path read rules (never excused).
pub const SECRET_READ_RULES: [&str; 3] = [SECRET_DECOY_RULE, SECRET_TOUCH_RULE, SECRET_UNRESOLVED_RULE];
/// The manager's own rules for a product's sign-in the sensor read from the journal.
pub const PRODUCT_LOGIN_FAILURE_RULE: &str = "sg-product-login-failure-v1";
pub const PRODUCT_LOGIN_SUCCESS_RULE: &str = "sg-product-login-success-v1";
/// A sensor saw a new listening socket (H2).
pub const NET_LISTENER_NEW_RULE: &str = "sg-net-listener-new-v1";
/// A sensor saw a connection on a watched port (H2).
pub const NET_WATCH_PORT_RULE: &str = "sg-net-watch-port-v1";
/// A sensor saw one host reach many ports or hosts within a minute (H2).
pub const NET_SCAN_BURST_RULE: &str = "sg-net-scan-burst-v1";
/// A sensor saw a non-gateway neighbor MAC change in `/proc/net/arp`.
pub const NET_ARP_FLIP_RULE: &str = "sg-net-arp-flip-v1";
/// A sensor saw a gateway neighbor MAC change in `/proc/net/arp`.
pub const NET_ARP_GATEWAY_FLIP_RULE: &str = "sg-net-arp-gateway-flip-v1";
/// A root operator cleared a sensor's black box on the machine (E6).
pub const BLACKBOX_LOCAL_CLEAR_RULE: &str = "sg-blackbox-local-clear-v1";
/// A sensor's black box lost a segment no clear explains (E3).
pub const BLACKBOX_LOSS_RULE: &str = "sg-blackbox-loss-v1";
/// A sensor saw an in-memory fileless `memfd:` executable running under `/proc/<pid>/exe`.
pub const PROC_MEMFD_EXEC_RULE: &str = "sg-proc-memfd-exec-v1";
/// A sensor saw a running process whose executable was unlinked (`(deleted)`).
pub const PROC_DELETED_EXE_RULE: &str = "sg-proc-deleted-exe-v1";
/// A sensor saw a process executing from `/dev/shm`, `/tmp`, or `/var/tmp`.
pub const PROC_TMP_EXEC_RULE: &str = "sg-proc-tmp-exec-v1";
/// A sensor saw `/etc/ld.so.preload` appear, change digest, or become a symlink.
pub const PROC_LD_PRELOAD_RULE: &str = "sg-proc-ld-preload-v1";
/// A sensor saw a new kernel module loaded after baseline in `/proc/modules`.
pub const PROC_KERNEL_MODULE_NEW_RULE: &str = "sg-proc-kernel-module-v1";
/// A sensor saw a high-impact Linux persistence target change (systemd, sudoers, PAM, sshd, authorized_keys).
pub const PERSISTENCE_HIGH_RULE: &str = "sg-persistence-change-high-v1";
/// A sensor saw a Linux persistence target change (cron, shell profile).
pub const PERSISTENCE_MEDIUM_RULE: &str = "sg-persistence-change-v1";
/// The record feeds' rules ([`crate::record_feeds`]): a change of the gateway's forwards, UPnP,
/// WAN IPv6, intrusion mode or remote management.
pub const GATEWAY_CHANGE_RULES: [&str; 5] =
    ["gw-forward-change", "gw-upnp-change", "gw-wan-ipv6-change", "gw-ips-mode-change", "gw-remote-management-change"];
/// The storage server's audit: a delete of snapshots, holds, datasets, volumes or snapshot tasks;
/// a failed and a successful sign-in; any other watched call.
pub const NAS_DELETE_RULE: &str = "nas-delete";
pub const NAS_SIGNIN_FAILURE_RULE: &str = "nas-signin-failure";
pub const NAS_SIGNIN_SUCCESS_RULE: &str = "nas-signin-success";
pub const NAS_ADMIN_CHANGE_RULE: &str = "nas-admin-change";
/// The storage server's inventory: a snapshot task gone, a dataset's newest snapshot older than
/// its task's schedule and grace, a pool's free space rising by much within an hour.
pub const NAS_TASK_GONE_RULE: &str = "nas-snapshot-task-gone";
pub const NAS_SNAPSHOT_STALE_RULE: &str = "nas-snapshot-stale";
pub const NAS_FREE_SPACE_JUMP_RULE: &str = "nas-free-space-jump";
/// The DNS counters: one client's hour far over its learned high.
pub const DNS_OUTLIER_RULE: &str = "dns-client-outlier";

// ------------------------------------------------------------------------------ the words

/// One outcome, from least to most strict.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Outcome {
    /// Counted in the daily message, no alert.
    CloseRoutine,
    /// Listed in the daily message.
    Daily,
    /// A phone message, once publication is on.
    Now,
}

impl Outcome {
    pub const ALL: [Outcome; 3] = [Outcome::CloseRoutine, Outcome::Daily, Outcome::Now];
    pub fn as_str(self) -> &'static str {
        match self {
            Outcome::CloseRoutine => "close_routine",
            Outcome::Daily => "daily",
            Outcome::Now => "now",
        }
    }
    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|o| o.as_str() == s)
    }
    /// What the manager would do, in plain words.
    pub fn words(self) -> &'static str {
        match self {
            Outcome::CloseRoutine => "close it as routine (counted in the daily message, no alert)",
            Outcome::Daily => "list it in the daily message",
            Outcome::Now => "tell the owner now",
        }
    }
}

/// A check's answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Answer {
    Yes,
    No,
    Unknown,
}

impl Answer {
    pub fn as_str(self) -> &'static str {
        match self {
            Answer::Yes => "yes",
            Answer::No => "no",
            Answer::Unknown => "unknown",
        }
    }
    pub fn parse(s: &str) -> Option<Self> {
        [Answer::Yes, Answer::No, Answer::Unknown].into_iter().find(|a| a.as_str() == s)
    }
}

/// The input a case came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Source {
    /// The old system's alert file (`wazuh-alert`).
    AlertFile,
    /// Our own sensors' records (`[feeds.agents]`).
    Agent,
    /// The flow collector's alerts (`[feeds.flow]`).
    Flow,
    /// The gateway's events (`[feeds.unifi]`).
    Gateway,
    /// The storage appliance's audit events (`[feeds.truenas]`).
    Storage,
    /// The gateway's settings changes (`[feeds.gateway_settings]`, [`crate::record_feeds`]).
    GatewaySettings,
    /// The storage server's `MIDDLEWARE` audit (`[feeds.truenas_middleware]`).
    StorageAudit,
    /// The storage server's inventory (`[feeds.truenas_inventory]`).
    StorageInventory,
    /// The DNS counters (`[feeds.dns_counters]`).
    DnsCounters,
}

impl Source {
    pub const ALL: [Source; 9] = [
        Source::AlertFile,
        Source::Agent,
        Source::Flow,
        Source::Gateway,
        Source::Storage,
        Source::GatewaySettings,
        Source::StorageAudit,
        Source::StorageInventory,
        Source::DnsCounters,
    ];
    pub fn as_str(self) -> &'static str {
        match self {
            Source::AlertFile => "alert_file",
            Source::Agent => "agent",
            Source::Flow => "flow",
            Source::Gateway => "gateway",
            Source::Storage => "storage",
            Source::GatewaySettings => "gateway_settings",
            Source::StorageAudit => "storage_audit",
            Source::StorageInventory => "storage_inventory",
            Source::DnsCounters => "dns_counters",
        }
    }
    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|v| v.as_str() == s)
    }
    /// The input of a case's event, when it is one the playbooks know.
    pub fn of(event: &Map) -> Option<Self> {
        if let Some(source) = crate::record_feeds::source_of(event) {
            return Some(source);
        }
        if crate::agent_decide::is_agent_case(event) {
            return Some(Source::Agent);
        }
        match crate::review_native::Native::of(event) {
            Some(crate::review_native::Native::Flow) => Some(Source::Flow),
            Some(crate::review_native::Native::Gateway) => Some(Source::Gateway),
            Some(crate::review_native::Native::Storage) => Some(Source::Storage),
            None => (text(event, "source_format") == Some("wazuh-alert")).then_some(Source::AlertFile),
        }
    }
}

/// The network zone of a case's two endpoints.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Zone {
    /// Both ends inside the site.
    Internal,
    /// From the internet to the site.
    Inbound,
    /// From the site to the internet.
    Outbound,
}

impl Zone {
    pub const ALL: [Zone; 3] = [Zone::Internal, Zone::Inbound, Zone::Outbound];
    pub fn as_str(self) -> &'static str {
        match self {
            Zone::Internal => "internal",
            Zone::Inbound => "inbound",
            Zone::Outbound => "outbound",
        }
    }
    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|v| v.as_str() == s)
    }
}

/// A closed family of rule ids, or of the gateway's signature numbers
/// ([`crate::playbook_signatures`]). A gateway family matches only the gateway's intrusion
/// detections.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Family {
    /// Failed SSH logins: an invalid user, a wrong password, a refused user, and the rules that
    /// count many of them from one address.
    SshPasswordFailure,
    /// The gateway: an address on a reputation list (CINS, Spamhaus, DShield, compromised hosts,
    /// Tor).
    GatewayReputation,
    /// The gateway: an address on a list of control servers.
    GatewayMalwareList,
    /// The gateway: text in an answer that looks like a command's output (content signatures that
    /// also match copies of such text, as backups carry).
    GatewayResponse,
    /// The gateway: an exploit attempt.
    GatewayExploit,
    /// The gateway: a scan, as seen from this gateway.
    GatewayScan,
    /// The gateway: a policy signature (a DNS name, a protocol, a program's self-description), as
    /// seen from this gateway.
    GatewayPolicy,
    /// The gateway: a number in none of the gateway families.
    GatewayUnknown,
}

const SSH_PASSWORD_FAILURE: [&str; 10] = ["5710", "5711", "5712", "5716", "5718", "5719", "5720", "5758", "5760", "5763"];

impl Family {
    pub const ALL: [Family; 8] = [
        Family::SshPasswordFailure,
        Family::GatewayReputation,
        Family::GatewayMalwareList,
        Family::GatewayResponse,
        Family::GatewayExploit,
        Family::GatewayScan,
        Family::GatewayPolicy,
        Family::GatewayUnknown,
    ];
    /// The gateway families with numbers, in the order a number is looked up.
    const GATEWAY: [Family; 6] = [
        Family::GatewayReputation,
        Family::GatewayMalwareList,
        Family::GatewayResponse,
        Family::GatewayExploit,
        Family::GatewayScan,
        Family::GatewayPolicy,
    ];
    pub fn as_str(self) -> &'static str {
        match self {
            Family::SshPasswordFailure => "ssh_password_failure",
            Family::GatewayReputation => "gateway_reputation",
            Family::GatewayMalwareList => "gateway_malware_list",
            Family::GatewayResponse => "gateway_response",
            Family::GatewayExploit => "gateway_exploit",
            Family::GatewayScan => "gateway_scan",
            Family::GatewayPolicy => "gateway_policy",
            Family::GatewayUnknown => "gateway_unknown",
        }
    }
    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|v| v.as_str() == s)
    }
    fn numbers(self) -> &'static [(u32, u32)] {
        use crate::playbook_signatures as sig;
        match self {
            Family::GatewayReputation => &sig::REPUTATION,
            Family::GatewayMalwareList => &sig::MALWARE_LIST,
            Family::GatewayResponse => &sig::RESPONSE,
            Family::GatewayExploit => &sig::EXPLOIT,
            Family::GatewayScan => &sig::SCAN,
            Family::GatewayPolicy => &sig::POLICY,
            Family::SshPasswordFailure | Family::GatewayUnknown => &[],
        }
    }
    /// The family of a gateway signature number; [`Family::GatewayUnknown`] for any other.
    pub fn of_gateway(signature: &str) -> Family {
        // Canonical decimal only, so no other spelling of a number can reach a family.
        let number = signature.parse::<u32>().ok().filter(|n| n.to_string() == signature);
        number
            .and_then(|n| Self::GATEWAY.into_iter().find(|f| crate::playbook_signatures::within(f.numbers(), n)))
            .unwrap_or(Family::GatewayUnknown)
    }
    /// Whether the family holds `rule` from `source`.
    pub fn holds(self, source: Source, rule: &str) -> bool {
        match self {
            Family::SshPasswordFailure => SSH_PASSWORD_FAILURE.contains(&rule),
            gateway => source == Source::Gateway && Family::of_gateway(rule) == gateway,
        }
    }
    /// Whether the family holds `rule` from any source (validation's view).
    fn holds_any(self, rule: &str) -> bool {
        Source::ALL.into_iter().any(|source| self.holds(source, rule))
    }
}

/// What `repeats_within` counts together, besides the playbook.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum RepeatKey {
    /// The same rule.
    Rule,
    /// The same machine.
    Machine,
    /// The same source address.
    Source,
    /// The same destination address.
    Destination,
    /// The same source and destination.
    Pair,
    /// The same CVE.
    Cve,
    /// The same two addresses, either way round.
    Ends,
    /// The same source address, when it is one of the site's admin machines.
    AdminSource,
}

impl RepeatKey {
    pub const ALL: [RepeatKey; 8] = [
        RepeatKey::Rule,
        RepeatKey::Machine,
        RepeatKey::Source,
        RepeatKey::Destination,
        RepeatKey::Pair,
        RepeatKey::Cve,
        RepeatKey::Ends,
        RepeatKey::AdminSource,
    ];
    pub fn as_str(self) -> &'static str {
        match self {
            RepeatKey::Rule => "rule",
            RepeatKey::Machine => "machine",
            RepeatKey::Source => "source",
            RepeatKey::Destination => "destination",
            RepeatKey::Pair => "pair",
            RepeatKey::Cve => "cve",
            RepeatKey::Ends => "ends",
            RepeatKey::AdminSource => "admin_source",
        }
    }
    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|v| v.as_str() == s)
    }
}

/// The fixed catalogue of checks. Each is a pure function of facts the manager already holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Check {
    NormalConversation,
    InDeclaredWindow,
    AnnouncedChange,
    FirstAppearance,
    RepeatsWithin { count: u32, window_seconds: u32, by: RepeatKey },
    KnownDevice,
    IntelListed,
    InboundSingleTouch,
    OwnDeployUnit,
    /// The destination is a service the site declares open on purpose (`[playbooks]
    /// open_services`). Not in the design's list; its first playbook needs it.
    OpenServicePort,
    /// The two ends are a declared storage pair (`[[playbooks.storage_pair]]`), the storage port
    /// on the server's end, in a direction the pair allows, no management port on either end.
    DeclaredPair,
    /// The case's own input is fresh: its file changed within the input's `stale_after_seconds`.
    InputFresh,
    /// The declared pair's cases within a day either side are at most its `max_per_day`.
    WithinPairCap,
    /// Its rule fired on this machine before (the reverse of `first_appearance`).
    KnownShape,
    /// No answer came back from the inside end (needs the flow summaries, not read yet).
    NoReplySeen,
    /// The source is outside the site's networks.
    SourceOutside,
    /// The source is in a server or untrusted network (`[[flow.network]]` `server` or
    /// `untrusted`).
    SourceServerOrUntrusted,
    /// The source is one of the site's admin machines (`[flow] admins`).
    SourceIsAdmin,
    /// The owner has said they are away (`spudd announce-away`, [`crate::announce_away`]). May
    /// only raise: allowed in `inform` and as an `escalate` condition on yes, nowhere else.
    OwnerAway,
    /// The source address is a VPN peer the owner declared (`[[owner_facts.vpn_peer]]`).
    VpnPeerKnown,
    /// The case's machine accepts keys only for every account (`[[owner_facts.key_only]]`).
    KeyOnlyMachine,
    /// A program outside the declared readers read a watched secret path, or a decoy was read
    /// (the sensor's secret-path watch).
    SecretPathTouch,
    /// A declared decoy was read.
    CanaryTouched,
    /// The reading process's effective uid differs from its real or login uid.
    UidChange,
    /// Fewer than `count` cases with the same key within the window (the reverse of
    /// `repeats_within`; unknown when the history is short or the key is missing).
    BelowRepeats { count: u32, window_seconds: u32, by: RepeatKey },
    /// An earlier case of the same rule from the same source address on the same machine (and
    /// product) was seen.
    LoginSourceSeen,
    /// The owner is away and the source address was not seen before ([`Check::LoginSourceSeen`]).
    /// May only raise, as `owner_away`.
    NewLoginSourceWhileAway,
}

/// The window `inbound_single_touch` looks for a second touch in.
/// Window (seconds) inspected in flow conversation summaries for inbound host replies.
pub const REPLY_CHECK_WINDOW: u32 = 300;
/// Window (seconds) for `inbound_single_touch`.
pub const SINGLE_TOUCH_WINDOW: u32 = 3_600;

impl Check {
    pub fn code(self) -> &'static str {
        match self {
            Check::NormalConversation => "normal_conversation",
            Check::InDeclaredWindow => "in_declared_window",
            Check::AnnouncedChange => "announced_change",
            Check::FirstAppearance => "first_appearance",
            Check::RepeatsWithin { .. } => "repeats_within",
            Check::KnownDevice => "known_device",
            Check::IntelListed => "intel_listed",
            Check::InboundSingleTouch => "inbound_single_touch",
            Check::OwnDeployUnit => "own_deploy_unit",
            Check::OpenServicePort => "open_service_port",
            Check::DeclaredPair => "declared_pair",
            Check::InputFresh => "input_fresh",
            Check::WithinPairCap => "within_pair_cap",
            Check::KnownShape => "known_shape",
            Check::NoReplySeen => "no_reply_seen",
            Check::SourceOutside => "source_outside",
            Check::SourceServerOrUntrusted => "source_server_or_untrusted",
            Check::SourceIsAdmin => "source_is_admin",
            Check::OwnerAway => "owner_away",
            Check::VpnPeerKnown => "vpn_peer_known",
            Check::KeyOnlyMachine => "key_only_machine",
            Check::SecretPathTouch => "secret_path_touch",
            Check::CanaryTouched => "canary_touched",
            Check::UidChange => "uid_change",
            Check::BelowRepeats { .. } => "below_repeats",
            Check::LoginSourceSeen => "login_source_seen",
            Check::NewLoginSourceWhileAway => "new_login_source_while_away",
        }
    }
    /// The code with its parameters, as recorded.
    pub fn label(self) -> String {
        match self {
            Check::RepeatsWithin { count, window_seconds, by } => {
                format!("repeats_within:{count}/{window_seconds}s/{}", by.as_str())
            }
            Check::BelowRepeats { count, window_seconds, by } => {
                format!("below_repeats:{count}/{window_seconds}s/{}", by.as_str())
            }
            other => other.code().to_owned(),
        }
    }
    /// The check's name in plain words.
    pub fn words(self) -> String {
        match self {
            Check::NormalConversation => "normal traffic between these two".into(),
            Check::InDeclaredWindow => "inside a declared schedule".into(),
            Check::AnnouncedChange => "change announced beforehand".into(),
            Check::FirstAppearance => "first time on this machine".into(),
            Check::RepeatsWithin { count, window_seconds, by } => {
                format!("{count} or more with the same {} within {window_seconds} seconds", by.as_str())
            }
            Check::KnownDevice => "a known machine".into(),
            Check::IntelListed => "an address on a threat list".into(),
            Check::InboundSingleTouch => "one inbound touch only".into(),
            Check::OwnDeployUnit => "one of the project's own units".into(),
            Check::OpenServicePort => "a service declared open".into(),
            Check::DeclaredPair => "a declared storage pair in its allowed direction".into(),
            Check::InputFresh => "its input is fresh".into(),
            Check::WithinPairCap => "no more than the pair's daily count".into(),
            Check::KnownShape => "seen on this machine before".into(),
            Check::NoReplySeen => "no answer came back".into(),
            Check::SourceOutside => "the source is outside the site".into(),
            Check::SourceServerOrUntrusted => "the source is in a server or untrusted network".into(),
            Check::SourceIsAdmin => "the source is an admin machine".into(),
            Check::OwnerAway => "the owner said they are away".into(),
            Check::VpnPeerKnown => "the source is a declared VPN peer".into(),
            Check::KeyOnlyMachine => "the machine accepts keys only".into(),
            Check::SecretPathTouch => "a watched secret read by a program not declared for it, or a decoy read".into(),
            Check::CanaryTouched => "a decoy was read".into(),
            Check::UidChange => "the reading program switched identity".into(),
            Check::BelowRepeats { count, window_seconds, by } => {
                format!("fewer than {count} with the same {} within {window_seconds} seconds", by.as_str())
            }
            Check::LoginSourceSeen => "a sign-in from this address was seen before".into(),
            Check::NewLoginSourceWhileAway => "a sign-in from a new address while the owner is away".into(),
        }
    }
    /// The repeat key this check needs counted, if any.
    pub fn repeat_key(self) -> Option<(RepeatKey, u32)> {
        match self {
            Check::RepeatsWithin { window_seconds, by, .. } | Check::BelowRepeats { window_seconds, by, .. } => {
                Some((by, window_seconds))
            }
            Check::InboundSingleTouch => Some((RepeatKey::Pair, SINGLE_TOUCH_WINDOW)),
            Check::WithinPairCap => Some((RepeatKey::Ends, PAIR_CAP_WINDOW)),
            _ => None,
        }
    }
}

/// Where an entry comes from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Origin {
    BuiltIn,
    /// A built-in entry the site made stricter.
    SiteStricter,
    /// An entry the site added.
    SiteAdded,
}

impl Origin {
    pub fn as_str(self) -> &'static str {
        match self {
            Origin::BuiltIn => "built_in",
            Origin::SiteStricter => "site_stricter",
            Origin::SiteAdded => "site_added",
        }
    }
}

/// How an entry recognises a case.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Recognize {
    pub sources: Vec<Source>,
    pub rules: Vec<String>,
    pub families: Vec<Family>,
    /// Empty: any zone, known or not. Otherwise the case's zone must be known and listed.
    pub zones: Vec<Zone>,
    /// Empty: any port. Otherwise the case's source or destination port must be listed.
    pub ports: Vec<u16>,
}

/// One catalogue entry.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub id: String,
    pub version: u32,
    pub title: String,
    pub recognize: Recognize,
    pub require: Vec<Vec<Check>>,
    pub inform: Vec<Check>,
    pub escalate: Vec<(Check, Answer)>,
    pub pass: Outcome,
    pub otherwise: Outcome,
    pub propose: Option<String>,
    pub never_excused: bool,
    pub origin: Origin,
}

impl Entry {
    /// Every distinct check the entry asks, in a fixed order.
    pub fn checks(&self) -> Vec<Check> {
        let mut all: Vec<Check> = self.require.iter().flatten().copied().collect();
        all.extend(self.escalate.iter().map(|(c, _)| *c));
        all.extend(self.inform.iter().copied());
        let mut seen = BTreeSet::new();
        all.retain(|c| seen.insert(*c));
        all
    }
    /// Whether the entry names `rule` from `source`.
    fn names(&self, source: Source, rule: &str) -> bool {
        self.recognize.rules.iter().any(|r| r == rule) || self.recognize.families.iter().any(|f| f.holds(source, rule))
    }
    /// Whether the entry names `rule` from any source.
    fn names_rule(&self, rule: &str) -> bool {
        self.recognize.rules.iter().any(|r| r == rule) || self.recognize.families.iter().any(|f| f.holds_any(rule))
    }
}

// ------------------------------------------------------------------------- the built-ins

fn entry(id: &str, title: &str, sources: &[Source], rules: &[&str]) -> Entry {
    Entry {
        id: id.to_owned(),
        version: BUILT_IN_VERSION,
        title: title.to_owned(),
        recognize: Recognize {
            sources: sources.to_vec(),
            rules: rules.iter().map(|r| (*r).to_owned()).collect(),
            families: Vec::new(),
            zones: Vec::new(),
            ports: Vec::new(),
        },
        require: Vec::new(),
        inform: Vec::new(),
        escalate: Vec::new(),
        pass: Outcome::Daily,
        otherwise: Outcome::Daily,
        propose: None,
        never_excused: false,
        origin: Origin::BuiltIn,
    }
}

/// The built-in entries, version 2 ([`BUILT_IN_VERSION`]): the design's first table as the
/// playbook research of 2026-11-20 corrected it, and the entries it added that need no new
/// input. Tried in this order; the first that recognises a case decides.
pub fn built_in() -> Vec<Entry> {
    built_in_for(false)
}

fn built_in_for(blackbox: bool) -> Vec<Entry> {
    use Check::*;
    use Source::*;
    let mut all = Vec::new();
    let by_source = |count: u32, window_seconds: u32| RepeatsWithin { count, window_seconds, by: RepeatKey::Source };

    // An internet address on a threat list touching an open service, inbound: the flow
    // collector's and the old system's alert, and the gateway's address-list signatures. Daily
    // until the flow summaries can show that no answer came back.
    let mut e = entry(
        "listed_inbound_touch",
        "A listed internet address touched an open service",
        &[Flow, AlertFile, Agent, Gateway],
        &LISTED_RULES,
    );
    e.recognize.families = vec![Family::GatewayReputation];
    e.recognize.zones = vec![Zone::Inbound];
    e.require = vec![vec![IntelListed], vec![InboundSingleTouch], vec![NoReplySeen], vec![OpenServicePort]];
    e.escalate = vec![(InboundSingleTouch, Answer::No), (NoReplySeen, Answer::No), (by_source(3, 3_600), Answer::Yes)];
    e.pass = Outcome::CloseRoutine;
    e.otherwise = Outcome::Daily;
    all.push(e);

    // Contact with a listed address in any other direction, the gateway's outbound reputation
    // and control-server signatures included: nothing excuses it.
    let mut e = entry("listed_contact", "Contact with an address on a threat list", &[Flow, AlertFile, Agent, Gateway], &LISTED_RULES);
    e.recognize.families = vec![Family::GatewayReputation, Family::GatewayMalwareList];
    e.inform = vec![IntelListed];
    e.pass = Outcome::Now;
    e.otherwise = Outcome::Now;
    e.never_excused = true;
    e.propose = Some("block_indicator".into());
    all.push(e);

    // A content signature on a storage service ("id check returned root" and its family): the
    // copies of text a backup carries. Routine only on a declared storage pair, in its allowed
    // direction, inside a declared window, with the gateway input fresh and the pair's daily
    // count within its cap; told now on an undeclared pair, a reversed direction or a management
    // port.
    let mut e = entry(
        "gateway_storage_content",
        "The gateway saw a content signature on a storage service",
        &[Gateway],
        &[],
    );
    e.recognize.families = vec![Family::GatewayResponse];
    e.recognize.ports = STORAGE_PORTS.to_vec();
    e.require = vec![vec![DeclaredPair], vec![InDeclaredWindow], vec![InputFresh], vec![WithinPairCap]];
    e.escalate = vec![(DeclaredPair, Answer::No)];
    e.pass = Outcome::CloseRoutine;
    e.otherwise = Outcome::Daily;
    all.push(e);

    // The same family on any other service.
    let mut e = entry("gateway_content_other", "The gateway saw a content signature outside the storage services", &[Gateway], &[]);
    e.recognize.families = vec![Family::GatewayResponse];
    e.inform = vec![DeclaredPair, InDeclaredWindow];
    e.pass = Outcome::Now;
    e.otherwise = Outcome::Now;
    all.push(e);

    // An exploit signature: told now, never excused.
    let mut e = entry("gateway_exploit", "The gateway saw an exploit signature", &[Gateway], &[]);
    e.recognize.families = vec![Family::GatewayExploit];
    e.inform = vec![InDeclaredWindow];
    e.pass = Outcome::Now;
    e.otherwise = Outcome::Now;
    e.never_excused = true;
    all.push(e);

    // Scan and policy signatures the gateway has sent: listed daily.
    let mut e = entry("gateway_scan_or_policy", "The gateway saw a scan or policy signature", &[Gateway], &[]);
    e.recognize.families = vec![Family::GatewayScan, Family::GatewayPolicy];
    e.inform = vec![SourceOutside, RepeatsWithin { count: 10, window_seconds: 3_600, by: RepeatKey::Rule }];
    e.pass = Outcome::Daily;
    e.otherwise = Outcome::Daily;
    all.push(e);

    // Any other gateway signature: a family no playbook knows. Daily, never closed.
    let mut e = entry("gateway_unknown_family", "The gateway saw a signature of a family no playbook knows", &[Gateway], &[]);
    e.recognize.families = vec![Family::GatewayUnknown];
    e.inform = vec![SourceOutside];
    e.pass = Outcome::Daily;
    e.otherwise = Outcome::Daily;
    e.never_excused = true;
    all.push(e);

    // A service unit created or changed: closed only on an announcement (path and content hash).
    // A name under the project's own prefixes is not an author: it would need the unit's program
    // in a root-owned system folder, which the sensor record does not carry.
    let mut e = entry(
        "service_unit_change",
        "A service unit was created or changed",
        &[Agent, AlertFile],
        &["100766", "sg-service-persistence-v1"],
    );
    e.require = vec![vec![AnnouncedChange]];
    e.inform = vec![OwnDeployUnit, FirstAppearance];
    e.pass = Outcome::CloseRoutine;
    e.otherwise = Outcome::Daily;
    e.propose = Some("collect_evidence".into());
    all.push(e);

    // A key or trust setting changed: never closed; daily when announced, otherwise now.
    let mut e = entry("trust_change", "A key or trust setting changed", &[Agent, AlertFile], &["sg-trust-change-v1"]);
    e.require = vec![vec![AnnouncedChange]];
    e.inform = vec![FirstAppearance];
    e.pass = Outcome::Daily;
    e.otherwise = Outcome::Now;
    e.never_excused = true;
    e.propose = Some("collect_evidence".into());
    all.push(e);

    // A defence tool stopped unexpectedly or its settings changed: never excused; daily when
    // announced, otherwise now.
    let mut e = entry(
        "defence_tool_unexpected",
        "A defence tool stopped unexpectedly or its settings changed",
        &[Agent, AlertFile],
        &DEFENCE_TOOL_NEVER_RULES,
    );
    e.require = vec![vec![AnnouncedChange]];
    e.pass = Outcome::Daily;
    e.otherwise = Outcome::Now;
    e.never_excused = true;
    e.propose = Some("collect_evidence".into());
    all.push(e);

    // A defence tool stopped or failed: daily. A clean stop and start inside an update is the
    // only routine one, and the pairing of the two records is not read yet.
    let mut e = entry("defence_tool_stopped", "A defence tool stopped or failed", &[Agent, AlertFile], &DEFENCE_TOOL_RULES);
    e.inform = vec![AnnouncedChange, FirstAppearance];
    e.pass = Outcome::Daily;
    e.otherwise = Outcome::Daily;
    all.push(e);

    // Vulnerability research: one alert per machine for the same CVE.
    let mut e = entry("vulnerability_same_cve", "The same vulnerability was reported on several machines", &[AlertFile, Agent], &["100721"]);
    e.require = vec![vec![RepeatsWithin { count: 2, window_seconds: 3_600, by: RepeatKey::Cve }]];
    e.pass = Outcome::Daily;
    e.otherwise = Outcome::Daily;
    all.push(e);

    // A device never seen before on a sensitive network: now until the manager reads the
    // gateway's client list.
    let mut e = entry(
        "new_device_sensitive",
        "A device not seen before appeared on a sensitive network",
        &[Flow, AlertFile],
        &["new_device_sensitive", "100704"],
    );
    e.require = vec![vec![KnownDevice]];
    e.pass = Outcome::Daily;
    e.otherwise = Outcome::Now;
    all.push(e);

    // A login that succeeded after failures from the same address.
    let mut e = entry("login_after_failures", "A login succeeded after earlier failures", &[AlertFile, Agent], &["40112"]);
    e.pass = Outcome::Now;
    e.otherwise = Outcome::Now;
    e.never_excused = true;
    all.push(e);

    // SSH password guessing, by the source's place: from outside, a server or an untrusted
    // network told now; from an admin machine daily below 5 failures in 10 minutes; from other
    // client networks daily below 20 in 10 minutes.
    let mut e = entry("ssh_password_guessing", "Failed SSH logins", &[AlertFile, Agent], &[]);
    e.recognize.families = vec![Family::SshPasswordFailure];
    e.inform = vec![SourceIsAdmin];
    e.escalate = vec![
        (SourceOutside, Answer::Yes),
        (SourceServerOrUntrusted, Answer::Yes),
        (RepeatsWithin { count: 5, window_seconds: 600, by: RepeatKey::AdminSource }, Answer::Yes),
        (by_source(20, 600), Answer::Yes),
    ];
    e.pass = Outcome::Daily;
    e.otherwise = Outcome::Daily;
    all.push(e);

    // A login that succeeded (III3 and III4 of the research, the part the manager holds today): a
    // record that matched an exact routine binding is counted, not cased; any other is listed
    // daily ("was this you?"), and told now while the owner has said they are away. Away only
    // raises. The key, the account and the source's history are not kept with the case yet.
    let mut e = entry("login_accepted", "A login succeeded", &[AlertFile, Agent], &["5715"]);
    e.inform = vec![SourceIsAdmin, FirstAppearance, VpnPeerKnown, KeyOnlyMachine];
    e.escalate = vec![(OwnerAway, Answer::Yes)];
    e.pass = Outcome::Daily;
    e.otherwise = Outcome::Daily;
    all.push(e);

    // A root shell with no session. A record that matched an exact routine binding is counted,
    // not cased, before any playbook sees it; every other one is never excused: daily for a
    // shape seen on the machine before inside a declared window, otherwise now.
    let mut e = entry("root_shell_no_session", "Root started a shell with no login session", &[AlertFile, Agent], &["100743"]);
    e.require = vec![vec![InDeclaredWindow], vec![KnownShape]];
    e.pass = Outcome::Daily;
    e.otherwise = Outcome::Now;
    e.never_excused = true;
    e.propose = Some("collect_evidence".into());
    all.push(e);

    // --- Additions of 2026-11-21: the record feeds and the sensor's typed facts. Shadow only.

    // A watched secret read by a program outside its declared readers, a decoy read, or a read
    // under the watch whose path could not be placed: never excused, told now.
    let mut e = entry("secret_path_read", "A watched secret path was read", &[Agent], &SECRET_READ_RULES);
    e.inform = vec![SecretPathTouch, CanaryTouched, UidChange, FirstAppearance];
    e.pass = Outcome::Now;
    e.otherwise = Outcome::Now;
    e.never_excused = true;
    e.propose = Some("collect_evidence".into());
    all.push(e);

    // A declared reader of a watched secret switched identity while reading it: told now.
    let mut e = entry("secret_read_uid_change", "A declared reader switched identity reading a watched secret", &[Agent], &[UID_CHANGE_RULE]);
    e.inform = vec![UidChange, FirstAppearance];
    e.pass = Outcome::Now;
    e.otherwise = Outcome::Now;
    all.push(e);

    // Failed sign-ins to an admin product: counted below 5 from one address in 10 minutes;
    // listed when that cannot be told (no address, history short); told now at 5 from one
    // address or 10 on one machine in 10 minutes, or from outside the site.
    let below_burst = BelowRepeats { count: 5, window_seconds: 600, by: RepeatKey::Source };
    let burst = |by: RepeatKey, count: u32| (RepeatsWithin { count, window_seconds: 600, by }, Answer::Yes);
    let mut e = entry("product_login_failures", "Failed sign-ins to an admin product", &[Agent], &[PRODUCT_LOGIN_FAILURE_RULE]);
    e.require = vec![vec![below_burst]];
    e.escalate = vec![burst(RepeatKey::Source, 5), burst(RepeatKey::Machine, 10), (SourceOutside, Answer::Yes)];
    e.pass = Outcome::CloseRoutine;
    e.otherwise = Outcome::Daily;
    all.push(e);

    // A sign-in to an admin product that succeeded: counted from an address seen before for
    // that product on that machine; listed daily from a new one; told now from a new one while
    // the owner has said they are away.
    let mut e = entry("product_login_success", "A sign-in to an admin product succeeded", &[Agent], &[PRODUCT_LOGIN_SUCCESS_RULE]);
    e.require = vec![vec![LoginSourceSeen]];
    e.inform = vec![SourceIsAdmin, OwnerAway];
    e.escalate = vec![(NewLoginSourceWhileAway, Answer::Yes)];
    e.pass = Outcome::CloseRoutine;
    e.otherwise = Outcome::Daily;
    all.push(e);

    if blackbox {
        // Sensor network alerts (H2): a watched port or a fan-out burst is told now; a new
        // listening socket is listed daily. Routine connections never reach the playbook.
        let mut e = entry(
            "net_watch",
            "A watched port, scan, or ARP spoof from a sensor",
            &[Agent],
            &[NET_WATCH_PORT_RULE, NET_SCAN_BURST_RULE, NET_ARP_GATEWAY_FLIP_RULE, NET_ARP_FLIP_RULE],
        );
        e.pass = Outcome::Now;
        e.otherwise = Outcome::Now;
        all.push(e);
        let mut e = entry("net_listener_new", "A new listening socket on a sensor", &[Agent], &[NET_LISTENER_NEW_RULE]);
        e.pass = Outcome::Daily;
        e.otherwise = Outcome::Daily;
        all.push(e);

        // A sensor's black box was cut outside the manager's clear: a local clear by a root
        // operator (E6, always, in round 1) or a segment lost with no clear to explain it (E3).
        let mut e = entry("blackbox_cut", "A sensor's black box was cut", &[Agent], &[BLACKBOX_LOCAL_CLEAR_RULE, BLACKBOX_LOSS_RULE]);
        e.pass = Outcome::Now;
        e.otherwise = Outcome::Now;
        e.never_excused = true;
        all.push(e);
    }

    // The gateway's forwards, UPnP, WAN IPv6, intrusion mode or remote management changed:
    // told now unless an announcement of a gateway settings change covers the time it happened
    // (then listed daily; never closed).
    let mut e = entry("gateway_settings_change", "The gateway's exposure or intrusion settings changed", &[GatewaySettings], &GATEWAY_CHANGE_RULES);
    e.require = vec![vec![AnnouncedChange]];
    e.inform = vec![InputFresh];
    e.pass = Outcome::Daily;
    e.otherwise = Outcome::Now;
    all.push(e);

    // A delete of snapshots, holds, datasets, volumes or snapshot tasks on the storage server:
    // told now, announced or not (the announcement is recorded beside it).
    let mut e = entry("storage_delete", "Snapshots, holds, datasets, volumes or snapshot tasks were deleted on storage", &[StorageAudit], &[NAS_DELETE_RULE]);
    e.inform = vec![AnnouncedChange, SourceIsAdmin];
    e.pass = Outcome::Now;
    e.otherwise = Outcome::Now;
    all.push(e);

    // Failed sign-ins to the storage server: counted as product sign-ins are.
    let mut e = entry("storage_signin_failures", "Failed sign-ins to the storage server", &[StorageAudit], &[NAS_SIGNIN_FAILURE_RULE]);
    e.require = vec![vec![below_burst]];
    e.escalate = vec![burst(RepeatKey::Source, 5), (SourceOutside, Answer::Yes)];
    e.pass = Outcome::CloseRoutine;
    e.otherwise = Outcome::Daily;
    all.push(e);

    // A sign-in to the storage server that succeeded: counted from an address seen before,
    // listed daily from a new one, told now from a new one while the owner is away.
    let mut e = entry("storage_signin_success", "A sign-in to the storage server succeeded", &[StorageAudit], &[NAS_SIGNIN_SUCCESS_RULE]);
    e.require = vec![vec![LoginSourceSeen]];
    e.inform = vec![SourceIsAdmin];
    e.escalate = vec![(NewLoginSourceWhileAway, Answer::Yes)];
    e.pass = Outcome::CloseRoutine;
    e.otherwise = Outcome::Daily;
    all.push(e);

    // Any other watched call on the storage server (users, keys, replication, settings): listed.
    let mut e = entry("storage_admin_change", "Users, keys, replication or settings changed on storage", &[StorageAudit], &[NAS_ADMIN_CHANGE_RULE]);
    e.inform = vec![AnnouncedChange, SourceIsAdmin];
    e.pass = Outcome::Daily;
    e.otherwise = Outcome::Daily;
    all.push(e);

    // The storage inventory: a snapshot task gone, a dataset's newest snapshot older than its
    // task's schedule and grace, or a pool's free space rising by more than a fifth of its used
    // size within two hours. One line in the daily message each.
    let mut e = entry(
        "storage_snapshots_lapsing",
        "A snapshot task disappeared or its snapshots stopped",
        &[StorageInventory],
        &[NAS_TASK_GONE_RULE, NAS_SNAPSHOT_STALE_RULE],
    );
    e.inform = vec![AnnouncedChange, InputFresh];
    e.pass = Outcome::Daily;
    e.otherwise = Outcome::Daily;
    all.push(e);
    let mut e = entry("storage_free_space_jump", "Free space on a storage pool rose sharply", &[StorageInventory], &[NAS_FREE_SPACE_JUMP_RULE]);
    e.inform = vec![AnnouncedChange, InputFresh];
    e.pass = Outcome::Daily;
    e.otherwise = Outcome::Daily;
    all.push(e);

    // DNS counters: a client's hour far over its learned high. Listed daily.
    let mut e = entry("dns_client_outlier", "A machine's DNS lookups in one hour were far over its usual high", &[DnsCounters], &[DNS_OUTLIER_RULE]);
    e.inform = vec![InputFresh, RepeatsWithin { count: 3, window_seconds: 86_400, by: RepeatKey::Source }];
    e.pass = Outcome::Daily;
    e.otherwise = Outcome::Daily;
    all.push(e);

    all
}

// ------------------------------------------------------------------------ the site section

/// `[playbooks]` of the site file. Absent: the built-in entries, in shadow, no schedules.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlaybooksSection {
    /// `shadow` (the default) or `off`.
    #[serde(default)]
    pub mode: Option<String>,
    /// Include the three sensor network and black-box built-in playbooks.
    #[serde(default)]
    pub blackbox: bool,
    /// Services open to the internet on purpose: `ADDRESS:PORT/tcp` or `/udp`; IPv6 in brackets.
    #[serde(default)]
    pub open_services: Vec<String>,
    #[serde(default)]
    pub schedule: Vec<ScheduleSpec>,
    #[serde(default)]
    pub storage_pair: Vec<StoragePairSpec>,
    #[serde(default)]
    pub entry: Vec<EntrySpec>,
    /// The game service the internet-edge plays may propose pausing the forward of: one of
    /// `open_services`, written the same way. Absent: no such proposal.
    #[serde(default)]
    pub game_service: Option<String>,
    /// Proposal kinds the owner pre-authorised as one tap ([`ONE_TAP_KINDS`]): recorded with
    /// `approval = "one_tap"` instead of `"owner_asks"`. Nothing is carried out either way.
    #[serde(default)]
    pub one_tap: Vec<String>,
}

/// `[[playbooks.storage_pair]]`: a storage server and one client whose storage traffic is
/// expected (backups carry copies of every kind of text, which content signatures match).
/// `ports` are storage ports ([`STORAGE_PORTS`]) on the server's end; `direction` is
/// `server_to_client` (the default: the server's answers only) or `either` (the client's writes
/// to the server too); `max_per_day` caps the pair's cases within a day either side.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StoragePairSpec {
    pub name: String,
    pub server: String,
    pub client: String,
    pub ports: Vec<u16>,
    #[serde(default)]
    pub direction: Option<String>,
    pub max_per_day: u32,
}

/// `[[playbooks.schedule]]`: a declared job. Either two endpoints (`between`, with the service's
/// `ports` on either end) or one machine (`machine`, an agent id). Times are UTC, `HH:MM`;
/// `until` is after `from` (a window across midnight is two schedules). A window longer than
/// four hours needs `owner_signed = true`, the owner's statement that the long window is
/// intended. `job_zone` names the job's own time zone (for example `America/Adak`), recorded
/// only: the window itself is UTC, and a zone that changes for daylight saving moves the job.
#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScheduleSpec {
    pub name: String,
    #[serde(default)]
    pub between: Option<Vec<String>>,
    #[serde(default)]
    pub ports: Vec<u16>,
    #[serde(default)]
    pub machine: Option<String>,
    /// `mon` ... `sun`; absent or empty: every day.
    #[serde(default)]
    pub days: Vec<String>,
    pub from: String,
    pub until: String,
    #[serde(default)]
    pub owner_signed: bool,
    #[serde(default)]
    pub job_zone: Option<String>,
}

/// `[[playbooks.entry]]`. With the id of a built-in entry it overrides that entry and may only
/// make it stricter: `stricter_than` (the built-in version, required), `pass`, `otherwise` (each
/// at least the built-in's), `require`, `escalate`, `inform` (added to the built-in's),
/// `never_excused = true`, `propose` (only when the built-in has none). With a new id it is a
/// new entry: `version`, `title`, `sources`, `rules` or `families`, `pass` and `otherwise`
/// required; `zones` and `ports` optional.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EntrySpec {
    pub id: String,
    #[serde(default)]
    pub version: Option<u32>,
    #[serde(default)]
    pub stricter_than: Option<u32>,
    #[serde(default)]
    pub title: Option<String>,
    #[serde(default)]
    pub sources: Option<Vec<String>>,
    #[serde(default)]
    pub rules: Option<Vec<String>>,
    #[serde(default)]
    pub families: Option<Vec<String>>,
    #[serde(default)]
    pub zones: Option<Vec<String>>,
    #[serde(default)]
    pub ports: Option<Vec<u16>>,
    #[serde(default)]
    pub require: Option<Vec<Vec<CheckSpec>>>,
    #[serde(default)]
    pub inform: Option<Vec<CheckSpec>>,
    #[serde(default)]
    pub escalate: Option<Vec<CheckSpec>>,
    #[serde(default)]
    pub pass: Option<String>,
    #[serde(default)]
    pub otherwise: Option<String>,
    #[serde(default)]
    pub propose: Option<String>,
    #[serde(default)]
    pub never_excused: Option<bool>,
}

/// One check as the site file writes it: `{ check = "..." }`; `repeats_within` also takes
/// `count`, `window_seconds` and `by`; an `escalate` condition also takes `answer` (`yes`/`no`).
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CheckSpec {
    pub check: String,
    #[serde(default)]
    pub count: Option<u32>,
    #[serde(default)]
    pub window_seconds: Option<u32>,
    #[serde(default)]
    pub by: Option<String>,
    #[serde(default)]
    pub answer: Option<String>,
}

/// A validated declared schedule.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Schedule {
    pub name: String,
    pub between: Option<(IpAddr, IpAddr)>,
    pub ports: Vec<u16>,
    pub machine: Option<String>,
    /// Monday first.
    pub days: [bool; 7],
    /// Minutes after midnight, UTC: `[from, until)`.
    pub from: u32,
    pub until: u32,
    pub owner_signed: bool,
    pub job_zone: Option<String>,
}

/// A validated declared storage pair.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoragePair {
    pub name: String,
    pub server: IpAddr,
    pub client: IpAddr,
    pub ports: Vec<u16>,
    /// The client's writes towards the server's port are expected too.
    pub either_direction: bool,
    pub max_per_day: u32,
}

impl StoragePair {
    fn ends(&self, a: IpAddr, b: IpAddr) -> bool {
        (a == self.server && b == self.client) || (a == self.client && b == self.server)
    }
}

/// A validated open service.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OpenService {
    pub address: IpAddr,
    pub port: u16,
    pub tcp: bool,
}

/// The validated catalogue.
#[derive(Clone, Debug)]
pub struct Catalogue {
    /// `false` with `mode = "off"`.
    pub on: bool,
    pub entries: Vec<Entry>,
    pub schedules: Vec<Schedule>,
    pub open_services: Vec<OpenService>,
    pub storage_pairs: Vec<StoragePair>,
    /// The declared game service (`[playbooks] game_service`), one of `open_services`.
    pub game_service: Option<OpenService>,
    /// Proposal kinds pre-authorised as one tap (`[playbooks] one_tap`).
    pub one_tap: BTreeSet<String>,
    /// SHA-256 of the catalogue's canonical form (entries, schedules, services, pairs).
    pub sha256: String,
    /// The built-in entries failed validation (a build defect; tests keep it from shipping):
    /// the catalogue is then empty and health says so.
    pub fault: Option<&'static str>,
}

impl Default for Catalogue {
    fn default() -> Self {
        Catalogue::from_section(&PlaybooksSection::default()).unwrap_or_else(|_| Catalogue {
            on: false,
            entries: Vec::new(),
            schedules: Vec::new(),
            open_services: Vec::new(),
            storage_pairs: Vec::new(),
            game_service: None,
            one_tap: BTreeSet::new(),
            sha256: String::new(),
            fault: Some("built_in_invalid"),
        })
    }
}

fn plain_id(s: &str, max: usize) -> bool {
    (1..=max).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
}

fn rule_token(s: &str) -> bool {
    (1..=64).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.' | b':'))
}

fn words_ok(s: &str, max: usize) -> bool {
    (1..=max).contains(&s.chars().count()) && s.chars().all(|c| !c.is_control()) && s.trim() == s
}

fn canonical_ip(s: &str) -> Option<IpAddr> {
    let ip: IpAddr = s.parse().ok()?;
    (ip.to_string() == s).then_some(ip)
}

fn parse_check(spec: &CheckSpec, at: &str) -> Result<Check, String> {
    let bad = |why: &str| format!("{at}: {why}");
    let repeats = matches!(spec.check.as_str(), "repeats_within" | "below_repeats");
    if !repeats && (spec.count.is_some() || spec.window_seconds.is_some() || spec.by.is_some()) {
        return Err(bad("parameters_not_taken"));
    }
    Ok(match spec.check.as_str() {
        "normal_conversation" => Check::NormalConversation,
        "in_declared_window" => Check::InDeclaredWindow,
        "announced_change" => Check::AnnouncedChange,
        "first_appearance" => Check::FirstAppearance,
        "known_device" => Check::KnownDevice,
        "intel_listed" => Check::IntelListed,
        "inbound_single_touch" => Check::InboundSingleTouch,
        "own_deploy_unit" => Check::OwnDeployUnit,
        "open_service_port" => Check::OpenServicePort,
        "declared_pair" => Check::DeclaredPair,
        "input_fresh" => Check::InputFresh,
        "within_pair_cap" => Check::WithinPairCap,
        "known_shape" => Check::KnownShape,
        "no_reply_seen" => Check::NoReplySeen,
        "source_outside" => Check::SourceOutside,
        "source_server_or_untrusted" => Check::SourceServerOrUntrusted,
        "source_is_admin" => Check::SourceIsAdmin,
        "owner_away" => Check::OwnerAway,
        "vpn_peer_known" => Check::VpnPeerKnown,
        "key_only_machine" => Check::KeyOnlyMachine,
        "secret_path_touch" => Check::SecretPathTouch,
        "canary_touched" => Check::CanaryTouched,
        "uid_change" => Check::UidChange,
        "login_source_seen" => Check::LoginSourceSeen,
        "new_login_source_while_away" => Check::NewLoginSourceWhileAway,
        "repeats_within" | "below_repeats" => {
            let count = spec.count.ok_or_else(|| bad("count_missing"))?;
            let window_seconds = spec.window_seconds.ok_or_else(|| bad("window_missing"))?;
            let by = spec.by.as_deref().and_then(RepeatKey::parse).ok_or_else(|| bad("by_invalid"))?;
            if spec.check == "below_repeats" {
                Check::BelowRepeats { count, window_seconds, by }
            } else {
                Check::RepeatsWithin { count, window_seconds, by }
            }
        }
        _ => return Err(bad("check_not_in_catalogue")),
    })
}

fn check_params_ok(check: Check) -> bool {
    match check {
        Check::RepeatsWithin { count, window_seconds, .. } | Check::BelowRepeats { count, window_seconds, .. } => {
            (2..=MAX_REPEAT_COUNT).contains(&count) && (60..=MAX_WINDOW_SECONDS).contains(&window_seconds)
        }
        _ => true,
    }
}

fn parse_checks(list: &[CheckSpec], at: &str, max: usize) -> Result<Vec<Check>, String> {
    if list.len() > max {
        return Err(format!("{at}: too_many"));
    }
    list.iter()
        .map(|spec| {
            if spec.answer.is_some() {
                return Err(format!("{at}: answer_not_taken"));
            }
            parse_check(spec, at)
        })
        .collect()
}

fn parse_escalate(list: &[CheckSpec], at: &str) -> Result<Vec<(Check, Answer)>, String> {
    if list.len() > MAX_ESCALATE {
        return Err(format!("{at}: too_many"));
    }
    list.iter()
        .map(|spec| {
            let answer = match spec.answer.as_deref().and_then(Answer::parse) {
                Some(a @ (Answer::Yes | Answer::No)) => a,
                _ => return Err(format!("{at}: answer_invalid")),
            };
            let check = parse_check(&CheckSpec { answer: None, ..spec.clone() }, at)?;
            Ok((check, answer))
        })
        .collect()
}

fn parse_groups(groups: &[Vec<CheckSpec>], at: &str) -> Result<Vec<Vec<Check>>, String> {
    if groups.len() > MAX_GROUPS {
        return Err(format!("{at}: too_many"));
    }
    groups.iter().map(|g| parse_checks(g, at, MAX_GROUP_CHECKS)).collect()
}

fn parse_outcome(s: Option<&str>, at: &str) -> Result<Option<Outcome>, String> {
    match s {
        None => Ok(None),
        Some(s) => Outcome::parse(s).map(Some).ok_or_else(|| format!("{at}: outcome_invalid")),
    }
}

fn parse_list<T>(list: &[String], parse: impl Fn(&str) -> Option<T>, at: &str) -> Result<Vec<T>, String> {
    list.iter().map(|s| parse(s).ok_or_else(|| format!("{at}: invalid"))).collect()
}

/// Every rule an entry must obey, built-in or not.
fn validate_entry(e: &Entry) -> Result<(), String> {
    let at = format!("playbooks.entry[{}]", e.id);
    let bad = |why: &str| Err(format!("{at}: {why}"));
    if !plain_id(&e.id, 48) {
        return Err("playbooks.entry: id_invalid".to_owned());
    }
    if e.version == 0 || e.version > 9_999 {
        return bad("version_invalid");
    }
    if !words_ok(&e.title, 120) {
        return bad("title_invalid");
    }
    let r = &e.recognize;
    if r.sources.is_empty() || (r.rules.is_empty() && r.families.is_empty()) {
        return bad("recognizes_nothing");
    }
    if r.rules.len() > MAX_RULES || !r.rules.iter().all(|x| rule_token(x)) || r.ports.len() > MAX_PORTS || r.ports.contains(&0) {
        return bad("recognition_invalid");
    }
    let distinct = |n: usize, m: usize| n == m;
    if !distinct(r.sources.iter().collect::<BTreeSet<_>>().len(), r.sources.len())
        || !distinct(r.rules.iter().collect::<BTreeSet<_>>().len(), r.rules.len())
        || !distinct(r.zones.iter().map(|z| z.as_str()).collect::<BTreeSet<_>>().len(), r.zones.len())
        || !distinct(r.ports.iter().collect::<BTreeSet<_>>().len(), r.ports.len())
    {
        return bad("repeated");
    }
    if e.require.len() > MAX_GROUPS || e.require.iter().any(|g| g.is_empty() || g.len() > MAX_GROUP_CHECKS) {
        return bad("require_invalid");
    }
    if e.escalate.len() > MAX_ESCALATE || e.inform.len() > MAX_INFORM {
        return bad("too_many");
    }
    if e.escalate.iter().any(|(_, a)| *a == Answer::Unknown) {
        return bad("escalate_on_unknown");
    }
    // Away only raises: never a `require` check (a yes could lead to a lower `pass`) and never
    // an escalation on "no" (being away would then be the lower outcome).
    let raises_only = |c: &Check| matches!(c, Check::OwnerAway | Check::NewLoginSourceWhileAway);
    if e.require.iter().flatten().any(raises_only) || e.escalate.iter().any(|(c, a)| raises_only(c) && *a != Answer::Yes) {
        return bad("owner_away_lowers");
    }
    let checks = e.checks();
    if checks.len() > MAX_CHECKS || !checks.iter().all(|c| check_params_ok(*c)) {
        return bad("checks_invalid");
    }
    // Unknown never closes: only yes answers may lead to `close_routine`.
    if e.otherwise == Outcome::CloseRoutine {
        return bad("otherwise_closes");
    }
    if e.pass == Outcome::CloseRoutine && e.require.is_empty() {
        return bad("closes_without_checks");
    }
    if e.pass == Outcome::CloseRoutine && (e.never_excused || NEVER_EXCUSED_RULES.iter().any(|x| e.names_rule(x))) {
        return bad("never_excused_closes");
    }
    // A declared window lowers an outcome one step only.
    let step = |o: Outcome| Outcome::ALL.iter().position(|x| *x == o).unwrap_or(0);
    if e.require.iter().flatten().any(|c| *c == Check::InDeclaredWindow) && step(e.otherwise) > step(e.pass) + 1 {
        return bad("window_lowers_more_than_one_step");
    }
    if let Some(verb) = &e.propose
        && spud_remediate::catalogue::Verb::parse(verb).is_err()
    {
        return bad("propose_not_in_catalogue");
    }
    Ok(())
}

/// An override of a built-in entry: stricter or refused.
fn override_entry(base: &Entry, spec: &EntrySpec) -> Result<Entry, String> {
    let at = format!("playbooks.entry[{}]", spec.id);
    let bad = |why: &str| Err(format!("{at}: {why}"));
    match spec.stricter_than {
        None => return bad("stricter_than_missing"),
        Some(v) if v != base.version => return bad("built_in_version_changed"),
        Some(_) => {}
    }
    if spec.version.is_some() || spec.title.is_some() {
        return bad("built_in_fixed");
    }
    if spec.sources.is_some() || spec.rules.is_some() || spec.families.is_some() || spec.zones.is_some() || spec.ports.is_some() {
        return bad("recognition_fixed");
    }
    let mut e = base.clone();
    e.origin = Origin::SiteStricter;
    if let Some(pass) = parse_outcome(spec.pass.as_deref(), &at)? {
        if pass < base.pass {
            return bad("looser_than_built_in");
        }
        e.pass = pass;
    }
    if let Some(otherwise) = parse_outcome(spec.otherwise.as_deref(), &at)? {
        if otherwise < base.otherwise {
            return bad("looser_than_built_in");
        }
        e.otherwise = otherwise;
    }
    match spec.never_excused {
        Some(false) if base.never_excused => return bad("looser_than_built_in"),
        Some(v) => e.never_excused = base.never_excused || v,
        None => {}
    }
    match (&base.propose, &spec.propose) {
        (Some(b), Some(s)) if b != s => return bad("proposal_fixed"),
        (None, Some(s)) => e.propose = Some(s.clone()),
        _ => {}
    }
    if let Some(groups) = &spec.require {
        e.require.extend(parse_groups(groups, &at)?);
    }
    if let Some(list) = &spec.escalate {
        e.escalate.extend(parse_escalate(list, &at)?);
    }
    if let Some(list) = &spec.inform {
        e.inform.extend(parse_checks(list, &at, MAX_INFORM)?);
    }
    validate_entry(&e)?;
    Ok(e)
}

fn new_entry(spec: &EntrySpec) -> Result<Entry, String> {
    let at = format!("playbooks.entry[{}]", spec.id);
    let need = |why: &str| format!("{at}: {why}");
    if spec.stricter_than.is_some() {
        return Err(need("not_a_built_in"));
    }
    let empty = Vec::new();
    let e = Entry {
        id: spec.id.clone(),
        version: spec.version.ok_or_else(|| need("version_missing"))?,
        title: spec.title.clone().ok_or_else(|| need("title_missing"))?,
        recognize: Recognize {
            sources: parse_list(spec.sources.as_ref().unwrap_or(&empty), Source::parse, &format!("{at}.sources"))?,
            rules: spec.rules.clone().unwrap_or_default(),
            families: parse_list(spec.families.as_ref().unwrap_or(&empty), Family::parse, &format!("{at}.families"))?,
            zones: parse_list(spec.zones.as_ref().unwrap_or(&empty), Zone::parse, &format!("{at}.zones"))?,
            ports: spec.ports.clone().unwrap_or_default(),
        },
        require: parse_groups(spec.require.as_deref().unwrap_or(&[]), &at)?,
        inform: parse_checks(spec.inform.as_deref().unwrap_or(&[]), &at, MAX_INFORM)?,
        escalate: parse_escalate(spec.escalate.as_deref().unwrap_or(&[]), &at)?,
        pass: parse_outcome(spec.pass.as_deref(), &at)?.ok_or_else(|| need("pass_missing"))?,
        otherwise: parse_outcome(spec.otherwise.as_deref(), &at)?.ok_or_else(|| need("otherwise_missing"))?,
        propose: spec.propose.clone(),
        never_excused: spec.never_excused.unwrap_or(false),
        origin: Origin::SiteAdded,
    };
    validate_entry(&e)?;
    Ok(e)
}

fn hh_mm(s: &str, allow_24: bool) -> Option<u32> {
    let (h, m) = s.split_once(':')?;
    if h.len() != 2 || m.len() != 2 || !h.bytes().chain(m.bytes()).all(|b| b.is_ascii_digit()) {
        return None;
    }
    let (h, m): (u32, u32) = (h.parse().ok()?, m.parse().ok()?);
    match (h, m) {
        (24, 0) if allow_24 => Some(1_440),
        (0..=23, 0..=59) => Some(h * 60 + m),
        _ => None,
    }
}

const DAYS: [&str; 7] = ["mon", "tue", "wed", "thu", "fri", "sat", "sun"];

fn schedule(spec: &ScheduleSpec) -> Result<Schedule, String> {
    let at = format!("playbooks.schedule[{}]", spec.name);
    let bad = |why: &str| Err(format!("{at}: {why}"));
    if !(1..=48).contains(&spec.name.len())
        || !spec.name.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
    {
        return Err("playbooks.schedule: name_invalid".to_owned());
    }
    let between = match (&spec.between, &spec.machine) {
        (Some(pair), None) => {
            let [a, b] = pair.as_slice() else { return bad("between_needs_two") };
            let (Some(a), Some(b)) = (canonical_ip(a), canonical_ip(b)) else { return bad("address_invalid") };
            if a == b {
                return bad("between_needs_two");
            }
            Some((a, b))
        }
        (None, Some(machine)) => {
            if !(3..=8).contains(&machine.len()) || !machine.bytes().all(|b| b.is_ascii_digit()) {
                return bad("machine_invalid");
            }
            if !spec.ports.is_empty() {
                return bad("ports_need_between");
            }
            None
        }
        _ => return bad("between_or_machine"),
    };
    if spec.ports.len() > MAX_PORTS || spec.ports.contains(&0) || spec.ports.iter().collect::<BTreeSet<_>>().len() != spec.ports.len() {
        return bad("ports_invalid");
    }
    let mut days = [spec.days.is_empty(); 7];
    for day in &spec.days {
        let Some(i) = DAYS.iter().position(|d| d == day) else { return bad("day_invalid") };
        match days.get_mut(i) {
            Some(slot) if !*slot => *slot = true,
            _ => return bad("day_repeated"),
        }
    }
    let (Some(from), Some(until)) = (hh_mm(&spec.from, false), hh_mm(&spec.until, true)) else { return bad("time_invalid") };
    if until <= from {
        return bad("until_not_after_from");
    }
    if until - from > MAX_UNSIGNED_WINDOW_MINUTES && !spec.owner_signed {
        return bad("window_over_four_hours_not_owner_signed");
    }
    if let Some(zone) = &spec.job_zone
        && !((1..=64).contains(&zone.len())
            && zone.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'/' | b'_' | b'-' | b'+')))
    {
        return bad("job_zone_invalid");
    }
    Ok(Schedule {
        name: spec.name.clone(),
        between,
        ports: spec.ports.clone(),
        machine: spec.machine.clone(),
        days,
        from,
        until,
        owner_signed: spec.owner_signed,
        job_zone: spec.job_zone.clone(),
    })
}

fn storage_pair(spec: &StoragePairSpec) -> Result<StoragePair, String> {
    let at = format!("playbooks.storage_pair[{}]", spec.name);
    let bad = |why: &str| Err(format!("{at}: {why}"));
    if !(1..=48).contains(&spec.name.len())
        || !spec.name.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
    {
        return Err("playbooks.storage_pair: name_invalid".to_owned());
    }
    let (Some(server), Some(client)) = (canonical_ip(&spec.server), canonical_ip(&spec.client)) else {
        return bad("address_invalid");
    };
    if server == client {
        return bad("server_is_client");
    }
    if spec.ports.is_empty()
        || spec.ports.len() > STORAGE_PORTS.len()
        || spec.ports.iter().collect::<BTreeSet<_>>().len() != spec.ports.len()
    {
        return bad("ports_invalid");
    }
    if spec.ports.iter().any(|p| MANAGEMENT_PORTS.contains(p)) {
        return bad("management_port");
    }
    if !spec.ports.iter().all(|p| STORAGE_PORTS.contains(p)) {
        return bad("not_a_storage_port");
    }
    let either_direction = match spec.direction.as_deref() {
        None | Some("server_to_client") => false,
        Some("either") => true,
        Some(_) => return bad("direction_invalid"),
    };
    if !(1..=MAX_PAIR_PER_DAY).contains(&spec.max_per_day) {
        return bad("max_per_day_invalid");
    }
    Ok(StoragePair { name: spec.name.clone(), server, client, ports: spec.ports.clone(), either_direction, max_per_day: spec.max_per_day })
}

fn open_service(s: &str) -> Option<OpenService> {
    let (rest, transport) = s.rsplit_once('/')?;
    let tcp = match transport {
        "tcp" => true,
        "udp" => false,
        _ => return None,
    };
    let (address, port) = rest.rsplit_once(':')?;
    let address = match address.strip_prefix('[').and_then(|a| a.strip_suffix(']')) {
        Some(v6) => canonical_ip(v6).filter(IpAddr::is_ipv6)?,
        None => canonical_ip(address).filter(IpAddr::is_ipv4)?,
    };
    if port.starts_with('0') {
        return None;
    }
    let port: u16 = port.parse().ok().filter(|p| *p > 0)?;
    Some(OpenService { address, port, tcp })
}

impl Catalogue {
    /// The built-in entries with the site's section applied; any refusal is a `field: reason`.
    pub fn from_section(section: &PlaybooksSection) -> Result<Self, String> {
        let on = match section.mode.as_deref() {
            None | Some("shadow") => true,
            Some("off") => false,
            Some(_) => return Err("playbooks.mode: invalid".to_owned()),
        };
        let mut entries = built_in_for(section.blackbox);
        for e in &entries {
            validate_entry(e)?;
        }
        if section.entry.len() > MAX_SITE_ENTRIES {
            return Err("playbooks.entry: too_many".to_owned());
        }
        let mut seen = BTreeSet::new();
        let mut added = Vec::new();
        for spec in &section.entry {
            if !plain_id(&spec.id, 48) {
                return Err("playbooks.entry: id_invalid".to_owned());
            }
            if !seen.insert(spec.id.clone()) {
                return Err(format!("playbooks.entry[{}]: repeated", spec.id));
            }
            match entries.iter().position(|e| e.id == spec.id) {
                Some(i) => {
                    let base = entries.get(i).ok_or("playbooks.entry: index")?;
                    let stricter = override_entry(base, spec)?;
                    if let Some(slot) = entries.get_mut(i) {
                        *slot = stricter;
                    }
                }
                None => added.push(new_entry(spec)?),
            }
        }
        entries.extend(added);
        if section.schedule.len() > MAX_SCHEDULES {
            return Err("playbooks.schedule: too_many".to_owned());
        }
        let schedules = section.schedule.iter().map(schedule).collect::<Result<Vec<_>, _>>()?;
        let names: BTreeSet<&str> = schedules.iter().map(|s| s.name.as_str()).collect();
        if names.len() != schedules.len() {
            return Err("playbooks.schedule: repeated".to_owned());
        }
        if section.open_services.len() > MAX_OPEN_SERVICES {
            return Err("playbooks.open_services: too_many".to_owned());
        }
        let open_services: Vec<OpenService> = section
            .open_services
            .iter()
            .map(|s| open_service(s).ok_or_else(|| "playbooks.open_services: invalid".to_owned()))
            .collect::<Result<_, _>>()?;
        if open_services.iter().map(|o| (o.address, o.port, o.tcp)).collect::<BTreeSet<_>>().len() != open_services.len() {
            return Err("playbooks.open_services: repeated".to_owned());
        }
        if section.storage_pair.len() > MAX_STORAGE_PAIRS {
            return Err("playbooks.storage_pair: too_many".to_owned());
        }
        let storage_pairs = section.storage_pair.iter().map(storage_pair).collect::<Result<Vec<_>, _>>()?;
        if storage_pairs.iter().map(|p| p.name.as_str()).collect::<BTreeSet<_>>().len() != storage_pairs.len() {
            return Err("playbooks.storage_pair: repeated".to_owned());
        }
        // One declaration per two addresses, so the pair a case matches is never in doubt.
        let ends: BTreeSet<(IpAddr, IpAddr)> =
            storage_pairs.iter().map(|p| (p.server.min(p.client), p.server.max(p.client))).collect();
        if ends.len() != storage_pairs.len() {
            return Err("playbooks.storage_pair: same_ends".to_owned());
        }
        let game_service = match &section.game_service {
            None => None,
            Some(text) => {
                let service = open_service(text).ok_or_else(|| "playbooks.game_service: invalid".to_owned())?;
                if !open_services.contains(&service) {
                    return Err("playbooks.game_service: not_an_open_service".to_owned());
                }
                Some(service)
            }
        };
        let one_tap: BTreeSet<String> = section.one_tap.iter().cloned().collect();
        if one_tap.len() != section.one_tap.len() || !one_tap.iter().all(|k| ONE_TAP_KINDS.contains(&k.as_str())) {
            return Err("playbooks.one_tap: invalid".to_owned());
        }
        let mut sha256 = fingerprint(&entries, &schedules, &open_services, &storage_pairs);
        // Only when set, so a catalogue without them keeps the digest it had.
        if game_service.is_some() || !one_tap.is_empty() {
            let extra = format!(
                "{sha256}|game_service={}|one_tap={}",
                game_service.map_or(String::new(), |g| format!("{}|{}|{}", g.address, g.port, g.tcp)),
                one_tap.iter().cloned().collect::<Vec<_>>().join(",")
            );
            sha256 = spud_proto::digest::sha256_hex(extra.as_bytes()).as_str().to_owned();
        }
        Ok(Catalogue { on, entries, schedules, open_services, storage_pairs, game_service, one_tap, sha256, fault: None })
    }

    pub fn count(&self, origin: Origin) -> usize {
        self.entries.iter().filter(|e| e.origin == origin).count()
    }

    /// The first entry that recognises `case`: built-in entries first, then the site's.
    pub fn find(&self, case: &Case<'_>) -> Option<&Entry> {
        let first = |origin: fn(Origin) -> bool| self.entries.iter().find(|e| origin(e.origin) && recognizes(e, case));
        first(|o| o != Origin::SiteAdded).or_else(|| first(|o| o == Origin::SiteAdded))
    }
}

/// The catalogue's canonical text, hashed: what the counts were made with.
fn fingerprint(entries: &[Entry], schedules: &[Schedule], services: &[OpenService], pairs: &[StoragePair]) -> String {
    let list = |v: Vec<String>| Value::Array(v.into_iter().map(Value::from).collect());
    let mut doc = Map::new();
    let entries: Vec<Value> = entries
        .iter()
        .map(|e| {
            let mut m = Map::new();
            m.insert("id".into(), Value::from(e.id.as_str()));
            m.insert("version".into(), Value::from(u64::from(e.version)));
            m.insert("origin".into(), Value::from(e.origin.as_str()));
            m.insert("sources".into(), list(e.recognize.sources.iter().map(|s| s.as_str().to_owned()).collect()));
            m.insert("rules".into(), list(e.recognize.rules.clone()));
            m.insert("families".into(), list(e.recognize.families.iter().map(|f| f.as_str().to_owned()).collect()));
            m.insert("zones".into(), list(e.recognize.zones.iter().map(|z| z.as_str().to_owned()).collect()));
            m.insert("ports".into(), list(e.recognize.ports.iter().map(u16::to_string).collect()));
            m.insert(
                "require".into(),
                Value::Array(e.require.iter().map(|g| list(g.iter().map(|c| c.label()).collect())).collect()),
            );
            m.insert("inform".into(), list(e.inform.iter().map(|c| c.label()).collect()));
            m.insert("escalate".into(), list(e.escalate.iter().map(|(c, a)| format!("{}={}", c.label(), a.as_str())).collect()));
            m.insert("pass".into(), Value::from(e.pass.as_str()));
            m.insert("otherwise".into(), Value::from(e.otherwise.as_str()));
            m.insert("propose".into(), e.propose.as_deref().map_or(Value::Null, Value::from));
            m.insert("never_excused".into(), Value::Bool(e.never_excused));
            Value::Object(m)
        })
        .collect();
    doc.insert("entries".into(), Value::Array(entries));
    doc.insert(
        "schedules".into(),
        list(
            schedules
                .iter()
                .map(|s| {
                    format!(
                        "{}|{:?}|{:?}|{:?}|{:?}|{}-{}|{}|{:?}",
                        s.name,
                        s.between.map(|(a, b)| format!("{a},{b}")),
                        s.ports,
                        s.machine,
                        s.days,
                        s.from,
                        s.until,
                        s.owner_signed,
                        s.job_zone
                    )
                })
                .collect(),
        ),
    );
    doc.insert("open_services".into(), list(services.iter().map(|o| format!("{}|{}|{}", o.address, o.port, o.tcp)).collect()));
    doc.insert(
        "storage_pairs".into(),
        list(
            pairs
                .iter()
                .map(|p| format!("{}|{}|{}|{:?}|{}|{}", p.name, p.server, p.client, p.ports, p.either_direction, p.max_per_day))
                .collect(),
        ),
    );
    spud_proto::digest::digest_value(&Value::Object(doc)).as_str().to_owned()
}

// ------------------------------------------------------------------------------ the case

/// What is kept with a case from our sensors' records.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kept {
    /// Not a case from our sensors' records.
    NotAgent,
    /// A case from our sensors' records whose facts were not kept (evicted, or the process
    /// stopped between deciding and admission).
    Lost,
    Facts(RecordFacts),
}

/// What a sensor record says that the case's event does not keep: whether it is a file change,
/// the unit file it names, a CVE, and the class of a sensitive file it changed ([`PATH_CLASSES`]).
/// Taken from the projected record when the case is made.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Details {
    pub file_change: bool,
    pub unit: Option<String>,
    pub cve: Option<String>,
    pub path_class: Option<String>,
    /// The admin product of a product sign-in (`data.product`).
    pub product: Option<String>,
    /// A secret-path read's process switched identity (`data.secret_watch.uid_change`).
    pub uid_change: Option<bool>,
}

/// A product name as the sensor writes it: 1 to 32 of `A-Z a-z 0-9 _ -`.
fn product_ok(s: &str) -> bool {
    (1..=32).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

/// Classes of sensitive files a changed path is put in: the system-wide library preload file,
/// the login modules (PAM) and their settings, and keys and trust settings (SSH keys and
/// settings, `sudo` rules).
pub const PATH_CLASSES: [&str; 3] = ["ld_so_preload", "pam", "key_or_trust"];

fn path_class(path: &str) -> Option<&'static str> {
    if path.len() > 4_096 || path.contains("/../") || path.contains("/./") {
        return None;
    }
    if path == "/etc/ld.so.preload" {
        return Some("ld_so_preload");
    }
    let pam_modules = ["/lib/security/", "/lib64/security/", "/usr/lib/security/", "/usr/lib64/security/"];
    let multiarch_module = (path.starts_with("/lib/") || path.starts_with("/usr/lib/")) && path.contains("-linux-gnu/security/");
    if path == "/etc/pam.conf" || path.starts_with("/etc/pam.d/") || pam_modules.iter().any(|d| path.starts_with(d)) || multiarch_module {
        return Some("pam");
    }
    let file = path.rsplit('/').next().unwrap_or_default();
    let keys = path.contains("/.ssh/") && matches!(file, "authorized_keys" | "authorized_keys2");
    if keys || path.starts_with("/etc/ssh/") || path == "/etc/sudoers" || path.starts_with("/etc/sudoers.d/") {
        return Some("key_or_trust");
    }
    None
}

/// Longest unit file name kept.
pub const MAX_UNIT_CHARS: usize = 128;

/// The rest of `path` after a user's own unit folder: `/root/.config/systemd/user/` or
/// `/home/name/.config/systemd/user/`.
fn user_unit_rest(path: &str) -> Option<&str> {
    if let Some(rest) = path.strip_prefix("/root").and_then(|r| r.strip_prefix(USER_UNIT_DIR)) {
        return Some(rest);
    }
    let after = path.strip_prefix("/home/")?;
    let (user, rest) = after.split_once('/')?;
    if user.is_empty() || user.starts_with('.') {
        return None;
    }
    rest.strip_prefix(&USER_UNIT_DIR[1..])
}

fn unit_of(path: &str) -> Option<String> {
    if path.len() > 4_096 || path.contains("/../") || path.contains("/./") {
        return None;
    }
    let rest = UNIT_DIRS.iter().find_map(|d| path.strip_prefix(d)).or_else(|| user_unit_rest(path))?;
    // `NAME`, or one level down in `X.wants/`, `X.requires/` or a drop-in folder `X.d/`.
    let name = match rest.split_once('/') {
        None => rest,
        Some((dir, name)) if !name.contains('/') => {
            if !(dir.ends_with(".wants") || dir.ends_with(".requires")) {
                // A drop-in: the unit it changes is the folder's name.
                return dir.strip_suffix(".d").filter(|u| unit_name_ok(u)).map(str::to_owned);
            }
            name
        }
        Some(_) => return None,
    };
    unit_name_ok(name).then(|| name.to_owned())
}

fn unit_name_ok(name: &str) -> bool {
    (1..=MAX_UNIT_CHARS).contains(&name.len())
        && name.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'@' | b':'))
        && [".service", ".timer", ".socket", ".path", ".mount", ".target"].iter().any(|s| name.ends_with(s))
}

fn cve_ok(s: &str) -> bool {
    let Some(rest) = s.strip_prefix("CVE-") else { return false };
    let Some((year, n)) = rest.split_once('-') else { return false };
    year.len() == 4 && (4..=7).contains(&n.len()) && year.bytes().chain(n.bytes()).all(|b| b.is_ascii_digit())
}

impl Details {
    /// From a projected sensor record (the alert-shaped value the case is made from).
    pub fn from_record(record: &Value) -> Self {
        let path = record.get("syscheck").and_then(|s| s.get("path")).and_then(Value::as_str);
        let cve = record
            .get("data")
            .and_then(|d| d.get("vulnerability"))
            .and_then(|v| v.get("cve"))
            .and_then(Value::as_str)
            .filter(|c| cve_ok(c))
            .map(str::to_owned);
        let data = record.get("data");
        let product = data.and_then(|d| d.get("product")).and_then(Value::as_str).filter(|p| product_ok(p)).map(str::to_owned);
        let uid_change = match data.and_then(|d| d.get("secret_watch")).and_then(|w| w.get("uid_change")).and_then(Value::as_str) {
            Some("true") => Some(true),
            Some("false") => Some(false),
            _ => None,
        };
        Details {
            file_change: path.is_some(),
            unit: path.and_then(unit_of),
            cve,
            path_class: path.and_then(path_class).map(str::to_owned),
            product,
            uid_change,
        }
    }

    /// The stored form: canonical JSON with three members, and `path_class`, `product` and
    /// `uid_change` each only when there is one (so the form an older build wrote and reads
    /// stays the same; an older build reading a form with the new members finds it not kept,
    /// and its checks answer unknown).
    pub fn to_text(&self) -> String {
        let mut m = Map::new();
        m.insert("cve".into(), self.cve.as_deref().map_or(Value::Null, Value::from));
        m.insert("file_change".into(), Value::Bool(self.file_change));
        m.insert("unit".into(), self.unit.as_deref().map_or(Value::Null, Value::from));
        if let Some(class) = &self.path_class {
            m.insert("path_class".into(), Value::from(class.as_str()));
        }
        if let Some(product) = &self.product {
            m.insert("product".into(), Value::from(product.as_str()));
        }
        if let Some(changed) = self.uid_change {
            m.insert("uid_change".into(), Value::Bool(changed));
        }
        spud_proto::canonical::to_string(&Value::Object(m))
    }

    /// Read the stored form back strictly; anything else is `None` (not kept).
    pub fn from_text(text: &str) -> Option<Self> {
        let parsed = spud_proto::strict::parse(text.as_bytes(), &spud_proto::strict::Limits::with_max_bytes(512)).ok()?;
        let m = parsed.as_object()?;
        let opt = |k: &str| match m.get(k) {
            Some(Value::Null) => Some(None),
            Some(v) => v.as_str().map(|s| Some(s.to_owned())),
            None => None,
        };
        let path_class = match m.get("path_class") {
            None => None,
            Some(v) => Some(v.as_str().filter(|c| PATH_CLASSES.contains(c))?.to_owned()),
        };
        let product = match m.get("product") {
            None => None,
            Some(v) => Some(v.as_str().filter(|p| product_ok(p))?.to_owned()),
        };
        let uid_change = match m.get("uid_change") {
            None => None,
            Some(v) => Some(v.as_bool()?),
        };
        let read = Details {
            file_change: m.get("file_change").and_then(Value::as_bool)?,
            unit: opt("unit")?.filter(|u| unit_name_ok(u)),
            cve: opt("cve")?.filter(|c| cve_ok(c)),
            path_class,
            product,
            uid_change,
        };
        (read.to_text() == text).then_some(read)
    }
}

/// The site's own networks, to tell a zone: `[actions] own_networks` when given, else the
/// networks of `[flow]`. Neither: no zone is known, except a flow alert's own (`flow_site`).
#[derive(Clone, Debug, Default)]
pub struct Inside {
    own: Option<Vec<(Ipv4Addr, u8)>>,
    flow: crate::flow_alerts::Networks,
}

impl Inside {
    pub fn of(site: &crate::site::SiteConfig) -> Self {
        Inside { own: site.actions().own_networks(), flow: crate::flow_alerts::Networks::of(site.flow()) }
    }
    /// Where a source address is: outside the site, an admin machine, a server or untrusted
    /// network, another network of `[flow]`; `None` when the site does not tell.
    pub fn role(&self, ip: IpAddr) -> Option<SourceRole> {
        if !self.holds(ip)? {
            return Some(SourceRole::Outside);
        }
        let (admin, server_or_untrusted) = self.flow.describe(ip)?;
        Some(if admin {
            SourceRole::Admin
        } else if server_or_untrusted {
            SourceRole::ServerOrUntrusted
        } else {
            SourceRole::Client
        })
    }
    /// Whether `ip` is inside the site; `None` when the site names no networks.
    pub fn holds(&self, ip: IpAddr) -> Option<bool> {
        if let Some(own) = &self.own {
            return Some(match ip {
                IpAddr::V4(v4) => own.iter().any(|(net, prefix)| {
                    let mask = if *prefix == 0 { 0 } else { u32::MAX << (32 - u32::from(*prefix)) };
                    u32::from(v4) & mask == u32::from(*net)
                }),
                IpAddr::V6(_) => false,
            });
        }
        self.flow.holds(ip)
    }
}

/// Where a case's source address is ([`Inside::role`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SourceRole {
    Outside,
    /// One of `[flow] admins`.
    Admin,
    /// In a `[[flow.network]]` marked `server` or `untrusted`.
    ServerOrUntrusted,
    /// In another `[[flow.network]]`.
    Client,
}

/// How far ahead of the manager's clock an event's own time may be before the source's clock is
/// taken as uncertain.
pub const CLOCK_AHEAD_SECONDS: f64 = 5.0;

/// A case as the playbooks see it.
#[derive(Clone, Debug)]
pub struct Case<'a> {
    pub id: &'a str,
    pub source: Source,
    /// The id recognition uses: the rule id, a flow alert's type, a gateway IPS detection's
    /// signature id. `None`: no entry can match (a gateway event that is not an IPS detection,
    /// such as the old system's "Unclassified UniFi event").
    pub rule: Option<&'a str>,
    /// Member rules of a folded case.
    pub members: Vec<&'a str>,
    /// A gateway IPS detection.
    pub ips_detection: bool,
    pub machine: Option<&'a str>,
    pub src: Option<IpAddr>,
    pub dst: Option<IpAddr>,
    pub src_port: Option<u16>,
    pub dst_port: Option<u16>,
    pub tcp: Option<bool>,
    pub zone: Option<Zone>,
    pub severity: Option<Severity>,
    /// The rule's label puts it in the `network` group (an observation of traffic, not of a
    /// machine).
    pub network_rule: bool,
    /// The event's own time, when it is a plausible time.
    pub at: Option<f64>,
    /// The event's own time is ahead of the manager's clock: the source's clock is uncertain.
    pub clock_uncertain: bool,
    /// Where the source address is, when the site tells.
    pub src_role: Option<SourceRole>,
    pub kept: Kept,
    pub details: Option<Details>,
    /// A record feed's finding: whether a settings announcement covers it
    /// ([`crate::record_feeds`]); `None` for every other case.
    pub feed_announced: Option<(Answer, &'static str)>,
}

fn text<'a>(m: &'a Map, key: &str) -> Option<&'a str> {
    m.get(key).and_then(Value::as_str)
}

fn address(m: &Map, key: &str) -> Option<IpAddr> {
    text(m, key).and_then(canonical_ip)
}

fn port(m: &Map, key: &str) -> Option<u16> {
    m.get(key).and_then(Value::as_u64).and_then(|p| u16::try_from(p).ok()).filter(|p| *p > 0)
}

fn zone_of(src: Option<bool>, dst: Option<bool>) -> Option<Zone> {
    match (src?, dst?) {
        (true, true) => Some(Zone::Internal),
        (false, true) => Some(Zone::Inbound),
        (true, false) => Some(Zone::Outbound),
        (false, false) => None,
    }
}

impl<'a> Case<'a> {
    /// The case of `event`, or `None` when it is from an input the playbooks do not know or
    /// carries no id. `now` bounds the event's own time.
    pub fn of(event: &'a Map, inside: &Inside, kept: Kept, details: Option<Details>, now: f64) -> Option<Self> {
        let id = text(event, "event_id")?;
        let source = Source::of(event)?;
        let ips = event.get("ips").and_then(Value::as_object);
        let ips_detection = source == Source::Gateway && text(event, "category") == Some("ips_detection");
        let rule = match source {
            Source::Gateway if ips_detection => ips.and_then(|m| text(m, "signature_id")),
            Source::Gateway => None,
            _ => text(event, "signature_id"),
        }
        .filter(|r| rule_token(r));
        let (src, dst) = (address(event, "src_ip"), address(event, "dst_ip"));
        let machine = event.get("source_metadata").and_then(|m| m.get("agent_id_claim")).and_then(Value::as_str);
        let zone = match source {
            Source::Flow => {
                let site = event.get("flow_site").and_then(Value::as_object);
                let side = |k: &str| match site.and_then(|s| s.get(k)).and_then(Value::as_str) {
                    Some("external") => Some(false),
                    Some(_) => Some(true),
                    None => None,
                };
                if site.and_then(|s| s.get("configured")).and_then(Value::as_bool) == Some(true) {
                    zone_of(side("src_network"), side("dst_network"))
                } else {
                    None
                }
            }
            Source::Gateway => zone_of(src.and_then(|ip| inside.holds(ip)), dst.and_then(|ip| inside.holds(ip))),
            // A machine's own log: the far end is the source; with no destination named the
            // destination is the machine itself, inside the site.
            Source::AlertFile | Source::Agent => {
                let dst_inside = match dst {
                    Some(ip) => inside.holds(ip),
                    None => Some(true),
                };
                zone_of(src.and_then(|ip| inside.holds(ip)), dst_inside)
            }
            Source::Storage
            | Source::GatewaySettings
            | Source::StorageAudit
            | Source::StorageInventory
            | Source::DnsCounters => None,
        };
        let feed_announced = crate::record_feeds::announcement_of(event, source);
        let numeric = text(event, "signature_id").and_then(|s| s.parse::<u32>().ok());
        let network_rule = numeric.and_then(spud_detect::rule_label).is_some_and(|l| l.groups.contains(&"network"));
        let at = event
            .get("observed_at")
            .and_then(Value::as_number)
            .and_then(spud_proto::Number::to_f64_lossy)
            .filter(|t| t.is_finite() && *t > 0.0 && *t <= now + 300.0);
        let clock_uncertain = at.is_some_and(|t| t > now + CLOCK_AHEAD_SECONDS);
        let tcp = match text(event, "transport") {
            Some("tcp") => Some(true),
            Some("udp") => Some(false),
            _ => None,
        };
        Some(Case {
            id,
            source,
            rule,
            members: crate::fold::member_rules(event),
            ips_detection,
            machine,
            src,
            dst,
            src_port: port(event, "src_port"),
            dst_port: port(event, "dst_port"),
            tcp,
            zone,
            severity: text(event, "detector_severity").and_then(Severity::parse),
            network_rule,
            at,
            clock_uncertain,
            src_role: src.and_then(|ip| inside.role(ip)),
            kept,
            details,
            feed_announced,
        })
    }

    fn rules(&self) -> impl Iterator<Item = &str> {
        self.rule.into_iter().chain(self.members.iter().copied())
    }

    fn has_rule(&self, list: &[&str]) -> bool {
        self.rules().any(|r| list.contains(&r))
    }

    /// The key `repeats_within` counts this case under, or `None` when the case lacks it.
    pub fn repeat_key(&self, by: RepeatKey) -> Option<String> {
        match by {
            RepeatKey::Rule => self.rule.map(str::to_owned),
            RepeatKey::Machine => self.machine.map(str::to_owned),
            RepeatKey::Source => self.src.map(|ip| ip.to_string()),
            RepeatKey::Destination => self.dst.map(|ip| ip.to_string()),
            RepeatKey::Pair => Some(format!("{}>{}", self.src?, self.dst?)),
            RepeatKey::Cve => self.details.as_ref().and_then(|d| d.cve.clone()),
            RepeatKey::Ends => {
                let (a, b) = (self.src?, self.dst?);
                Some(format!("{}<>{}", a.min(b), a.max(b)))
            }
            RepeatKey::AdminSource => match self.src_role {
                Some(SourceRole::Admin) => self.src.map(|ip| ip.to_string()),
                _ => None,
            },
        }
    }
}

fn recognizes(e: &Entry, case: &Case<'_>) -> bool {
    let Some(rule) = case.rule else { return false };
    let r = &e.recognize;
    if !r.sources.contains(&case.source) || !e.names(case.source, rule) {
        return false;
    }
    if !r.zones.is_empty() && !case.zone.is_some_and(|z| r.zones.contains(&z)) {
        return false;
    }
    if !r.ports.is_empty() && ![case.src_port, case.dst_port].into_iter().flatten().any(|p| r.ports.contains(&p)) {
        return false;
    }
    true
}

// ---------------------------------------------------------------------------- the checks

/// What the checks may ask the store: first appearances (`manager_first_seen`) and repeats.
pub trait Store {
    /// Whether the case is the first of any of its rules on its machine, as the closing step
    /// counts it (an announced change is not).
    fn first_appearance(&mut self, case: &Case<'_>) -> crate::Result<Answer>;
    /// Cases of this playbook with `key` within `window_seconds` of `at`, this one included, and
    /// whether the store holds every such case (nothing evicted, kept long enough).
    fn repeats(&mut self, playbook: &str, by: RepeatKey, key: &str, at: f64, window_seconds: u32) -> crate::Result<(u64, bool)>;
    /// Whether the first case noted under `key` ([`login_seen_key`]) is another case than
    /// `case_id`: yes, seen before; no, this case is the first. A store that keeps no such
    /// notes answers unknown.
    fn seen_before(&mut self, _key: &str, _case_id: &str) -> crate::Result<Answer> {
        Ok(Answer::Unknown)
    }
    /// Inspect `spud-flowd` conversation summaries for an inbound `(src -> dst)` pair around `at`.
    /// Returns `Ok(None)` when flow summaries are not configured or unavailable.
    fn flow_pair_window(
        &mut self,
        _src: IpAddr,
        _dst: IpAddr,
        _at: f64,
        _window_seconds: u32,
    ) -> crate::Result<Option<crate::flow_reply::FlowPairObservation>> {
        Ok(None)
    }
}

/// The key a sign-in's source is noted under: its machine, rule, product (when the record
/// names one) and source address. `None` when the case lacks the machine or the address.
pub fn login_seen_key(case: &Case<'_>) -> Option<String> {
    let product = case.details.as_ref().and_then(|d| d.product.as_deref()).unwrap_or("");
    Some(format!("{}|{}|{}|{}", case.machine?, case.rule?, product, case.src?))
}

/// One check's answer with its fixed reason code.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Answered {
    pub check: Check,
    pub answer: Answer,
    pub why: &'static str,
}

/// Every reason code and its words.
pub const WHY: [(&str, &str); 89] = [
    ("map_not_built", "the map of normal traffic is not built yet"),
    ("inside_schedule", "a declared schedule covers its endpoints, service and time"),
    ("no_schedule_declared", "no schedule is declared"),
    ("outside_schedules", "no declared schedule covers its endpoints, service and time"),
    ("no_endpoints", "the case names neither two endpoints nor a machine"),
    ("no_time", "the case carries no usable time"),
    ("announced", "the owner announced this exact change"),
    ("not_announced", "no announcement matched this change"),
    ("not_a_file_change", "only file changes are announced or are unit files"),
    ("facts_not_kept", "the sensor record's facts were not kept with the case"),
    ("old_system_alert", "the old system's alert keeps no file path or content hash in the case"),
    ("first_on_machine", "the first case of its rule on this machine"),
    ("seen_before", "its rule fired on this machine before"),
    ("no_machine", "the case names no machine"),
    ("repeated", "enough cases with the same key within the window"),
    ("not_repeated", "fewer cases with the same key within the window"),
    ("key_missing", "the case lacks what the repeats are counted by"),
    ("history_short", "repeats are not all kept for the whole window"),
    ("site_machine", "the site file names this machine"),
    ("not_site_machine", "the site file does not name this machine"),
    ("no_client_list", "the manager holds no copy of the gateway's client list"),
    ("collector_listed", "the flow collector found the address on its threat list"),
    ("rule_listed", "the rule itself says an address is on a threat list"),
    ("no_threat_list", "the manager loads no threat list of its own"),
    ("not_inbound", "the traffic is not inbound from the internet"),
    ("touched_again", "another case from the same source to the same address within the hour"),
    ("zone_unknown", "the site's own networks do not tell the direction"),
    ("no_flow_summaries", "flow summaries that would show a session back are not read yet"),
    ("flow_reply_seen", "flow summaries showed return traffic from the destination back to the source"),
    ("flow_no_reply_verified", "complete flow summaries showed no return traffic from the destination"),
    ("flow_multiple_touches", "flow summaries showed repeated inbound traffic from the same source"),
    ("flow_single_touch_verified", "complete flow summaries showed a single inbound touch with no reply"),
    ("flow_coverage_incomplete", "flow summaries exist but did not completely cover this alert window"),
    ("own_unit", "a unit name under the project's own prefixes"),
    ("other_unit", "a unit name outside the project's own prefixes"),
    ("not_a_unit_file", "the changed file is not a unit file"),
    ("declared_open", "the site declares this service open"),
    ("not_declared", "the site does not declare this service open"),
    ("no_destination", "the case names no destination address and port"),
    ("store_failed", "the manager's store could not answer"),
    ("not_this_kind", "this kind of case can not answer it"),
    ("gateway_list_signature", "the gateway's signature is one of an address list"),
    ("clock_uncertain", "the event's time is ahead of the manager's clock, so its source's clock is uncertain"),
    ("no_pair_declared", "no storage pair is declared"),
    ("pair_not_declared", "its two addresses are not a declared storage pair"),
    ("management_port", "a management port is on one end"),
    ("declared_pair", "a declared storage pair, from the server's storage port"),
    ("declared_pair_to_server", "a declared storage pair, towards the server's storage port, which the pair allows"),
    ("towards_server", "towards the server's storage port, which the pair does not allow"),
    ("port_not_declared", "the server's end is not on one of the pair's storage ports"),
    ("within_cap", "the pair's cases within a day are within its cap"),
    ("over_cap", "the pair's cases within a day are over its cap"),
    ("input_fresh", "its input's file changed within the input's freshness limit"),
    ("input_stale", "its input's file is older than the input's freshness limit"),
    ("input_missing", "its input's file can not be read"),
    ("no_freshness_limit", "its input has no freshness limit set"),
    ("input_not_read", "the input it would come from is not read"),
    ("unit_program_not_kept", "an own unit name, but the sensor record does not say where the unit's program is"),
    ("no_source", "the case names no source address"),
    ("source_outside", "the source is outside the site's networks"),
    ("source_inside", "the source is inside the site's networks"),
    ("server_or_untrusted_network", "the source is in a server or untrusted network"),
    ("client_network", "the source is in a client network or is an admin machine"),
    ("admin_source", "the source is one of the site's admin machines"),
    ("not_admin_source", "the source is not one of the site's admin machines"),
    ("network_not_named", "the site's networks do not name the source's network"),
    ("owner_away", "the owner said they are away"),
    ("owner_here", "the owner has not said they are away"),
    ("away_note_unreadable", "the note of the owner's absence can not be read"),
    ("no_key_only_list", "the owner wrote no list of key-only machines"),
    ("key_only", "the owner declared this machine key-only"),
    ("not_key_only", "the owner did not declare this machine key-only"),
    ("key_only_some_accounts", "the machine is key-only for some accounts and the case names none"),
    ("no_peer_list", "the owner wrote no list of VPN peers"),
    ("declared_peer", "the source is a VPN peer the owner declared"),
    ("not_declared_peer", "the source is not a VPN peer the owner declared"),
    ("decoy_read", "a declared decoy was read"),
    ("undeclared_reader", "a program not declared for the watched path read it"),
    ("declared_reader", "a reader declared for the watched path"),
    ("not_a_decoy", "the path read is not a decoy"),
    ("path_unresolved", "the path read could not be placed among the watched ones"),
    ("identity_switched", "the reading program's effective user differs from its real or login user"),
    ("identity_kept", "the reading program kept its user"),
    ("source_seen_before", "a sign-in from this address was seen before here"),
    ("source_new", "no sign-in from this address was seen before here"),
    ("new_source_while_away", "a sign-in from a new address while the owner is away"),
    ("announced_settings", "an announced settings change covers the time it happened"),
    ("settings_not_announced", "no announced settings change covers the time it happened"),
    ("announcement_note_unreadable", "the note of announced settings changes can not be read"),
];

/// The words of a reason code.
pub fn why_words(code: &str) -> &'static str {
    WHY.iter().find(|(c, _)| *c == code).map_or("no reason given", |(_, w)| w)
}

/// The facts a playbook check reads besides the case and the catalogue.
pub struct SiteFacts<'s> {
    /// Agent ids the site names (`[feeds.agents] devices` and `[[host]]`).
    pub machines: &'s BTreeSet<String>,
    /// Whether each file input is fresh now ([`input_freshness`]); an input not listed is not
    /// read.
    pub fresh: Vec<(Source, Answer, &'static str)>,
    /// Whether the owner is away now ([`crate::announce_away::Notes::away`]).
    pub away: (Answer, &'static str),
    /// The owner's fact sheet (`[owner_facts]`).
    pub owner: &'s crate::owner_facts::OwnerFacts,
}

/// The owner is not away (no note): what a caller without the note passes.
pub const NOT_AWAY: (Answer, &str) = (Answer::No, "owner_here");

/// Whether a file input is fresh at `now`: its file changed within `stale_after_seconds`. No
/// limit set: unknown; the file can not be read: no.
pub fn input_freshness(path: &std::path::Path, stale_after_seconds: Option<u64>, now: f64) -> (Answer, &'static str) {
    let Some(limit) = stale_after_seconds else { return (Answer::Unknown, "no_freshness_limit") };
    let modified = std::fs::metadata(path)
        .and_then(|m| m.modified())
        .ok()
        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
        .map(|d| d.as_secs_f64());
    match modified {
        None => (Answer::No, "input_missing"),
        Some(at) if now - at <= limit as f64 => (Answer::Yes, "input_fresh"),
        Some(_) => (Answer::No, "input_stale"),
    }
}

fn in_window(s: &Schedule, at: f64) -> bool {
    let secs = at.floor() as i64;
    let day = secs.div_euclid(86_400);
    // 1970-01-01 was a Thursday: Monday is day index 0.
    let weekday = usize::try_from((day + 3).rem_euclid(7)).unwrap_or(0);
    let minute = u32::try_from(secs.rem_euclid(86_400) / 60).unwrap_or(0);
    s.days.get(weekday).copied().unwrap_or(false) && minute >= s.from && minute < s.until
}

fn declared_window(case: &Case<'_>, catalogue: &Catalogue) -> (Answer, &'static str) {
    if catalogue.schedules.is_empty() {
        return (Answer::No, "no_schedule_declared");
    }
    let Some(at) = case.at else { return (Answer::Unknown, "no_time") };
    if case.clock_uncertain {
        return (Answer::Unknown, "clock_uncertain");
    }
    let mut askable = false;
    for s in &catalogue.schedules {
        let covers = match (&s.between, &s.machine) {
            (Some((a, b)), _) => {
                let (Some(src), Some(dst)) = (case.src, case.dst) else { continue };
                askable = true;
                // Either direction, and the service's port on either end: the request or the
                // answer to it.
                let ends = (src == *a && dst == *b) || (src == *b && dst == *a);
                let service =
                    s.ports.is_empty() || [case.src_port, case.dst_port].into_iter().flatten().any(|p| s.ports.contains(&p));
                ends && service
            }
            (None, Some(machine)) => {
                let Some(m) = case.machine else { continue };
                askable = true;
                m == machine
            }
            (None, None) => false,
        };
        if covers && in_window(s, at) {
            return (Answer::Yes, "inside_schedule");
        }
    }
    if askable { (Answer::No, "outside_schedules") } else { (Answer::Unknown, "no_endpoints") }
}

fn announced(case: &Case<'_>) -> (Answer, &'static str) {
    match (case.source, case.kept) {
        (Source::Agent, Kept::Facts(f)) if f.announced => (Answer::Yes, "announced"),
        (Source::Agent, Kept::Facts(_)) => match &case.details {
            Some(d) if !d.file_change => (Answer::No, "not_a_file_change"),
            _ => (Answer::No, "not_announced"),
        },
        (Source::Agent, _) => (Answer::Unknown, "facts_not_kept"),
        (Source::AlertFile, _) => (Answer::Unknown, "old_system_alert"),
        (Source::GatewaySettings | Source::StorageAudit | Source::StorageInventory | Source::DnsCounters, _) => {
            case.feed_announced.unwrap_or((Answer::Unknown, "not_this_kind"))
        }
        _ => (Answer::No, "not_a_file_change"),
    }
}

/// The secret-path read checks, from the manager's own rule for the read and the details kept.
fn secret_read(check: Check, case: &Case<'_>) -> (Answer, &'static str) {
    let rule = |r: &str| case.has_rule(&[r]);
    let read = SECRET_READ_RULES.iter().chain([&UID_CHANGE_RULE]).any(|r| rule(r));
    if !read {
        return (Answer::Unknown, "not_this_kind");
    }
    match check {
        Check::SecretPathTouch if rule(SECRET_DECOY_RULE) => (Answer::Yes, "decoy_read"),
        Check::SecretPathTouch if rule(SECRET_TOUCH_RULE) => (Answer::Yes, "undeclared_reader"),
        Check::SecretPathTouch if rule(UID_CHANGE_RULE) => (Answer::No, "declared_reader"),
        Check::CanaryTouched if rule(SECRET_DECOY_RULE) => (Answer::Yes, "decoy_read"),
        Check::CanaryTouched if rule(SECRET_TOUCH_RULE) || rule(UID_CHANGE_RULE) => (Answer::No, "not_a_decoy"),
        Check::UidChange if rule(UID_CHANGE_RULE) => (Answer::Yes, "identity_switched"),
        Check::UidChange => match case.details.as_ref().and_then(|d| d.uid_change) {
            Some(true) => (Answer::Yes, "identity_switched"),
            Some(false) => (Answer::No, "identity_kept"),
            None => (Answer::Unknown, "facts_not_kept"),
        },
        _ => (Answer::Unknown, "path_unresolved"),
    }
}

/// Whether the source of a sign-in was seen before on this machine for this rule and product.
fn login_seen(case: &Case<'_>, store: &mut dyn Store) -> (Answer, &'static str) {
    if case.src.is_none() {
        return (Answer::Unknown, "no_source");
    }
    let Some(key) = login_seen_key(case) else { return (Answer::Unknown, "no_machine") };
    match store.seen_before(&key, case.id) {
        Ok(Answer::Yes) => (Answer::Yes, "source_seen_before"),
        Ok(Answer::No) => (Answer::No, "source_new"),
        Ok(Answer::Unknown) => (Answer::Unknown, "not_this_kind"),
        Err(_) => (Answer::Unknown, "store_failed"),
    }
}

/// A unit under the project's own prefixes is its own only when its program is in a root-owned
/// system folder, which the sensor record does not carry: such a unit answers unknown, never yes.
fn own_unit(case: &Case<'_>) -> (Answer, &'static str) {
    match case.source {
        Source::Agent => match &case.details {
            None => (Answer::Unknown, "facts_not_kept"),
            Some(d) if !d.file_change => (Answer::No, "not_a_file_change"),
            Some(Details { unit: None, .. }) => (Answer::No, "not_a_unit_file"),
            Some(Details { unit: Some(u), .. }) => {
                if OWN_UNIT_PREFIXES.iter().any(|p| u.starts_with(p)) {
                    (Answer::Unknown, "unit_program_not_kept")
                } else {
                    (Answer::No, "other_unit")
                }
            }
        },
        Source::AlertFile => (Answer::Unknown, "old_system_alert"),
        _ => (Answer::No, "not_a_file_change"),
    }
}

fn known_device(case: &Case<'_>, site: &SiteFacts<'_>) -> (Answer, &'static str) {
    match case.source {
        // A new device is a hardware address the collector saw; the gateway's client list that
        // would name it is not read by the manager.
        Source::Flow => (Answer::Unknown, "no_client_list"),
        Source::AlertFile | Source::Agent if case.rules().any(|r| r == "100704" || r == "100707") => {
            (Answer::Unknown, "no_client_list")
        }
        Source::AlertFile | Source::Agent => match case.machine {
            Some(m) if site.machines.contains(m) => (Answer::Yes, "site_machine"),
            Some(_) => (Answer::No, "not_site_machine"),
            None => (Answer::Unknown, "no_machine"),
        },
        Source::Gateway
        | Source::Storage
        | Source::GatewaySettings
        | Source::StorageAudit
        | Source::StorageInventory
        | Source::DnsCounters => (Answer::Unknown, "not_this_kind"),
    }
}

/// A gateway signature of an address list (reputation or control servers).
fn gateway_listed(case: &Case<'_>) -> bool {
    case.source == Source::Gateway
        && case.ips_detection
        && case
            .rule
            .is_some_and(|r| matches!(Family::of_gateway(r), Family::GatewayReputation | Family::GatewayMalwareList))
}

fn intel(case: &Case<'_>) -> (Answer, &'static str) {
    if case.source == Source::Flow && case.rule == Some("threat_intel_contact") {
        return (Answer::Yes, "collector_listed");
    }
    if gateway_listed(case) {
        return (Answer::Yes, "gateway_list_signature");
    }
    if case.has_rule(&["100709"]) {
        return (Answer::Yes, "rule_listed");
    }
    (Answer::Unknown, "no_threat_list")
}

fn open_port(case: &Case<'_>, catalogue: &Catalogue) -> (Answer, &'static str) {
    match case.zone {
        Some(Zone::Inbound) => {}
        Some(_) => return (Answer::No, "not_inbound"),
        None => return (Answer::Unknown, "zone_unknown"),
    }
    let (Some(dst), Some(port)) = (case.dst, case.dst_port) else { return (Answer::Unknown, "no_destination") };
    let open = catalogue
        .open_services
        .iter()
        .any(|o| o.address == dst && o.port == port && case.tcp.is_none_or(|tcp| tcp == o.tcp));
    if open { (Answer::Yes, "declared_open") } else { (Answer::No, "not_declared") }
}

fn declared_pair(case: &Case<'_>, catalogue: &Catalogue) -> (Answer, &'static str) {
    if catalogue.storage_pairs.is_empty() {
        return (Answer::No, "no_pair_declared");
    }
    let (Some(src), Some(dst), Some(sp), Some(dp)) = (case.src, case.dst, case.src_port, case.dst_port) else {
        return (Answer::Unknown, "no_endpoints");
    };
    if MANAGEMENT_PORTS.contains(&sp) || MANAGEMENT_PORTS.contains(&dp) {
        return (Answer::No, "management_port");
    }
    let Some(pair) = catalogue.storage_pairs.iter().find(|p| p.ends(src, dst)) else {
        return (Answer::No, "pair_not_declared");
    };
    if src == pair.server && pair.ports.contains(&sp) {
        (Answer::Yes, "declared_pair")
    } else if dst == pair.server && pair.ports.contains(&dp) {
        if pair.either_direction { (Answer::Yes, "declared_pair_to_server") } else { (Answer::No, "towards_server") }
    } else {
        // Including the client holding the storage port: the roles reversed.
        (Answer::No, "port_not_declared")
    }
}

fn within_pair_cap(entry: &Entry, case: &Case<'_>, catalogue: &Catalogue, store: &mut dyn Store) -> (Answer, &'static str) {
    let (Some(src), Some(dst)) = (case.src, case.dst) else { return (Answer::Unknown, "no_endpoints") };
    let Some(pair) = catalogue.storage_pairs.iter().find(|p| p.ends(src, dst)) else {
        return (Answer::Unknown, "pair_not_declared");
    };
    let (Some(key), Some(at)) = (case.repeat_key(RepeatKey::Ends), case.at) else { return (Answer::Unknown, "no_time") };
    match store.repeats(&entry.id, RepeatKey::Ends, &key, at, PAIR_CAP_WINDOW) {
        Ok((n, _)) if n > u64::from(pair.max_per_day) => (Answer::No, "over_cap"),
        Ok((_, true)) => (Answer::Yes, "within_cap"),
        Ok((_, false)) => (Answer::Unknown, "history_short"),
        Err(_) => (Answer::Unknown, "store_failed"),
    }
}

fn first_seen(case: &Case<'_>, store: &mut dyn Store) -> (Answer, &'static str) {
    if case.machine.is_none() {
        (Answer::Unknown, "no_machine")
    } else if case.source == Source::Agent && matches!(case.kept, Kept::Facts(f) if f.announced) {
        (Answer::No, "announced")
    } else {
        match store.first_appearance(case) {
            Ok(Answer::Yes) => (Answer::Yes, "first_on_machine"),
            Ok(Answer::No) => (Answer::No, "seen_before"),
            Ok(Answer::Unknown) => (Answer::Unknown, "no_machine"),
            Err(_) => (Answer::Unknown, "store_failed"),
        }
    }
}

fn source_role(case: &Case<'_>) -> Result<SourceRole, (Answer, &'static str)> {
    match (case.src, case.src_role) {
        (None, _) => Err((Answer::Unknown, "no_source")),
        (Some(_), Some(role)) => Ok(role),
        (Some(_), None) => Err((Answer::Unknown, "network_not_named")),
    }
}

/// Answer one check. A store failure is `unknown` with its own code, never an error: a check
/// that can not be answered keeps the case open.
pub fn answer(check: Check, entry: &Entry, case: &Case<'_>, catalogue: &Catalogue, site: &SiteFacts<'_>, store: &mut dyn Store) -> Answered {
    let (answer, why) = match check {
        Check::NormalConversation => (Answer::Unknown, "map_not_built"),
        Check::InDeclaredWindow => declared_window(case, catalogue),
        Check::AnnouncedChange => announced(case),
        Check::FirstAppearance => first_seen(case, store),
        Check::KnownShape => match first_seen(case, store) {
            (Answer::Yes, why) => (Answer::No, why),
            (Answer::No, why) => (Answer::Yes, why),
            unknown => unknown,
        },
        Check::RepeatsWithin { count, window_seconds, by } => match (case.repeat_key(by), case.at) {
            (None, _) => (Answer::Unknown, "key_missing"),
            (_, None) => (Answer::Unknown, "no_time"),
            (Some(key), Some(at)) => match store.repeats(&entry.id, by, &key, at, window_seconds) {
                Ok((n, _)) if n >= u64::from(count) => (Answer::Yes, "repeated"),
                Ok((_, true)) => (Answer::No, "not_repeated"),
                Ok((_, false)) => (Answer::Unknown, "history_short"),
                Err(_) => (Answer::Unknown, "store_failed"),
            },
        },
        Check::KnownDevice => known_device(case, site),
        Check::IntelListed => intel(case),
        Check::InboundSingleTouch => match case.zone {
            None => (Answer::Unknown, "zone_unknown"),
            Some(Zone::Internal | Zone::Outbound) => (Answer::No, "not_inbound"),
            Some(Zone::Inbound) => match (case.repeat_key(RepeatKey::Pair), case.at) {
                (Some(key), Some(at)) => match store.repeats(&entry.id, RepeatKey::Pair, &key, at, SINGLE_TOUCH_WINDOW) {
                    Ok((n, _)) if n >= 2 => (Answer::No, "touched_again"),
                    Ok(_) => match (case.src, case.dst) {
                        (Some(src), Some(dst)) => match store.flow_pair_window(src, dst, at, SINGLE_TOUCH_WINDOW) {
                            Ok(Some(obs)) if obs.inbound_flows >= 2 => (Answer::No, "flow_multiple_touches"),
                            Ok(Some(obs)) if obs.reply_flows > 0 => (Answer::No, "flow_reply_seen"),
                            Ok(Some(obs)) if obs.inbound_flows <= 1 && obs.complete_coverage => {
                                (Answer::Yes, "flow_single_touch_verified")
                            }
                            Ok(Some(_)) => (Answer::Unknown, "flow_coverage_incomplete"),
                            Ok(None) => (Answer::Unknown, "no_flow_summaries"),
                            Err(_) => (Answer::Unknown, "store_failed"),
                        },
                        _ => (Answer::Unknown, "no_destination"),
                    },
                    Err(_) => (Answer::Unknown, "store_failed"),
                },
                (None, _) => (Answer::Unknown, "no_destination"),
                (_, None) => (Answer::Unknown, "no_time"),
            },
        },
        Check::OwnDeployUnit => own_unit(case),
        Check::OpenServicePort => open_port(case, catalogue),
        Check::DeclaredPair => declared_pair(case, catalogue),
        Check::WithinPairCap => within_pair_cap(entry, case, catalogue, store),
        Check::InputFresh => match case.source {
            Source::Gateway
            | Source::Storage
            | Source::Flow
            | Source::GatewaySettings
            | Source::StorageAudit
            | Source::StorageInventory
            | Source::DnsCounters => site
                .fresh
                .iter()
                .find(|(s, _, _)| *s == case.source)
                .map_or((Answer::Unknown, "input_not_read"), |(_, a, why)| (*a, *why)),
            Source::AlertFile | Source::Agent => (Answer::Unknown, "not_this_kind"),
        },
        Check::NoReplySeen => match case.zone {
            None => (Answer::Unknown, "zone_unknown"),
            Some(Zone::Internal | Zone::Outbound) => (Answer::No, "not_inbound"),
            Some(Zone::Inbound) => match (case.src, case.dst, case.at) {
                (Some(src), Some(dst), Some(at)) => match store.flow_pair_window(src, dst, at, REPLY_CHECK_WINDOW) {
                    Ok(Some(obs)) if obs.reply_flows > 0 => (Answer::No, "flow_reply_seen"),
                    Ok(Some(obs)) if obs.complete_coverage => (Answer::Yes, "flow_no_reply_verified"),
                    Ok(Some(_)) => (Answer::Unknown, "flow_coverage_incomplete"),
                    Ok(None) => (Answer::Unknown, "no_flow_summaries"),
                    Err(_) => (Answer::Unknown, "store_failed"),
                },
                (None, _, _) => (Answer::Unknown, "no_source"),
                (_, None, _) => (Answer::Unknown, "no_destination"),
                (_, _, None) => (Answer::Unknown, "no_time"),
            },
        },
        Check::SourceOutside => match source_role(case) {
            Ok(SourceRole::Outside) => (Answer::Yes, "source_outside"),
            Ok(_) => (Answer::No, "source_inside"),
            Err(unknown) => match (case.src.and(case.zone), unknown) {
                // The site names its networks but not this one: inside or out is still known.
                (Some(Zone::Inbound), _) => (Answer::Yes, "source_outside"),
                (Some(Zone::Internal | Zone::Outbound), _) => (Answer::No, "source_inside"),
                (None, unknown) => unknown,
            },
        },
        Check::SourceServerOrUntrusted => match source_role(case) {
            Ok(SourceRole::ServerOrUntrusted) => (Answer::Yes, "server_or_untrusted_network"),
            Ok(SourceRole::Outside) => (Answer::No, "source_outside"),
            Ok(SourceRole::Admin | SourceRole::Client) => (Answer::No, "client_network"),
            Err(unknown) => unknown,
        },
        Check::SourceIsAdmin => match source_role(case) {
            Ok(SourceRole::Admin) => (Answer::Yes, "admin_source"),
            Ok(_) => (Answer::No, "not_admin_source"),
            Err(unknown) => unknown,
        },
        Check::OwnerAway => site.away,
        Check::VpnPeerKnown => match case.src {
            None => (Answer::Unknown, "no_source"),
            Some(ip) => site.owner.vpn_peer(ip),
        },
        Check::KeyOnlyMachine => match case.machine {
            None => (Answer::Unknown, "no_machine"),
            // The case keeps no account: only a machine key-only for every account answers yes.
            Some(m) => site.owner.key_only(m, None),
        },
        Check::SecretPathTouch | Check::CanaryTouched | Check::UidChange => secret_read(check, case),
        Check::BelowRepeats { count, window_seconds, by } => match (case.repeat_key(by), case.at) {
            (None, _) => (Answer::Unknown, "key_missing"),
            (_, None) => (Answer::Unknown, "no_time"),
            (Some(key), Some(at)) => match store.repeats(&entry.id, by, &key, at, window_seconds) {
                Ok((n, _)) if n >= u64::from(count) => (Answer::No, "repeated"),
                Ok((_, true)) => (Answer::Yes, "not_repeated"),
                Ok((_, false)) => (Answer::Unknown, "history_short"),
                Err(_) => (Answer::Unknown, "store_failed"),
            },
        },
        Check::LoginSourceSeen => login_seen(case, store),
        Check::NewLoginSourceWhileAway => match (site.away.0, login_seen(case, store)) {
            (Answer::No, _) => (Answer::No, "owner_here"),
            (_, (Answer::Yes, why)) => (Answer::No, why),
            (Answer::Yes, (Answer::No, _)) => (Answer::Yes, "new_source_while_away"),
            (Answer::Unknown, _) => (Answer::Unknown, site.away.1),
            (_, (_, why)) => (Answer::Unknown, why),
        },
    };
    Answered { check, answer, why }
}

/// The never-excused kinds and their words. (`exploit_signature_new_pair`, version 1's kind for
/// every gateway detection, is gone: day counts recorded under it keep their name.)
pub const NEVER_EXCUSED: [(&str, &str); 12] = [
    ("outbound_listed_contact", "contact with a listed address that is not inbound"),
    ("root_shell", "a root shell"),
    ("exploit_signature", "an exploit signature from the gateway"),
    ("unknown_gateway_family", "a gateway signature of a family no playbook knows"),
    ("defence_tool_stopped", "a defence tool stopped unexpectedly or its settings changed"),
    ("key_or_trust_change", "a change to keys or trust settings"),
    ("loader_preload_change", "a change to the system-wide library preload file"),
    ("pam_change", "a change to the login modules (PAM)"),
    ("persistence_unknown_author", "persistence whose author is not known"),
    ("high_severity_sensor", "high or critical severity from a sensor"),
    ("playbook_never_excuses", "a type its playbook never excuses"),
    ("secret_path_read", "a watched secret read by a program not declared for it, or a decoy read"),
];

/// Why a case can never be closed by a playbook, if it can not. `answers` are those already
/// given for the case (a missing announcement is asked here, without the store). Only an
/// announcement names the author of persistence; a unit's name never does.
pub fn never_excused(entry: &Entry, case: &Case<'_>, answers: &[Answered]) -> Option<&'static str> {
    let given = |check: Check| answers.iter().find(|a| a.check == check).map(|a| a.answer);
    if (case.has_rule(&LISTED_RULES) || gateway_listed(case)) && case.zone != Some(Zone::Inbound) {
        return Some("outbound_listed_contact");
    }
    if case.has_rule(&["100743"]) {
        return Some("root_shell");
    }
    if case.source == Source::Gateway && case.ips_detection {
        match case.rule.map(Family::of_gateway) {
            Some(Family::GatewayExploit) => return Some("exploit_signature"),
            Some(Family::GatewayUnknown) | None => return Some("unknown_gateway_family"),
            Some(_) => {}
        }
    }
    if case.has_rule(&DEFENCE_TOOL_NEVER_RULES) {
        return Some("defence_tool_stopped");
    }
    if case.source == Source::Agent && case.has_rule(&SECRET_READ_RULES) {
        return Some("secret_path_read");
    }
    let class = case.details.as_ref().and_then(|d| d.path_class.as_deref());
    if case.has_rule(&["sg-trust-change-v1"]) || class == Some("key_or_trust") {
        return Some("key_or_trust_change");
    }
    match class {
        Some("ld_so_preload") => return Some("loader_preload_change"),
        Some("pam") => return Some("pam_change"),
        _ => {}
    }
    let persistence = case.has_rule(&PERSISTENCE_RULES)
        || matches!(case.kept, Kept::Facts(f) if f.persistence_change == spud_cases::autoclose::Fact::Yes);
    if persistence && given(Check::AnnouncedChange).unwrap_or_else(|| announced(case).0) != Answer::Yes {
        return Some("persistence_unknown_author");
    }
    let sensor = case.source == Source::Agent || (case.source == Source::AlertFile && !case.network_rule);
    if sensor && matches!(case.severity, Some(Severity::High | Severity::Critical)) {
        return Some("high_severity_sensor");
    }
    entry.never_excused.then_some("playbook_never_excuses")
}

/// The words of a never-excused kind.
pub fn never_words(kind: &str) -> &'static str {
    NEVER_EXCUSED.iter().find(|(k, _)| *k == kind).map_or("a type never excused", |(_, w)| w)
}

/// What a playbook would do with a case.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Verdict {
    pub playbook: String,
    pub version: u32,
    pub outcome: Outcome,
    /// Every `require` group had a yes.
    pub passed: bool,
    /// The escalation met, if any.
    pub escalated: Option<(Check, Answer)>,
    pub never_excused: Option<&'static str>,
    /// `close_routine` lowered to `daily` because the case is never excused.
    pub capped: bool,
    pub proposed: Option<String>,
    pub answers: Vec<Answered>,
    pub reason: String,
}

/// Longest reason kept, in bytes. The reason is the summary; each check's answer is kept as
/// codes beside it ([`answers_text`]) and read as words with [`explain_answers`].
pub const MAX_REASON_BYTES: usize = 320;

/// Decide what `entry` would do with `case`.
pub fn evaluate(entry: &Entry, case: &Case<'_>, catalogue: &Catalogue, site: &SiteFacts<'_>, store: &mut dyn Store) -> Verdict {
    let answers: Vec<Answered> = entry.checks().into_iter().map(|c| answer(c, entry, case, catalogue, site, store)).collect();
    let given = |check: &Check| answers.iter().find(|a| a.check == *check).map_or(Answer::Unknown, |a| a.answer);
    let passed = entry.require.iter().all(|group| group.iter().any(|c| given(c) == Answer::Yes));
    let mut outcome = if passed { entry.pass } else { entry.otherwise };
    let escalated = entry.escalate.iter().find(|(c, want)| given(c) == *want).copied();
    if escalated.is_some() {
        outcome = Outcome::Now;
    }
    let never = never_excused(entry, case, &answers);
    let capped = never.is_some() && outcome == Outcome::CloseRoutine;
    if capped {
        outcome = Outcome::Daily;
    }
    let proposed = entry.propose.clone().filter(|_| outcome != Outcome::CloseRoutine);
    let reason = reason(entry, outcome, &answers, escalated, never, proposed.as_deref());
    Verdict {
        playbook: entry.id.clone(),
        version: entry.version,
        outcome,
        passed,
        escalated,
        never_excused: never,
        capped,
        proposed,
        answers,
        reason,
    }
}

fn reason(
    entry: &Entry,
    outcome: Outcome,
    answers: &[Answered],
    escalated: Option<(Check, Answer)>,
    never: Option<&str>,
    proposed: Option<&str>,
) -> String {
    let mut parts = vec![format!("{}: would {}.", entry.title, outcome.words())];
    if let Some((check, answer)) = escalated {
        parts.push(format!("Told now: {} answered {}.", check.words(), answer.as_str()));
    }
    let unknown: Vec<&str> = answers.iter().filter(|a| a.answer == Answer::Unknown).map(|a| a.check.code()).collect();
    if !unknown.is_empty() {
        parts.push(format!("Unknown, which never closes: {}.", unknown.join(", ")));
    }
    if let Some(kind) = never {
        parts.push(format!("Never excused: {}.", never_words(kind)));
    }
    if let Some(verb) = proposed {
        parts.push(format!("Proposed only, never carried out: {verb}."));
    }
    let mut text = parts.join(" ");
    if text.len() > MAX_REASON_BYTES {
        let mut cut = MAX_REASON_BYTES - 3;
        while !text.is_char_boundary(cut) {
            cut -= 1;
        }
        text.truncate(cut);
        text.push_str("...");
    }
    text
}

/// The answers as stored: `label=answer:reason;...`, codes only.
pub fn answers_text(answers: &[Answered]) -> String {
    let each: Vec<String> = answers.iter().map(|a| format!("{}={}:{}", a.check.label(), a.answer.as_str(), a.why)).collect();
    each.join(";")
}

/// The stored answers ([`answers_text`]) in plain words, one per check; a part that is not of
/// that form is left out.
pub fn explain_answers(text: &str) -> Vec<String> {
    text.split(';')
        .filter_map(|part| {
            let (label, rest) = part.split_once('=')?;
            let (answer, why) = rest.split_once(':')?;
            let answer = Answer::parse(answer)?;
            let code = label.split(':').next()?;
            let words = Some(why_words(why)).filter(|w| *w != "no reason given")?;
            plain_id(code, 32).then(|| format!("{}: {} ({words})", label.replace('_', " "), answer.as_str()))
        })
        .collect()
}

// ------------------------------------------------------------------------- the proposals

/// Proposal kinds of the manager's own, besides the remediation catalogue's verbs an entry may
/// name (`propose`), with their words. Recorded only: nothing here is ever carried out.
pub const PROPOSAL_KINDS: [(&str, &str); 2] = [
    (
        "protect_backups_before_evidence",
        "mark the latest backups of this machine from before the evidence as protected",
    ),
    ("pause_game_forward", "pause the port forward of the declared game service"),
];
/// The kinds the owner may pre-authorise as one tap (decision 3 of the playbook research).
pub const ONE_TAP_KINDS: [&str; 1] = ["pause_game_forward"];

/// One proposal: its kind, what it would act on, the time the backups must come from before
/// (protecting backups only), and the approval it would need.
#[derive(Clone, Debug, PartialEq)]
pub struct Proposal {
    pub kind: &'static str,
    /// `machine:<agent id>` or `service:<address>:<port>/<tcp|udp>`.
    pub target: String,
    pub before: Option<f64>,
    /// `owner_asks`, or `one_tap` when the owner pre-authorised the kind.
    pub approval: &'static str,
}

/// The words of a proposal kind.
pub fn proposal_words(kind: &str) -> &'static str {
    PROPOSAL_KINDS.iter().find(|(k, _)| *k == kind).map_or("a proposal", |(_, w)| w)
}

fn approval(catalogue: &Catalogue, kind: &str) -> &'static str {
    if catalogue.one_tap.contains(kind) { "one_tap" } else { "owner_asks" }
}

/// At a case's start, on a machine the site marks protected: propose marking the latest backups
/// from before the evidence (the case's own time, else `now`) as protected (decision 1(e)).
pub fn start_proposal(case: &Case<'_>, protected: &BTreeSet<String>, catalogue: &Catalogue, now: f64) -> Option<Proposal> {
    let machine = case.machine.filter(|m| protected.contains(*m))?;
    let kind = "protect_backups_before_evidence";
    // The earlier of the event's own time and now: a clock ahead never moves the line later.
    let before = case.at.map_or(now, |at| at.min(now));
    Some(Proposal { kind, target: format!("machine:{machine}"), before: Some(before), approval: approval(catalogue, kind) })
}

/// An internet-edge play told now about inbound traffic to the declared game service: propose
/// pausing its forward (decision 3). Edge plays are the entries that recognise the gateway's or
/// the flow collector's cases.
pub fn edge_proposal(entry: &Entry, case: &Case<'_>, outcome: Outcome, catalogue: &Catalogue) -> Option<Proposal> {
    let game = catalogue.game_service?;
    let edge = entry.recognize.sources.iter().any(|s| matches!(s, Source::Gateway | Source::Flow))
        && matches!(case.source, Source::Gateway | Source::Flow);
    let to_game = case.zone == Some(Zone::Inbound)
        && case.dst == Some(game.address)
        && case.dst_port == Some(game.port)
        && case.tcp.is_none_or(|tcp| tcp == game.tcp);
    if !(edge && to_game && outcome == Outcome::Now) {
        return None;
    }
    let kind = "pause_game_forward";
    let address = match game.address {
        IpAddr::V4(a) => a.to_string(),
        IpAddr::V6(a) => format!("[{a}]"),
    };
    let target = format!("service:{address}:{}/{}", game.port, if game.tcp { "tcp" } else { "udp" });
    Some(Proposal { kind, target, before: None, approval: approval(catalogue, kind) })
}

#[cfg(test)]
#[path = "playbook_tests.rs"]
mod tests;
