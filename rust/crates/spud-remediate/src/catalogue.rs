//! The fixed action catalogue (Q&R §8.4). There is no free shell: every verb has a
//! compiled specification, and every parameter is either bound to a fact field or
//! drawn from a compiled enum or integer range.
//!
//! Naming: the design's `disable_unit(mode ∈ {quarantine_file, mask_vendor})` covers
//! "disable and mask unit"; `restore_from_protected_backup` is the snapshot/backup
//! restore verb. `rotate_credential` is **human only and never executed**; it may
//! appear only as a human task.

use crate::error::reject;
use crate::facts::FactType;
use serde::{Deserialize, Serialize};
use spud_proto::{Rejected, Sha256Hex, Value};
use std::collections::BTreeMap;
use std::fmt;

/// A catalogue verb.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Verb {
    /// `keep_quarantined(level)`: no change.
    KeepQuarantined,
    /// `collect_evidence(probe_id)`: fixed read-only probe.
    CollectEvidence,
    /// `remove_file(path, sha256, device, inode)`: moves to the vault, never unlinks.
    RemoveFile,
    /// `disable_unit(name, unit_path, unit_sha256, device, inode, mode)`.
    DisableUnit,
    /// `remove_authorized_key(path, fingerprint)`.
    RemoveAuthorizedKey,
    /// `lock_local_account(account)`.
    LockLocalAccount,
    /// `revert_config_from_baseline(path, baseline_ref, expected_current_sha256)`.
    RevertConfigFromBaseline,
    /// `kill_process(pid, start_time, exe_sha256)`: guest-agent mode only, flagged.
    KillProcess,
    /// `reinstall_package_verified(pkg, version)`: apt cache only.
    ReinstallPackageVerified,
    /// `apply_security_update(pkg, version)`: apt cache only.
    ApplySecurityUpdate,
    /// `block_indicator(addr, ttl ≤ 24 h)`: network only (R3+).
    BlockIndicator,
    /// `restore_from_protected_backup(backup_ref)`: owner only.
    RestoreFromProtectedBackup,
    /// `rebuild_from_template(template_id, data_plan)`: human guided.
    RebuildFromTemplate,
    /// `deploy_reviewed_config(path, artifact_ref)`: owner only, signed artifact.
    DeployReviewedConfig,
    /// `rotate_credential(ref)`: human only, never executed.
    RotateCredential,
}

impl Verb {
    /// Every verb, in catalogue order.
    pub const ALL: [Verb; 15] = [
        Verb::KeepQuarantined,
        Verb::CollectEvidence,
        Verb::RemoveFile,
        Verb::DisableUnit,
        Verb::RemoveAuthorizedKey,
        Verb::LockLocalAccount,
        Verb::RevertConfigFromBaseline,
        Verb::KillProcess,
        Verb::ReinstallPackageVerified,
        Verb::ApplySecurityUpdate,
        Verb::BlockIndicator,
        Verb::RestoreFromProtectedBackup,
        Verb::RebuildFromTemplate,
        Verb::DeployReviewedConfig,
        Verb::RotateCredential,
    ];

    /// Wire name.
    pub fn as_str(self) -> &'static str {
        self.spec().name
    }

    /// Parse a wire name.
    pub fn parse(s: &str) -> Result<Verb, Rejected> {
        Verb::ALL.into_iter().find(|v| v.as_str() == s).ok_or(Rejected::new("verb_not_in_catalogue"))
    }

    /// The compiled specification.
    pub fn spec(self) -> &'static VerbSpec {
        let idx = Verb::ALL.iter().position(|v| *v == self).unwrap_or(0);
        // CATALOGUE is in the same order as ALL (checked by a test).
        CATALOGUE.get(idx).unwrap_or(&CATALOGUE_KEEP)
    }
}

impl fmt::Display for Verb {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Permission class (`remediation_allowed[verb_class]`, Q&R §5.3 / PR2).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VerbClass {
    /// Needs no permission (no change).
    None,
    /// File verbs.
    File,
    /// Unit verbs.
    Unit,
    /// Account verbs.
    Account,
    /// Key verbs.
    Key,
    /// Package verbs.
    Package,
    /// Restore and rebuild.
    Restore,
    /// Process verbs (grantable only by explicit verb name).
    Process,
    /// Network-only verbs.
    Network,
    /// Credentials (human only).
    Credential,
}

/// Who executes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Execution {
    /// Automatic under an approved hold (no change / read-only).
    Automatic,
    /// Owner-signed manifest.
    OwnerSigned,
    /// Owner-signed and flagged on the card (unrehearsable).
    OwnerSignedFlagged,
    /// Owner only.
    OwnerOnly,
    /// Human-guided.
    HumanGuided,
    /// Human only; never executed.
    HumanOnly,
}

/// Effect scope (drives PR3 / PR9 / PR17).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Scope {
    /// No change to the target.
    NoChange,
    /// In-place change inside the target (Q2 hold, userland_inert only).
    InPlace,
    /// Replaces the target (restore or rebuild; Q2 or Q3 hold).
    Rebuild,
    /// Network only (exempt from the hold rule).
    NetworkOnly,
    /// Human only.
    HumanOnly,
}

/// Reversibility (proposal `computed.reversibility` uses the worst over all actions).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Reversibility {
    /// Fully reversible (vault restore, unlock, kernel timeout, no change).
    Full,
    /// Only by reverting to S1 or the retained old VM.
    SnapshotOnly,
    /// Not reversible.
    None,
}

/// Data loss class (`computed.blast_radius.data_loss`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum DataLoss {
    /// None.
    #[serde(rename = "none")]
    None,
    /// Data written since S1 (a revert).
    #[serde(rename = "since_S1")]
    SinceS1,
    /// Unknown (restore or rebuild).
    #[serde(rename = "unknown")]
    Unknown,
}

/// Apply mode (Q&R §9.5.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApplyMode {
    /// VM stopped, helper mounts the disk (default).
    OfflineHelper,
    /// Hash-pinned recipe through `qm guest exec`.
    GuestAgent,
}

impl ApplyMode {
    /// Wire name (as in `RemediationBinding.apply_mode`).
    pub fn as_str(self) -> &'static str {
        match self {
            ApplyMode::OfflineHelper => "offline_helper",
            ApplyMode::GuestAgent => "guest_agent",
        }
    }
}

/// How a parameter gets its value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ParamKind {
    /// Must equal a bound fact field; allowed `(fact type, field)` sources.
    Bound(&'static [(FactType, &'static str)]),
    /// A compiled enum (no binding).
    Enum(&'static [&'static str]),
    /// A compiled integer range (no binding).
    IntRange(u64, u64),
}

/// One parameter.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ParamSpec {
    /// Name.
    pub name: &'static str,
    /// Source.
    pub kind: ParamKind,
}

/// Compiled specification of one verb.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VerbSpec {
    /// Wire name.
    pub name: &'static str,
    /// Permission class.
    pub class: VerbClass,
    /// Executor.
    pub execution: Execution,
    /// Scope.
    pub scope: Scope,
    /// Needs out-of-guest facts (or guest facts agreeing with crossview) (PR4).
    pub destructive: bool,
    /// Counts toward the one data-loss-class action (PR9).
    pub data_loss_class: bool,
    /// Data loss.
    pub data_loss: DataLoss,
    /// Can be rehearsed offline (PR13).
    pub rehearsable: bool,
    /// Reversibility.
    pub reversibility: Reversibility,
    /// Allowed apply modes.
    pub apply_modes: &'static [ApplyMode],
    /// Parameters (exact set).
    pub params: &'static [ParamSpec],
    /// Parameter groups that must be bound to the same fact (identity triples, PR7).
    pub same_fact: &'static [&'static [&'static str]],
    /// Postcondition probe ID.
    pub postcondition: &'static str,
}

impl VerbSpec {
    /// Changes the target or its traffic (counts toward PR9's five).
    pub fn is_executable_change(&self) -> bool {
        matches!(self.scope, Scope::InPlace | Scope::Rebuild | Scope::NetworkOnly)
    }

    /// The parameter spec by name.
    pub fn param(&self, name: &str) -> Option<&'static ParamSpec> {
        self.params.iter().find(|p| p.name == name)
    }
}

/// Fixed read-only probe list for `collect_evidence` (Q&R §8.4).
pub const PROBES: &[&str] = &[
    "units",
    "timers",
    "cron",
    "authorized_keys",
    "ld_so_preload",
    "profile_d",
    "usr_local_bin",
    "web_roots",
    "listeners",
    "processes",
    "packages_verify",
    "accounts",
    "secret_stores_readable",
    "extended_roots_sweep",
];

const BOTH: &[ApplyMode] = &[ApplyMode::OfflineHelper, ApplyMode::GuestAgent];
const GUEST_ONLY: &[ApplyMode] = &[ApplyMode::GuestAgent];

const F: FactType = FactType::FileObject;

const CATALOGUE_KEEP: VerbSpec = VerbSpec {
    name: "keep_quarantined",
    class: VerbClass::None,
    execution: Execution::Automatic,
    scope: Scope::NoChange,
    destructive: false,
    data_loss_class: false,
    data_loss: DataLoss::None,
    rehearsable: false,
    reversibility: Reversibility::Full,
    apply_modes: BOTH,
    params: &[ParamSpec { name: "level", kind: ParamKind::Enum(&["Q1", "Q2", "Q3"]) }],
    same_fact: &[],
    postcondition: "tier_check",
};

/// The catalogue, in [`Verb::ALL`] order.
pub static CATALOGUE: [VerbSpec; 15] = [
    CATALOGUE_KEEP,
    VerbSpec {
        name: "collect_evidence",
        class: VerbClass::None,
        execution: Execution::Automatic,
        scope: Scope::NoChange,
        destructive: false,
        data_loss_class: false,
        data_loss: DataLoss::None,
        rehearsable: false,
        reversibility: Reversibility::Full,
        apply_modes: BOTH,
        params: &[ParamSpec { name: "probe_id", kind: ParamKind::Enum(PROBES) }],
        same_fact: &[],
        postcondition: "result_sealed",
    },
    VerbSpec {
        name: "remove_file",
        class: VerbClass::File,
        execution: Execution::OwnerSigned,
        scope: Scope::InPlace,
        destructive: true,
        data_loss_class: false,
        data_loss: DataLoss::None,
        rehearsable: true,
        reversibility: Reversibility::Full,
        apply_modes: BOTH,
        params: &[
            ParamSpec { name: "path", kind: ParamKind::Bound(&[(F, "path")]) },
            ParamSpec { name: "sha256", kind: ParamKind::Bound(&[(F, "sha256")]) },
            ParamSpec { name: "device", kind: ParamKind::Bound(&[(F, "device")]) },
            ParamSpec { name: "inode", kind: ParamKind::Bound(&[(F, "inode")]) },
        ],
        same_fact: &[&["path", "sha256", "device", "inode"]],
        postcondition: "V1.absent+vault_hash",
    },
    VerbSpec {
        name: "disable_unit",
        class: VerbClass::Unit,
        execution: Execution::OwnerSigned,
        scope: Scope::InPlace,
        destructive: true,
        data_loss_class: false,
        data_loss: DataLoss::None,
        rehearsable: true,
        reversibility: Reversibility::Full,
        apply_modes: BOTH,
        params: &[
            ParamSpec { name: "name", kind: ParamKind::Bound(&[(FactType::UnitObject, "name")]) },
            ParamSpec { name: "unit_path", kind: ParamKind::Bound(&[(F, "path")]) },
            ParamSpec { name: "unit_sha256", kind: ParamKind::Bound(&[(F, "sha256")]) },
            ParamSpec { name: "device", kind: ParamKind::Bound(&[(F, "device")]) },
            ParamSpec { name: "inode", kind: ParamKind::Bound(&[(F, "inode")]) },
            ParamSpec { name: "mode", kind: ParamKind::Enum(&["quarantine_file", "mask_vendor"]) },
        ],
        same_fact: &[&["unit_path", "unit_sha256", "device", "inode"]],
        postcondition: "V1.masked+unit_unchanged+no_enablement_links",
    },
    VerbSpec {
        name: "remove_authorized_key",
        class: VerbClass::Key,
        execution: Execution::OwnerSigned,
        scope: Scope::InPlace,
        destructive: true,
        data_loss_class: false,
        data_loss: DataLoss::None,
        rehearsable: true,
        reversibility: Reversibility::Full,
        apply_modes: BOTH,
        params: &[
            ParamSpec { name: "path", kind: ParamKind::Bound(&[(FactType::AuthorizedKey, "path")]) },
            ParamSpec { name: "fingerprint", kind: ParamKind::Bound(&[(FactType::AuthorizedKey, "fingerprint")]) },
        ],
        same_fact: &[&["path", "fingerprint"]],
        postcondition: "V1.key_absent",
    },
    VerbSpec {
        name: "lock_local_account",
        class: VerbClass::Account,
        execution: Execution::OwnerSigned,
        scope: Scope::InPlace,
        destructive: true,
        data_loss_class: false,
        data_loss: DataLoss::None,
        rehearsable: true,
        reversibility: Reversibility::Full,
        apply_modes: BOTH,
        params: &[ParamSpec { name: "account", kind: ParamKind::Bound(&[(FactType::Account, "name")]) }],
        same_fact: &[],
        postcondition: "V1.account_locked",
    },
    VerbSpec {
        name: "revert_config_from_baseline",
        class: VerbClass::File,
        execution: Execution::OwnerSigned,
        scope: Scope::InPlace,
        destructive: true,
        data_loss_class: false,
        data_loss: DataLoss::None,
        rehearsable: true,
        reversibility: Reversibility::Full,
        apply_modes: BOTH,
        params: &[
            ParamSpec { name: "path", kind: ParamKind::Bound(&[(F, "path")]) },
            ParamSpec { name: "baseline_ref", kind: ParamKind::Bound(&[(FactType::BaselineRef, "reference")]) },
            ParamSpec { name: "expected_current_sha256", kind: ParamKind::Bound(&[(F, "sha256")]) },
        ],
        same_fact: &[&["path", "expected_current_sha256"]],
        postcondition: "V1.hash_equals_baseline",
    },
    VerbSpec {
        name: "kill_process",
        class: VerbClass::Process,
        execution: Execution::OwnerSignedFlagged,
        scope: Scope::InPlace,
        destructive: true,
        data_loss_class: false,
        data_loss: DataLoss::None,
        rehearsable: false,
        reversibility: Reversibility::None,
        apply_modes: GUEST_ONLY,
        params: &[
            ParamSpec { name: "pid", kind: ParamKind::Bound(&[(FactType::ProcessObject, "pid")]) },
            ParamSpec { name: "start_time", kind: ParamKind::Bound(&[(FactType::ProcessObject, "start_time")]) },
            ParamSpec { name: "exe_sha256", kind: ParamKind::Bound(&[(FactType::ProcessObject, "exe_sha256")]) },
        ],
        same_fact: &[&["pid", "start_time", "exe_sha256"]],
        postcondition: "pid_absent+no_respawn_5m",
    },
    VerbSpec {
        name: "reinstall_package_verified",
        class: VerbClass::Package,
        execution: Execution::OwnerSigned,
        scope: Scope::InPlace,
        destructive: true,
        data_loss_class: false,
        data_loss: DataLoss::None,
        rehearsable: true,
        reversibility: Reversibility::SnapshotOnly,
        apply_modes: GUEST_ONLY,
        params: &[
            ParamSpec { name: "pkg", kind: ParamKind::Bound(&[(FactType::PackageState, "name")]) },
            ParamSpec { name: "version", kind: ParamKind::Bound(&[(FactType::PackageState, "version")]) },
        ],
        same_fact: &[&["pkg", "version"]],
        postcondition: "dpkg_verify_clean",
    },
    VerbSpec {
        name: "apply_security_update",
        class: VerbClass::Package,
        execution: Execution::OwnerSigned,
        scope: Scope::InPlace,
        destructive: true,
        data_loss_class: false,
        data_loss: DataLoss::None,
        rehearsable: true,
        reversibility: Reversibility::SnapshotOnly,
        apply_modes: GUEST_ONLY,
        params: &[
            ParamSpec { name: "pkg", kind: ParamKind::Bound(&[(FactType::PackageState, "name")]) },
            ParamSpec { name: "version", kind: ParamKind::Bound(&[(FactType::PackageState, "candidate_version")]) },
        ],
        same_fact: &[&["pkg", "version"]],
        postcondition: "dpkg_verify_clean",
    },
    VerbSpec {
        name: "block_indicator",
        class: VerbClass::Network,
        execution: Execution::OwnerSigned,
        scope: Scope::NetworkOnly,
        destructive: false,
        data_loss_class: false,
        data_loss: DataLoss::None,
        rehearsable: false,
        reversibility: Reversibility::Full,
        apply_modes: BOTH,
        params: &[
            ParamSpec { name: "addr", kind: ParamKind::Bound(&[(FactType::Indicator, "address")]) },
            ParamSpec { name: "ttl", kind: ParamKind::IntRange(60, MAX_INDICATOR_TTL_SECS) },
        ],
        same_fact: &[],
        postcondition: "indicator_counters",
    },
    VerbSpec {
        name: "restore_from_protected_backup",
        class: VerbClass::Restore,
        execution: Execution::OwnerOnly,
        scope: Scope::Rebuild,
        destructive: true,
        data_loss_class: true,
        data_loss: DataLoss::Unknown,
        rehearsable: false,
        reversibility: Reversibility::SnapshotOnly,
        apply_modes: BOTH,
        params: &[ParamSpec { name: "backup_ref", kind: ParamKind::Bound(&[(FactType::Backup, "reference")]) }],
        same_fact: &[],
        postcondition: "full_suite",
    },
    VerbSpec {
        name: "rebuild_from_template",
        class: VerbClass::Restore,
        execution: Execution::HumanGuided,
        scope: Scope::Rebuild,
        destructive: true,
        data_loss_class: true,
        data_loss: DataLoss::Unknown,
        rehearsable: false,
        reversibility: Reversibility::SnapshotOnly,
        apply_modes: BOTH,
        params: &[
            ParamSpec { name: "template_id", kind: ParamKind::Bound(&[(FactType::BaselineRef, "reference")]) },
            ParamSpec { name: "data_plan", kind: ParamKind::Enum(&["reviewed_export", "fresh"]) },
        ],
        same_fact: &[],
        postcondition: "full_suite",
    },
    VerbSpec {
        name: "deploy_reviewed_config",
        class: VerbClass::File,
        execution: Execution::OwnerOnly,
        scope: Scope::InPlace,
        destructive: true,
        data_loss_class: false,
        data_loss: DataLoss::None,
        rehearsable: true,
        reversibility: Reversibility::Full,
        apply_modes: BOTH,
        params: &[
            ParamSpec { name: "path", kind: ParamKind::Bound(&[(FactType::BaselineRef, "path")]) },
            ParamSpec { name: "artifact_ref", kind: ParamKind::Bound(&[(FactType::BaselineRef, "reference")]) },
        ],
        same_fact: &[&["path", "artifact_ref"]],
        postcondition: "V1.hash_equals_artifact",
    },
    VerbSpec {
        name: "rotate_credential",
        class: VerbClass::Credential,
        execution: Execution::HumanOnly,
        scope: Scope::HumanOnly,
        destructive: false,
        data_loss_class: false,
        data_loss: DataLoss::None,
        rehearsable: false,
        reversibility: Reversibility::None,
        apply_modes: BOTH,
        params: &[],
        same_fact: &[],
        postcondition: "human_attested",
    },
];

/// Maximum `block_indicator` TTL (24 h).
pub const MAX_INDICATOR_TTL_SECS: u64 = 86_400;
/// Maximum length of a string parameter value.
pub const MAX_PARAM_STR: usize = 4096;

/// A parameter value: a bounded string or a non-negative integer. Booleans,
/// floats, null, lists and objects are refused (PR1).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ParamValue {
    /// String.
    Str(String),
    /// Non-negative integer.
    Int(u64),
}

impl ParamValue {
    /// As text.
    pub fn as_str(&self) -> Option<&str> {
        match self {
            ParamValue::Str(s) => Some(s),
            ParamValue::Int(_) => None,
        }
    }

    /// As an integer.
    pub fn as_u64(&self) -> Option<u64> {
        match self {
            ParamValue::Int(i) => Some(*i),
            ParamValue::Str(_) => None,
        }
    }
}

impl From<&str> for ParamValue {
    fn from(s: &str) -> Self {
        ParamValue::Str(s.to_owned())
    }
}

impl From<u64> for ParamValue {
    fn from(i: u64) -> Self {
        ParamValue::Int(i)
    }
}

impl Serialize for ParamValue {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self {
            ParamValue::Str(v) => s.serialize_str(v),
            ParamValue::Int(v) => s.serialize_u64(*v),
        }
    }
}

impl<'de> Deserialize<'de> for ParamValue {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        match Value::deserialize(d)? {
            Value::String(s) if s.len() <= MAX_PARAM_STR => Ok(ParamValue::Str(s)),
            Value::Number(n) if n.is_integer() => {
                n.as_u64().map(ParamValue::Int).ok_or_else(|| serde::de::Error::custom("invalid_param_value"))
            }
            _ => Err(serde::de::Error::custom("invalid_param_value")),
        }
    }
}

/// Parameters by name.
pub type Params = BTreeMap<String, ParamValue>;

/// `disable_unit` mode.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum UnitMode {
    /// Move the unit file to the vault and remove its links.
    QuarantineFile,
    /// `systemctl mask` (only for `/usr/lib` vendor units).
    MaskVendor,
}

/// `rebuild_from_template` data plan.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum DataPlan {
    /// Restore reviewed exports after the rebuild.
    ReviewedExport,
    /// No data carried over.
    Fresh,
}

/// Typed view of an action's parameters, for executors and recipes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TypedAction {
    /// keep_quarantined
    KeepQuarantined {
        /// Level (`Q1`..`Q3`).
        level: String,
    },
    /// collect_evidence
    CollectEvidence {
        /// Probe from [`PROBES`].
        probe_id: String,
    },
    /// remove_file
    RemoveFile {
        /// Path.
        path: String,
        /// Expected SHA-256.
        sha256: Sha256Hex,
        /// Device.
        device: u64,
        /// Inode.
        inode: u64,
    },
    /// disable_unit
    DisableUnit {
        /// Unit name.
        name: String,
        /// Unit file path.
        unit_path: String,
        /// Expected unit file SHA-256.
        unit_sha256: Sha256Hex,
        /// Device.
        device: u64,
        /// Inode.
        inode: u64,
        /// Mode.
        mode: UnitMode,
    },
    /// remove_authorized_key
    RemoveAuthorizedKey {
        /// `authorized_keys` path.
        path: String,
        /// Fingerprint.
        fingerprint: String,
    },
    /// lock_local_account
    LockLocalAccount {
        /// Account.
        account: String,
    },
    /// revert_config_from_baseline
    RevertConfigFromBaseline {
        /// Path.
        path: String,
        /// Baseline reference.
        baseline_ref: String,
        /// Expected current SHA-256.
        expected_current_sha256: Sha256Hex,
    },
    /// kill_process
    KillProcess {
        /// PID.
        pid: u32,
        /// Start time.
        start_time: u64,
        /// Executable SHA-256.
        exe_sha256: Sha256Hex,
    },
    /// reinstall_package_verified
    ReinstallPackageVerified {
        /// Package.
        pkg: String,
        /// Version.
        version: String,
    },
    /// apply_security_update
    ApplySecurityUpdate {
        /// Package.
        pkg: String,
        /// Target version.
        version: String,
    },
    /// block_indicator
    BlockIndicator {
        /// External unicast IPv4.
        addr: std::net::Ipv4Addr,
        /// Seconds (≤ 24 h).
        ttl: u64,
    },
    /// restore_from_protected_backup
    RestoreFromProtectedBackup {
        /// Backup reference.
        backup_ref: String,
    },
    /// rebuild_from_template
    RebuildFromTemplate {
        /// Template reference.
        template_id: String,
        /// Data plan.
        data_plan: DataPlan,
    },
    /// deploy_reviewed_config
    DeployReviewedConfig {
        /// Path.
        path: String,
        /// Signed artifact reference.
        artifact_ref: String,
    },
}

fn get_str<'a>(p: &'a Params, k: &str) -> Result<&'a str, Rejected> {
    p.get(k).and_then(ParamValue::as_str).ok_or(Rejected::new("param_type"))
}

fn get_int(p: &Params, k: &str) -> Result<u64, Rejected> {
    p.get(k).and_then(ParamValue::as_u64).ok_or(Rejected::new("param_type"))
}

fn get_sha(p: &Params, k: &str) -> Result<Sha256Hex, Rejected> {
    Sha256Hex::parse(get_str(p, k)?).map_err(|_| Rejected::new("param_type"))
}

/// Exact parameter-name set and per-kind shape checks (enum membership, ranges).
pub fn check_param_shape(verb: Verb, params: &Params) -> Result<(), Rejected> {
    let spec = verb.spec();
    if params.len() != spec.params.len() || params.keys().any(|k| spec.param(k).is_none()) {
        return reject("unexpected_params");
    }
    for p in spec.params {
        let v = params.get(p.name).ok_or(Rejected::new("unexpected_params"))?;
        match p.kind {
            ParamKind::Enum(allowed) => {
                if !v.as_str().is_some_and(|s| allowed.contains(&s)) {
                    return reject("param_not_in_enum");
                }
            }
            ParamKind::IntRange(lo, hi) => {
                if !v.as_u64().is_some_and(|i| (lo..=hi).contains(&i)) {
                    return reject("param_out_of_range");
                }
            }
            ParamKind::Bound(_) => {}
        }
    }
    Ok(())
}

impl TypedAction {
    /// Typed decode. Checks the exact parameter set and value types; policy checks
    /// (bindings, paths, denials) are separate.
    pub fn from_params(verb: Verb, p: &Params) -> Result<TypedAction, Rejected> {
        check_param_shape(verb, p)?;
        Ok(match verb {
            Verb::KeepQuarantined => TypedAction::KeepQuarantined { level: get_str(p, "level")?.to_owned() },
            Verb::CollectEvidence => TypedAction::CollectEvidence { probe_id: get_str(p, "probe_id")?.to_owned() },
            Verb::RemoveFile => TypedAction::RemoveFile {
                path: get_str(p, "path")?.to_owned(),
                sha256: get_sha(p, "sha256")?,
                device: get_int(p, "device")?,
                inode: get_int(p, "inode")?,
            },
            Verb::DisableUnit => TypedAction::DisableUnit {
                name: get_str(p, "name")?.to_owned(),
                unit_path: get_str(p, "unit_path")?.to_owned(),
                unit_sha256: get_sha(p, "unit_sha256")?,
                device: get_int(p, "device")?,
                inode: get_int(p, "inode")?,
                mode: match get_str(p, "mode")? {
                    "mask_vendor" => UnitMode::MaskVendor,
                    _ => UnitMode::QuarantineFile,
                },
            },
            Verb::RemoveAuthorizedKey => TypedAction::RemoveAuthorizedKey {
                path: get_str(p, "path")?.to_owned(),
                fingerprint: get_str(p, "fingerprint")?.to_owned(),
            },
            Verb::LockLocalAccount => TypedAction::LockLocalAccount { account: get_str(p, "account")?.to_owned() },
            Verb::RevertConfigFromBaseline => TypedAction::RevertConfigFromBaseline {
                path: get_str(p, "path")?.to_owned(),
                baseline_ref: get_str(p, "baseline_ref")?.to_owned(),
                expected_current_sha256: get_sha(p, "expected_current_sha256")?,
            },
            Verb::KillProcess => TypedAction::KillProcess {
                pid: u32::try_from(get_int(p, "pid")?).map_err(|_| Rejected::new("param_type"))?,
                start_time: get_int(p, "start_time")?,
                exe_sha256: get_sha(p, "exe_sha256")?,
            },
            Verb::ReinstallPackageVerified => TypedAction::ReinstallPackageVerified {
                pkg: get_str(p, "pkg")?.to_owned(),
                version: get_str(p, "version")?.to_owned(),
            },
            Verb::ApplySecurityUpdate => TypedAction::ApplySecurityUpdate {
                pkg: get_str(p, "pkg")?.to_owned(),
                version: get_str(p, "version")?.to_owned(),
            },
            Verb::BlockIndicator => TypedAction::BlockIndicator {
                addr: crate::text::ipv4_text(get_str(p, "addr")?)?,
                ttl: get_int(p, "ttl")?,
            },
            Verb::RestoreFromProtectedBackup => {
                TypedAction::RestoreFromProtectedBackup { backup_ref: get_str(p, "backup_ref")?.to_owned() }
            }
            Verb::RebuildFromTemplate => TypedAction::RebuildFromTemplate {
                template_id: get_str(p, "template_id")?.to_owned(),
                data_plan: match get_str(p, "data_plan")? {
                    "fresh" => DataPlan::Fresh,
                    _ => DataPlan::ReviewedExport,
                },
            },
            Verb::DeployReviewedConfig => TypedAction::DeployReviewedConfig {
                path: get_str(p, "path")?.to_owned(),
                artifact_ref: get_str(p, "artifact_ref")?.to_owned(),
            },
            Verb::RotateCredential => return reject("human_only_verb"),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catalogue_order_matches_verbs() {
        for (i, v) in Verb::ALL.iter().enumerate() {
            assert_eq!(CATALOGUE[i].name, spud_proto::to_value(v).unwrap().as_str().unwrap());
            assert_eq!(Verb::parse(v.as_str()).unwrap(), *v);
        }
        assert_eq!(Verb::parse("shell").unwrap_err().code(), "verb_not_in_catalogue");
        assert_eq!(Verb::parse("delete_file").unwrap_err().code(), "verb_not_in_catalogue");
    }

    #[test]
    fn catalogue_invariants() {
        for spec in &CATALOGUE {
            // Every same-fact group names real bound parameters.
            for g in spec.same_fact {
                for p in *g {
                    assert!(matches!(spec.param(p).map(|s| s.kind), Some(ParamKind::Bound(_))), "{}.{p}", spec.name);
                }
            }
            // Unrehearsable in-place verbs are irreversible or flagged.
            if spec.scope == Scope::InPlace && !spec.rehearsable {
                assert_eq!(spec.execution, Execution::OwnerSignedFlagged, "{}", spec.name);
            }
            assert!(crate::text::token(spec.postcondition, 64).is_ok() || spec.postcondition.contains('+'));
        }
        assert_eq!(Verb::RotateCredential.spec().execution, Execution::HumanOnly);
        assert_eq!(Verb::KillProcess.spec().apply_modes, &[ApplyMode::GuestAgent]);
    }

    #[test]
    fn param_values_are_strict() {
        let ok: ParamValue = spud_proto::from_value(Value::from(5u64)).unwrap();
        assert_eq!(ok, ParamValue::Int(5));
        for bad in [Value::Bool(true), Value::from(-1i64), Value::Null, Value::from_f64(1.5).unwrap()] {
            assert!(spud_proto::from_value::<ParamValue>(bad).is_err());
        }
    }

    #[test]
    fn typed_actions_decode_and_refuse() {
        let mut p = Params::new();
        p.insert("addr".into(), "203.0.113.9".into());
        p.insert("ttl".into(), 86_400u64.into());
        assert!(matches!(TypedAction::from_params(Verb::BlockIndicator, &p), Ok(TypedAction::BlockIndicator { .. })));
        p.insert("ttl".into(), 86_401u64.into());
        assert_eq!(TypedAction::from_params(Verb::BlockIndicator, &p).unwrap_err().code(), "param_out_of_range");
        p.insert("ttl".into(), 60u64.into());
        p.insert("shell".into(), "anything".into());
        assert_eq!(TypedAction::from_params(Verb::BlockIndicator, &p).unwrap_err().code(), "unexpected_params");
        assert_eq!(
            TypedAction::from_params(Verb::RotateCredential, &Params::new()).unwrap_err().code(),
            "human_only_verb"
        );
    }
}
