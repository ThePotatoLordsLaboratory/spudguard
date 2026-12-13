//! The detection rules the practice cases are made from, copied from the system's own rule
//! catalogue: each entry's plain name and groups are those of
//! `rust/crates/spud-detect/src/labels.rs`, its level that of the typed rule in
//! `rust/crates/spud-detect/src/corpus.rs`. This crate does not depend on that one, so the two
//! are copied by hand; a change there is copied here.
//!
//! Only rules with a level above 0 raise a case, so only those are seeds. No rule whose plain
//! name holds a word the model must not read is used (the test checks it).

/// One rule as the catalogue gives it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct RuleEntry {
    /// Rule id.
    pub id: u32,
    /// The plain name (`labels.rs`).
    pub says: &'static str,
    /// The groups (`labels.rs`).
    pub groups: &'static [&'static str],
    /// The level (`corpus.rs`).
    pub level: u8,
}

const fn r(id: u32, says: &'static str, groups: &'static [&'static str], level: u8) -> RuleEntry {
    RuleEntry { id, says, groups, level }
}

/// Every rule used, by id.
pub(crate) const CATALOGUE: &[RuleEntry] = &[
    r(501, "The monitoring agent reported starting for the first time here.", &["sensor_health"], 3),
    r(506, "The monitoring agent reported that it stopped.", &["sensor_health"], 3),
    r(550, "A watched file was changed on disk.", &["file_change"], 7),
    r(553, "A watched file was removed from disk.", &["file_change"], 7),
    r(554, "A new file appeared in a watched location.", &["file_change"], 5),
    r(591, "The monitoring service rotated its log file.", &["sensor_health"], 3),
    r(5301, "Switching to another user failed.", &["login_failure", "account"], 5),
    r(5303, "Someone successfully became the root user.", &["login", "account"], 3),
    r(5304, "Someone successfully switched to another user account.", &["login", "account"], 3),
    r(5305, "A user switched accounts with su for the first time on this host.", &["account", "session"], 4),
    r(5401, "Someone typed the wrong password at a sudo prompt.", &["sudo", "login_failure"], 5),
    r(5402, "Sudo was used to run a command as root.", &["sudo"], 3),
    r(5403, "A user used sudo for the first time on this host.", &["sudo"], 4),
    r(5404, "Someone failed the sudo password three times in a row.", &["sudo", "login_failure"], 10),
    r(5405, "Someone tried sudo but is not in the sudoers list.", &["sudo", "login_failure"], 5),
    r(5406, "Sudo refused a command that policy does not allow.", &["sudo", "login_failure"], 5),
    r(5407, "Sudo was used to run a command as another user.", &["sudo"], 3),
    r(5501, "A login session was opened for a user.", &["login", "session"], 3),
    r(5551, "Eight failed logins from one address within three minutes.", &["login_failure", "login"], 10),
    r(5710, "An SSH login was tried for a user that does not exist.", &["login_failure", "login"], 5),
    r(5712, "Many invalid-user SSH tries from one address quickly.", &["login_failure", "login"], 10),
    r(5715, "Someone logged in successfully over SSH.", &["login", "session"], 3),
    r(5718, "SSH refused a login for a user who is not allowed to log in.", &["login_failure", "login"], 5),
    r(5720, "Many failed SSH logins from one address in minutes.", &["login_failure", "login"], 10),
    r(5758, "SSH cut off a client after too many login attempts.", &["login_failure", "login"], 8),
    r(5760, "SSH reported a wrong password or keyboard login failure.", &["login_failure", "login"], 5),
    r(5763, "Many failed SSH passwords from one address quickly.", &["login_failure", "login"], 10),
    r(31101, "A web request returned a client error status.", &["web"], 5),
    r(31120, "A web request returned a server error status.", &["web"], 5),
    r(31122, "The web server reported an internal error.", &["web", "system"], 5),
    r(31123, "The web server said the service is temporarily unavailable.", &["web"], 4),
    r(31151, "Many client-error web responses from one address in seconds.", &["web"], 10),
    r(31161, "Many not-implemented web responses from one address quickly.", &["web"], 10),
    r(31516, "A web URL requested a backup, config, or other sensitive path.", &["web", "vulnerability"], 6),
    r(40101, "A service account that should stay unused logged in successfully.", &["login", "account"], 12),
    r(40111, "Twelve failed logins from one address in under three minutes.", &["login_failure", "account"], 10),
    r(40112, "Login succeeded after earlier failures from the same address.", &["login", "login_failure"], 12),
    r(80704, "The audit service stopped unexpectedly.", &["system", "sensor_health"], 10),
    r(80705, "Audit configuration was changed.", &["file_change", "system"], 3),
    r(80711, "An audited program ended abnormally.", &["process", "system"], 10),
    r(80712, "An unusual program execution was flagged by audit.", &["process", "system"], 10),
    r(80713, "A file was marked executable in an unusual way.", &["file_change", "process"], 7),
    r(80714, "Unusual file access was flagged by audit.", &["file_change", "system"], 8),
    r(80718, "Audit logged creation of a new user account.", &["account", "system"], 3),
    r(80720, "Audit logged modification of a user account.", &["account", "system"], 3),
    r(80722, "Audit flagged login activity for a sensitive account.", &["login", "account"], 5),
    r(80723, "Audit flagged repeated login failures for an account.", &["login_failure", "account"], 5),
    r(80724, "Audit flagged login from an unusual location.", &["login", "account"], 5),
    r(80726, "Audit flagged login at an unusual time.", &["login", "account"], 5),
    r(80742, "Audit logged a change to a file owner's user identity.", &["file_change", "account"], 5),
    r(80780, "Audit watch rule flagged a write to a monitored path.", &["file_change", "system"], 3),
    r(80781, "A monitored file was written according to audit.", &["file_change", "system"], 3),
    r(80789, "Audit watch rule flagged execution under a monitored path.", &["process", "file_change"], 3),
    r(80790, "A file was created under an audit-monitored location.", &["file_change", "system"], 3),
    r(80791, "A file was deleted under an audit-monitored location.", &["file_change", "system"], 3),
    r(80792, "Audit flagged a watched command execution.", &["process", "system"], 3),
    r(80793, "An account was locked according to audit.", &["account", "login_failure"], 8),
    r(100701, "Traffic pattern suggests scanning many ports on one host.", &["network", "vulnerability"], 10),
    r(100702, "Traffic pattern suggests scanning one port across many hosts.", &["network", "vulnerability"], 10),
    r(100703, "Someone tried to reach an admin service from an untrusted device.", &["network", "login_failure"], 10),
    r(100704, "A new device accessed a sensitive service.", &["network", "login"], 10),
    r(100705, "A new path to an administrative service was observed.", &["network", "login"], 7),
    r(100706, "A large upload left the network.", &["network"], 7),
    r(100707, "A device not seen before appeared on the network.", &["network"], 6),
    r(100708, "Something probed several administrative services in a sweep.", &["network", "vulnerability"], 3),
    r(100709, "Traffic touched an address linked to known threat reports.", &["network", "vulnerability"], 12),
    r(100710, "Outbound traffic used an unusual port from an untrusted device.", &["network"], 10),
    r(100711, "Outbound traffic used a suspicious port.", &["network"], 7),
    r(100742, "The web server's account started a shell or script interpreter.", &["process", "web"], 10),
    r(100743, "Root started a shell with no login session and no terminal.", &["process"], 7),
    r(100744, "User id 1000 started a shell or interpreter with no login session or terminal.", &["process"], 10),
    r(100760, "The host firewall blocked an incoming TCP connection.", &["network"], 3),
    r(100761, "Many blocked TCP probes between the same hosts in seconds.", &["network", "vulnerability"], 10),
    r(100764, "A web request targeted a sensitive admin or config path.", &["web", "vulnerability"], 3),
    r(100765, "Many sensitive-path web probes from one address in seconds.", &["web", "vulnerability"], 10),
    r(100766, "A service file was added or changed in the system's service folder.", &["file_change", "system"], 10),
];

/// The entry for `id` (`training_unknown_rule` when it is not in the table).
pub(crate) fn rule(id: u32) -> crate::error::AiResult<&'static RuleEntry> {
    CATALOGUE.iter().find(|e| e.id == id).ok_or(crate::error::AiError::rejected("training_unknown_rule"))
}
