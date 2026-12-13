//! What the site says of each machine it names, as the Machines page needs it: which device id its
//! sensor has, whether it is protected and what kind of machine it is.
//!
//! The manager's health record names each machine and says how its sensor is doing; it does not
//! say whether the machine is protected. The manager's settings list does
//! ([`crate::settings::Group::Machines`], one `machines.device.<agent id>` setting per machine),
//! so this reads it from there. What cannot be read is unknown, never "not protected".

use crate::settings::{Group, Setting, Settings, Value};

/// The start of the id of the one setting the manager lists per machine; the agent id follows.
pub const DEVICE_SETTING: &str = "machines.device.";

/// One machine, as the site names it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SiteMachine {
    /// The agent's own id, as the health record gives it too.
    pub agent_id: String,
    /// The device id its records are stored under.
    pub device: Option<String>,
    /// Whether the site marks it protected; `None` when that could not be read.
    pub protected: Option<bool>,
    /// What kind of machine the site says it is.
    pub role: Option<String>,
}

/// Every machine the settings list names.
pub fn from_settings(settings: &Settings) -> Vec<SiteMachine> {
    settings.of(Group::Machines).into_iter().filter_map(from_setting).collect()
}

/// One machine from its setting; `None` for any other setting.
pub fn from_setting(setting: &Setting) -> Option<SiteMachine> {
    let agent_id = setting.id.strip_prefix(DEVICE_SETTING).filter(|id| !id.is_empty())?;
    let device = setting.key.strip_prefix("[feeds.agents.devices.\"").and_then(|k| k.strip_suffix("\"]"));
    let (role, protected) = match &setting.value {
        Value::Words(words) => facts(agent_id, words).unwrap_or((None, None)),
        Value::NotSet => (None, None),
    };
    Some(SiteMachine { agent_id: agent_id.to_owned(), device: device.map(str::to_owned), protected, role })
}

/// The manager's words for a machine, `agent ID, role ROLE, [not ]protected, ADDRESS[, held back
/// on purpose (REASON)]`, taken apart from both ends. `None` for words of another shape.
fn facts(agent_id: &str, words: &str) -> Option<(Option<String>, Option<bool>)> {
    let rest = words.strip_prefix("agent ")?.strip_prefix(agent_id)?.strip_prefix(", role ")?;
    let rest = rest.split_once(", held back on purpose (").map_or(rest, |(before, _)| before);
    let rest = rest.strip_suffix(", address given").or_else(|| rest.strip_suffix(", no address"))?;
    let (role, protected) = match rest.strip_suffix(", not protected") {
        Some(role) => (role, false),
        None => (rest.strip_suffix(", protected")?, true),
    };
    Some(((role != "not given").then(|| role.to_owned()), Some(protected)))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_managers_words_are_taken_apart_and_anything_else_is_unknown() {
        for (words, role, protected) in [
            ("agent 002, role server, protected, address given", Some("server"), Some(true)),
            ("agent 002, role not given, not protected, no address", None, Some(false)),
            ("agent 002, role storage, protected, no address, held back on purpose (being_rebuilt)", Some("storage"), Some(true)),
        ] {
            assert_eq!(facts("002", words), Some((role.map(str::to_owned), protected)), "{words}");
        }
        for words in ["", "protected", "agent 003, role server, protected, address given", "agent 002, role server, guarded, address given", "agent 002, role server, protected"] {
            assert_eq!(facts("002", words), None, "{words}");
        }
    }
}
