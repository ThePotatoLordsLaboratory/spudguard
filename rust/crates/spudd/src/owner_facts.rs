//! The owner's fact sheet (`[owner_facts]` in the site file, decision 12 of the playbook research):
//! which machines and accounts accept keys only, the owner's own key fingerprints, and the VPN
//! peers. The facts are the owner's to write; this module only checks their form and answers
//! questions about them. Each answer is yes, no or **unknown when the owner wrote no list**:
//! a list that is absent says nothing, an empty list says "none". Nothing here grants anything;
//! the playbook checks that read these facts ([`crate::playbook`]) only record and, in shadow,
//! never close or act.
use crate::playbook::Answer;
use serde::Deserialize;
use std::{collections::BTreeSet, net::IpAddr};

/// Entries of each list at most.
pub const MAX_ENTRIES: usize = 64;
/// Accounts named by one key-only entry at most.
pub const MAX_ACCOUNTS: usize = 32;
/// The word for every account of a machine.
pub const EVERY_ACCOUNT: &str = "*";

/// `[owner_facts]`. Each list is optional: absent, its questions answer unknown.
#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OwnerFactsSection {
    #[serde(default)]
    pub key_only: Option<Vec<KeyOnly>>,
    #[serde(default)]
    pub owner_key: Option<Vec<OwnerKey>>,
    #[serde(default)]
    pub vpn_peer: Option<Vec<VpnPeer>>,
}

/// `[[owner_facts.key_only]]`: a machine (its agent id) whose listed accounts accept keys only;
/// `accounts = ["*"]` for every account.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct KeyOnly {
    pub machine: String,
    pub accounts: Vec<String>,
}

/// `[[owner_facts.owner_key]]`: one of the owner's own keys, by its `SHA256:` fingerprint
/// (`ssh-keygen -lf key.pub`).
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct OwnerKey {
    pub name: String,
    pub fingerprint: String,
}

/// `[[owner_facts.vpn_peer]]`: a VPN peer by its address inside the VPN network.
#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct VpnPeer {
    pub name: String,
    pub address: String,
}

/// The validated facts.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct OwnerFacts {
    /// Machine and its key-only accounts (`None`: every account).
    pub key_only: Option<Vec<(String, Option<BTreeSet<String>>)>>,
    pub owner_keys: Option<BTreeSet<String>>,
    pub vpn_peers: Option<BTreeSet<IpAddr>>,
}

fn name_ok(s: &str) -> bool {
    crate::freshness::name_ok(s)
}

fn machine_ok(s: &str) -> bool {
    (3..=8).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_digit())
}

fn account_ok(s: &str) -> bool {
    let mut bytes = s.bytes();
    (1..=32).contains(&s.len())
        && bytes.next().is_some_and(|b| b.is_ascii_lowercase() || b == b'_')
        && bytes.all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'-')
}

/// `SHA256:` and 43 characters of unpadded base64, as `ssh-keygen -l` prints it.
pub fn fingerprint_ok(s: &str) -> bool {
    s.strip_prefix("SHA256:")
        .is_some_and(|b| b.len() == 43 && b.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'+' || c == b'/'))
}

impl OwnerFactsSection {
    /// Strict check, then the facts as the checks read them.
    pub fn validate(&self) -> Result<OwnerFacts, String> {
        let too_many = |n: Option<usize>| n.is_some_and(|n| n > MAX_ENTRIES);
        if too_many(self.key_only.as_ref().map(Vec::len))
            || too_many(self.owner_key.as_ref().map(Vec::len))
            || too_many(self.vpn_peer.as_ref().map(Vec::len))
        {
            return Err("owner_facts: too_many".into());
        }
        let key_only = match &self.key_only {
            None => None,
            Some(list) => {
                let mut seen = BTreeSet::new();
                let mut out = Vec::new();
                for k in list {
                    let bad = |why: &str| Err(format!("owner_facts.key_only[{}]: {why}", k.machine));
                    if !machine_ok(&k.machine) {
                        return Err("owner_facts.key_only: machine_invalid".into());
                    }
                    if !seen.insert(k.machine.clone()) {
                        return bad("repeated");
                    }
                    if k.accounts.is_empty() || k.accounts.len() > MAX_ACCOUNTS {
                        return bad("accounts_invalid");
                    }
                    let every = k.accounts.iter().any(|a| a == EVERY_ACCOUNT);
                    if every && k.accounts.len() != 1 {
                        return bad("every_account_alone");
                    }
                    if !every && !k.accounts.iter().all(|a| account_ok(a)) {
                        return bad("accounts_invalid");
                    }
                    let accounts: BTreeSet<String> = k.accounts.iter().cloned().collect();
                    if accounts.len() != k.accounts.len() {
                        return bad("repeated");
                    }
                    out.push((k.machine.clone(), (!every).then_some(accounts)));
                }
                Some(out)
            }
        };
        let owner_keys = match &self.owner_key {
            None => None,
            Some(list) => {
                let mut names = BTreeSet::new();
                let mut keys = BTreeSet::new();
                for k in list {
                    if !name_ok(&k.name) {
                        return Err("owner_facts.owner_key: name_invalid".into());
                    }
                    if !fingerprint_ok(&k.fingerprint) {
                        return Err(format!("owner_facts.owner_key[{}]: fingerprint_invalid", k.name));
                    }
                    if !names.insert(k.name.as_str()) || !keys.insert(k.fingerprint.clone()) {
                        return Err(format!("owner_facts.owner_key[{}]: repeated", k.name));
                    }
                }
                Some(keys)
            }
        };
        let vpn_peers = match &self.vpn_peer {
            None => None,
            Some(list) => {
                let mut names = BTreeSet::new();
                let mut peers = BTreeSet::new();
                for p in list {
                    if !name_ok(&p.name) {
                        return Err("owner_facts.vpn_peer: name_invalid".into());
                    }
                    let ip: IpAddr =
                        p.address.parse().map_err(|_| format!("owner_facts.vpn_peer[{}]: address_invalid", p.name))?;
                    if ip.to_string() != p.address {
                        return Err(format!("owner_facts.vpn_peer[{}]: address_invalid", p.name));
                    }
                    if !names.insert(p.name.as_str()) || !peers.insert(ip) {
                        return Err(format!("owner_facts.vpn_peer[{}]: repeated", p.name));
                    }
                }
                Some(peers)
            }
        };
        Ok(OwnerFacts { key_only, owner_keys, vpn_peers })
    }
}

impl OwnerFacts {
    /// Whether `account` on `machine` accepts keys only. `account` `None`: the case names no
    /// account, so only a machine declared key-only for every account answers yes. Unknown when
    /// the owner wrote no key-only list, or the machine's entry names accounts and the case none.
    pub fn key_only(&self, machine: &str, account: Option<&str>) -> (Answer, &'static str) {
        let Some(list) = &self.key_only else { return (Answer::Unknown, "no_key_only_list") };
        match (list.iter().find(|(m, _)| m == machine), account) {
            (None, _) => (Answer::No, "not_key_only"),
            (Some((_, None)), _) => (Answer::Yes, "key_only"),
            (Some((_, Some(accounts))), Some(a)) if accounts.contains(a) => (Answer::Yes, "key_only"),
            (Some((_, Some(_))), Some(_)) => (Answer::No, "not_key_only"),
            (Some((_, Some(_))), None) => (Answer::Unknown, "key_only_some_accounts"),
        }
    }

    /// Whether `fingerprint` is one of the owner's keys. Unknown when the owner wrote no list.
    pub fn owner_key(&self, fingerprint: &str) -> (Answer, &'static str) {
        match &self.owner_keys {
            None => (Answer::Unknown, "no_owner_key_list"),
            Some(keys) if keys.contains(fingerprint) => (Answer::Yes, "owner_key"),
            Some(_) => (Answer::No, "not_owner_key"),
        }
    }

    /// Whether `address` is a declared VPN peer. Unknown when the owner wrote no list.
    pub fn vpn_peer(&self, address: IpAddr) -> (Answer, &'static str) {
        match &self.vpn_peers {
            None => (Answer::Unknown, "no_peer_list"),
            Some(peers) if peers.contains(&address) => (Answer::Yes, "declared_peer"),
            Some(_) => (Answer::No, "not_declared_peer"),
        }
    }

    /// The counts health and settings show: `None` for a list not written.
    pub fn counts(&self) -> (Option<usize>, Option<usize>, Option<usize>) {
        (
            self.key_only.as_ref().map(Vec::len),
            self.owner_keys.as_ref().map(BTreeSet::len),
            self.vpn_peers.as_ref().map(BTreeSet::len),
        )
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn facts(text: &str) -> Result<OwnerFacts, String> {
        toml::from_str::<OwnerFactsSection>(text).map_err(|e| e.to_string())?.validate()
    }

    const KEY: &str = "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";

    #[test]
    fn absent_lists_answer_unknown_and_written_ones_yes_or_no() {
        let none = facts("").unwrap();
        assert_eq!(none.key_only("021", Some("root")), (Answer::Unknown, "no_key_only_list"));
        assert_eq!(none.owner_key(KEY), (Answer::Unknown, "no_owner_key_list"));
        assert_eq!(none.vpn_peer("198.51.100.140".parse().unwrap()), (Answer::Unknown, "no_peer_list"));

        let f = facts(&format!(
            "[[key_only]]\nmachine = \"021\"\naccounts = [\"*\"]\n[[key_only]]\nmachine = \"008\"\naccounts = [\"root\"]\n\
             [[owner_key]]\nname = \"workstation\"\nfingerprint = \"{KEY}\"\n\
             [[vpn_peer]]\nname = \"phone\"\naddress = \"198.51.100.140\"\n"
        ))
        .unwrap();
        assert_eq!(f.key_only("021", None), (Answer::Yes, "key_only"));
        assert_eq!(f.key_only("008", Some("root")), (Answer::Yes, "key_only"));
        assert_eq!(f.key_only("008", Some("backup")), (Answer::No, "not_key_only"));
        assert_eq!(f.key_only("008", None), (Answer::Unknown, "key_only_some_accounts"));
        assert_eq!(f.key_only("015", None), (Answer::No, "not_key_only"));
        assert_eq!(f.owner_key(KEY), (Answer::Yes, "owner_key"));
        assert_eq!(f.owner_key("SHA256:BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"), (Answer::No, "not_owner_key"));
        assert_eq!(f.vpn_peer("198.51.100.140".parse().unwrap()), (Answer::Yes, "declared_peer"));
        assert_eq!(f.vpn_peer("198.51.100.141".parse().unwrap()), (Answer::No, "not_declared_peer"));
        assert_eq!(f.counts(), (Some(2), Some(1), Some(1)));
        // An empty list is "none", not "unknown".
        let empty = facts("vpn_peer = []\n").unwrap();
        assert_eq!(empty.vpn_peer("198.51.100.140".parse().unwrap()), (Answer::No, "not_declared_peer"));
    }

    #[test]
    fn the_section_is_checked_strictly() {
        for bad in [
            "[[key_only]]\nmachine = \"21\"\naccounts = [\"*\"]\n",
            "[[key_only]]\nmachine = \"021\"\naccounts = []\n",
            "[[key_only]]\nmachine = \"021\"\naccounts = [\"*\", \"root\"]\n",
            "[[key_only]]\nmachine = \"021\"\naccounts = [\"Root\"]\n",
            "[[key_only]]\nmachine = \"021\"\naccounts = [\"*\"]\n[[key_only]]\nmachine = \"021\"\naccounts = [\"root\"]\n",
            "[[owner_key]]\nname = \"a\"\nfingerprint = \"SHA256:short\"\n",
            "[[owner_key]]\nname = \"a\"\nfingerprint = \"MD5:aa:bb\"\n",
            "[[vpn_peer]]\nname = \"a\"\naddress = \"198.51.100.010\"\n",
            "[[vpn_peer]]\nname = \"a\"\naddress = \"198.51.100.1\"\n[[vpn_peer]]\nname = \"b\"\naddress = \"198.51.100.1\"\n",
            "[[vpn_peer]]\nname = \"Bad Name\"\naddress = \"198.51.100.1\"\n",
        ] {
            assert!(facts(bad).is_err(), "{bad}");
        }
        assert!(facts("[[vpn_peer]]\nname = \"a\"\naddress = \"198.51.100.1\"\nextra = 1\n").is_err());
    }

    #[test]
    fn the_documented_example_parses_into_a_site() {
        let block = crate::freshness::tests::example_block("# BEGIN owner facts example", "# END owner facts example");
        let site = crate::site::SiteConfig::from_toml_str(&format!("schema = 1\n{block}\n")).unwrap();
        assert_eq!(site.owner_facts().counts(), (Some(1), Some(1), Some(1)));
        assert_eq!(site.owner_facts().key_only("021", None), (Answer::Yes, "key_only"));
    }
}
