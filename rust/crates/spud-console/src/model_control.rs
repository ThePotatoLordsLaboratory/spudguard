//! What the console may ask about the models that review cases: which one fills each slot, and
//! whether they are asked at all (`UI-DESIGN.md` section 3, "Admin settings").
//!
//! The manager says what it would take in its settings file ([`ModelControl`], the `model_control`
//! object of `settings.json`) and the console asks with a code ([`Selection`], in the change
//! inbox). The manager checks everything again. A model chosen here that did not pass the site's
//! own check only gives advice, and a key is named by its SHA-256 and nothing else.

use serde::{Deserialize, Serialize};
use spud_proto::strict::Limits;
use spud_proto::{Map, Value};

use crate::changes::{BIG_MODEL, BIG_PER_HOUR, FRONT_MODEL, FRONT_PER_HOUR, SECOND_MODEL, SECOND_PER_HOUR};
use crate::settings::LastChange;

/// Longest selection code.
pub const SELECTION_CHARS: usize = 640;
/// Longest endpoint.
pub const ENDPOINT_CHARS: usize = 256;
/// Longest model name.
pub const MODEL_CHARS: usize = 128;
/// Longest profile id.
const PROFILE_CHARS: usize = 64;
/// The code a reader answers when it does not supply this.
pub const NOT_SUPPLIED: &str = "model_control_not_supplied";

/// The three places a model fills.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Slot {
    /// The front line.
    Front,
    /// The second line.
    Second,
    /// The big model.
    Big,
}

impl Slot {
    /// Every slot, in order.
    pub const ALL: [Slot; 3] = [Slot::Front, Slot::Second, Slot::Big];

    /// Its id, in forms, anchors and key files.
    pub const fn id(self) -> &'static str {
        match self {
            Slot::Front => "front",
            Slot::Second => "second",
            Slot::Big => "big",
        }
    }

    /// The slot with this id.
    pub fn from_id(id: &str) -> Option<Self> {
        Slot::ALL.into_iter().find(|s| s.id() == id)
    }

    /// Its heading.
    pub const fn name(self) -> &'static str {
        match self {
            Slot::Front => "Line 1: front line",
            Slot::Second => "Line 2: second line",
            Slot::Big => "The big model",
        }
    }

    /// The setting that chooses its model.
    pub const fn selection(self) -> &'static str {
        match self {
            Slot::Front => FRONT_MODEL,
            Slot::Second => SECOND_MODEL,
            Slot::Big => BIG_MODEL,
        }
    }

    /// The slot whose model `setting` chooses.
    pub fn of_selection(setting: &str) -> Option<Self> {
        Slot::ALL.into_iter().find(|s| s.selection() == setting)
    }

    /// The setting of its calls an hour.
    pub const fn per_hour(self) -> &'static str {
        match self {
            Slot::Front => FRONT_PER_HOUR,
            Slot::Second => SECOND_PER_HOUR,
            Slot::Big => BIG_PER_HOUR,
        }
    }
}

/// A model named by its address.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CustomModel {
    /// Where it is.
    pub endpoint: String,
    /// What it is called.
    pub model: String,
    /// The digest of its key, if it has one. Never the key.
    pub key_sha256: Option<String>,
    /// Plain HTTP to a private address is allowed.
    pub plain_http: bool,
    /// An address outside is allowed.
    pub allow_external: bool,
}

/// A model reached through a signed-in OAuth provider (`oauth-providers.toml` / `oauth-apps.toml`
/// + `OAuthTokenStore`). Advice only, always.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OAuthModel {
    /// The token-store provider id (`[a-z0-9_-]{1,48}`).
    pub provider: String,
    /// The model name at that provider.
    pub model: String,
}

/// What fills a slot.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum Selection {
    /// What the site file and the models file say.
    #[default]
    Default,
    /// A profile of the models file.
    Profile(String),
    /// A model named by its address: advice only, always.
    Custom(CustomModel),
    /// A model reached through a signed-in OAuth account: advice only, always.
    OAuth(OAuthModel),
}

/// Whether `id` may be an OAuth token-store provider id (`[a-z0-9_-]{1,48}`).
pub fn is_oauth_provider_id(id: &str) -> bool {
    (1..=48).contains(&id.len()) && id.bytes().all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'_' | b'-'))
}

/// Whether `id` may be a profile's.
pub fn is_profile_id(id: &str) -> bool {
    (1..=PROFILE_CHARS).contains(&id.len()) && id.bytes().all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b))
}

/// Whether this may be a model's name.
pub fn is_model_name(name: &str) -> bool {
    (1..=MODEL_CHARS).contains(&name.len()) && name.bytes().all(|b| b.is_ascii_alphanumeric() || b".-_:/@+".contains(&b))
}

/// Whether this has an endpoint's first shape: an HTTP address with no credentials, query or
/// fragment. The manager checks where it goes.
pub fn is_endpoint_shape(text: &str) -> bool {
    text.len() <= ENDPOINT_CHARS
        && text.strip_prefix("https://").or_else(|| text.strip_prefix("http://")).is_some_and(|rest| {
            !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_alphanumeric() || b"-._:/[]".contains(&b))
        })
}

/// An endpoint as a page says it: no page but a form's own field holds a whole address.
pub fn endpoint_words(endpoint: &str) -> String {
    match endpoint.split_once("://") {
        Some(("https", rest)) => format!("{rest} (HTTPS)"),
        Some(("http", rest)) => format!("{rest} (plain HTTP)"),
        _ => "not known".to_owned(),
    }
}

fn is_sha256(text: &str) -> bool {
    text.len() == 64 && text.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

impl Selection {
    /// Its code, as requests and the manager's own file hold it.
    pub fn code(&self) -> String {
        match self {
            Selection::Default => "default".to_owned(),
            Selection::Profile(id) => format!("profile:{id}"),
            Selection::Custom(c) => {
                let mut m = Map::new();
                m.insert("allow_external".into(), Value::from(c.allow_external));
                m.insert("endpoint".into(), Value::from(c.endpoint.as_str()));
                if let Some(sha) = &c.key_sha256 {
                    m.insert("key_sha256".into(), Value::from(sha.as_str()));
                }
                m.insert("model".into(), Value::from(c.model.as_str()));
                m.insert("plain_http".into(), Value::from(c.plain_http));
                format!("custom:{}", spud_proto::canonical::to_string(&Value::Object(m)))
            }
            Selection::OAuth(o) => {
                let mut m = Map::new();
                m.insert("model".into(), Value::from(o.model.as_str()));
                m.insert("provider".into(), Value::from(o.provider.as_str()));
                format!("oauth:{}", spud_proto::canonical::to_string(&Value::Object(m)))
            }
        }
    }

    /// The selection a code names; `None` for anything that is not exactly one.
    pub fn parse(code: &str) -> Option<Self> {
        if code.len() > SELECTION_CHARS {
            return None;
        }
        let found = if code == "default" {
            Selection::Default
        } else if let Some(id) = code.strip_prefix("profile:") {
            Selection::Profile(Some(id).filter(|id| is_profile_id(id))?.to_owned())
        } else if let Some(body) = code.strip_prefix("oauth:") {
            let body = spud_proto::strict::parse(body.as_bytes(), &Limits::with_max_bytes(SELECTION_CHARS)).ok()?;
            let o = body.as_object()?;
            let text = |k: &str| o.get(k)?.as_str().map(str::to_owned);
            Selection::OAuth(OAuthModel {
                provider: text("provider").filter(|p| is_oauth_provider_id(p))?,
                model: text("model").filter(|m| is_model_name(m))?,
            })
        } else {
            let body = code.strip_prefix("custom:")?;
            let body = spud_proto::strict::parse(body.as_bytes(), &Limits::with_max_bytes(SELECTION_CHARS)).ok()?;
            let o = body.as_object()?;
            let text = |k: &str| o.get(k)?.as_str().map(str::to_owned);
            let flag = |k: &str| o.get(k)?.as_bool();
            Selection::Custom(CustomModel {
                endpoint: text("endpoint").filter(|e| is_endpoint_shape(e))?,
                model: text("model").filter(|m| is_model_name(m))?,
                key_sha256: match o.get("key_sha256") {
                    None => None,
                    Some(_) => Some(text("key_sha256").filter(|k| is_sha256(k))?),
                },
                plain_http: flag("plain_http")?,
                allow_external: flag("allow_external")?,
            })
        };
        // One spelling of each: nothing else in the object, nothing in another order.
        (found.code() == code).then_some(found)
    }

    /// What it chooses, in a few words.
    pub fn words(&self) -> String {
        match self {
            Selection::Default => "the site's own model".to_owned(),
            Selection::Profile(id) => format!("the profile {id}"),
            Selection::Custom(c) => format!("{} at {} (advice only)", c.model, endpoint_words(&c.endpoint)),
            Selection::OAuth(o) => format!("{} via {} account (advice only)", o.model, o.provider),
        }
    }

    /// A short tag of a code, for a form to carry back what it was drawn from.
    pub fn tag(code: &str) -> String {
        use sha2::{Digest, Sha256};
        hex::encode(Sha256::digest(code.as_bytes())).chars().take(16).collect()
    }
}

/// What the manager takes from this console, by its own site file.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Takes {
    /// Another model, and pausing them (`allow_model_changes`).
    pub model_changes: bool,
    /// The two layers (`allow_ai_layer_toggles`).
    pub layer_toggles: bool,
    /// A model outside (`allow_external_models`).
    pub external_models: bool,
    /// A model with a key (`model_keys_dir`).
    pub model_keys: bool,
}

/// What became of the newest change of something.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Last {
    /// Its place in the change inbox.
    pub seq: u64,
    /// When it was asked.
    pub asked_at: i64,
    /// When the manager decided it.
    #[serde(default)]
    pub decided_at: Option<i64>,
    /// The code it was asked to change from.
    pub from: String,
    /// The code asked for.
    pub to: String,
    /// `checking`, `applied`, `refused:<why>` or `rolled_back:<why>`.
    pub outcome: String,
}

impl Last {
    /// The same, as Settings shows one.
    pub fn as_change(&self) -> LastChange {
        LastChange {
            seq: self.seq,
            asked_at: self.asked_at,
            decided_at: self.decided_at,
            from: self.from.clone(),
            to: self.to.clone(),
            outcome: self.outcome.clone(),
        }
    }
}

/// A switch: on or off now, and its newest change.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Switch {
    /// On now.
    pub on: bool,
    /// The manager has what it switches.
    pub available: bool,
    /// Its newest change.
    #[serde(default)]
    pub last: Option<Last>,
}

impl Switch {
    /// Its value as a code.
    pub const fn code(&self) -> &'static str {
        if self.on { "on" } else { "off" }
    }
}

/// A profile of the models file.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Profile {
    /// Its id.
    pub id: String,
    /// The slots it may fill.
    pub slots: Vec<Slot>,
    /// It passed the site's own check and its receipts hold.
    pub qualified: bool,
}

/// One slot now.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SlotNow {
    /// Which.
    pub slot: Slot,
    /// The site has it.
    pub available: bool,
    /// The code in force ([`Selection::code`]).
    pub selection: String,
    /// `qualified`, `advice`, `trial` or `off`.
    pub mode: String,
    /// The model's name or profile, if there is one.
    #[serde(default)]
    pub model: Option<String>,
    /// Where it is, if there is one.
    #[serde(default)]
    pub endpoint: Option<String>,
    /// Calls an hour.
    #[serde(default)]
    pub per_hour: Option<u32>,
    /// A key is kept for it.
    pub key_set: bool,
    /// The first characters of the key's digest.
    #[serde(default)]
    pub key_sha256_prefix: Option<String>,
    /// Its newest change of model.
    #[serde(default)]
    pub last: Option<Last>,
}

impl SlotNow {
    /// Whether its answers have passed the site's check.
    pub fn qualified(&self) -> bool {
        self.mode == "qualified"
    }
}

/// One signed-in OAuth provider currently holding tokens on the manager.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedInProvider {
    /// Token-store provider id (`[a-z0-9_-]{1,48}`).
    pub id: String,
    /// Display name.
    pub label: String,
}

/// Everything the manager says about its models and layers for the console to offer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ModelControl {
    /// What it takes.
    pub takes: Takes,
    /// The pause of all three.
    pub paused: Switch,
    /// `[ai_layers] enable_hybrid_line1_guard`.
    pub line1_guard: Switch,
    /// `[ai_layers] enable_scenario_playbooks_shadow`.
    pub playbooks: Switch,
    /// The profiles of the models file.
    pub profiles: Vec<Profile>,
    /// The slots, in order.
    pub slots: Vec<SlotNow>,
    /// Signed-in OAuth providers available for advice-only selection.
    #[serde(default)]
    pub oauth_providers: Vec<SignedInProvider>,
}

impl ModelControl {
    /// The slot's state.
    pub fn slot(&self, slot: Slot) -> Option<&SlotNow> {
        self.slots.iter().find(|s| s.slot == slot)
    }

    /// The switch a setting names.
    pub fn switch(&self, setting: &str) -> Option<&Switch> {
        match setting {
            crate::changes::MODELS_PAUSED => Some(&self.paused),
            crate::changes::LINE1_GUARD => Some(&self.line1_guard),
            crate::changes::PLAYBOOKS => Some(&self.playbooks),
            _ => None,
        }
    }

    /// Whether the manager takes a change of the switch a setting names.
    pub fn takes_switch(&self, setting: &str) -> bool {
        let opted = if setting == crate::changes::MODELS_PAUSED { self.takes.model_changes } else { self.takes.layer_toggles };
        opted && self.switch(setting).is_some_and(|s| s.available)
    }

    /// Read from a settings file's `model_control`; `None` when it does not hold up.
    pub fn from_json(v: &serde_json::Value) -> Option<Self> {
        let found: ModelControl = serde_json::from_value(v.clone()).ok()?;
        let words = |s: &str, max: usize| s.len() <= max && !s.chars().any(char::is_control);
        let fits = found.profiles.len() <= 64
            && found.profiles.iter().all(|p| is_profile_id(&p.id))
            && found.oauth_providers.len() <= 32
            && found.oauth_providers.iter().all(|p| is_oauth_provider_id(&p.id) && words(&p.label, 64))
            && found.slots.len() <= Slot::ALL.len()
            && found.slots.iter().all(|s| {
                Selection::parse(&s.selection).is_some()
                    && words(&s.mode, 16)
                    && s.model.as_deref().is_none_or(|m| words(m, MODEL_CHARS))
                    && s.endpoint.as_deref().is_none_or(|e| words(e, ENDPOINT_CHARS))
                    && s.key_sha256_prefix.as_deref().is_none_or(|k| k.len() <= 12 && k.bytes().all(|b| b.is_ascii_hexdigit()))
            });
        fits.then_some(found)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_selection_has_one_code_and_nothing_else_is_read_as_one() {
        let sha = "ab".repeat(32);
        let custom = Selection::Custom(CustomModel {
            endpoint: "https://api.example.com/v1".into(),
            model: "org/model-1".into(),
            key_sha256: Some(sha.clone()),
            plain_http: false,
            allow_external: true,
        });
        let oauth = Selection::OAuth(OAuthModel { provider: "chatgpt".into(), model: "gpt-4.1-mini".into() });
        for s in [Selection::Default, Selection::Profile("second-1".into()), custom.clone(), oauth.clone()] {
            assert_eq!(Selection::parse(&s.code()), Some(s));
        }
        assert_eq!(oauth.code(), r#"oauth:{"model":"gpt-4.1-mini","provider":"chatgpt"}"#);
        for bad_oauth in [
            "oauth:{}",
            r#"oauth:{"model":"gpt-4.1-mini","provider":"../up"}"#,
            r#"oauth:{"model":"gpt-4.1-mini","provider":"chatgpt","extra":1}"#,
            r#"oauth:{"provider":"chatgpt","model":"gpt-4.1-mini"}"#,
        ] {
            assert_eq!(Selection::parse(bad_oauth), None, "{bad_oauth}");
        }
        let code = custom.code();
        assert_eq!(code, format!("custom:{{\"allow_external\":true,\"endpoint\":\"https://api.example.com/v1\",\"key_sha256\":\"{sha}\",\"model\":\"org/model-1\",\"plain_http\":false}}"));
        for bad in [
            "".to_owned(),
            "Default".into(),
            "profile:".into(),
            "profile:a b".into(),
            "custom:{}".into(),
            code.replace("custom:", "custom: "),
            // A key itself, or anything else beside the five fields, is not a selection.
            code.replace("\"model\"", "\"api_key\":\"sk-1\",\"model\""),
            code.replace(&sha, "sk-live-not-a-digest"),
            code.replace("https://", "https://user:pw@"),
            code.replace("/v1", "/v1?x=1"),
            code.replace("https", "ftp"),
            format!("profile:{}", "x".repeat(700)),
        ] {
            assert_eq!(Selection::parse(&bad), None, "{bad}");
        }
        assert_eq!(Selection::tag(&code).len(), 16);
    }
}
