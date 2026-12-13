//! `keep_local` rules (D1): name the routine records that could one day stay in the box.
//!
//! In this round nothing is held back. A data-lane record a rule matches is tagged
//! `data.local_only = true` and `data.local_rule = "<rule id>"` and is sent exactly as before;
//! the manager counts, per sensor and per rule, how many tagged records still became a case or
//! a would-be case. That count is the evidence for, or against, keeping them local later.
//!
//! Off unless configured: with no `[[keep_local]]` table, no record is read or changed.
//! Tagging changes a tagged record's data, so its event id differs from an untagged one.

use crate::{
    error::{AgentError, reject},
    event::{AgentEvent, Lane, Route, Source},
    supervisor::{DeliveryMode, Kind, SourceConfig},
};
use serde::{Deserialize, Serialize};
use spud_proto::{Map, Value};

/// Rules a sensor may carry, at most.
pub const MAX_RULES: usize = 32;
/// Entries of one list, at most.
pub const MAX_ENTRIES: usize = 32;
pub(crate) const NET_RULE: &str = "routine-net-conn";
const NET_KIND: &str = "net_conn_new";

/// One rule. A record matches when its source is in `sources` (empty: any data source) and
/// its systemd unit is in `units`, its `kind` is in `kinds` or its message class is in
/// `classes`. At least one of the three lists is non-empty.
#[derive(Debug, Clone, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct KeepLocalRule {
    pub id: String,
    /// Explicit W6 compare form: `id = "routine-net-conn"` and the exact configured
    /// streamed net_conn collector ID. The legacy OR selectors are absent in this form.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compare_collector: Option<String>,
    #[serde(default)]
    pub sources: Vec<String>,
    #[serde(default)]
    pub units: Vec<String>,
    #[serde(default)]
    pub kinds: Vec<String>,
    #[serde(default)]
    pub classes: Vec<String>,
}

impl KeepLocalRule {
    fn validate(&self) -> Result<(), AgentError> {
        if let Some(id) = &self.compare_collector {
            return if self.id == NET_RULE && spud_proto::types::text::label(id, 48).is_ok()
                && self.sources.is_empty() && self.units.is_empty() && self.kinds.is_empty() && self.classes.is_empty()
            { Ok(()) } else { Err(reject("keep_local_config")) };
        }
        let ok = |list: &[String]| list.len() <= MAX_ENTRIES && list.iter().all(|e| !e.is_empty() && e.len() <= 128);
        if spud_proto::types::text::label(&self.id, 48).is_err()
            || !ok(&self.sources)
            || !ok(&self.units)
            || !ok(&self.kinds)
            || !ok(&self.classes)
            || (self.units.is_empty() && self.kinds.is_empty() && self.classes.is_empty())
            || self.sources.iter().any(|s| {
                crate::event::Source::from_str_name(s).is_none_or(|src| src.lane() != Lane::Data)
            })
        {
            return Err(reject("keep_local_config"));
        }
        Ok(())
    }

    fn matches(&self, source: &str, data: &spud_proto::Map) -> bool {
        if self.compare_collector.is_some() || (!self.sources.is_empty() && !self.sources.iter().any(|s| s == source)) {
            return false;
        }
        let text = |v: Option<&Value>| v.and_then(Value::as_str).map(str::to_owned);
        let unit = text(data.get("trusted_journal_fields").and_then(|f| f.get("_SYSTEMD_UNIT")));
        let kind = text(data.get("kind"));
        let class = text(data.get("selector").and_then(|s| s.get("message_class")));
        let hit = |list: &[String], v: &Option<String>| v.as_ref().is_some_and(|v| list.iter().any(|e| e == v));
        hit(&self.units, &unit) || hit(&self.kinds, &kind) || hit(&self.classes, &class)
    }
}

/// Select by trusted supervisor configuration before inspecting any record.
pub(crate) fn scoped_source(rule: &KeepLocalRule, source: &SourceConfig) -> bool {
    rule.compare_collector.as_deref() == Some(source.id.as_str())
        && source.kind == Kind::NetConn && source.delivery == DeliveryMode::Stream
}

pub(crate) fn eligible(event: &AgentEvent) -> bool {
    event.source() == Source::Net && event.lane() == Lane::Data && event.route() == Route::RetainOnly
}

pub(crate) fn matches_net(collector: &str, data: &Value) -> bool {
    data.get("collector_id").and_then(Value::as_str) == Some(collector)
        && data.get("kind").and_then(Value::as_str) == Some(NET_KIND)
}

pub(crate) fn tag_net(event: &AgentEvent, data: &Value) -> Result<AgentEvent, AgentError> {
    let mut map = data.as_object().ok_or_else(|| reject("keep_local_shape"))?.clone();
    if map.contains_key("local_only") || map.contains_key("local_rule") {
        return Err(reject("keep_local_tag_collision"));
    }
    mark(&mut map, NET_RULE);
    event.with_data(map)
}

fn mark(map: &mut Map, rule: &str) {
    map.insert("local_only".into(), Value::Bool(true));
    map.insert("local_rule".into(), Value::from(rule));
}

/// Check a rule list.
pub fn validate(rules: &[KeepLocalRule]) -> Result<(), AgentError> {
    if rules.len() > MAX_RULES {
        return Err(reject("keep_local_config"));
    }
    let mut ids = std::collections::BTreeSet::new();
    for r in rules {
        r.validate()?;
        if !ids.insert(r.id.as_str()) {
            return Err(reject("keep_local_config"));
        }
    }
    Ok(())
}

/// The record tagged by the first rule it matches, or `None` when no rule matches (or the
/// record is not on the data lane). Route, times and source stay as they were.
pub fn tag(rules: &[KeepLocalRule], ev: &AgentEvent) -> Result<Option<AgentEvent>, AgentError> {
    if rules.is_empty() || ev.lane() != Lane::Data {
        return Ok(None);
    }
    let doc = ev.to_value()?;
    let Some(mut data) = doc.get("data").and_then(Value::as_object).cloned() else { return Ok(None) };
    let source = ev.source().as_str();
    let Some(rule) = rules.iter().find(|r| r.matches(source, &data)) else { return Ok(None) };
    mark(&mut data, &rule.id);
    AgentEvent::build_at(ev.source(), ev.route(), Some(ev.observed_ms()), ev.collected_ms(), data).map(Some)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::event::{Route, Source};
    use spud_proto::Map;

    fn journal(unit: &str, class: &str) -> AgentEvent {
        let data = Map::from([
            ("trusted_journal_fields".into(), Value::Object(Map::from([("_SYSTEMD_UNIT".into(), Value::from(unit))]))),
            ("selector".into(), Value::Object(Map::from([("message_class".into(), Value::from(class))]))),
        ]);
        AgentEvent::build_at(Source::Journal, Route::RetainOnly, Some(900), 1_000, data).unwrap()
    }

    #[test]
    fn a_matching_record_is_tagged_with_its_rule_and_everything_else_is_untouched() {
        let rules = vec![
            KeepLocalRule { id: "cron".into(), units: vec!["cron.service".into()], ..Default::default() },
            KeepLocalRule {
                id: "chatter".into(),
                sources: vec!["journal".into()],
                classes: vec!["info".into()],
                ..Default::default()
            },
        ];
        validate(&rules).unwrap();
        let hit = tag(&rules, &journal("cron.service", "warn")).unwrap().unwrap();
        let data = hit.to_value().unwrap().get("data").unwrap().clone();
        assert_eq!(data.get("local_only"), Some(&Value::Bool(true)));
        assert_eq!(data.get("local_rule").and_then(Value::as_str), Some("cron"));
        assert_eq!((hit.observed_ms(), hit.collected_ms(), hit.route()), (900, 1_000, Route::RetainOnly));
        let by_class = tag(&rules, &journal("sshd.service", "info")).unwrap().unwrap();
        assert_eq!(by_class.to_value().unwrap().get("data").unwrap().get("local_rule").and_then(Value::as_str), Some("chatter"));
        assert!(tag(&rules, &journal("sshd.service", "warn")).unwrap().is_none());
        assert!(tag(&[], &journal("cron.service", "warn")).unwrap().is_none(), "no rules: nothing read");
        let health = AgentEvent::build(Source::Health, Route::RetainOnly, 1, Map::new()).unwrap();
        assert!(tag(&rules, &health).unwrap().is_none(), "control records are never tagged");
    }

    #[test]
    fn rules_without_a_match_list_or_with_a_control_source_are_refused() {
        for bad in [
            vec![KeepLocalRule { id: "x".into(), ..Default::default() }],
            vec![KeepLocalRule { id: "x".into(), sources: vec!["health".into()], kinds: vec!["k".into()], ..Default::default() }],
            vec![
                KeepLocalRule { id: "x".into(), kinds: vec!["k".into()], ..Default::default() },
                KeepLocalRule { id: "x".into(), kinds: vec!["j".into()], ..Default::default() },
            ],
        ] {
            assert_eq!(validate(&bad).unwrap_err().code(), "keep_local_config");
        }
    }
}
