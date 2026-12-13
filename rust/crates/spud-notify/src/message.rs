//! Notification text. Byte-identical to Python `notifications.single_message`
//! and `notification_batches.message`.
//!
//! Messages carry only an opaque 16-hex case reference and a severity: no raw
//! evidence, addresses, user names or host names (they may go to public
//! ntfy.sh, OD-7). Every message says AI review may be pending and that the
//! alert does not confirm an attack. Publication is never phone delivery.

use crate::outbox::{BatchClaim, Member, SingleClaim};
use spud_proto::Rejected;
use std::fmt;

/// Python `MAX_MEMBERS`.
pub const MAX_MEMBERS: usize = 24;

/// One message ready for a [`crate::outbox::Transport`]. Header values are
/// fixed ASCII constants; only `body` varies. `Debug` gives the body's length, not the body: the
/// message of [`crate::probe`] carries a one-time code.
#[derive(Clone, PartialEq, Eq)]
pub struct OutgoingMessage {
    /// ntfy `Title` header.
    pub title: &'static str,
    /// ntfy `Priority` header (`default`, `high`, …).
    pub priority: &'static str,
    /// ntfy `Tags` header, if any.
    pub tags: Option<&'static str>,
    /// UTF-8 (in practice ASCII) plain-text body.
    pub body: Vec<u8>,
}

impl fmt::Debug for OutgoingMessage {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OutgoingMessage")
            .field("title", &self.title)
            .field("priority", &self.priority)
            .field("tags", &self.tags)
            .field("body_bytes", &self.body.len())
            .finish()
    }
}

/// `re.fullmatch(r'evt-[0-9a-f]{64}', event_id)`.
pub fn is_event_reference(event_id: &str) -> bool {
    event_id.len() == 68
        && event_id.starts_with("evt-")
        && event_id.bytes().skip(4).all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// `event_id[4:20]` for a validated reference.
pub fn case_ref(event_id: &str) -> Option<&str> {
    if is_event_reference(event_id) { event_id.get(4..20) } else { None }
}

fn eligible_severity(severity: &str) -> bool {
    matches!(severity, "high" | "critical")
}

/// Python `notifications.single_message(item)`.
pub fn single_message(event_id: &str, severity: &str, test_event: bool) -> Result<Vec<u8>, Rejected> {
    let reference = case_ref(event_id).ok_or(Rejected::new("invalid_notification_reference"))?;
    if !eligible_severity(severity) {
        return Err(Rejected::new("invalid_notification_reference"));
    }
    let text = if test_event {
        format!(
            "[TEST] Homelab defense pipeline check. Case {reference}. Controlled canary; not an attack. \
             Phone receipt still needs confirmation."
        )
    } else {
        format!(
            "A {severity} security signal needs review. Case {reference}. AI review may still be pending. \
             This alert does not confirm an attack."
        )
    };
    Ok(text.into_bytes())
}

/// Python `notification_batches.message(item)` (the batch item's top-level
/// fields are its first member's).
pub fn batch_message(members: &[Member]) -> Result<Vec<u8>, Rejected> {
    if !(1..=MAX_MEMBERS).contains(&members.len()) {
        return Err(Rejected::new("notification_batch_budget"));
    }
    let lead = members.first().ok_or(Rejected::new("notification_batch_budget"))?;
    for m in members {
        // A test label or default priority must never be inherited by a real case.
        if m.test_event != lead.test_event {
            return Err(Rejected::new("notification_mixed_batch"));
        }
        if !is_event_reference(&m.event_id) || !eligible_severity(&m.severity) {
            return Err(Rejected::new("invalid_notification_reference"));
        }
    }
    if members.len() == 1 {
        return single_message(&lead.event_id, &lead.severity, lead.test_event);
    }
    let critical = members.iter().filter(|m| m.severity == "critical").count();
    let high = members.len() - critical;
    let refs: Vec<&str> = members.iter().filter_map(|m| m.event_id.get(4..20)).collect();
    let prefix = if lead.test_event { "[TEST] " } else { "" };
    Ok(format!(
        "{prefix}Homelab defense: {critical} critical and {high} high signals need review. \
         These may include older queued signals. AI review may still be pending; this does not confirm an attack. \
         Case refs: {}. All individual records are retained in the console.",
        refs.join(", ")
    )
    .into_bytes())
}

fn headers(test_event: bool) -> (&'static str, &'static str) {
    if test_event { ("TEST: Homelab defense", "default") } else { ("Homelab defense: review needed", "high") }
}

/// Message (body plus Python's headers) for a batch claim.
pub fn for_batch(claim: &BatchClaim) -> Result<OutgoingMessage, Rejected> {
    let body = batch_message(&claim.members)?;
    let test_event = claim.members.first().is_some_and(|m| m.test_event);
    let (title, priority) = headers(test_event);
    Ok(OutgoingMessage { title, priority, tags: None, body })
}

/// Message (body plus Python's headers) for a legacy single claim.
pub fn for_single(claim: &SingleClaim) -> Result<OutgoingMessage, Rejected> {
    let body = single_message(&claim.event_id, &claim.severity, claim.test_event)?;
    let (title, priority) = headers(claim.test_event);
    Ok(OutgoingMessage { title, priority, tags: None, body })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn eid(c: char) -> String {
        format!("evt-{}", c.to_string().repeat(64))
    }

    fn member(c: char, severity: &str, test_event: bool) -> Member {
        Member { attempts: 1, event_id: eid(c), severity: severity.to_owned(), test_event }
    }

    #[test]
    fn single_message_matches_python_text() {
        let id = format!("evt-0123456789abcdef{}", "0".repeat(48));
        assert_eq!(
            single_message(&id, "high", false).unwrap(),
            b"A high security signal needs review. Case 0123456789abcdef. AI review may still be pending. \
              This alert does not confirm an attack."
                .to_vec()
        );
        let test = String::from_utf8(single_message(&id, "critical", true).unwrap()).unwrap();
        assert_eq!(
            test,
            "[TEST] Homelab defense pipeline check. Case 0123456789abcdef. Controlled canary; not an attack. \
             Phone receipt still needs confirmation."
        );
    }

    /// Ported from test_collector.py::test_canary_notification_label_requires_local_agent_and_exact_source
    /// (message part: the canary label).
    #[test]
    fn test_canary_notification_label_requires_local_agent_and_exact_source() {
        let msg = single_message(&eid('a'), "high", true).unwrap();
        let text = String::from_utf8(msg).unwrap();
        assert!(text.contains("[TEST]"));
        assert!(text.contains("not an attack"));
    }

    #[test]
    fn invalid_references_are_refused() {
        for bad in ["evt-ABC", "", "evt-", &format!("evt-{}", "A".repeat(64)), &format!("xvt-{}", "a".repeat(64))] {
            assert_eq!(single_message(bad, "high", false).unwrap_err().code(), "invalid_notification_reference");
        }
        assert_eq!(single_message(&eid('a'), "medium", false).unwrap_err().code(), "invalid_notification_reference");
        assert_eq!(batch_message(&[]).unwrap_err().code(), "notification_batch_budget");
        let many: Vec<Member> = (0..25).map(|_| member('a', "high", false)).collect();
        assert_eq!(batch_message(&many).unwrap_err().code(), "notification_batch_budget");
        let bad = vec![member('a', "high", false), member('b', "low", false)];
        assert_eq!(batch_message(&bad).unwrap_err().code(), "invalid_notification_reference");
    }

    #[test]
    fn mixed_test_and_real_cases_cannot_share_a_label_or_priority() {
        let mut cases = [member('a', "high", true), member('b', "critical", false)];
        assert_eq!(batch_message(&cases).unwrap_err().code(), "notification_mixed_batch");
        cases.reverse();
        assert_eq!(batch_message(&cases).unwrap_err().code(), "notification_mixed_batch");
    }

    #[test]
    fn batch_message_matches_python_text() {
        let members = vec![member('a', "critical", false), member('b', "high", false), member('c', "high", false)];
        let text = String::from_utf8(batch_message(&members).unwrap()).unwrap();
        assert_eq!(
            text,
            "Homelab defense: 1 critical and 2 high signals need review. These may include older queued signals. \
             AI review may still be pending; this does not confirm an attack. Case refs: aaaaaaaaaaaaaaaa, \
             bbbbbbbbbbbbbbbb, cccccccccccccccc. All individual records are retained in the console."
        );
        let test = vec![member('a', "high", true), member('b', "high", true)];
        assert!(String::from_utf8(batch_message(&test).unwrap()).unwrap().starts_with("[TEST] Homelab defense: 0"));
        // A single-member batch is the single message.
        assert_eq!(batch_message(&members[..1]).unwrap(), single_message(&eid('a'), "critical", false).unwrap());
    }

    #[test]
    fn messages_never_carry_private_content() {
        let members: Vec<Member> = (0..24).map(|_| member('f', "high", false)).collect();
        let text = String::from_utf8(batch_message(&members).unwrap()).unwrap();
        assert!(text.is_ascii());
        assert!(!text.contains("10."));
        assert!(!text.contains("192.0."));
    }
}
