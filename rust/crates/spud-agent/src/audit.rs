//! Metadata-only audit parsing. Never retains execve arguments or changes rules.
//! Serial grouping/EOE completeness is deliberately not inferred from a single line.
use crate::{
    event::{AgentEvent, Route, Source},
    tail::{LineConsumer, LineContext},
};
use spud_proto::{Map, Rejected, Value};
#[derive(Debug, Default)]
pub struct AuditConsumer;
impl LineConsumer for AuditConsumer {
    fn consume(&mut self, ctx: &LineContext<'_>, line: &[u8]) -> Result<Vec<AgentEvent>, Rejected> {
        if line.len() > 65536 {
            return Err(Rejected::new("audit_line_limit"));
        }
        let text = std::str::from_utf8(line).map_err(|_| Rejected::new("audit_encoding"))?;
        let kind = text
            .strip_prefix("type=")
            .and_then(|s| s.split_once(' '))
            .map(|x| x.0)
            .filter(|s| s.len() <= 32 && s.bytes().all(|b| b.is_ascii_uppercase() || b == b'_' || b.is_ascii_digit()))
            .ok_or(Rejected::new("audit_type"))?;
        let (_, message) = text.split_once(" msg=audit(").ok_or(Rejected::new("audit_header"))?;
        let (stamp, _) = message.split_once("):").ok_or(Rejected::new("audit_header"))?;
        let (time, serial) = stamp.split_once(':').ok_or(Rejected::new("audit_header"))?;
        if time.len() > 24
            || !time.bytes().all(|b| b.is_ascii_digit() || b == b'.')
            || serial.is_empty()
            || serial.len() > 20
            || serial.parse::<u64>().is_err()
            || !serial.bytes().all(|b| b.is_ascii_digit())
        {
            return Err(Rejected::new("audit_header"));
        }
        let mut data = Map::from([
            ("record_type".into(), Value::from(kind)),
            ("audit_time".into(), Value::from(time)),
            ("serial".into(), Value::from(serial)),
            ("line_sha256".into(), Value::from(ctx.line_sha256)),
            ("source_inode".into(), crate::event::uint(ctx.inode)),
            ("source_offset".into(), crate::event::uint(ctx.start_offset)),
            ("arguments_redacted".into(), Value::Bool(true)),
            ("assembly_complete".into(), Value::Bool(false)),
        ]);
        // Only exact numeric metadata fields are admitted. Never inspect or
        // retain argv, proctitle, CWD, environment, or attacker-selected keys.
        for token in text.split_ascii_whitespace().take(4096) {
            if let Some((key, value)) = token.split_once('=')
                && matches!(key, "auid" | "uid" | "euid" | "pid" | "ppid")
                && value.len() <= 10
                && let Ok(n) = value.parse::<u32>()
            {
                data.insert(key.into(), Value::from(n));
            }
        }
        Ok(vec![
            AgentEvent::build_at(
                Source::Audit,
                Route::RetainOnly,
                crate::audit_exec::audit_time_ms(time),
                ctx.now_ms,
                data,
            )
                .map_err(|_| Rejected::new("event_encoding"))?,
        ])
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn execve_content_is_never_retained() {
        let ctx = LineContext {
            collector_id: "fixture",
            device: 1,
            inode: 2,
            epoch: 1,
            start_offset: 0,
            line_sha256: "digest",
            now_ms: 1,
            path: std::path::Path::new("/var/log/fixture.log"),
            origin_verified: false,
        };
        let event =
            AuditConsumer.consume(&ctx, b"type=EXECVE msg=audit(1.000:42): argc=1 a0=TEST_SECRET").unwrap().remove(0);
        assert!(!String::from_utf8_lossy(event.encoded()).contains("TEST_SECRET"));
    }
    proptest::proptest! {
        #[test]
        fn audit_arbitrary_input_never_panics(bytes in proptest::collection::vec(proptest::prelude::any::<u8>(),0..2000)) {
            let ctx=LineContext{collector_id:"fixture",device:1,inode:2,epoch:1,start_offset:0,line_sha256:"digest",now_ms:1,path:std::path::Path::new("/var/log/fixture.log"),origin_verified:false};let _=AuditConsumer.consume(&ctx,&bytes);
        }
    }
}
