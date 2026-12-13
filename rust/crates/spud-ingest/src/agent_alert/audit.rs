//! `data.audit` from the agent's assembled audit event (`spud-agent` `audit_exec`).
//!
//! The agent has already parsed and bounded the kernel's records; this module only renames
//! what it carries to the member names of a Linux audit record (`type`, `id` = the event
//! serial, `arch`, `syscall`, `success`, `exit`, the id fields, `tty`, `key`, `command` =
//! `comm`, `exe`, `cwd`, `file`, `directory`, `execve`, and for user-space records `acct`,
//! `op`, `res`, `terminal`, `addr`, `hostname`). Every value is text, as audit writes it.
//!
//! Not carried by the agent, so never present here: `subj` and the raw record text. `execve`
//! is present only when the agent kept every argument unchanged (complete, nothing redacted,
//! nothing cut); otherwise it is left out instead of filled with redaction markers.
//!
//! A network interface entering or leaving promiscuous mode is a record of its own
//! (`ANOM_PROMISCUOUS`): its `data.audit` holds that record's members, and [`line`] rebuilds
//! its text from them, because the rule for it reads the text.
use spud_proto::{Map, Value};

/// Record types that are parts of an event, never its primary record.
const COMPONENTS: [&str; 9] =
    ["EXECVE", "PATH", "CWD", "PROCTITLE", "EOE", "SOCKADDR", "BPRM_FCAPS", "MMAP", "OBJ_PID"];
/// The agent's process id fields and the audit names they are written under.
const IDS: [(&str, &str); 12] = [
    ("auid", "auid"),
    ("uid", "uid"),
    ("euid", "euid"),
    ("gid", "gid"),
    ("egid", "egid"),
    ("sgid", "sgid"),
    ("fsgid", "fsgid"),
    ("pid", "pid"),
    ("ppid", "ppid"),
    ("ses", "session"),
    ("suid", "suid"),
    ("fsuid", "fsuid"),
];

const PROMISCUOUS: &str = "ANOM_PROMISCUOUS";
/// The agent's members of a promiscuous-mode record and the audit names they are written
/// under, in the order the kernel writes them.
const PROMISCUOUS_MEMBERS: [(&str, &str); 7] = [
    ("dev", "dev"),
    ("prom", "prom"),
    ("old_prom", "old_prom"),
    ("auid", "auid"),
    ("uid", "uid"),
    ("gid", "gid"),
    ("ses", "session"),
];

/// The promiscuous-mode record of an event, when the agent assembled one.
fn promiscuous<'a>(data: &'a Map, types: &[&str]) -> Option<&'a Map> {
    data.get("promiscuous").and_then(Value::as_object).filter(|_| types.contains(&PROMISCUOUS))
}

/// The text of a promiscuous-mode record, rebuilt from the members the agent carried in
/// the kernel's own layout. The time in it is the agent's observation time, not the
/// kernel's stamp, which the agent does not carry. `None` for every other audit event.
pub(crate) fn line(data: &Map, observed_ms: i64) -> Option<String> {
    let types: Vec<&str> = match data.get("record_types") {
        Some(Value::Array(t)) => t.iter().filter_map(Value::as_str).collect(),
        _ => return None,
    };
    let p = promiscuous(data, &types)?;
    let serial = data.get("serial").and_then(Value::as_str).filter(|s| is_digits(s, 20))?;
    let mut text = format!(
        "type={PROMISCUOUS} msg=audit({}.{:03}:{serial}):",
        observed_ms.div_euclid(1000),
        observed_ms.rem_euclid(1000)
    );
    for (from, _) in PROMISCUOUS_MEMBERS {
        if let Some(v) = p.get(from).and_then(number_text) {
            text.push(' ');
            text.push_str(from);
            text.push('=');
            text.push_str(&v);
        }
    }
    Some(text)
}

/// `data.audit` for one assembled event, or the evidence-only reason.
pub(crate) fn audit(data: &Map) -> Result<Map, &'static str> {
    if data.get("completion").and_then(Value::as_str) == Some("late_component") {
        return Err("audit_late_component");
    }
    let serial = data.get("serial").and_then(Value::as_str).filter(|s| is_digits(s, 20)).ok_or("audit_shape")?;
    let process = data.get("process").and_then(Value::as_object);
    let user = data.get("user_record").and_then(Value::as_object);
    let syscall = process.and_then(|p| p.get("syscall")).and_then(number_text);
    let types: Vec<&str> = match data.get("record_types") {
        Some(Value::Array(t)) => t.iter().filter_map(Value::as_str).collect(),
        _ => Vec::new(),
    };
    if let Some(p) = promiscuous(data, &types) {
        let mut out = Map::new();
        out.insert("type".into(), Value::from(PROMISCUOUS));
        out.insert("id".into(), Value::from(serial));
        for (from, to) in PROMISCUOUS_MEMBERS {
            if let Some(v) = p.get(from).and_then(number_text) {
                out.insert(to.into(), Value::from(v));
            }
        }
        return Ok(out);
    }
    let kind = if syscall.is_some() && types.contains(&"SYSCALL") {
        "SYSCALL"
    } else if user.is_some() {
        types.iter().copied().find(|t| !COMPONENTS.contains(t) && *t != "SYSCALL").ok_or("audit_no_primary")?
    } else {
        return Err("audit_no_primary");
    };
    let mut out = Map::new();
    out.insert("type".into(), Value::from(kind));
    out.insert("id".into(), Value::from(serial));
    if let Some(p) = process {
        if let Some(v) = p.get("arch").and_then(Value::as_str) {
            out.insert("arch".into(), Value::from(v));
        }
        if let Some(v) = syscall {
            out.insert("syscall".into(), Value::from(v));
        }
        if let Some(v) = p.get("success").and_then(Value::as_bool) {
            out.insert("success".into(), Value::from(if v { "yes" } else { "no" }));
        }
        if let Some(v) = p.get("exit").and_then(number_text) {
            out.insert("exit".into(), Value::from(v));
        }
        for (from, to) in IDS {
            if let Some(v) = p.get(from).and_then(number_text) {
                out.insert(to.into(), Value::from(v));
            }
        }
        for key in ["tty", "key"] {
            if let Some(v) = p.get(key).and_then(Value::as_str) {
                out.insert(key.into(), Value::from(v));
            }
        }
        if let Some(v) = p.get("comm").and_then(Value::as_str) {
            out.insert("command".into(), Value::from(v));
        }
    }
    let executable = data.get("executable").and_then(Value::as_object);
    let exe = executable.and_then(|e| e.get("path")).or_else(|| user.and_then(|u| u.get("exe")));
    if let Some(v) = exe.and_then(Value::as_str) {
        out.insert("exe".into(), Value::from(v));
    }
    if let Some(v) = data.get("cwd").and_then(Value::as_str) {
        out.insert("cwd".into(), Value::from(v));
    }
    if let Some(file) = executable.and_then(|e| item(e, "file")) {
        out.insert("file".into(), Value::Object(file));
    } else if let Some(Value::Array(paths)) = data.get("paths") {
        let named = |want: fn(&str) -> bool| {
            paths.iter().filter_map(Value::as_object).find(|p| p.get("nametype").and_then(Value::as_str).is_some_and(want))
        };
        if let Some(file) = named(|t| t != "PARENT").and_then(|p| item(p, "name")) {
            out.insert("file".into(), Value::Object(file));
        }
        if let Some(dir) = named(|t| t == "PARENT").and_then(|p| item(p, "name")) {
            out.insert("directory".into(), Value::Object(dir));
        }
    }
    if let Some(execve) = execve(data) {
        out.insert("execve".into(), Value::Object(execve));
    }
    if let Some(u) = user {
        for key in ["acct", "op", "res", "terminal", "addr", "hostname"] {
            if let Some(v) = u.get(key).and_then(Value::as_str) {
                out.insert(key.into(), Value::from(v));
            }
        }
    }
    Ok(out)
}

/// `{name, inode, mode}` of a path item; `mode` in audit's octal form (`0100755`).
fn item(m: &Map, name_key: &str) -> Option<Map> {
    let name = m.get(name_key).and_then(Value::as_str)?;
    let mut out = Map::new();
    out.insert("name".into(), Value::from(name));
    if let Some(v) = m.get("inode").and_then(number_text) {
        out.insert("inode".into(), Value::from(v));
    }
    if let Some(v) = m.get("mode").and_then(Value::as_u64) {
        out.insert("mode".into(), Value::from(format!("0{v:o}")));
    }
    Some(out)
}

/// `{argc, a0, a1, ...}` only when the agent kept every argument as executed.
fn execve(data: &Map) -> Option<Map> {
    let argv = data.get("argv")?.as_object()?;
    let args = argv.get("args")?.as_array()?;
    let count = argv.get("count")?.as_u64()?;
    let unchanged = data.get("args_complete").and_then(Value::as_bool) == Some(true)
        && argv.get("redacted").and_then(Value::as_u64) == Some(0)
        && argv.get("truncated_args").and_then(Value::as_u64) == Some(0)
        && argv.get("inline_code").and_then(Value::as_bool) == Some(false)
        && data.get("argc").and_then(Value::as_u64) == Some(count)
        && u64::try_from(args.len()).ok() == Some(count)
        && (1..=64).contains(&count);
    if !unchanged {
        return None;
    }
    let mut out = Map::new();
    out.insert("argc".into(), Value::from(count.to_string()));
    for (i, a) in args.iter().enumerate() {
        out.insert(format!("a{i}"), Value::from(a.as_str()?));
    }
    Some(out)
}

fn number_text(v: &Value) -> Option<String> {
    match v {
        Value::Number(n) if n.is_integer() => v.as_i64().map(|i| i.to_string()).or_else(|| v.as_u64().map(|u| u.to_string())),
        Value::String(s) if s.len() <= 20 && !s.is_empty() => Some(s.clone()),
        _ => None,
    }
}

fn is_digits(s: &str, max: usize) -> bool {
    (1..=max).contains(&s.len()) && s.bytes().all(|b| b.is_ascii_digit())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn exec_event(redacted: u64) -> Map {
        let v = spud_proto::strict::parse(
            format!(
                r#"{{"serial":"77","completion":"eoe","record_types":["CWD","EOE","EXECVE","PATH","SYSCALL"],
                "process":{{"arch":"c000003e","syscall":59,"success":true,"exit":0,"auid":4294967295,"uid":0,"euid":0,
                  "gid":0,"egid":0,"pid":10,"ppid":9,"ses":4294967295,"suid":0,"fsuid":0,"tty":"(none)","key":"k1","comm":"sh"}},
                "executable":{{"path":"/usr/bin/dash","file":"/bin/sh","inode":12,"mode":33261}},
                "cwd":"/","argc":2,"args_complete":true,
                "argv":{{"args":["sh","/x.sh"],"count":2,"redacted":{redacted},"truncated_args":0,"inline_code":false,"shown":2}},
                "paths":[{{"item":0,"name":"/bin/sh","nametype":"NORMAL"}}]}}"#
            )
            .as_bytes(),
            &spud_proto::strict::Limits::EVENT,
        )
        .unwrap();
        v.as_object().unwrap().clone()
    }

    #[test]
    fn an_exec_event_becomes_an_audit_record() {
        let a = audit(&exec_event(0)).unwrap();
        let text = spud_proto::canonical::to_string(&Value::Object(a));
        assert_eq!(
            text,
            concat!(
                r#"{"arch":"c000003e","auid":"4294967295","command":"sh","cwd":"/","egid":"0","euid":"0","exe":"/usr/bin/dash","#,
                r#""execve":{"a0":"sh","a1":"/x.sh","argc":"2"},"exit":"0","file":{"inode":"12","mode":"0100755","name":"/bin/sh"},"#,
                r#""fsuid":"0","gid":"0","id":"77","key":"k1","pid":"10","ppid":"9","session":"4294967295","success":"yes","#,
                r#""suid":"0","syscall":"59","tty":"(none)","type":"SYSCALL","uid":"0"}"#
            )
        );
        // A redacted argument list is left out, never filled with markers.
        assert!(!audit(&exec_event(1)).unwrap().contains_key("execve"));
    }

    #[test]
    fn late_and_empty_groups_are_evidence_only() {
        let mut late = exec_event(0);
        late.insert("completion".into(), Value::from("late_component"));
        assert_eq!(audit(&late), Err("audit_late_component"));
        let mut empty = Map::new();
        empty.insert("serial".into(), Value::from("1"));
        assert_eq!(audit(&empty), Err("audit_no_primary"));
        assert_eq!(audit(&Map::new()), Err("audit_shape"));
    }
}
