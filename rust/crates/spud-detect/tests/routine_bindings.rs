use serde_json::{Value, json};
use spud_detect::routine::RoutineSessions;
use spud_detect::site::testing::{ADMIN, ADMIN_IP, COLLECTOR, FINGERPRINT, RUNAS_COMMAND, RUNAS_PWD};
fn fresh() -> RoutineSessions {
    RoutineSessions::new(spud_detect::site::testing::site())
}
const NAS_A: &str = "nas-a.example.test";
const NAS_B: &str = "nas-b.example.test";
const EXEC: &str = "/usr/bin/python3 -ISB /opt/example/opctl";
fn classify(s: &mut RoutineSessions, r: &Value, t: u64) -> Option<String> {
    s.classify(&serde_json::to_vec(r).unwrap(), COLLECTOR, t).unwrap()
}
fn ssh(id: &str, host: &str, user: &str, pid: u32) -> Value {
    let text = format!("Accepted publickey for {user} from {ADMIN_IP} port 12345 ssh2: ED25519 {FINGERPRINT}");
    json!({"agent":{"id":id,"name":host},"location":"journald","predecoder":{"hostname":host,"program_name":"sshd","timestamp":"stamp"},"full_log":format!("stamp {host} sshd[{pid}]: {text}"),"rule":{"id":"5715","level":3},"decoder":{"name":"sshd"},"data":{"dstuser":user,"srcip":ADMIN_IP}})
}
#[test]
fn admin_key_binding_every_field_pid_window_and_capacity() {
    for (id, host, user) in [("021", NAS_A, ADMIN), ("008", NAS_B, "root")] {
        let r = ssh(id, host, user, 7);
        let mut s = fresh();
        assert!(classify(&mut s, &r, 0).is_some());
        for (path, bad) in [
            (vec!["data", "srcip"], json!("other")),
            (vec!["data", "dstuser"], json!("other")),
            (vec!["agent", "id"], json!("other")),
            (vec!["agent", "name"], json!("other")),
            (vec!["rule", "level"], json!(4)),
            (vec!["decoder", "name"], json!("pam")),
            (vec!["predecoder", "program_name"], json!("other")),
        ] {
            let mut changed = r.clone();
            changed[&path[0]][&path[1]] = bad;
            assert!(classify(&mut fresh(), &changed, 0).is_none());
        }
        let mut wrongkey = r.clone();
        wrongkey["full_log"] = json!(r["full_log"].as_str().unwrap().replace("SHA256:", "SHA512:"));
        assert!(classify(&mut fresh(), &wrongkey, 0).is_none());
        let mut close = r.clone();
        close["rule"]["id"] = json!("5502");
        close["decoder"]["name"] = json!("pam");
        close["full_log"] =
            json!(format!("stamp {host} sshd[7]: pam_unix(sshd:session): session closed for user {user}"));
        assert!(classify(&mut s, &close, 300).is_some());
        assert!(classify(&mut s, &close, 300).is_none());
        classify(&mut s, &r, 301);
        assert!(classify(&mut s, &close, 602).is_none());
    }
    let mut s = fresh();
    for pid in 0..32 {
        assert!(classify(&mut s, &ssh("008", NAS_B, "root", pid), 0).is_some());
    }
    assert!(classify(&mut s, &ssh("008", NAS_B, "root", 33), 0).is_none());
    assert_eq!(s.len(), 32);
}
fn sudo(command: &str) -> Value {
    json!({"agent":{"id":"021","name":NAS_A},"location":"journald","predecoder":{"hostname":NAS_A,"program_name":"sudo","timestamp":"stamp"},"full_log":"stamp nas-a.example.test sudo[5]: observed message","rule":{"id":"5402","level":3},"decoder":{"name":"sudo"},"data":{"srcuser":ADMIN,"dstuser":"root","command":command}})
}
#[test]
fn exact_sudo_stopgaps_and_no_seed() {
    for tail in [
        "status",
        "identity-observe production --hash",
        "probe-client production",
        "start 0123456789abcdef0123456789abcdef",
        "abort 0123456789abcdef0123456789abcdef",
        "prepare /srv/example-jobs/a/b/evidence/PLAN.json",
    ] {
        let cmd = format!("{EXEC} {tail}");
        let r = sudo(&cmd);
        let mut s = fresh();
        assert!(classify(&mut s, &r, 0).is_some(), "{tail}");
        assert_eq!(s.len(), usize::from(tail == "status"));
        for bad in [format!("{cmd} "), format!("{cmd};id"), cmd.replace("/opctl", "/other")] {
            assert!(classify(&mut fresh(), &sudo(&bad), 0).is_none());
        }
    }
}
#[test]
fn audit_every_allowlisted_argv_and_exact_shape() {
    let c: Value = serde_json::from_str(include_str!("../src/routine-audit.json")).unwrap();
    let site = spud_detect::site::testing::site();
    let mut checked = 0;
    for host in &site.rules().audit_host {
        let mut cases: Vec<(&str, Vec<&str>)> = vec![];
        for family in &host.families {
            match family.as_str() {
                "docker_healthcheck" => cases.push((family, vec!["sh", "/healthcheck.sh"])),
                "no_mptcp_containers" => cases.push((family, vec!["/bin/sh", "/usr/local/sbin/no-mptcp-containers.sh"])),
                "sysstat_sa1" => cases.push((family, vec!["/bin/sh", "/usr/lib/sysstat/sa1", "1", "1"])),
                _ => {
                    for name in &host.savelog_names {
                        cases.push((family, vec!["/bin/sh", "/usr/bin/savelog", "-c", "7", name]));
                    }
                }
            }
        }
        for (family, args) in cases {
            checked += 1;
            let f = &c["AUDIT_FAMILIES"][family];
            let mut a = c["AUDIT_FIXED"].clone();
            for k in c["AUDIT_KEYS"].as_array().unwrap() {
                if a.get(k.as_str().unwrap()).is_none() {
                    a[k.as_str().unwrap()] = json!("sample");
                }
            }
            a["command"] = f[0].clone();
            a["cwd"] = f[1].clone();
            a["file"] = json!({"inode":"123","mode":"0100755","name":f[2]});
            a["execve"] = json!({"argc":args.len().to_string()});
            for (i, arg) in args.iter().enumerate() {
                a["execve"][format!("a{i}")] = json!(arg);
            }
            let mut agent = json!({"id":host.agent_id,"name":host.host});
            if let Some(ip) = &host.ip {
                agent["ip"] = json!(ip);
            }
            let r = json!({"agent":agent,"data":{"audit":a},"decoder":{"name":"auditd","parent":"auditd"},"id":"sample","location":"/var/log/audit/audit.log","manager":{"name":site.manager_name()},"rule":c["AUDIT_RULE"],"timestamp":"sample"});
            assert!(classify(&mut fresh(), &r, 0).is_some(), "{} {family}", host.host);
            assert!(
                classify(&mut RoutineSessions::default(), &r, 0).is_none(),
                "unconfigured install must retain nothing"
            );
            for field in c["AUDIT_FIXED"].as_object().unwrap().keys() {
                let mut bad = r.clone();
                bad["data"]["audit"][field] = json!("other");
                assert!(classify(&mut fresh(), &bad, 0).is_none(), "{field}");
            }
            let mut bad = r.clone();
            bad["extra"] = json!(true);
            assert!(classify(&mut fresh(), &bad, 0).is_none());
            let mut bad = r.clone();
            bad["data"]["audit"]["execve"]["a0"] = json!("other");
            assert!(classify(&mut fresh(), &bad, 0).is_none());
            let mut bad = r.clone();
            bad["agent"]["name"] = json!("other.example.test");
            assert!(classify(&mut fresh(), &bad, 0).is_none());
        }
    }
    assert!(checked >= 12, "{checked}");
}
#[test]
fn strict_boundary() {
    let mut s = fresh();
    assert!(s.classify(br#"{"a":1,"a":2}"#, COLLECTOR, 0).is_err());
    assert!(s.classify(&vec![b'x'; 65537], COLLECTOR, 0).is_err());
}
#[test]
fn fixed_integration_bindings_and_sudo_pid_lifetime() {
    for (id, host, account, ip) in [
        ("002", "node-a.example.test", "svc-exec", ADMIN_IP),
        ("019", "infer.example.test", "svc-query", "192.0.2.89"),
        ("020", "dns.example.test", "svc-dns", ADMIN_IP),
    ] {
        let mut r = ssh(id, host, account, 7);
        r["data"]["srcip"] = json!(ip);
        // Fixed integrations intentionally do not require the admin fingerprint/PID header.
        r.as_object_mut().unwrap().remove("full_log");
        r["predecoder"].as_object_mut().unwrap().remove("timestamp");
        assert!(classify(&mut fresh(), &r, 0).is_some());
        r["data"]["srcip"] = json!("other");
        assert!(classify(&mut fresh(), &r, 0).is_none());
    }
    let mut s = fresh();
    let seed = sudo(&format!("{EXEC} status"));
    assert!(classify(&mut s, &seed, 0).is_some());
    let mut close = seed.clone();
    close["rule"]["id"] = json!("5502");
    close["decoder"]["name"] = json!("pam");
    close["full_log"] = json!("stamp nas-a.example.test sudo[6]: pam_unix(sudo:session): session closed for user root");
    assert!(classify(&mut s, &close, 120).is_none());
    close["full_log"] = json!("stamp nas-a.example.test sudo[5]: pam_unix(sudo:session): session closed for user root");
    assert!(classify(&mut s, &close, 120).is_some());
    classify(&mut s, &seed, 121);
    assert!(classify(&mut s, &close, 242).is_none());
}
#[test]
fn exact_supervisor_runas_message() {
    let mut r = sudo("unused");
    r["rule"]["id"] = json!("5407");
    r["data"] = json!({"srcuser":"root","dstuser":ADMIN,"pwd":RUNAS_PWD,"command":RUNAS_COMMAND});
    r["full_log"] =
        json!(format!("stamp nas-a.example.test sudo[5]:     root : PWD={RUNAS_PWD} ; USER={ADMIN} ; COMMAND={RUNAS_COMMAND}"));
    assert!(classify(&mut fresh(), &r, 0).is_some());
    r["data"]["extra"] = json!(true);
    assert!(classify(&mut fresh(), &r, 0).is_none());
}
