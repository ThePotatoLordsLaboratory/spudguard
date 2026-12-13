//! Off means nothing: a supervisor without `[canary]`, or with one that is not enabled, has
//! the same threads and open descriptors. Alone in its file, so that no other test's threads
//! are counted.
#![forbid(unsafe_code)]
use spud_agent::supervisor::{Cancellation, ConfigFile, Supervisor};
use std::{os::unix::fs::PermissionsExt, path::Path};

fn count(what: &str) -> usize {
    std::fs::read_dir(Path::new("/proc/self").join(what)).unwrap().count()
}

#[test]
fn canary_off_has_no_thread_socket_or_descriptor() {
    let d = tempfile::tempdir().unwrap();
    std::fs::set_permissions(d.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let at = |n: &str| d.path().join(n);
    let private = |n: &str, text: &str| {
        std::fs::write(at(n), text).unwrap();
        std::fs::set_permissions(at(n), std::fs::Permissions::from_mode(0o600)).unwrap();
    };
    private("log", "");
    private("bait", "nothing real\n");
    let bind = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap();
    let base = |state: &str| {
        std::fs::create_dir(at(state)).unwrap();
        std::fs::set_permissions(at(state), std::fs::Permissions::from_mode(0o700)).unwrap();
        format!(
            "state_dir = \"{}\"\ndevice = \"{}\"\nepoch = 1\npolicy_digest = \"{}\"\n[[sources]]\nid = \"t\"\nkind = \"tail\"\npath = \"{}\"\nexpected_uid = {}\n",
            at(state).display(),
            "01".repeat(32),
            "02".repeat(32),
            at("log").display(),
            spud_store::fs::current_uid()
        )
    };
    let section = |enabled: &str| {
        format!(
            "[canary]\n{enabled}\n[[canary.honeyfiles]]\nid = \"hf-1\"\nlabel = \"old_notes\"\npath = \"{}\"\n[[canary.decoys]]\nid = \"port-1\"\nlabel = \"old_admin\"\nbind = \"{bind}\"\n",
            at("bait").display()
        )
    };
    // Threads and descriptors a running supervisor adds, and whether it has canaries.
    let cost = |state: &str, canary: &str| {
        private("agent.toml", &format!("{}{canary}", base(state)));
        let before = (count("task"), count("fd"));
        let file = ConfigFile::parse(&at("agent.toml")).unwrap();
        let mut s =
            Supervisor::open(file.config, 1_000, Default::default()).unwrap().with_canary(file.canary, 1_000).unwrap();
        s.tick(10_000, &Cancellation::default()).unwrap();
        let seen = (count("task") - before.0, count("fd") - before.1, s.canary().is_some());
        drop(s);
        seen
    };
    let absent = cost("absent", "");
    assert_eq!((absent.0, absent.2), (0, false));
    for (state, off) in [("unsaid", section("")), ("off", section("enabled = false")), ("empty", "[canary]\nenabled = true\n".to_owned())] {
        assert_eq!(cost(state, &off), absent, "{state}");
        assert!(std::net::TcpStream::connect(bind).is_err(), "{state}");
    }
    // On, for contrast: one thread.
    let on = cost("on", &section("enabled = true"));
    assert_eq!((on.0, on.2), (1, true));
    assert!(on.1 > absent.1);
    // And nothing of it is left when the supervisor goes.
    assert!(std::net::TcpStream::connect(bind).is_err());
}
