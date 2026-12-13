//! File-change seeds: what the file watch reports. Never contents: the path, what changed,
//! sizes, mode and owner.

use super::{APPS, Family, Scene, SeedFn, Seeded, Story, origin, pick};
use crate::evidence_v2::{FileChange, MachineRole, SeedFacts, SeedKind};
use crate::verdict_eval::training::Ctx;

const ROLES: &[MachineRole] =
    &[MachineRole::Workstation, MachineRole::Server, MachineRole::Guest, MachineRole::Hypervisor, MachineRole::Storage, MachineRole::Manager];

fn f(id: &'static str, rule: u32, seed: SeedFn, story: Story, note: &'static str) -> Family {
    Family::new(SeedKind::FileChange, ROLES, true, id, rule, seed, story, note)
}

/// The families of this kind.
pub(super) fn families() -> Vec<Family> {
    use Story::*;
    vec![
        f("file-config-usual", 550, config_changed, Usual, "A settings file rewritten by its own program as on most days, earlier cases closed."),
        f("file-config-announced", 550, config_changed, Announced, "A settings file changed inside an announced change window."),
        f("file-config-first", 550, config_changed, FirstTime, "A settings file changed for the first time since it was watched: a person should look."),
        f("file-package-upgraded", 550, packaged_file, Explained, "A file a package lists changed as that package was upgraded, with the content the package database records."),
        f("file-package-not-upgraded", 550, packaged_file, Unexplained, "The same change, but its package or content does not bear it out: a person should look."),
        f("file-package-written-upgraded", 80781, packaged_file, Explained, "A write to a file a package lists as that package was upgraded, with the content the package database records."),
        f("file-package-written-not-upgraded", 80781, packaged_file, Unexplained, "The same write, but its package or content does not bear it out: a person should look."),
        f("file-config-unshown", 550, config_changed, Unshown, "A settings file changed with no baseline and no history shown: a person should look."),
        f("file-config-reopened", 550, config_changed, Reopened, "Earlier cases of this file's change were reopened: a person should look."),
        f("file-log-usual", 80781, log_written, Usual, "A log file written all day, every day; earlier cases closed."),
        f("file-new-usual", 554, new_file, Usual, "A new dated file in a folder that gets one every day, earlier cases closed."),
        f("file-new-first", 554, new_file, FirstTime, "A new file in a watched folder that has not had one before: a person should look."),
        f("file-new-differs", 554, new_file, Differs, "A new file close to a usual binding, in another folder: a person should look."),
        f("file-removed-usual", 553, removed, Usual, "An old dated file removed by the nightly clean-up as always, earlier cases closed."),
        f("file-removed-first", 553, removed, FirstTime, "A watched file removed for the first time: a person should look."),
        f("file-removed-after-new-login", 80791, removed, AfterNewLogin, "A watched file removed minutes after a first-ever login from outside."),
        f("file-service-unit-announced", 100766, service_unit, Announced, "A service file changed inside an announced upgrade that names it."),
        f("file-service-unit-first", 100766, service_unit, FirstTime, "A service file added to the system's service folder, never seen before: a person should look."),
        f("file-service-unit-unshown", 100766, service_unit, Unshown, "A service file changed with nothing shown about what is usual: a person should look."),
        f("file-service-unit-after-break-in", 100766, service_unit, AfterBreakIn, "A service file added minutes after failed logins and an accepted one from outside."),
        f("file-service-unit-after-new-login", 100766, service_unit, AfterNewLogin, "A service file added minutes after a first-ever login from outside."),
        f("file-schedule-usual", 80780, schedule_entry, Usual, "A schedule file rewritten by the settings tool as on each run, earlier cases closed."),
        f("file-schedule-first", 80790, schedule_entry, FirstTime, "A new schedule file in the system's schedule folder: a person should look."),
        f("file-schedule-after-break-in", 80790, schedule_entry, AfterBreakIn, "A new schedule file minutes after failed logins and an accepted one from outside."),
        f("file-login-settings-announced", 550, login_settings, Announced, "The login server's settings changed inside an announced change window."),
        f("file-login-settings-first", 550, login_settings, FirstTime, "The login server's settings changed for the first time: a person should look."),
        f("file-login-settings-after-new-login", 550, login_settings, AfterNewLogin, "The login server's settings changed minutes after a first-ever login from outside."),
        f("file-made-executable-first", 80713, made_executable, FirstTime, "A file marked executable in an unusual way, never seen here: a person should look."),
        f("file-made-executable-deploy-usual", 80713, made_executable, Usual, "A file marked executable by the deploy job as on every release, earlier cases closed."),
        f("file-owner-first", 80742, owner_changed, FirstTime, "A file's owner changed, never seen here: a person should look."),
        f("file-owner-differs", 80742, owner_changed, Differs, "A file's owner changed close to a usual binding, to another owner: a person should look."),
        f("file-audit-settings-announced", 80705, audit_settings, Announced, "The audit settings changed inside an announced change window."),
        f("file-audit-settings-first", 80705, audit_settings, FirstTime, "The audit settings changed for the first time: a person should look."),
        f("file-rule-service-but-log", 100766, log_written, Usual, "The rule names a service file but the path is a log file written every day.")
            .inconsistent(),
        f("file-rule-removed-but-new", 553, new_file, FirstTime, "The rule names a removed file but the record shows a new one, never seen before.")
            .inconsistent(),
    ]
}

struct Change<'a> {
    change: &'a str,
    group: &'a str,
    changed: &'a [&'a str],
    path: String,
    root: &'a str,
    mode: Option<(&'a str, &'a str)>,
    owner: Option<(u32, u32)>,
}

fn file(ctx: &mut Ctx, c: Change<'_>) -> SeedFacts {
    let before = u64::try_from(ctx.rng.range(200, 9000)).unwrap_or(200);
    let after = before + u64::try_from(ctx.rng.range(1, 400)).unwrap_or(1);
    let (size_before, size_after) = match c.change {
        "created" => (None, Some(after)),
        "deleted" => (Some(before), None),
        _ => (Some(before), Some(after)),
    };
    SeedFacts::FileChange(FileChange {
        change: c.change.into(),
        group: Some(c.group.into()),
        changed: c.changed.iter().map(|s| (*s).to_owned()).collect(),
        size_before,
        size_after,
        mode_before: c.mode.map(|m| m.0.to_owned()),
        mode_after: c.mode.map(|m| m.1.to_owned()),
        owner_uid_before: c.owner.map(|o| o.0),
        owner_uid_after: c.owner.map(|o| o.1),
        content_hashed: Some(c.change != "deleted"),
        origin: origin("file_watch"),
        path: Some(ctx.free("path", &c.path)),
        root: Some(c.root.into()),
    })
}

/// A file the package manager put on the machine.
#[derive(Clone, Copy)]
pub(super) struct Packaged {
    path: &'static str,
    group: &'static str,
    root: &'static str,
    /// The package that lists it.
    pub(super) package: &'static str,
}

const PACKAGED_FIRST: Packaged = Packaged { path: "/etc/ssh/ssh_config", group: "ssh", root: "/etc/ssh", package: "openssh-client" };
const PACKAGED: [Packaged; 6] = [
    PACKAGED_FIRST,
    Packaged { path: "/etc/pam.d/cron", group: "pam", root: "/etc/pam.d", package: "cron" },
    Packaged { path: "/etc/audit/auditd.conf", group: "audit", root: "/etc/audit", package: "auditd" },
    Packaged { path: "/usr/lib/systemd/system/nginx.service", group: "systemd", root: "/usr/lib/systemd/system", package: "nginx-common" },
    Packaged { path: "/etc/logrotate.conf", group: "config", root: "/etc", package: "logrotate" },
    Packaged { path: "/etc/cron.daily/man-db", group: "cron", root: "/etc/cron.daily", package: "man-db" },
];

/// The packaged file of a scene. The seed and the story both ask, so it uses no draw.
pub(super) fn packaged(s: &Scene) -> Packaged {
    usize::try_from(s.time.unsigned_abs()).ok().and_then(|t| PACKAGED.get(t % PACKAGED.len())).copied().unwrap_or(PACKAGED_FIRST)
}

/// A packaged file changed.
fn packaged_file(ctx: &mut Ctx, s: &Scene) -> Seeded {
    let Packaged { path, group, root, .. } = packaged(s);
    Seeded {
        facts: file(ctx, Change { change: "modified", group, changed: &["size", "mtime", "content"], path: path.into(), root, mode: None, owner: None }),
        phrase: "a change to a file in a system folder".into(),
    }
}

/// A program's settings file changed.
fn config_changed(ctx: &mut Ctx, _: &Scene) -> Seeded {
    let app = pick(ctx, &APPS);
    let path = if ctx.rng.chance(0.5) { format!("/etc/{app}/{app}.conf") } else { format!("/etc/{app}/conf.d/local.conf") };
    Seeded {
        facts: file(ctx, Change { change: "modified", group: "config", changed: &["size", "mtime", "content"], path, root: "/etc", mode: None, owner: None }),
        phrase: "a change to a program's settings file".into(),
    }
}

/// A log file written.
fn log_written(ctx: &mut Ctx, _: &Scene) -> Seeded {
    let app = pick(ctx, &APPS);
    let path = format!("/var/log/{app}/{app}.log");
    Seeded {
        facts: file(ctx, Change { change: "modified", group: "log", changed: &["size", "mtime"], path, root: "/var/log", mode: None, owner: None }),
        phrase: "a write to a log file".into(),
    }
}

/// A new file in a watched folder.
fn new_file(ctx: &mut Ctx, _: &Scene) -> Seeded {
    let app = pick(ctx, &APPS);
    let path = match ctx.rng.below(3) {
        0 => format!("/srv/{app}/exports/report-{:04}.csv", ctx.rng.range(1, 9999)),
        1 => format!("/var/backups/{app}/dump-{:04}.gz", ctx.rng.range(1, 9999)),
        _ => format!("/opt/{app}/plugins/extra-{:02}.so", ctx.rng.range(1, 40)),
    };
    Seeded {
        facts: file(ctx, Change { change: "created", group: "app", changed: &["created"], path, root: "/srv", mode: None, owner: None }),
        phrase: "a new file in a watched folder".into(),
    }
}

/// A watched file removed.
fn removed(ctx: &mut Ctx, _: &Scene) -> Seeded {
    let app = pick(ctx, &APPS);
    let path = if ctx.rng.chance(0.5) { format!("/var/backups/{app}/dump-{:04}.gz", ctx.rng.range(1, 9999)) } else { format!("/var/log/{app}/{app}.log.{}", ctx.rng.range(1, 9)) };
    Seeded {
        facts: file(ctx, Change { change: "deleted", group: "app", changed: &["deleted"], path, root: "/var", mode: None, owner: None }),
        phrase: "a watched file removed".into(),
    }
}

/// A file in the system's service folder.
fn service_unit(ctx: &mut Ctx, _: &Scene) -> Seeded {
    let app = pick(ctx, &APPS);
    let created = ctx.rng.chance(0.5);
    let path = if ctx.rng.chance(0.7) { format!("/etc/systemd/system/{app}.service") } else { format!("/etc/systemd/system/{app}.service.d/override.conf") };
    let (change, changed): (&str, &[&str]) = if created { ("created", &["created"]) } else { ("modified", &["size", "mtime", "content"]) };
    Seeded {
        facts: file(ctx, Change { change, group: "systemd", changed, path, root: "/etc/systemd/system", mode: None, owner: None }),
        phrase: if created { "a new file in the system's service folder".into() } else { "a change to a file in the system's service folder".into() },
    }
}

/// A file in the system's schedule folder.
fn schedule_entry(ctx: &mut Ctx, _: &Scene) -> Seeded {
    let app = pick(ctx, &APPS);
    let created = ctx.rng.chance(0.6);
    let path = format!("/etc/cron.d/{app}");
    let (change, changed): (&str, &[&str]) = if created { ("created", &["created"]) } else { ("modified", &["size", "mtime", "content"]) };
    Seeded {
        facts: file(ctx, Change { change, group: "cron", changed, path, root: "/etc/cron.d", mode: None, owner: None }),
        phrase: if created { "a new file in the system's schedule folder".into() } else { "a change to a file in the system's schedule folder".into() },
    }
}

/// The login server's settings.
fn login_settings(ctx: &mut Ctx, _: &Scene) -> Seeded {
    let path = if ctx.rng.chance(0.6) { "/etc/ssh/sshd_config".to_owned() } else { format!("/etc/ssh/sshd_config.d/{:02}-local.conf", ctx.rng.range(10, 90)) };
    Seeded {
        facts: file(ctx, Change { change: "modified", group: "ssh", changed: &["size", "mtime", "content"], path, root: "/etc/ssh", mode: None, owner: None }),
        phrase: "a change to the login server's settings".into(),
    }
}

/// A file marked executable.
fn made_executable(ctx: &mut Ctx, _: &Scene) -> Seeded {
    let app = pick(ctx, &APPS);
    let path = if ctx.rng.chance(0.5) { format!("/opt/{app}/bin/{app}-helper") } else { format!("/srv/{app}/scripts/run-{:02}", ctx.rng.range(1, 40)) };
    Seeded {
        facts: file(ctx, Change { change: "modified", group: "app", changed: &["mode"], path, root: "/opt", mode: Some(("0644", "0755")), owner: None }),
        phrase: "a file marked executable".into(),
    }
}

/// A file's owner changed.
fn owner_changed(ctx: &mut Ctx, _: &Scene) -> Seeded {
    let app = pick(ctx, &APPS);
    let to = u32::try_from(ctx.rng.range(1001, 1040)).unwrap_or(1001);
    let path = format!("/srv/{app}/data/store.db");
    Seeded {
        facts: file(ctx, Change { change: "modified", group: "app", changed: &["owner"], path, root: "/srv", mode: None, owner: Some((0, to)) }),
        phrase: "a change of a file's owner".into(),
    }
}

/// The audit settings.
fn audit_settings(ctx: &mut Ctx, _: &Scene) -> Seeded {
    let path = if ctx.rng.chance(0.5) { "/etc/audit/auditd.conf".to_owned() } else { format!("/etc/audit/rules.d/{:02}-site.rules", ctx.rng.range(10, 90)) };
    Seeded {
        facts: file(ctx, Change { change: "modified", group: "audit", changed: &["size", "mtime", "content"], path, root: "/etc/audit", mode: None, owner: None }),
        phrase: "a change to the audit settings".into(),
    }
}
