//! Privilege-change seeds: the lines `sudo` and `su` write.

use super::{APPS, Family, SERVICES, Scene, SeedFn, Seeded, Story, origin, pick};
use crate::evidence_v2::{MachineRole, PrivilegeChange, SeedFacts, SeedKind};
use crate::verdict_eval::training::Ctx;

const ROLES: &[MachineRole] =
    &[MachineRole::Workstation, MachineRole::Server, MachineRole::Guest, MachineRole::Hypervisor, MachineRole::Storage];

fn f(id: &'static str, rule: u32, seed: SeedFn, story: Story, note: &'static str) -> Family {
    Family::new(SeedKind::PrivilegeChange, ROLES, true, id, rule, seed, story, note)
}

/// The families of this kind.
pub(super) fn families() -> Vec<Family> {
    use Story::*;
    vec![
        f("priv-sudo-root-usual", 5402, sudo_root, Usual, "An upkeep command run as root by the same account hundreds of times at these hours, earlier cases closed."),
        f("priv-sudo-root-announced", 5402, sudo_root, Announced, "An upkeep command run as root inside an announced change window."),
        f("priv-sudo-root-first", 5402, sudo_root, FirstTime, "A command run as root by an account never seen doing so here: a person should look."),
        f("priv-sudo-root-differs", 5402, sudo_root, Differs, "A command run as root close to a usual binding, but one part differs: a person should look."),
        f("priv-sudo-root-unshown", 5402, sudo_root, Unshown, "A command run as root with no baseline and no history shown: a person should look."),
        f("priv-sudo-root-reopened", 5402, sudo_root, Reopened, "Earlier cases of this command were reopened: a person should look."),
        f("priv-sudo-root-after-break-in", 5402, sudo_root, AfterBreakIn, "A command run as root minutes after failed logins and an accepted one from outside."),
        f("priv-sudo-root-after-new-login", 5402, sudo_root, AfterNewLogin, "A command run as root minutes after a first-ever login from outside."),
        f("priv-sudo-user-usual", 5407, sudo_as_service, Usual, "A job run as a service account as it is every day, earlier cases closed."),
        f("priv-sudo-user-first", 5407, sudo_as_service, FirstTime, "A command run as a service account, never seen here before: a person should look."),
        f("priv-sudo-user-differs", 5407, sudo_as_service, Differs, "A command run as a service account close to a usual binding, with another command: a person should look."),
        f("priv-sudo-user-unshown", 5407, sudo_as_service, Unshown, "A command run as a service account with nothing shown about what is usual: a person should look."),
        f("priv-sudo-first-use", 5403, sudo_root, FirstTime, "An account uses sudo on this machine for the first time: a person should look."),
        f("priv-sudo-first-use-after-new-login", 5403, sudo_root, AfterNewLogin, "A first use of sudo minutes after a first-ever login from outside."),
        f("priv-sudo-typo-known", 5401, sudo_wrong_password, KnownNoise, "A wrong password at the sudo prompt, seen often for this account and followed by a success: a typo."),
        f("priv-sudo-wrong-password-first", 5401, sudo_wrong_password, FirstTime, "A wrong password at the sudo prompt for an account never seen using sudo here: a person should look."),
        f("priv-sudo-three-failures-first", 5404, sudo_three_failures, FirstTime, "Three wrong sudo passwords in a row, never seen for this account: a person should look."),
        f("priv-sudo-three-failures-after-break-in", 5404, sudo_three_failures, AfterBreakIn, "Three wrong sudo passwords minutes after failed logins and an accepted one from outside."),
        f("priv-sudo-not-listed-first", 5405, sudo_not_listed, FirstTime, "An account that may not use sudo tried it for the first time: a person should look."),
        f("priv-sudo-not-listed-reopened", 5405, sudo_not_listed, Reopened, "Earlier cases of this refused sudo were reopened: a person should look."),
        f("priv-sudo-refused-first", 5406, sudo_refused, FirstTime, "Sudo refused a command the policy does not allow, never seen before: a person should look."),
        f("priv-sudo-refused-differs", 5406, sudo_refused, Differs, "Sudo refused a command close to an allowed one: a person should look."),
        f("priv-su-root-usual", 5303, su_root, Usual, "An administrator becomes root with su as on most days here, earlier cases closed."),
        f("priv-su-root-first", 5303, su_root, FirstTime, "An account becomes root with su for the first time here: a person should look."),
        f("priv-su-root-after-new-login", 5303, su_root, AfterNewLogin, "An account becomes root minutes after a first-ever login from outside."),
        f("priv-su-other-usual", 5304, su_other, Usual, "A switch to an application account seen often here, earlier cases closed."),
        f("priv-su-other-unshown", 5304, su_other, Unshown, "A switch to another account with nothing shown about what is usual: a person should look."),
        f("priv-su-first", 5305, su_other, FirstTime, "An account uses su on this machine for the first time: a person should look."),
        f("priv-su-failed-known", 5301, su_failed, KnownNoise, "A failed su seen often for this account and followed by a success: a typo."),
        f("priv-su-failed-first", 5301, su_failed, FirstTime, "A failed su for an account never seen using it here: a person should look."),
        f("priv-rule-wrong-password-but-ran", 5401, sudo_root, Usual, "The rule names a wrong sudo password but the line is a usual command that ran.")
            .inconsistent(),
        f("priv-rule-ran-but-refused", 5402, sudo_refused, FirstTime, "The rule names a command run as root but the line shows sudo refusing it, never seen before.")
            .inconsistent(),
    ]
}

const UPKEEP: [&str; 10] = [
    "/usr/bin/apt-get update",
    "/usr/bin/apt-get upgrade",
    "/usr/bin/systemctl restart nginx",
    "/usr/bin/systemctl status cron",
    "/usr/bin/journalctl -u ssh",
    "/usr/bin/systemctl reload postfix",
    "/usr/sbin/logrotate /etc/logrotate.conf",
    "/usr/bin/df -h",
    "/usr/bin/systemctl daemon-reload",
    "/usr/bin/tail /var/log/syslog",
];

fn tty(ctx: &mut Ctx) -> String {
    format!("pts/{}", ctx.rng.range(0, 6))
}

fn folder(ctx: &mut Ctx) -> String {
    match ctx.rng.below(3) {
        0 => format!("/srv/{}", pick(ctx, &APPS)),
        1 => format!("/opt/{}", pick(ctx, &APPS)),
        _ => "/root".to_owned(),
    }
}

#[allow(clippy::too_many_arguments)]
fn change(ctx: &mut Ctx, s: &Scene, program: &str, outcome: &str, account: &str, run_as: Option<&str>, command: Option<String>, line: String) -> SeedFacts {
    SeedFacts::PrivilegeChange(PrivilegeChange {
        outcome: outcome.into(),
        program: program.into(),
        parts_removed: Some(0),
        origin: origin("journal"),
        account: Some(ctx.free("account", account)),
        run_as: run_as.map(Into::into),
        command,
        cwd: None,
        tty: None,
        line: (!s.no_text).then(|| ctx.free("line", &line)),
        command_in_line: None,
    })
}

/// A sudo line for a command that ran: the command is fixed first, so the line carries it as shown.
fn ran(ctx: &mut Ctx, s: &Scene, run_as: &str, clean_command: &str) -> SeedFacts {
    let (t, cwd, a) = (tty(ctx), folder(ctx), s.account.clone());
    let command = ctx.free("command", clean_command);
    let shown_cwd = ctx.free("cwd", &cwd);
    let line = format!("{a} : TTY={t} ; PWD={shown_cwd} ; USER={run_as} ; COMMAND={command}");
    let mut facts = change(ctx, s, "sudo", "command_run", &a, Some(run_as), Some(command), line);
    if let SeedFacts::PrivilegeChange(p) = &mut facts {
        p.cwd = Some(shown_cwd);
        p.tty = Some(t);
    }
    facts
}

/// A command run as root with sudo.
fn sudo_root(ctx: &mut Ctx, s: &Scene) -> Seeded {
    let command = pick(ctx, &UPKEEP);
    Seeded { facts: ran(ctx, s, "root", command), phrase: "a command run as root with sudo".into() }
}

/// A command run as a service account with sudo.
fn sudo_as_service(ctx: &mut Ctx, s: &Scene) -> Seeded {
    let (svc, app) = (pick(ctx, &SERVICES), pick(ctx, &APPS));
    let command = match ctx.rng.below(3) {
        0 => format!("/opt/{app}/bin/sync"),
        1 => format!("/opt/{app}/bin/report --daily"),
        _ => format!("/usr/bin/python3 /opt/{app}/jobs/export.py"),
    };
    Seeded { facts: ran(ctx, s, svc, &command), phrase: "a command run as a service account with sudo".into() }
}

/// One wrong password at the sudo prompt.
fn sudo_wrong_password(ctx: &mut Ctx, s: &Scene) -> Seeded {
    let (a, t, cwd, command) = (s.account.clone(), tty(ctx), folder(ctx), pick(ctx, &UPKEEP));
    let line = format!("{a} : 1 incorrect password attempt ; TTY={t} ; PWD={cwd} ; USER=root ; COMMAND={command}");
    Seeded { facts: change(ctx, s, "sudo", "wrong_password", &a, Some("root"), None, line), phrase: "a wrong password at the sudo prompt".into() }
}

/// Three wrong passwords at the sudo prompt.
fn sudo_three_failures(ctx: &mut Ctx, s: &Scene) -> Seeded {
    let (a, t, cwd, command) = (s.account.clone(), tty(ctx), folder(ctx), pick(ctx, &UPKEEP));
    let line = format!("{a} : 3 incorrect password attempts ; TTY={t} ; PWD={cwd} ; USER=root ; COMMAND={command}");
    Seeded {
        facts: change(ctx, s, "sudo", "wrong_password", &a, Some("root"), None, line),
        phrase: "three wrong passwords in a row at the sudo prompt".into(),
    }
}

/// An account that is not allowed to use sudo.
fn sudo_not_listed(ctx: &mut Ctx, s: &Scene) -> Seeded {
    let (a, t, cwd, command) = (s.account.clone(), tty(ctx), folder(ctx), pick(ctx, &UPKEEP));
    let line = format!("{a} : user NOT in sudoers ; TTY={t} ; PWD={cwd} ; USER=root ; COMMAND={command}");
    Seeded {
        facts: change(ctx, s, "sudo", "not_allowed", &a, Some("root"), None, line),
        phrase: "a sudo attempt by an account that is not allowed to use it".into(),
    }
}

/// A command sudo's policy refused.
fn sudo_refused(ctx: &mut Ctx, s: &Scene) -> Seeded {
    let (a, t, cwd, command) = (s.account.clone(), tty(ctx), folder(ctx), pick(ctx, &UPKEEP));
    let line = format!("{a} : command not allowed ; TTY={t} ; PWD={cwd} ; USER=root ; COMMAND={command}");
    Seeded { facts: change(ctx, s, "sudo", "not_allowed", &a, Some("root"), None, line), phrase: "a command that sudo's policy refused".into() }
}

/// A switch to root with su.
fn su_root(ctx: &mut Ctx, s: &Scene) -> Seeded {
    let (a, t) = (s.account.clone(), tty(ctx));
    let line = if ctx.rng.chance(0.5) { format!("(to root) {a} on {t}") } else { format!("pam_unix(su:session): session opened for user root(uid=0) by {a}(uid={})", ctx.rng.range(1001, 1040)) };
    Seeded { facts: change(ctx, s, "su", "command_run", &a, Some("root"), None, line), phrase: "a switch to root with su".into() }
}

/// A switch to another account with su.
fn su_other(ctx: &mut Ctx, s: &Scene) -> Seeded {
    let (a, t, svc) = (s.account.clone(), tty(ctx), pick(ctx, &SERVICES));
    let line = format!("(to {svc}) {a} on {t}");
    Seeded { facts: change(ctx, s, "su", "command_run", &a, Some(svc), None, line), phrase: "a switch to another account with su".into() }
}

/// A failed su.
fn su_failed(ctx: &mut Ctx, s: &Scene) -> Seeded {
    let (a, t) = (s.account.clone(), tty(ctx));
    let line = format!("FAILED SU (to root) {a} on {t}");
    Seeded { facts: change(ctx, s, "su", "wrong_password", &a, Some("root"), None, line), phrase: "a failed switch to root with su".into() }
}
