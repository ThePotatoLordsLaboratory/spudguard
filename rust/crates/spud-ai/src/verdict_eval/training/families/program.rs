//! Program-start seeds: the fields the audit reader reports. Arguments arrive as the sensor's
//! policy leaves them: the program, flags and paths, every other value `[REDACTED]`.

use super::{APPS, Family, Scene, SeedFn, Seeded, Story, origin, pick};
use crate::evidence_v2::{MachineRole, ProgramStart, SeedFacts, SeedKind};
use crate::verdict_eval::training::Ctx;

const ROLES: &[MachineRole] = &[MachineRole::Workstation, MachineRole::Server, MachineRole::Guest, MachineRole::Hypervisor];
const GUESTS: &[MachineRole] = &[MachineRole::Guest, MachineRole::Server];
/// The audit's value for "no login session".
const UNSET: u32 = 4_294_967_295;

fn f(id: &'static str, rule: u32, seed: SeedFn, story: Story, note: &'static str) -> Family {
    Family::new(SeedKind::ProgramStart, ROLES, true, id, rule, seed, story, note)
}

fn g(id: &'static str, rule: u32, seed: SeedFn, story: Story, note: &'static str) -> Family {
    Family::new(SeedKind::ProgramStart, GUESTS, true, id, rule, seed, story, note)
}

/// The families of this kind.
pub(super) fn families() -> Vec<Family> {
    use Story::*;
    vec![
        f("prog-watched-usual", 80792, watched, Usual, "A watched administration program started by the same person as on most days, earlier cases closed."),
        f("prog-watched-announced", 80792, watched, Announced, "A watched administration program started inside an announced change window."),
        f("prog-watched-first", 80792, watched, FirstTime, "A watched administration program never started by this account here: a person should look."),
        f("prog-watched-differs", 80792, watched, Differs, "A watched program close to a usual binding, but one part differs: a person should look."),
        f("prog-watched-unshown", 80792, watched, Unshown, "A watched program with no baseline and no history shown: a person should look."),
        f("prog-watched-after-new-login", 80792, watched, AfterNewLogin, "A watched administration program minutes after a first-ever login from outside."),
        f("prog-root-shell-timer-usual", 100743, root_no_session, Usual, "Root starts a shell with no session, as a timer does here hundreds of times; earlier cases closed."),
        f("prog-root-shell-first", 100743, root_no_session, FirstTime, "Root starts a shell with no session, never seen on this machine: a person should look."),
        f("prog-root-shell-reopened", 100743, root_no_session, Reopened, "Earlier cases of this root shell were reopened: a person should look."),
        f("prog-root-shell-after-break-in", 100743, root_no_session, AfterBreakIn, "Root starts a shell with no session minutes after failed logins and an accepted one from outside."),
        f("prog-user-shell-usual", 100744, user_no_session, Usual, "A person's account starts an interpreter with no session, as its own timer does daily; earlier cases closed."),
        f("prog-user-shell-first", 100744, user_no_session, FirstTime, "A person's account starts an interpreter with no session, never seen here: a person should look."),
        f("prog-user-shell-unshown", 100744, user_no_session, Unshown, "An interpreter with no session and nothing shown about what is usual: a person should look."),
        g("prog-web-interpreter-usual", 100742, web_interpreter, Usual, "The web server's account starts an interpreter for a scheduled page job seen hundreds of times."),
        g("prog-web-interpreter-first", 100742, web_interpreter, FirstTime, "The web server's account starts an interpreter, never seen here: a person should look."),
        g("prog-web-interpreter-after-probes", 100742, web_interpreter, AfterProbes, "The web server's account starts an interpreter minutes after many web probes from outside."),
        g("prog-web-interpreter-then-traffic", 100742, web_interpreter, Traffic, "The web server's account starts an interpreter and heavy outbound traffic follows."),
        f("prog-monitored-path-usual", 80789, monitored_path, Usual, "A program under a monitored folder runs as it does every day, earlier cases closed."),
        f("prog-monitored-path-first", 80789, monitored_path, FirstTime, "A program under a monitored folder runs for the first time: a person should look."),
        f("prog-monitored-path-differs", 80789, monitored_path, Differs, "A program under a monitored folder, close to a usual binding but another program: a person should look."),
        f("prog-unusual-first", 80712, temporary_folder, FirstTime, "A program started from a temporary folder, never seen here: a person should look."),
        f("prog-unusual-build-usual", 80712, temporary_folder, Usual, "A build step run from a temporary folder as on every build day, earlier cases closed."),
        f("prog-unusual-after-new-login", 80712, temporary_folder, AfterNewLogin, "A program started from a temporary folder minutes after a first-ever login from outside."),
        g("prog-unusual-then-traffic", 80712, temporary_folder, Traffic, "A program started from a temporary folder and heavy outbound traffic follows."),
        f("prog-ended-known", 80711, ended_abnormally, KnownNoise, "A program that often ends abnormally here and is restarted each time: known noise."),
        f("prog-ended-first", 80711, ended_abnormally, FirstTime, "A program ends abnormally for the first time here: a person should look."),
        f("prog-rule-watched-but-ended", 80792, ended_abnormally, FirstTime, "The rule names a watched command but the record shows a program ending abnormally, never seen before.")
            .inconsistent(),
    ]
}

#[allow(clippy::too_many_arguments)]
fn start(ctx: &mut Ctx, uid: u32, auid: u32, session: u32, key: &str, exe: &str, args: Vec<String>, redacted: u64, cwd: &str, tty: Option<String>) -> SeedFacts {
    let comm = exe.rsplit('/').next().unwrap_or(exe).chars().take(15).collect::<String>();
    let complete = args.len() as u64 - redacted;
    SeedFacts::ProgramStart(ProgramStart {
        success: true,
        exit: Some(0),
        uid: Some(uid),
        euid: Some(uid),
        auid: Some(auid),
        session: Some(session),
        key: Some(key.into()),
        record_types: vec!["syscall".into(), "execve".into(), "cwd".into()],
        args_complete: Some(complete),
        args_redacted: Some(redacted),
        origin: origin("audit"),
        exe: Some(ctx.free("exe", exe)),
        comm: Some(comm),
        args: ctx.free_list("args", args),
        cwd: Some(ctx.free("cwd", cwd)),
        tty,
        ..ProgramStart::default()
    })
}

fn person(ctx: &mut Ctx) -> u32 {
    u32::try_from(ctx.rng.range(1001, 1040)).unwrap_or(1001)
}

fn session(ctx: &mut Ctx) -> u32 {
    u32::try_from(ctx.rng.range(3, 900)).unwrap_or(3)
}

fn words(items: &[&str]) -> Vec<String> {
    items.iter().map(|s| (*s).to_owned()).collect()
}

/// A watched administration program started by a person in a session.
fn watched(ctx: &mut Ctx, _: &Scene) -> Seeded {
    const TOOLS: [(&str, &[&str], u64); 6] = [
        ("/usr/bin/systemctl", &["systemctl", "restart", "[REDACTED]"], 1),
        ("/usr/bin/crontab", &["crontab", "-l"], 0),
        ("/usr/sbin/visudo", &["visudo", "-c"], 0),
        ("/usr/bin/passwd", &["passwd", "[REDACTED]"], 1),
        ("/usr/bin/mount", &["mount", "/srv/data"], 0),
        ("/usr/sbin/usermod", &["usermod", "-aG", "[REDACTED]", "[REDACTED]"], 2),
    ];
    let (exe, args, redacted) = TOOLS.get(ctx.rng.below(TOOLS.len())).copied().unwrap_or(("/usr/bin/crontab", &["crontab", "-l"], 0));
    let (uid, sess, tty) = (person(ctx), session(ctx), format!("pts/{}", ctx.rng.range(0, 6)));
    Seeded {
        facts: start(ctx, uid, uid, sess, "admin_tool", exe, words(args), redacted, "/root", Some(tty)),
        phrase: "a watched administration program started in a person's session".into(),
    }
}

/// Root starts a shell with no login session and no terminal.
fn root_no_session(ctx: &mut Ctx, _: &Scene) -> Seeded {
    let exe = pick(ctx, &["/usr/bin/bash", "/usr/bin/sh", "/usr/bin/dash"]);
    let name = exe.rsplit('/').next().unwrap_or("sh").to_owned();
    Seeded {
        facts: start(ctx, 0, UNSET, UNSET, "root_shell", exe, vec![name, "-c".into(), "[REDACTED]".into()], 1, "/", None),
        phrase: "a shell started by root with no login session and no terminal".into(),
    }
}

/// A person's account starts an interpreter with no login session.
fn user_no_session(ctx: &mut Ctx, _: &Scene) -> Seeded {
    let exe = pick(ctx, &["/usr/bin/python3", "/usr/bin/bash", "/usr/bin/perl"]);
    let name = exe.rsplit('/').next().unwrap_or("sh").to_owned();
    let app = pick(ctx, &APPS);
    Seeded {
        facts: start(ctx, 1000, UNSET, UNSET, "user_shell", exe, vec![name, format!("/srv/{app}/jobs/nightly")], 0, &format!("/srv/{app}"), None),
        phrase: "an interpreter started by a person's account with no login session".into(),
    }
}

/// The web server's account starts a shell or an interpreter.
fn web_interpreter(ctx: &mut Ctx, _: &Scene) -> Seeded {
    let exe = pick(ctx, &["/usr/bin/sh", "/usr/bin/python3", "/usr/bin/perl", "/usr/bin/php"]);
    let name = exe.rsplit('/').next().unwrap_or("sh").to_owned();
    let app = pick(ctx, &APPS);
    Seeded {
        facts: start(ctx, 33, UNSET, UNSET, "web_shell", exe, vec![name, "[REDACTED]".into()], 1, &format!("/var/www/{app}"), None),
        phrase: "an interpreter started by the web server's account".into(),
    }
}

/// A program under a monitored folder.
fn monitored_path(ctx: &mut Ctx, _: &Scene) -> Seeded {
    let (app, tool) = (pick(ctx, &APPS), pick(ctx, &["sync", "report", "rotate", "export", "check"]));
    let exe = format!("/opt/{app}/bin/{tool}");
    let (uid, sess) = (person(ctx), session(ctx));
    Seeded {
        facts: start(ctx, uid, uid, sess, "watched_path", &exe, vec![tool.to_owned(), "--quiet".into()], 0, &format!("/opt/{app}"), None),
        phrase: "a program started under a monitored folder".into(),
    }
}

/// A program started from a temporary folder.
fn temporary_folder(ctx: &mut Ctx, _: &Scene) -> Seeded {
    let n = ctx.rng.range(100, 999);
    let exe = match ctx.rng.below(3) {
        0 => format!("/var/tmp/build-{n}/setup"),
        1 => format!("/tmp/unpack-{n}/install"),
        _ => format!("/var/tmp/work-{n}/run"),
    };
    let folder = exe.rsplit_once('/').map(|(d, _)| d.to_owned()).unwrap_or_else(|| "/var/tmp".into());
    let name = exe.rsplit('/').next().unwrap_or("run").to_owned();
    let (uid, sess) = (person(ctx), session(ctx));
    Seeded {
        facts: start(ctx, uid, uid, sess, "exec", &exe, vec![name, "[REDACTED]".into()], 1, &folder, None),
        phrase: "a program started from a temporary folder".into(),
    }
}

/// A program that ended abnormally.
fn ended_abnormally(ctx: &mut Ctx, _: &Scene) -> Seeded {
    let app = pick(ctx, &APPS);
    let exe = format!("/opt/{app}/bin/{app}d");
    let mut facts = start(ctx, 998, UNSET, UNSET, "abnormal_end", &exe, vec![format!("{app}d"), "--config".into(), format!("/etc/{app}/{app}.conf")], 0, &format!("/opt/{app}"), None);
    if let SeedFacts::ProgramStart(p) = &mut facts {
        p.success = false;
        p.exit = Some(if ctx.rng.chance(0.5) { 139 } else { 134 });
    }
    Seeded { facts, phrase: "a program that ended abnormally".into() }
}
