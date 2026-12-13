//! Storage audit seeds (fixed codes only: the collector sends no names, commands or addresses)
//! and alerts imported from another system, shown as the matching sensor kind.

use super::{APPS, Family, Scene, SeedFn, Seeded, Story, pick, port};
use crate::evidence_v2::{ImportedAlert, ImportedText, MachineRole, SeedFacts, SeedKind, StorageAudit};
use crate::verdict_eval::training::Ctx;

const STORAGE: &[MachineRole] = &[MachineRole::Storage];
const ANY: &[MachineRole] = &[MachineRole::Workstation, MachineRole::Server, MachineRole::Guest, MachineRole::Storage];

fn s(id: &'static str, rule: u32, seed: SeedFn, story: Story, note: &'static str) -> Family {
    Family::new(SeedKind::StorageAudit, STORAGE, false, id, rule, seed, story, note)
}

fn i(id: &'static str, rule: u32, seed: SeedFn, story: Story, note: &'static str) -> Family {
    Family::new(SeedKind::ImportedAlert, ANY, true, id, rule, seed, story, note)
}

/// The storage-audit families.
pub(super) fn storage_families() -> Vec<Family> {
    use Story::*;
    vec![
        s("store-account-new-announced", 80718, account_created, Announced, "A new account on the storage machine inside an announced change window."),
        s("store-account-new-first", 80718, account_created, FirstTime, "A new account on the storage machine, never seen before: a person should look."),
        s("store-account-new-after-new-login", 80718, account_created, AfterNewLogin, "A new account on the storage machine minutes after a first-ever login from outside."),
        s("store-account-changed-usual", 80720, account_changed, Usual, "An account's settings rewritten by the directory sync as every night; earlier cases closed."),
        s("store-account-changed-first", 80720, account_changed, FirstTime, "An account changed on the storage machine for the first time: a person should look."),
        s("store-account-changed-unshown", 80720, account_changed, Unshown, "An account changed with no baseline and no history shown: a person should look."),
        s("store-locked-known", 80793, account_locked, KnownNoise, "An account locked after wrong passwords, as happens to it often and clears; known noise."),
        s("store-locked-first", 80793, account_locked, FirstTime, "An account locked for the first time: a person should look."),
        s("store-admin-login-usual", 80722, admin_login, Usual, "The administrator signs in to the storage machine as on most days; earlier cases closed."),
        s("store-admin-login-differs", 80722, admin_login, Differs, "A sign-in to the administrator's account close to a usual binding, at another hour: a person should look."),
        s("store-admin-login-job", 80722, admin_login, Explained, "The storage machine's own row names a service account, and the same sign-in comes on a steady rhythm: a job."),
        s("store-admin-login-no-job", 80722, admin_login, Unexplained, "The same sign-in, but by an unknown account or on no rhythm: a person should look."),
        s("store-login-failures-first", 80723, login_failures, FirstTime, "Repeated failed sign-ins for one account, never seen before: a person should look."),
        s("store-login-failures-reopened", 80723, login_failures, Reopened, "Earlier cases of these failed sign-ins were reopened: a person should look."),
    ]
}

/// The imported-alert families.
pub(super) fn imported_families() -> Vec<Family> {
    use Story::*;
    vec![
        i("imp-login-usual", 5715, imported_login, Usual, "An imported alert for a key login seen hundreds of times on this machine; earlier cases closed."),
        i("imp-login-first", 5715, imported_login, FirstTime, "An imported alert for a login never seen on this machine: a person should look."),
        i("imp-login-unshown", 5715, imported_login, Unshown, "An imported login alert with nothing shown about what is usual: a person should look."),
        i("imp-sudo-usual", 5402, imported_sudo, Usual, "An imported alert for an upkeep command run as root as on most days; earlier cases closed."),
        i("imp-sudo-first", 5402, imported_sudo, FirstTime, "An imported alert for a command run as root, never seen here: a person should look."),
        i("imp-sudo-after-new-login", 5402, imported_sudo, AfterNewLogin, "An imported alert for a command run as root minutes after a first-ever login from outside."),
        i("imp-file-announced", 550, imported_file, Announced, "An imported alert for a file changed inside an announced change window."),
        i("imp-file-first", 550, imported_file, FirstTime, "An imported alert for a watched file changed for the first time: a person should look."),
        i("imp-web-known", 31101, imported_web, KnownNoise, "An imported alert for a missing page asked for all day; known noise."),
        i("imp-web-first", 31101, imported_web, FirstTime, "An imported alert for a client error on a path never asked for: a person should look."),
        i("imp-login-not-kept", 5715, imported_login, Unreadable, "The other system's text for this alert was not kept and nothing else describes it."),
        i("imp-file-not-kept", 550, imported_file, Unreadable, "The other system's text for this alert was not kept and nothing else describes it."),
        i("imp-rule-login-but-session-closed", 5715, imported_other_line, Usual, "The imported rule names a login but the line is a scheduled job finishing, seen every day.")
            .inconsistent(),
    ]
}

fn storage(service: &str, event: &str, success: bool, endpoint: Option<String>) -> SeedFacts {
    SeedFacts::StorageAudit(StorageAudit { service: service.into(), event: event.into(), success: Some(success), endpoint })
}

/// A new account.
fn account_created(_: &mut Ctx, _: &Scene) -> Seeded {
    Seeded { facts: storage("accounts", "user_created", true, None), phrase: "a new account created".into() }
}

/// An account's settings changed.
fn account_changed(ctx: &mut Ctx, _: &Scene) -> Seeded {
    let event = pick(ctx, &["user_updated", "group_membership_changed", "password_changed"]);
    Seeded { facts: storage("accounts", event, true, None), phrase: "a change to an account's settings".into() }
}

/// An account locked.
fn account_locked(_: &mut Ctx, _: &Scene) -> Seeded {
    Seeded { facts: storage("accounts", "user_locked", true, None), phrase: "an account locked after wrong passwords".into() }
}

/// A sign-in to the administrator's account.
fn admin_login(ctx: &mut Ctx, _: &Scene) -> Seeded {
    let service = pick(ctx, &["web", "ssh", "api"]);
    Seeded { facts: storage(service, "admin_login", true, None), phrase: "a sign-in to the administrator's account".into() }
}

/// Repeated failed sign-ins.
fn login_failures(ctx: &mut Ctx, _: &Scene) -> Seeded {
    let (service, app) = (pick(ctx, &["smb", "web", "ssh"]), pick(ctx, &APPS));
    let endpoint = (service == "smb").then(|| format!("share:{app}"));
    Seeded { facts: storage(service, "login_failed", false, endpoint), phrase: "repeated failed sign-ins for one account".into() }
}

#[allow(clippy::too_many_arguments)]
fn imported(sc: &Scene, like: SeedKind, their_rule: &str, level: u8, group: &str, decoder: &str, says: &str, text: ImportedText) -> SeedFacts {
    SeedFacts::ImportedAlert(ImportedAlert {
        like,
        their_rule: their_rule.into(),
        their_level: level,
        groups: vec![group.into()],
        decoder: Some(decoder.into()),
        location: Some("/var/log/syslog".into()),
        says_imported: Some(says.into()),
        text: if sc.no_text { ImportedText::default() } else { text },
    })
}

fn told(sc: &Scene, what: &str) -> String {
    if sc.no_text { "an alert imported from another system".into() } else { format!("an imported alert for {what}") }
}

/// An imported login alert.
fn imported_login(ctx: &mut Ctx, sc: &Scene) -> Seeded {
    if sc.no_text {
        return Seeded { facts: imported(sc, SeedKind::Login, "5715", 3, "sshd", "sshd", "sshd: authentication success.", ImportedText::default()), phrase: told(sc, "an accepted SSH key login") };
    }
    let a = sc.account.clone();
    let line = format!("Accepted publickey for {a} from {} port {} ssh2", sc.source, port(ctx));
    let text = ImportedText { account: Some(ctx.free("account", &a)), line: Some(ctx.free("line", &line)), ..ImportedText::default() };
    Seeded { facts: imported(sc, SeedKind::Login, "5715", 3, "sshd", "sshd", "sshd: authentication success.", text), phrase: told(sc, "an accepted SSH key login") }
}

/// An imported sudo alert.
fn imported_sudo(ctx: &mut Ctx, sc: &Scene) -> Seeded {
    if sc.no_text {
        return Seeded { facts: imported(sc, SeedKind::PrivilegeChange, "5402", 3, "sudo", "sudo", "Successful sudo to ROOT executed.", ImportedText::default()), phrase: told(sc, "a command run as root with sudo") };
    }
    let a = sc.account.clone();
    let command = pick(ctx, &["/usr/bin/apt-get update", "/usr/bin/systemctl restart nginx", "/usr/bin/journalctl -u ssh"]);
    let shown = ctx.free("command", command);
    let line = format!("{a} : TTY=pts/{} ; PWD=/root ; USER=root ; COMMAND={shown}", ctx.rng.range(0, 6));
    let text = ImportedText {
        account: Some(ctx.free("account", &a)),
        run_as: Some("root".into()),
        command: Some(shown),
        line: Some(ctx.free("line", &line)),
        ..ImportedText::default()
    };
    Seeded { facts: imported(sc, SeedKind::PrivilegeChange, "5402", 3, "sudo", "sudo", "Successful sudo to ROOT executed.", text), phrase: told(sc, "a command run as root with sudo") }
}

/// An imported file-change alert.
fn imported_file(ctx: &mut Ctx, sc: &Scene) -> Seeded {
    if sc.no_text {
        return Seeded { facts: imported(sc, SeedKind::FileChange, "550", 7, "syscheck", "syscheck", "Integrity checksum changed.", ImportedText::default()), phrase: told(sc, "a watched file changed") };
    }
    let app = pick(ctx, &APPS);
    let path = format!("/etc/{app}/{app}.conf");
    let text = ImportedText { path: Some(ctx.free("path", &path)), ..ImportedText::default() };
    Seeded { facts: imported(sc, SeedKind::FileChange, "550", 7, "syscheck", "syscheck", "Integrity checksum changed.", text), phrase: told(sc, "a watched file changed") }
}

/// An imported web alert.
fn imported_web(ctx: &mut Ctx, sc: &Scene) -> Seeded {
    if sc.no_text {
        return Seeded { facts: imported(sc, SeedKind::LogLine, "31101", 5, "web", "web-accesslog", "Web server 400 error code.", ImportedText::default()), phrase: told(sc, "a web request answered with a client error") };
    }
    let path = pick(ctx, &["/favicon.ico", "/robots.txt", "/old/index.html"]);
    let url = ctx.free("url", path);
    let line = format!("{} - - [12/Sep/2026:10:{:02}:00 +0000] \"GET {url} HTTP/1.1\" 404 162 \"-\" \"Mozilla/5.0\"", sc.source, ctx.rng.range(0, 59));
    let text = ImportedText { file: Some("/var/log/nginx/access.log".into()), url: Some(url), line: Some(ctx.free("line", &line)), ..ImportedText::default() };
    Seeded { facts: imported(sc, SeedKind::LogLine, "31101", 5, "web", "web-accesslog", "Web server 400 error code.", text), phrase: told(sc, "a web request answered with a client error") }
}

/// An imported alert whose line is a scheduled job, not what its rule names.
fn imported_other_line(ctx: &mut Ctx, sc: &Scene) -> Seeded {
    let app = pick(ctx, &APPS);
    let line = format!("CRON[{}]: (root) CMD (/opt/{app}/bin/rotate) finished with status 0", ctx.rng.range(900, 9000));
    let text = ImportedText { line: Some(ctx.free("line", &line)), ..ImportedText::default() };
    Seeded { facts: imported(sc, SeedKind::LogLine, "5715", 3, "sshd", "cron", "sshd: authentication success.", text), phrase: told(sc, "a scheduled job finishing") }
}
