//! Login seeds: the lines the SSH server and the login system write.

use super::{Family, SERVICES, Scene, SeedFn, Seeded, Story, origin, pick, port};
use crate::evidence_v2::{Login, MachineRole, SeedFacts, SeedKind};
use crate::verdict_eval::training::Ctx;

const ROLES: &[MachineRole] = &[MachineRole::Workstation, MachineRole::Server, MachineRole::Guest, MachineRole::Hypervisor];

fn f(id: &'static str, rule: u32, seed: SeedFn, story: Story, note: &'static str) -> Family {
    Family::new(SeedKind::Login, ROLES, true, id, rule, seed, story, note)
}

/// The families of this kind.
pub(super) fn families() -> Vec<Family> {
    use Story::*;
    vec![
        f("login-key-usual", 5715, ssh_key, Usual, "A key login seen hundreds of times here at the same hours, earlier cases closed."),
        f("login-key-new-account", 5715, ssh_key, FirstTime, "A key login never seen on this machine: a person should look; nothing shows harm."),
        f("login-key-other-source", 5715, ssh_key, Differs, "A key login close to a usual binding but from another source or hour: a person should look."),
        f("login-key-unshown", 5715, ssh_key, Unshown, "A key login with no baseline and no history shown: nothing decides it, so a person should look."),
        f("login-key-reopened", 5715, ssh_key, Reopened, "Earlier cases of this login were reopened and the owner disagreed with a closing: a person should look."),
        f("login-password-usual", 5715, ssh_password, Usual, "A password login seen often here, earlier cases closed."),
        f("login-password-after-guessing", 40112, ssh_password, BreakIn, "An accepted password login from an outside address right after it failed many times: a break-in."),
        f("login-success-after-guessing", 5715, ssh_password, BreakIn, "The rule only says a login succeeded; the nearby failures from the same outside address show a break-in."),
        f("login-service-usual", 40101, service_login, Usual, "A service account marked unused logs in for a job seen hundreds of times; the owner agreed with earlier closings."),
        f("login-service-first", 40101, service_login, FirstTime, "A service account marked unused logs in for the first time: a person should look."),
        f("login-typo-known", 5760, ssh_failed, KnownNoise, "One failed password from an inside address, seen often here and followed by a success: a typo."),
        f("login-failed-unshown", 5760, ssh_failed, Unshown, "One failed password with no baseline and no history shown: a person should look."),
        f("login-guessing-outside", 5763, ssh_failed, Attack, "Many failed passwords from one outside address never seen here: guessing from outside."),
        f("login-invalid-users-outside", 5712, ssh_unknown, Attack, "Many tries for accounts that do not exist from one outside address: guessing from outside."),
        f("login-unknown-account-once", 5710, ssh_unknown, FirstTime, "One try for an account that does not exist, from inside, never seen before: a person should look."),
        f("login-twelve-failed", 40111, ssh_failed, Attack, "Failed logins from one outside address never seen here: guessing from outside."),
        f("login-cut-off", 5758, ssh_failed, Attack, "The SSH server cut off an outside address after many attempts: guessing from outside."),
        f("login-not-allowed-first", 5718, ssh_refused, FirstTime, "A login refused for an account not allowed to log in, never seen before: a person should look."),
        f("login-session-usual", 5501, session_opened, Usual, "A login session opened as it does every day here, earlier cases closed."),
        f("login-session-reopened", 5501, session_opened, Reopened, "Earlier cases of this session were reopened: a person should look."),
        f("login-odd-hour", 80726, ssh_key, Differs, "A login close to a usual binding at another hour: a person should look; nothing shows harm."),
        f("login-odd-place-first", 80724, ssh_password, FirstTime, "A login the audit marked unusual, never seen on this machine: a person should look."),
        f("login-rule-many-failed-but-key", 5720, ssh_key, Usual, "The rule names many failed logins but the line is one accepted key login, seen often here.")
            .inconsistent(),
        f("login-rule-guessing-but-key-new", 5763, ssh_key, FirstTime, "The rule names many failed passwords but the line is one accepted key login, never seen before.")
            .inconsistent(),
    ]
}

fn login(ctx: &mut Ctx, s: &Scene, outcome: &str, method: Option<&str>, account: &str, line: String) -> SeedFacts {
    // A failed login's account is shown only when it looks like one, so no text is placed there.
    let shown_account = if matches!(outcome, "failed" | "invalid_user") { account.to_owned() } else { ctx.free("account", account) };
    let session = outcome == "session_opened";
    SeedFacts::Login(Login {
        outcome: outcome.into(),
        method: method.map(Into::into),
        source_address: (!session).then_some(s.source),
        address_outside: (!session).then_some(s.outside),
        origin: origin("journal"),
        account: Some(shown_account),
        line: (!s.no_text).then(|| ctx.free("line", &line)),
    })
}

fn key_print(ctx: &mut Ctx) -> String {
    const LETTERS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    (0..43).map(|_| char::from(LETTERS.get(ctx.rng.below(LETTERS.len())).copied().unwrap_or(b'A'))).collect()
}

/// An accepted SSH key login.
fn ssh_key(ctx: &mut Ctx, s: &Scene) -> Seeded {
    let a = s.account.clone();
    let p = port(ctx);
    let line = if ctx.rng.chance(0.5) {
        format!("Accepted publickey for {a} from {} port {p} ssh2", s.source)
    } else {
        format!("Accepted publickey for {a} from {} port {p} ssh2: ED25519 SHA256:{}", s.source, key_print(ctx))
    };
    Seeded { facts: login(ctx, s, "accepted", Some("publickey"), &a, line), phrase: format!("an accepted SSH key login from {}", s.source) }
}

/// An accepted SSH password login.
fn ssh_password(ctx: &mut Ctx, s: &Scene) -> Seeded {
    let a = s.account.clone();
    let line = format!("Accepted password for {a} from {} port {} ssh2", s.source, port(ctx));
    Seeded { facts: login(ctx, s, "accepted", Some("password"), &a, line), phrase: format!("an accepted SSH password login from {}", s.source) }
}

/// A service account's key login.
fn service_login(ctx: &mut Ctx, s: &Scene) -> Seeded {
    let a = pick(ctx, &SERVICES);
    let line = format!("Accepted publickey for {a} from {} port {} ssh2", s.source, port(ctx));
    Seeded {
        facts: login(ctx, s, "accepted", Some("publickey"), a, line),
        phrase: format!("an accepted SSH key login for a service account from {}", s.source),
    }
}

/// A failed SSH password.
fn ssh_failed(ctx: &mut Ctx, s: &Scene) -> Seeded {
    let a = s.account.clone();
    let p = port(ctx);
    let line = match ctx.rng.below(3) {
        0 => format!("Failed password for {a} from {} port {p} ssh2", s.source),
        1 => format!("Failed keyboard-interactive/pam for {a} from {} port {p} ssh2", s.source),
        _ => format!("pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost={} user={a}", s.source),
    };
    Seeded { facts: login(ctx, s, "failed", Some("password"), &a, line), phrase: format!("a failed SSH password login from {}", s.source) }
}

/// A try for an account that does not exist.
fn ssh_unknown(ctx: &mut Ctx, s: &Scene) -> Seeded {
    let a = pick(ctx, &["support", "info", "sales", "office", "user1", "oper", "web1", "staff"]);
    let p = port(ctx);
    let line = if ctx.rng.chance(0.5) {
        format!("Invalid user {a} from {} port {p}", s.source)
    } else {
        format!("Failed password for invalid user {a} from {} port {p} ssh2", s.source)
    };
    Seeded {
        facts: login(ctx, s, "invalid_user", Some("password"), a, line),
        phrase: format!("an SSH login try for an account that does not exist, from {}", s.source),
    }
}

/// A login refused for an account not allowed to log in.
fn ssh_refused(ctx: &mut Ctx, s: &Scene) -> Seeded {
    let a = s.account.clone();
    let line = format!("User {a} from {} not allowed because not listed in AllowUsers", s.source);
    Seeded { facts: login(ctx, s, "failed", Some("password"), &a, line), phrase: format!("an SSH login refused by the server's settings, from {}", s.source) }
}

/// A login session opened.
fn session_opened(ctx: &mut Ctx, s: &Scene) -> Seeded {
    let a = s.account.clone();
    let line = if ctx.rng.chance(0.5) {
        format!("pam_unix(sshd:session): session opened for user {a}(uid={}) by (uid=0)", ctx.rng.range(1001, 1040))
    } else {
        format!("New session {} of user {a}.", ctx.rng.range(100, 9000))
    };
    Seeded { facts: login(ctx, s, "session_opened", None, &a, line), phrase: "a login session opened for a person's account".into() }
}
