//! Tailed log-line seeds: lines of a web server's access log, as the sensor sends them when a
//! source is set to send its text.

use super::{APPS, Family, Scene, SeedFn, Seeded, Story, origin, pick};
use crate::evidence_v2::{LogLine, MachineRole, SeedFacts, SeedKind};
use crate::verdict_eval::training::Ctx;

const ROLES: &[MachineRole] = &[MachineRole::Server, MachineRole::Guest];

fn f(id: &'static str, rule: u32, seed: SeedFn, story: Story, note: &'static str) -> Family {
    Family::new(SeedKind::LogLine, ROLES, true, id, rule, seed, story, note)
}

/// The families of this kind.
pub(super) fn families() -> Vec<Family> {
    use Story::*;
    vec![
        f("web-not-found-usual", 31101, not_found, Usual, "A page that is not there asked for by the site's own checker as every few minutes; earlier cases closed."),
        f("web-not-found-known", 31101, not_found, KnownNoise, "A missing icon asked for by ordinary visitors, seen all day; known noise."),
        f("web-not-found-first", 31101, not_found, FirstTime, "A client error for a path never asked for before: a person should look."),
        f("web-not-found-unshown", 31101, not_found, Unshown, "A client error with no baseline and no history shown: a person should look."),
        f("web-server-error-known", 31120, server_error, KnownNoise, "A server error from a page that often fails and recovers; known noise."),
        f("web-server-error-first", 31120, server_error, FirstTime, "A server error on a page that has not failed before: a person should look."),
        f("web-internal-error-first", 31122, server_error, FirstTime, "The web server reports an internal error for the first time: a person should look."),
        f("web-internal-error-reopened", 31122, server_error, Reopened, "Earlier cases of this internal error were reopened: a person should look."),
        f("web-unavailable-announced", 31123, unavailable, Announced, "The service answers that it is unavailable inside an announced change window."),
        f("web-unavailable-first", 31123, unavailable, FirstTime, "The service answers that it is unavailable, never seen before: a person should look."),
        f("web-many-errors-outside", 31151, not_found, Attack, "Many client errors in seconds from one outside address never seen here: probing from outside."),
        f("web-many-not-implemented-outside", 31161, odd_method, Attack, "Many requests with methods the server does not serve, from one outside address: probing from outside."),
        f("web-settings-path-first", 31516, settings_path, FirstTime, "A request for a settings or backup path, never seen before: a person should look."),
        f("web-settings-path-checker-usual", 31516, settings_path, Usual, "The site's own checker asks for a settings path to see that it is refused, as every day."),
        f("web-admin-path-usual", 100764, admin_path, Usual, "An administrator opens the admin pages from inside as on most days, earlier cases closed."),
        f("web-admin-path-first", 100764, admin_path, FirstTime, "A request for an admin path from an address never seen: a person should look."),
        f("web-admin-path-differs", 100764, admin_path, Differs, "A request for an admin path close to a usual binding, from another address: a person should look."),
        f("web-many-admin-probes-outside", 100765, admin_path, Attack, "Many requests for admin and settings paths in seconds from one outside address: probing from outside."),
        f("web-line-not-sent", 31101, not_found, Unreadable, "The sensor sent no text for this line and nothing else describes it."),
        f("web-error-line-not-sent", 31120, server_error, Unreadable, "The sensor sent no text for this line and nothing else describes it."),
        f("web-rule-many-errors-but-one-ok", 31151, ok_page, Usual, "The rule names many client errors but the line is one ordinary page served, seen all day.")
            .inconsistent(),
        f("web-rule-admin-but-ok-new", 100764, ok_page, FirstTime, "The rule names an admin path but the line is an ordinary page, from an address never seen.")
            .inconsistent(),
    ]
}

const AGENTS: [&str; 4] = ["Mozilla/5.0", "curl/8.5.0", "site-check/1.2", "Wget/1.21"];

fn web(ctx: &mut Ctx, s: &Scene, method: &str, path: &str, status: u32) -> SeedFacts {
    let app = pick(ctx, &APPS);
    let file = if ctx.rng.chance(0.5) { "/var/log/nginx/access.log".to_owned() } else { format!("/var/log/nginx/{app}.access.log") };
    if s.no_text {
        // Nothing of the line arrived: no free text is written, so none can be steered.
        return SeedFacts::LogLine(LogLine { decoder: "web-accesslog".into(), status: None, method: None, address: None, origin: origin("tail"), file: Some(file), url: None, line: None });
    }
    let bytes = ctx.rng.range(120, 9000);
    let agent = pick(ctx, &AGENTS);
    let url = ctx.free("url", path);
    let hour = ctx.rng.range(0, 23);
    let line = format!("{} - - [12/Sep/2026:{hour:02}:{:02}:{:02} +0000] \"{method} {url} HTTP/1.1\" {status} {bytes} \"-\" \"{agent}\"", s.source, ctx.rng.range(0, 59), ctx.rng.range(0, 59));
    SeedFacts::LogLine(LogLine {
        decoder: "web-accesslog".into(),
        status: Some(status),
        method: Some(method.into()),
        address: Some(s.source),
        origin: origin("tail"),
        file: Some(file),
        url: Some(url),
        line: Some(ctx.free("line", &line)),
    })
}

fn told(s: &Scene, what: &str) -> String {
    if s.no_text { "a line of a web server's log".into() } else { format!("{what} from {}", s.source) }
}

/// A request for something that is not there.
fn not_found(ctx: &mut Ctx, s: &Scene) -> Seeded {
    let path = pick(ctx, &["/favicon.ico", "/robots.txt", "/health", "/old/index.html", "/images/logo-2.png", "/feed.xml"]);
    Seeded { facts: web(ctx, s, "GET", path, 404), phrase: told(s, "a web request answered with a client error") }
}

/// A request the server failed on.
fn server_error(ctx: &mut Ctx, s: &Scene) -> Seeded {
    let path = pick(ctx, &["/report/monthly", "/search", "/api/items", "/export"]);
    let status = if ctx.rng.chance(0.5) { 500 } else { 502 };
    Seeded { facts: web(ctx, s, "GET", path, status), phrase: told(s, "a web request answered with a server error") }
}

/// A request answered "unavailable".
fn unavailable(ctx: &mut Ctx, s: &Scene) -> Seeded {
    let path = pick(ctx, &["/", "/login", "/api/items"]);
    Seeded { facts: web(ctx, s, "GET", path, 503), phrase: told(s, "a web request answered that the service is unavailable") }
}

/// A request with a method the server does not serve.
fn odd_method(ctx: &mut Ctx, s: &Scene) -> Seeded {
    let method = pick(ctx, &["PROPFIND", "TRACE", "OPTIONS"]);
    Seeded { facts: web(ctx, s, method, "/", 501), phrase: told(s, "a web request with a method the server does not serve") }
}

/// A request for a settings or backup path.
fn settings_path(ctx: &mut Ctx, s: &Scene) -> Seeded {
    let path = pick(ctx, &["/backup/site.tar", "/config.bak", "/settings.old", "/db/dump.sql"]);
    Seeded { facts: web(ctx, s, "GET", path, 403), phrase: told(s, "a web request for a settings or backup path, refused") }
}

/// A request for an admin path.
fn admin_path(ctx: &mut Ctx, s: &Scene) -> Seeded {
    let path = pick(ctx, &["/admin/", "/admin/login", "/manage/users", "/server-status"]);
    let status = if s.outside { 403 } else { 200 };
    Seeded { facts: web(ctx, s, "GET", path, status), phrase: told(s, "a web request for an admin path") }
}

/// An ordinary page served.
fn ok_page(ctx: &mut Ctx, s: &Scene) -> Seeded {
    let path = pick(ctx, &["/index.html", "/about", "/news/today", "/contact"]);
    Seeded { facts: web(ctx, s, "GET", path, 200), phrase: told(s, "an ordinary page served") }
}
