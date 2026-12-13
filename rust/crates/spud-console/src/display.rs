//! The display preference: Black & Ivory in one of three finishes and one of three accents, and
//! whether the background moves.
//!
//! No script runs on a console page, so the switches are plain links:
//! `GET /display?finish=dark&back=%2Fcase-list` answers 303 to `back` and sets one cookie,
//! `sg_display`, always written as exactly four words, `ivory.<finish>.<accent>.<motion>`
//! (`ivory.split.cobalt.on` is the default). Wave 37B (owner direction, 2026-12-13): Black & Ivory
//! is the only look; the Classic palettes and their `theme=` and `palette=` switches are gone.
//! A browser that still holds a Classic value (`dark.on`, `light.paused`, `dark.on.harvest`,
//! `device.paused.amethyst`, ...) is read into Black & Ivory rather than refused: `dark` is the
//! dark finish, `light` Warm Ivory Studio and `device` Obsidian Rail + Ivory; Harvest Gold is the
//! gold accent, Graphite pure ink, every other palette Cobalt; the motion is kept. The value is
//! rewritten in four words the next time a switch is pressed. The cookie is the browser's:
//! loading a page or following a switch writes nothing on the server, and the cookie carries no
//! authority. `back` must be a path on this console; anything else is refused. A cookie value
//! that is not one of the known forms is ignored whole and gives the default, Obsidian Rail +
//! Ivory with Cobalt, moving. `prefers-reduced-motion` always wins over the cookie: the
//! stylesheet only moves the background when the device allows motion *and* the page says
//! `data-motion="on"`.

use crate::error::{ConsoleError, Result};

/// The cookie's name.
pub const COOKIE: &str = "sg_display";
/// Longest `back` target accepted, after decoding.
pub const MAX_BACK: usize = 512;

/// Light or dark: never chosen on its own, always the finish's ([`Finish::theme`]). It is the
/// page's `data-theme` word and its `color-scheme`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Theme {
    /// Obsidian & Ivory Dark.
    Dark,
    /// Obsidian Rail + Ivory and Warm Ivory Studio.
    Light,
}

impl Theme {
    /// The `data-theme` and `color-scheme` word.
    pub const fn word(self) -> &'static str {
        match self {
            Theme::Dark => "dark",
            Theme::Light => "light",
        }
    }
}

/// Whether the background moves.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Motion {
    /// Live: moves, unless the device asks for reduced motion.
    #[default]
    On,
    /// Still.
    Paused,
}

impl Motion {
    /// Both, in the order the picker shows them.
    pub const ALL: [Motion; 2] = [Motion::On, Motion::Paused];

    /// The cookie, query and `data-motion` word.
    pub const fn word(self) -> &'static str {
        match self {
            Motion::On => "on",
            Motion::Paused => "paused",
        }
    }

    /// Its name on the picker.
    pub const fn name(self) -> &'static str {
        match self {
            Motion::On => "Live",
            Motion::Paused => "Paused",
        }
    }

    fn parse(word: &str) -> Option<Self> {
        Motion::ALL.into_iter().find(|m| m.word() == word)
    }
}

/// The surface of Black & Ivory (Wave 31): which side is obsidian and which is ivory.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Finish {
    /// An obsidian rail beside an ivory workspace (the default).
    #[default]
    Split,
    /// Obsidian rail and obsidian workspace, ivory type.
    Dark,
    /// A warm ivory rail beside an ivory workspace.
    Studio,
}

impl Finish {
    /// Every finish, in the order the picker shows them.
    pub const ALL: [Finish; 3] = [Finish::Split, Finish::Dark, Finish::Studio];

    /// The cookie, query and `data-finish` word.
    pub const fn word(self) -> &'static str {
        match self {
            Finish::Split => "split",
            Finish::Dark => "dark",
            Finish::Studio => "studio",
        }
    }

    /// Its name on the picker.
    pub const fn name(self) -> &'static str {
        match self {
            Finish::Split => "Obsidian Rail + Ivory",
            Finish::Dark => "Obsidian & Ivory Dark",
            Finish::Studio => "Warm Ivory Studio",
        }
    }

    /// One line on what it looks like.
    pub const fn about(self) -> &'static str {
        match self {
            Finish::Split => "A black rail beside an ivory workspace",
            Finish::Dark => "Black throughout, with ivory type",
            Finish::Studio => "A warm ivory rail beside an ivory workspace",
        }
    }

    /// The light or dark this finish is: Dark is dark, Split and Studio are light.
    pub const fn theme(self) -> Theme {
        match self {
            Finish::Dark => Theme::Dark,
            Finish::Split | Finish::Studio => Theme::Light,
        }
    }

    /// The page's canvas, as the browser's bar colour (`theme-color` takes no OKLCH everywhere).
    pub const fn bar_color(self) -> &'static str {
        match self {
            Finish::Dark => "#0c0d0e",
            Finish::Split | Finish::Studio => "#f4f1ea",
        }
    }

    fn parse(word: &str) -> Option<Self> {
        Finish::ALL.into_iter().find(|f| f.word() == word)
    }
}

/// The accent of Black & Ivory: links, the current choice and the charts' marks.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Accent {
    /// Cobalt blue (the default).
    #[default]
    Cobalt,
    /// Harvest gold.
    Gold,
    /// Pure ink: the text colour itself.
    Ink,
}

impl Accent {
    /// Every accent, in the order the picker shows them.
    pub const ALL: [Accent; 3] = [Accent::Cobalt, Accent::Gold, Accent::Ink];

    /// The cookie, query and `data-accent` word.
    pub const fn word(self) -> &'static str {
        match self {
            Accent::Cobalt => "cobalt",
            Accent::Gold => "gold",
            Accent::Ink => "ink",
        }
    }

    /// Its name on the picker.
    pub const fn name(self) -> &'static str {
        match self {
            Accent::Cobalt => "Cobalt",
            Accent::Gold => "Harvest Gold",
            Accent::Ink => "Pure Ink",
        }
    }

    fn parse(word: &str) -> Option<Self> {
        Accent::ALL.into_iter().find(|a| a.word() == word)
    }
}

/// The choices together. The default is Obsidian Rail + Ivory with Cobalt, moving.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Display {
    /// The finish, which also sets light or dark.
    pub finish: Finish,
    /// The accent.
    pub accent: Accent,
    /// Moving or still.
    pub motion: Motion,
}

impl Display {
    /// Black & Ivory in `finish` and `accent`, moving or still.
    pub const fn new(finish: Finish, accent: Accent, motion: Motion) -> Self {
        Display { finish, accent, motion }
    }

    /// Light or dark: the finish's own.
    pub const fn theme(self) -> Theme {
        self.finish.theme()
    }

    /// Read `sg_display` from the request's `Cookie` header values. The first `sg_display`
    /// pair decides; a value that is neither `ivory` and exactly three more known words nor a
    /// known Classic value of two or three words gives the default.
    pub fn from_cookies<'a>(headers: impl IntoIterator<Item = &'a str>) -> Self {
        for header in headers {
            for pair in header.split(';') {
                let Some((name, value)) = pair.trim().split_once('=') else { continue };
                if name == COOKIE {
                    return Self::from_value(value).unwrap_or_default();
                }
            }
        }
        Self::default()
    }

    fn from_value(value: &str) -> Option<Self> {
        let mut words = value.split('.');
        let first = words.next()?;
        let display = if first == "ivory" {
            // Exactly `ivory.<finish>.<accent>.<motion>`, each word from its allowlist.
            let finish = Finish::parse(words.next()?)?;
            let accent = Accent::parse(words.next()?)?;
            let motion = Motion::parse(words.next()?)?;
            Display::new(finish, accent, motion)
        } else {
            Self::from_classic(first, words.next()?, words.next())?
        };
        if words.next().is_some() {
            return None;
        }
        Some(display)
    }

    /// A Classic value written before Wave 37B, `<theme>.<motion>[.<palette>]`, read into Black
    /// & Ivory. Each word must be one the Classic cookie could hold; anything else is `None`.
    fn from_classic(theme: &str, motion: &str, palette: Option<&str>) -> Option<Self> {
        let finish = match theme {
            "dark" => Finish::Dark,
            "light" => Finish::Studio,
            "device" => Finish::Split,
            _ => return None,
        };
        let accent = match palette {
            None | Some("sentinel" | "cobalt" | "amethyst") => Accent::Cobalt,
            Some("harvest") => Accent::Gold,
            Some("graphite") => Accent::Ink,
            Some(_) => return None,
        };
        Some(Display::new(finish, accent, Motion::parse(motion)?))
    }

    /// The cookie's value: always the four words `ivory.<finish>.<accent>.<motion>`.
    pub fn value(self) -> String {
        format!("ivory.{}.{}.{}", self.finish.word(), self.accent.word(), self.motion.word())
    }

    /// The `Set-Cookie` header. Not readable by scripts, sent on same-site navigation only,
    /// for every path, kept a year.
    pub fn set_cookie(self) -> String {
        format!("{COOKIE}={}; Path=/; Max-Age=31536000; SameSite=Lax; HttpOnly", self.value())
    }
}

/// One press of a switch: what changes, and the page to go back to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Change {
    /// A finish, if this link sets one.
    pub finish: Option<Finish>,
    /// An accent, if this link sets one.
    pub accent: Option<Accent>,
    /// A motion, if this link sets one.
    pub motion: Option<Motion>,
    /// A path on this console (already checked by [`same_origin_path`]).
    pub back: String,
}

impl Change {
    /// Parse `/display`'s query. Keys `finish`, `accent`, `motion` and `back` only, each at most
    /// once; at least one choice; `back` required and a console path. The Classic `theme` and
    /// `palette` keys are refused like any other unknown key.
    pub fn parse(query: &str) -> Result<Self> {
        let invalid = ConsoleError::invalid_query;
        let (mut finish, mut accent, mut motion, mut back) = (None, None, None, None);
        for pair in query.split('&') {
            let (key, value) = pair.split_once('=').ok_or_else(invalid)?;
            match key {
                "finish" if finish.is_none() => finish = Some(Finish::parse(value).ok_or_else(invalid)?),
                "accent" if accent.is_none() => accent = Some(Accent::parse(value).ok_or_else(invalid)?),
                "motion" if motion.is_none() => motion = Some(Motion::parse(value).ok_or_else(invalid)?),
                "back" if back.is_none() => back = Some(percent_decode(value).ok_or_else(invalid)?),
                _ => return Err(invalid()),
            }
        }
        if finish.is_none() && accent.is_none() && motion.is_none() {
            return Err(invalid());
        }
        let back = back.filter(|b| same_origin_path(b)).ok_or_else(|| ConsoleError::new(400, "invalid_back"))?;
        Ok(Change { finish, accent, motion, back })
    }

    /// The display after this change: what the link names, the rest kept.
    pub fn apply(&self, current: Display) -> Display {
        Display {
            finish: self.finish.unwrap_or(current.finish),
            accent: self.accent.unwrap_or(current.accent),
            motion: self.motion.unwrap_or(current.motion),
        }
    }
}

/// A path on this console: starts with one `/` (never `//` or `/\`, which a browser reads as
/// another host), at most [`MAX_BACK`] bytes, and only URL characters that cannot start a new
/// header line, a scheme or a fragment.
pub fn same_origin_path(target: &str) -> bool {
    let bytes = target.as_bytes();
    bytes.first() == Some(&b'/')
        && !matches!(bytes.get(1), Some(b'/' | b'\\'))
        && bytes.len() <= MAX_BACK
        && bytes.iter().all(|b| b.is_ascii_alphanumeric() || b"-._~/?=&%+".contains(b))
}

/// The page a switch on this request should come back to: the path, with the query when it
/// is plain enough to be a `back` target, else the path alone, else `/`.
pub fn here(path: &str, query: Option<&str>) -> String {
    let with_query = match query {
        Some(q) if !q.is_empty() => format!("{path}?{q}"),
        _ => path.to_owned(),
    };
    [with_query, path.to_owned()].into_iter().find(|t| same_origin_path(t)).unwrap_or_else(|| "/".to_owned())
}

/// The switch link that sets `key=value` and comes back to `back`.
pub fn link(key: &str, value: &str, back: &str) -> String {
    format!("/display?{key}={value}&back={}", percent_encode(back))
}

/// Percent-encode everything but unreserved characters (a `back` value in a link).
pub fn percent_encode(text: &str) -> String {
    let mut out = String::with_capacity(text.len() * 3);
    for b in text.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
            out.push(char::from(b));
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn percent_decode(text: &str) -> Option<String> {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while let Some(&b) = bytes.get(i) {
        if b == b'%' {
            let hex = std::str::from_utf8(bytes.get(i + 1..i + 3)?).ok()?;
            out.push(u8::from_str_radix(hex, 16).ok()?);
            i += 3;
        } else {
            out.push(b);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}


#[cfg(test)]
mod tests {
    use super::*;

    fn read(value: &str) -> Display {
        Display::from_cookies([format!("{COOKIE}={value}").as_str()])
    }

    /// Wave 37B: all eighteen Black & Ivory choices (3 finishes, 3 accents, 2 motions) write four
    /// words and read back, with the finish's own light or dark.
    #[test]
    fn every_black_and_ivory_choice_round_trips() {
        let mut seen = 0;
        for finish in Finish::ALL {
            for accent in Accent::ALL {
                for motion in Motion::ALL {
                    let d = Display::new(finish, accent, motion);
                    assert_eq!(d.value(), format!("ivory.{}.{}.{}", finish.word(), accent.word(), motion.word()));
                    assert_eq!(d.theme(), if finish == Finish::Dark { Theme::Dark } else { Theme::Light });
                    assert_eq!(Display::from_cookies([format!("x=1; {COOKIE}={}", d.value()).as_str()]), d);
                    assert_eq!(Display::from_cookies([d.set_cookie().split(';').next().unwrap()]), d);
                    assert_eq!(d.set_cookie(), format!("sg_display={}; Path=/; Max-Age=31536000; SameSite=Lax; HttpOnly", d.value()));
                    seen += 1;
                }
            }
        }
        assert_eq!(seen, 18);
        assert_eq!(Finish::ALL.map(Finish::word), ["split", "dark", "studio"]);
        assert_eq!(Finish::ALL.map(Finish::name), ["Obsidian Rail + Ivory", "Obsidian & Ivory Dark", "Warm Ivory Studio"]);
        assert_eq!(Accent::ALL.map(Accent::word), ["cobalt", "gold", "ink"]);
        assert_eq!(Accent::ALL.map(Accent::name), ["Cobalt", "Harvest Gold", "Pure Ink"]);
        assert_eq!(Motion::ALL.map(Motion::name), ["Live", "Paused"]);
        // The default is Obsidian Rail + Ivory with Cobalt, moving, written as the four words.
        assert_eq!(Display::default(), Display::new(Finish::Split, Accent::Cobalt, Motion::On));
        assert_eq!(Display::default().value(), "ivory.split.cobalt.on");
        assert_eq!(Display::default().theme(), Theme::Light);
        assert_eq!(Display::from_cookies(["a=b"]), Display::default());
    }

    /// Wave 37B: a Classic cookie a browser still holds is read into Black & Ivory, never refused:
    /// dark is the dark finish, light Warm Ivory Studio, device Obsidian Rail + Ivory; Harvest is
    /// gold, Graphite ink, every other palette Cobalt; the motion is kept.
    #[test]
    fn a_classic_cookie_is_read_into_black_and_ivory() {
        use {Accent::*, Finish::*, Motion::*};
        for (value, want) in [
            ("dark.on", Display::new(Dark, Cobalt, On)),
            ("dark.paused", Display::new(Dark, Cobalt, Paused)),
            ("light.on", Display::new(Studio, Cobalt, On)),
            ("light.paused", Display::new(Studio, Cobalt, Paused)),
            ("device.on", Display::new(Split, Cobalt, On)),
            ("device.paused", Display::new(Split, Cobalt, Paused)),
            ("dark.on.harvest", Display::new(Dark, Gold, On)),
            ("light.on.graphite", Display::new(Studio, Ink, On)),
            ("device.on.amethyst", Display::new(Split, Cobalt, On)),
            ("device.paused.amethyst", Display::new(Split, Cobalt, Paused)),
            ("dark.on.sentinel", Display::new(Dark, Cobalt, On)),
            ("light.paused.cobalt", Display::new(Studio, Cobalt, Paused)),
            ("device.paused.harvest", Display::new(Split, Gold, Paused)),
            ("dark.paused.graphite", Display::new(Dark, Ink, Paused)),
        ] {
            assert_eq!(read(value), want, "{value}");
            // A switch pressed from it writes the four Black & Ivory words.
            assert_eq!(read(value).value(), want.value(), "{value}");
            assert_eq!(want.value().split('.').count(), 4);
        }
        // Every Classic theme, motion and palette word maps; nothing is lost on the way.
        for theme in ["dark", "light", "device"] {
            for motion in ["on", "paused"] {
                for palette in ["", ".sentinel", ".harvest", ".cobalt", ".amethyst", ".graphite"] {
                    let d = read(&format!("{theme}.{motion}{palette}"));
                    assert_eq!(d.motion.word(), motion, "{theme}.{motion}{palette}");
                    assert_ne!(Display::from_value(&format!("{theme}.{motion}{palette}")), None, "{theme}.{motion}{palette}");
                }
            }
        }
    }

    /// Anything that is not one of the known forms is the default, whole.
    #[test]
    fn a_malformed_cookie_is_ignored_whole() {
        for bad in [
            "light", "light.", ".on", "light.on.x", "LIGHT.on", "light.off", "blue.on", "light%2Eon", " light.on",
            "light.on.", "light.on.HARVEST", "light.on.harvest.x", "light.on.sentinel.", ".on.harvest", "light..harvest",
            "light.on.ruby", "harvest.on.light", "light.on. harvest", "light.on.cobalt\u{0}", "dark.on.gold", "dark.on.ink",
            "ivory", "ivory.", "ivory.split", "ivory.split.cobalt", "ivory.split.cobalt.", "ivory.split.cobalt.on.",
            "ivory.split.cobalt.on.x", "ivory..cobalt.on", "ivory.split..on", "ivory.split.cobalt.off", "ivory.split.ruby.on",
            "ivory.matte.cobalt.on", "IVORY.split.cobalt.on", "ivory.Split.cobalt.on", "ivory.split.Cobalt.on", "ivory.split.cobalt.ON",
            "ivory%2Esplit.cobalt.on", "ivory.split%2Ecobalt.on", "ivory.split.cobalt.on%00", " ivory.split.cobalt.on",
            "ivory.cobalt.split.on", "ivory.on.split.cobalt", "dark.ivory.split.cobalt", "ivory.dark.on",
            "ivory.split.harvest.on", "ivory.split.sentinel.on", "dark.on.cobalt.split", "light.on.harvest.ivory", "", "<script>",
        ] {
            assert_eq!(read(bad), Display::default(), "{bad:?}");
        }
        // The cookie header trims around each pair; the value itself takes no space.
        assert_eq!(Display::from_value("ivory.split.cobalt.on "), None);
        assert_eq!(Display::from_value("ivory.split.cobalt.on"), Some(Display::default()));
        // The first sg_display decides, even when it is invalid; other cookies are ignored.
        assert_eq!(Display::from_cookies([format!("{COOKIE}=bad; {COOKIE}=dark.on").as_str()]), Display::default());
        assert_eq!(Display::from_cookies([format!("{COOKIE}=ivory.x.cobalt.on; {COOKIE}=ivory.dark.cobalt.on").as_str()]), Display::default());
        assert_eq!(Display::from_cookies(["sg_displayx=dark.on", "x=1"]), Display::default());
    }

    /// A switch changes what it names and keeps the rest; the Classic keys are refused.
    #[test]
    fn a_switch_changes_only_what_it_names_and_a_classic_one_is_refused() {
        let parse = |q: &str| Change::parse(q).unwrap();
        let d = Display::new(Finish::Studio, Accent::Ink, Motion::On);
        assert_eq!(parse("finish=dark&back=%2F").apply(d), Display::new(Finish::Dark, Accent::Ink, Motion::On));
        assert_eq!(parse("accent=cobalt&back=%2F").apply(d), Display::new(Finish::Studio, Accent::Cobalt, Motion::On));
        assert_eq!(parse("motion=paused&back=%2F").apply(d), Display::new(Finish::Studio, Accent::Ink, Motion::Paused));
        assert_eq!(parse("finish=split&accent=gold&motion=paused&back=%2F").apply(d), Display::new(Finish::Split, Accent::Gold, Motion::Paused));
        // The canonical links, and their round trip.
        assert_eq!(link("finish", "split", "/setup"), "/display?finish=split&back=%2Fsetup");
        assert_eq!(link("accent", "gold", "/settings?tab=theme"), "/display?accent=gold&back=%2Fsettings%3Ftab%3Dtheme");
        assert_eq!(link("motion", "paused", "/settings?tab=theme"), "/display?motion=paused&back=%2Fsettings%3Ftab%3Dtheme");
        assert_eq!(
            parse(link("accent", "gold", "/settings?tab=theme").split_once('?').unwrap().1),
            Change { finish: None, accent: Some(Accent::Gold), motion: None, back: "/settings?tab=theme".into() }
        );
        let change = parse(link("finish", "dark", "/case-list?state=open&page=2").split_once('?').unwrap().1);
        assert_eq!(change, Change { finish: Some(Finish::Dark), accent: None, motion: None, back: "/case-list?state=open&page=2".into() });
        for (query, code) in [
            // Wave 37B: the Classic switches are gone.
            ("palette=sentinel&back=%2F", "invalid_query"),
            ("palette=harvest&back=%2F", "invalid_query"),
            ("theme=light&back=%2F", "invalid_query"),
            ("theme=dark&back=%2F", "invalid_query"),
            ("theme=device&back=%2F", "invalid_query"),
            ("finish=split&theme=dark&back=%2F", "invalid_query"),
            ("accent=gold&palette=harvest&back=%2F", "invalid_query"),
            ("motion=on&theme=light&back=%2F", "invalid_query"),
            ("theme=light", "invalid_query"),
            // The Black & Ivory keys, each once, each from its allowlist.
            ("finish=split&finish=dark&back=%2F", "invalid_query"),
            ("accent=gold&accent=ink&back=%2F", "invalid_query"),
            ("motion=on&motion=paused&back=%2F", "invalid_query"),
            ("finish=Split&back=%2F", "invalid_query"),
            ("finish=&back=%2F", "invalid_query"),
            ("finish=matte&back=%2F", "invalid_query"),
            ("accent=harvest&back=%2F", "invalid_query"),
            ("accent=gold%00&back=%2F", "invalid_query"),
            ("motion=off&back=%2F", "invalid_query"),
            ("finish%3Dsplit&back=%2F", "invalid_query"),
            ("finish=split&back=%2F&look=ivory", "invalid_query"),
            ("finish=split&back=%2F&back=%2Fx", "invalid_query"),
            ("finish=split&back=%2F&extra=1", "invalid_query"),
            ("finish=split&back=%2", "invalid_query"),
            ("finish=split&back=%FF", "invalid_query"),
            ("finish&back=%2F", "invalid_query"),
            ("back=%2F", "invalid_query"),
            ("", "invalid_query"),
            ("finish=split", "invalid_back"),
            ("accent=gold&back=%2F%2Fevil.example", "invalid_back"),
            ("motion=on&back=https%3A%2F%2Fevil.example", "invalid_back"),
            ("finish=dark&back=%2F%0D%0ASet-Cookie", "invalid_back"),
            ("finish=dark&back=evil", "invalid_back"),
            ("finish=dark&back=%2Fa%23frag", "invalid_back"),
        ] {
            assert_eq!(Change::parse(query).unwrap_err().code(), code, "{query}");
        }
    }

    #[test]
    fn back_must_be_a_path_on_this_console() {
        for good in ["/", "/case-list?page=2", "/cases/evt-abc", "/traffic?ip=192.0.2.1&port=443", "/a%20b"] {
            assert!(same_origin_path(good), "{good}");
        }
        for bad in [
            "", "x", "//evil.example", "/\\evil.example", "https://evil.example", "http:/x", "/\r\nSet-Cookie: x",
            "/a b", "/a#frag", "/<script>", "/a\"b", "javascript:alert(1)", "\\\\evil", "/a\tb",
        ] {
            assert!(!same_origin_path(bad), "{bad:?}");
        }
        assert!(!same_origin_path(&format!("/{}", "a".repeat(MAX_BACK))));
    }

    #[test]
    fn here_keeps_a_plain_query_and_drops_a_strange_one() {
        assert_eq!(here("/case-list", Some("page=2")), "/case-list?page=2");
        assert_eq!(here("/", Some("<x>")), "/");
        assert_eq!(here("/sensors", None), "/sensors");
        assert_eq!(here("//evil", None), "/");
    }
}
