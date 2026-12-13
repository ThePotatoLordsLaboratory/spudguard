//! Every setting the system has, as the Settings page shows it (`UI-DESIGN.md` section 3,
//! "Settings").
//!
//! The manager hands its settings to the console through [`crate::live::LiveSource::settings`]
//! (the live console) or [`SettingsSource`] (the offline console). Both answer
//! [`SETTINGS_NOT_SUPPLIED`] by default, so a reader that does not supply them keeps compiling
//! unchanged and the page says they are not supplied.
//!
//! What a reader supplies is plain data: groups ([`Group`], always in the same order), each a list
//! of [`Setting`]s with a stable id, the key's name where it is kept, a plain name, what it does,
//! the current value and the default **in words**, whether they differ, the allowed values,
//! whether a change needs a restart, whether it is one of the common ones and a caution where a
//! wrong value is dangerous. A secret is never a value: a setting marked [`Setting::secret`] is
//! shown only as "set" or "not set", whatever its value says.
//!
//! The console adds its own two settings (light or dark, motion: the display cookie of this
//! browser) and its own version; they are the only ones a person can change here.

use crate::display::{Display, Motion};
use crate::live::LiveReading;

/// The code a reader answers when it does not supply its settings.
pub const SETTINGS_NOT_SUPPLIED: &str = "settings_not_supplied";
/// The longest search the page takes, in characters; a longer one is cut.
pub const MAX_QUERY_CHARS: usize = 64;
/// Lines "The ones that matter most" shows, at most.
pub const MAX_TOP_LINES: usize = 9;
/// Longest value, name or sentence shown from a reader, in characters.
pub const MAX_WORDS_CHARS: usize = 300;

/// The groups of "All settings", in the order the page shows them.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Group {
    /// The machines the site names, their sensors and how they are watched.
    Machines,
    /// The inputs the manager reads besides its sensors.
    Inputs,
    /// How cases are made, and closed without a person.
    Cases,
    /// The models that review cases: front line, second line, the big model.
    Models,
    /// What the system may do on its own, per action.
    Actions,
    /// Phone messages and the daily message.
    Messages,
    /// How long things are kept and how much room they may take.
    Keeping,
    /// Who may sign in and from where.
    Access,
    /// Light or dark, motion: this browser's own choices.
    Display,
    /// Versions, the build, the site file's digest.
    About,
}

impl Group {
    /// Every group, in order.
    pub const ALL: [Group; 10] = [
        Group::Machines,
        Group::Inputs,
        Group::Cases,
        Group::Models,
        Group::Actions,
        Group::Messages,
        Group::Keeping,
        Group::Access,
        Group::Display,
        Group::About,
    ];

    /// Its id in a page address (`?open=models`) and an anchor (`#group-models`).
    pub const fn id(self) -> &'static str {
        match self {
            Group::Machines => "machines",
            Group::Inputs => "inputs",
            Group::Cases => "cases",
            Group::Models => "models",
            Group::Actions => "actions",
            Group::Messages => "messages",
            Group::Keeping => "keeping",
            Group::Access => "access",
            Group::Display => "display",
            Group::About => "about",
        }
    }

    /// Its heading.
    pub const fn name(self) -> &'static str {
        match self {
            Group::Machines => "Machines and sensors",
            Group::Inputs => "Inputs",
            Group::Cases => "Cases and closing",
            Group::Models => "Models",
            Group::Actions => "Actions",
            Group::Messages => "Messages",
            Group::Keeping => "Keeping and storage",
            Group::Access => "Sign-in and access",
            Group::Display => "Display",
            Group::About => "About this build",
        }
    }

    /// What the group holds, in one sentence.
    pub const fn says(self) -> &'static str {
        match self {
            Group::Machines => "The machines your site file names, the sensors on them and how they are watched.",
            Group::Inputs => "What the manager reads besides its sensors, and how it reads it.",
            Group::Cases => "How records become cases, and when a case may be closed without you.",
            Group::Models => "The models that read cases and advise. Their answers decide nothing by themselves.",
            Group::Actions => "What the system may do on its own, one action at a time, and where it never may.",
            Group::Messages => "Messages to your phone, and the daily message.",
            Group::Keeping => "How long evidence and cases are kept, and how much room they may take.",
            Group::Access => "Who may open the console, and how.",
            Group::Display => "How this console looks in this browser. These three you can change here.",
            Group::About => "Which build is running, and which site file it read.",
        }
    }

    /// The group with this id.
    pub fn from_id(id: &str) -> Option<Group> {
        Group::ALL.into_iter().find(|g| g.id() == id)
    }
}

/// The three model lines (`docs`: front line, second line, the big model). The Models group
/// always leaves room for all three and says which exist.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ModelLine {
    /// The first pass, with probabilities.
    Front,
    /// The second opinion.
    Second,
    /// The big model, for the hardest cases.
    Big,
}

impl ModelLine {
    /// Every line, in order.
    pub const ALL: [ModelLine; 3] = [ModelLine::Front, ModelLine::Second, ModelLine::Big];

    /// Its heading.
    pub const fn name(self) -> &'static str {
        match self {
            ModelLine::Front => "Front line",
            ModelLine::Second => "Second line",
            ModelLine::Big => "The big model",
        }
    }

    /// What it does, in one sentence.
    pub const fn says(self) -> &'static str {
        match self {
            ModelLine::Front => "The first model to read a case. It answers with how likely each reading is.",
            ModelLine::Second => "A second opinion on the cases the front line is unsure about.",
            ModelLine::Big => "A larger model for the hardest cases, when the model host is free.",
        }
    }
}

/// Where a setting is kept, so the page can say where an operator changes it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Place {
    /// The site file, read once when the manager starts.
    SiteFile,
    /// The health checker's own settings file.
    WatchFile,
    /// The command that starts the manager.
    CommandLine,
    /// Built into this build: changed only by a new build.
    BuiltIn,
    /// This console, in this browser (the display cookie).
    Browser,
    /// The console's own settings file, read when the console starts.
    ConsoleFile,
}

impl Place {
    /// Where it is kept, in words.
    pub const fn words(self) -> &'static str {
        match self {
            Place::SiteFile => "the site file",
            Place::WatchFile => "the health checker's settings file",
            Place::CommandLine => "the command that starts the manager",
            Place::BuiltIn => "built into this build",
            Place::Browser => "this browser",
            Place::ConsoleFile => "the console's own settings file",
        }
    }
}

/// Whether a switch makes the system act: off, in trial (decisions recorded, nothing done), or
/// for real. Set on the settings that turn closing or an action on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Acting {
    /// Off: nothing is decided.
    Off,
    /// In trial: decided and recorded, nothing done.
    Trial,
    /// For real.
    ForReal,
}

/// A value in words.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Value {
    /// The value, in plain words (a number with its unit, "on", a time with its zone).
    Words(String),
    /// Not set: the setting is absent and nothing stands in for it.
    NotSet,
}

/// One setting.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Setting {
    /// A stable id, the same across builds (`review.max_per_hour`).
    pub id: String,
    /// The key's name where it is kept (`[review] max_per_hour`, `--hot-hours`).
    pub key: String,
    /// Where it is kept.
    pub place: Place,
    /// Its plain name.
    pub name: String,
    /// What it does, in one or two plain sentences.
    pub what: String,
    /// The value in force.
    pub value: Value,
    /// The default.
    pub default: Value,
    /// Whether the value in force differs from the default.
    pub differs: bool,
    /// The values or range allowed, in words.
    pub allowed: Option<String>,
    /// Whether a change takes effect only when the manager restarts.
    pub restart: bool,
    /// One of the common ones, shown at the top.
    pub common: bool,
    /// What a wrong value could do, where it is dangerous.
    pub caution: Option<String>,
    /// A secret: shown only as "set" or "not set", never its value.
    pub secret: bool,
    /// For a switch of closing or an action: off, in trial or for real.
    pub acting: Option<Acting>,
    /// For a model setting: the line it belongs to.
    pub line: Option<ModelLine>,
    /// Whether, and within what, the manager takes a change of it from the console. Shown as a
    /// form only for a setting of [`crate::changes::CHANGEABLE`], whatever a reader says.
    pub change: Option<Changeable>,
    /// The newest change asked for from the console and what became of it.
    pub last_change: Option<LastChange>,
}

/// How the manager takes a change of a setting from the console.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Changeable {
    /// The value in force as a code (a number, `not_set` or `not_known`): what a request must
    /// name as its old value.
    pub current: String,
    /// The lowest value the manager takes.
    pub min: u32,
    /// The highest value the manager takes (a budget: up to its line's ceiling, 3,600 an hour;
    /// the site file's number is where it starts, Wave 34B).
    pub max: u32,
}

/// The newest change asked for from the console, as the manager recorded it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LastChange {
    /// Its place in the change inbox.
    pub seq: u64,
    /// When it was asked (Unix seconds).
    pub asked_at: i64,
    /// When the manager decided it, if it has.
    pub decided_at: Option<i64>,
    /// The value it was asked to change from (a code).
    pub from: String,
    /// The value asked for (a code).
    pub to: String,
    /// `checking`, `applied`, `refused:<why>` or `rolled_back:<why>`.
    pub outcome: String,
}

impl LastChange {
    /// The outcome in words: "applied", "refused: the value in force had changed", ...
    pub fn outcome_words(&self) -> String {
        let why = |code: &str| -> &'static str {
            match code {
                "not_allowed" => "this setting cannot be changed from the console",
                "out_of_range" => "the value is outside what the manager takes",
                "stale" => "the value in force had changed since the page was drawn",
                "not_on" => "what it belongs to is not switched on",
                "invalid" => "the settings it would make were not valid",
                "write_failed" => "the manager could not write its file",
                "unhealthy" => "the manager was not healthy after it",
                "not_settled" => "the manager did not settle in time",
                "restarted" => "the manager restarted before it settled",
                "admin_unlock_required" => "it was not asked under an admin unlock",
                "admin_unlock_expired" => "the admin unlock had ended before the manager took it",
                "admin_sign_in_stale" => "the sign-in behind it was more than 14 days old",
                "admin_unlock_revoked" => "the admin unlock was locked or signed out before the manager took it",
                "admin_request_stale" => "it waited too long for the manager, or was dated ahead of its clock",
                "mode_switches_off" => "the site file takes no switch of the modes from the console",
                "model_changes_off" => "the site file takes no choice of model from the console",
                "layer_toggles_off" => "the site file takes no switch of a layer from the console",
                "external_models_off" => "the site file allows no model outside",
                "model_keys_off" => "the site file names no folder for a model's key",
                "profile_not_usable" => "that profile cannot fill this line",
                "endpoint_refused" => "that address cannot be used",
                "key_mismatch" => "the saved key is not the one that was asked for",
                "model_fault" => "the model could not be used",
                _ => "another reason",
            }
        };
        match self.outcome.split_once(':') {
            None if self.outcome == "applied" => "applied".to_owned(),
            None if self.outcome == "checking" => "being checked by the manager".to_owned(),
            Some(("refused", c)) => format!("refused: {}", why(c)),
            Some(("rolled_back", c)) => format!("put back: {}", why(c)),
            _ => "an outcome this console has no words for".to_owned(),
        }
    }
}

impl Setting {
    /// The value as the page may show it: a secret only as "set" or "not set".
    pub fn shown(&self, value: &Value) -> String {
        match (value, self.secret) {
            (Value::Words(_), true) => "set".to_owned(),
            (Value::NotSet, true) => "not set".to_owned(),
            (Value::Words(w), false) => crate::views::safe_text(w, MAX_WORDS_CHARS),
            (Value::NotSet, false) => "not set".to_owned(),
        }
    }
}

/// One group with its settings.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GroupSettings {
    /// Which group.
    pub group: Group,
    /// Its settings, in the order the reader gives them.
    pub settings: Vec<Setting>,
}

/// Every setting a reader supplies.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Settings {
    /// The groups. A group the reader leaves out has no settings; a group given twice is
    /// joined.
    pub groups: Vec<GroupSettings>,
}

impl Settings {
    /// The settings of one group, the reader's in its order.
    pub fn of(&self, group: Group) -> Vec<&Setting> {
        self.groups.iter().filter(|g| g.group == group).flat_map(|g| &g.settings).collect()
    }

    /// How many settings, in all.
    pub fn count(&self) -> usize {
        self.groups.iter().map(|g| g.settings.len()).sum()
    }
}

/// What the offline console reads its settings from.
pub trait SettingsSource: Send + Sync {
    /// Every setting, or [`SETTINGS_NOT_SUPPLIED`].
    fn settings(&self) -> LiveReading<Settings> {
        LiveReading::Unavailable(SETTINGS_NOT_SUPPLIED)
    }

    /// A sample of the admin settings to show beside them, with nothing to press (the demo only).
    fn admin_sample(&self) -> Option<crate::model_control::ModelControl> {
        None
    }
}

impl SettingsSource for crate::sources::Unwired {}

/// One of the Settings page's own folds (Wave 30D): the cards that are not needed every day, each
/// closed until something in it is active or it is asked for with `?open=`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PageFold {
    /// Away, maintenance and quiet hours.
    Schedules,
    /// The program host's power and the fleet's sensor defaults.
    Resources,
    /// The routine drafts that wait for an admin.
    Drafts,
    /// "All settings": the search and every group.
    All,
}

impl PageFold {
    /// Every fold, in page order.
    pub const ALL: [PageFold; 4] = [PageFold::Schedules, PageFold::Resources, PageFold::Drafts, PageFold::All];

    /// Its name in `?open=`; none is also a group's.
    pub fn id(self) -> &'static str {
        match self {
            PageFold::Schedules => "schedules",
            PageFold::Resources => "resources",
            PageFold::Drafts => "drafts",
            PageFold::All => "all",
        }
    }

    /// The fold of that name.
    pub fn from_id(id: &str) -> Option<PageFold> {
        PageFold::ALL.into_iter().find(|f| f.id() == id)
    }

    /// Its anchor on the page.
    pub fn anchor(self) -> &'static str {
        match self {
            PageFold::Schedules => "fold-schedules",
            PageFold::Resources => "fold-resources",
            PageFold::Drafts => "fold-drafts",
            PageFold::All => "fold-all",
        }
    }
}

/// A category of the Settings page's two panes (Wave 31): `?tab=` names one. The page shows the
/// chosen one first; with an explicit tab the others are tucked away by the stylesheet, never by
/// the server, so a link to any card on the page still lands on it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SettingsTab {
    /// Operating mode: trial or live.
    Mode,
    /// Actions & Quarantine (Wave 35G): network hosts, the allowlist and the leases.
    Actions,
    /// This browser's look.
    Theme,
    /// Admin access.
    Admin,
    /// Sign-in on this device and the signed-in devices.
    Devices,
    /// Away, maintenance and quiet hours.
    Schedules,
    /// Resource limits.
    Resources,
    /// Pending routine drafts.
    Drafts,
    /// Every setting, with the search.
    All,
}

impl SettingsTab {
    /// Every category, in the order the page lists them.
    pub const ALL: [SettingsTab; 9] = [
        SettingsTab::Mode,
        SettingsTab::Actions,
        SettingsTab::Theme,
        SettingsTab::Admin,
        SettingsTab::Devices,
        SettingsTab::Schedules,
        SettingsTab::Resources,
        SettingsTab::Drafts,
        SettingsTab::All,
    ];

    /// Its word in `?tab=`.
    pub const fn word(self) -> &'static str {
        match self {
            SettingsTab::Mode => "mode",
            SettingsTab::Actions => "actions",
            SettingsTab::Theme => "theme",
            SettingsTab::Admin => "admin",
            SettingsTab::Devices => "devices",
            SettingsTab::Schedules => "schedules",
            SettingsTab::Resources => "resources",
            SettingsTab::Drafts => "drafts",
            SettingsTab::All => "all",
        }
    }

    /// Its name in the category list.
    pub const fn name(self) -> &'static str {
        match self {
            SettingsTab::Mode => "Operating mode",
            SettingsTab::Actions => "Actions & Quarantine",
            SettingsTab::Theme => "Theme",
            SettingsTab::Admin => "Admin & access",
            SettingsTab::Devices => "Devices",
            SettingsTab::Schedules => "Schedules",
            SettingsTab::Resources => "Resources",
            SettingsTab::Drafts => "Drafts",
            SettingsTab::All => "All settings",
        }
    }

    /// The category of that word.
    pub fn from_word(word: &str) -> Option<SettingsTab> {
        SettingsTab::ALL.into_iter().find(|t| t.word() == word)
    }

    /// The page's own fold this category is, if it is one.
    pub const fn fold(self) -> Option<PageFold> {
        match self {
            SettingsTab::Schedules => Some(PageFold::Schedules),
            SettingsTab::Resources => Some(PageFold::Resources),
            SettingsTab::Drafts => Some(PageFold::Drafts),
            SettingsTab::All => Some(PageFold::All),
            _ => None,
        }
    }

    /// The category of one of the page's folds.
    pub const fn of_fold(fold: PageFold) -> SettingsTab {
        match fold {
            PageFold::Schedules => SettingsTab::Schedules,
            PageFold::Resources => SettingsTab::Resources,
            PageFold::Drafts => SettingsTab::Drafts,
            PageFold::All => SettingsTab::All,
        }
    }
}

/// The page's address: what to look for, and which group to open.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SettingsQuery {
    /// The search, trimmed and cut to [`MAX_QUERY_CHARS`]. Empty: no search.
    pub q: String,
    /// The group to open.
    pub open: Option<Group>,
    /// One of the page's own folds to open (`?open=schedules` and the like), when `open` names
    /// no group (Wave 30D).
    pub fold: Option<PageFold>,
    /// `admin_lock=queued`: the admin settings were locked here, and the manager is told so as
    /// soon as its change inbox takes it. Said once, on the page a lock comes back to; never kept
    /// in [`Self::href`].
    pub admin_lock_queued: bool,
    /// The category asked for with `?tab=` (Wave 31); `None` for a plain visit.
    pub tab: Option<SettingsTab>,
}

impl SettingsQuery {
    /// Read `q`, `open` and `admin_lock` from a query string, the first of each. `open` takes
    /// two kinds of name: a settings group's id (`machines`, `inputs`, `cases`, `models`,
    /// `actions`, `messages`, `keeping`, `access`, `display` or `about`; [`Group::from_id`]),
    /// which sets [`Self::open`], or one of the page's four folds (`schedules`, `resources`,
    /// `drafts` or `all`; [`PageFold::from_id`]), which sets [`Self::fold`]. No fold shares a
    /// group's id. `tab` names a category ([`SettingsTab::from_word`]). Anything else, and an
    /// `open` or a `tab` that names nothing, is left out, never refused.
    /// Controls and line breaks in the search become spaces; runs of spaces become one.
    pub fn parse(query: Option<&str>) -> Self {
        let mut out = SettingsQuery::default();
        let Some(raw) = query.filter(|r| r.len() <= crate::case_list::MAX_QUERY_BYTES) else { return out };
        let mut seen: Vec<String> = Vec::new();
        for field in raw.split('&').take(16) {
            let Some((key, value)) = field.split_once('=') else { continue };
            let key = crate::api::percent_decode(key);
            if seen.contains(&key) {
                continue;
            }
            let value = crate::api::percent_decode(value);
            match key.as_str() {
                "q" => {
                    let plain: String = value.chars().map(|c| if c.is_control() || c.is_whitespace() { ' ' } else { c }).collect();
                    let words: Vec<&str> = plain.split(' ').filter(|w| !w.is_empty()).collect();
                    out.q = words.join(" ").chars().take(MAX_QUERY_CHARS).collect::<String>().trim_end().to_owned();
                }
                "open" => {
                    out.open = Group::from_id(&value);
                    out.fold = PageFold::from_id(&value);
                }
                "admin_lock" => out.admin_lock_queued = value == "queued",
                "tab" => out.tab = SettingsTab::from_word(&value),
                _ => {}
            }
            seen.push(key);
        }
        out
    }

    /// This page's address, for the display switches to come back to.
    pub fn href(&self) -> String {
        let mut parts: Vec<String> = Vec::new();
        if !self.q.is_empty() {
            parts.push(format!("q={}", crate::case_list::encode(&self.q)));
        }
        if let Some(g) = self.open {
            parts.push(format!("open={}", g.id()));
        } else if let Some(f) = self.fold {
            parts.push(format!("open={}", f.id()));
        }
        if let Some(t) = self.tab {
            parts.push(format!("tab={}", t.word()));
        }
        if parts.is_empty() { "/settings".to_owned() } else { format!("/settings?{}", parts.join("&")) }
    }

    /// The category the page shows first: a fold asked for with `?open=`, then "All settings"
    /// for a group asked for or a search, then the `?tab=` asked for, else Theme.
    pub fn effective_tab(&self) -> SettingsTab {
        if let Some(f) = self.fold {
            return SettingsTab::of_fold(f);
        }
        if self.open.is_some() || !self.q.is_empty() {
            return SettingsTab::All;
        }
        self.tab.unwrap_or(SettingsTab::Theme)
    }

    /// The fold the page opens: one asked for with `?open=`, else the one an explicit tab names.
    pub fn effective_fold(&self) -> Option<PageFold> {
        self.fold.or_else(|| if self.open.is_none() { self.tab.and_then(SettingsTab::fold) } else { None })
    }

    /// Whether a setting matches the search: its plain name or its key, ignoring case. Nothing
    /// else is looked in (not its value, not what it does).
    pub fn matches(&self, s: &Setting) -> bool {
        if self.q.is_empty() {
            return true;
        }
        let q = self.q.to_lowercase();
        s.name.to_lowercase().contains(&q) || s.key.to_lowercase().contains(&q)
    }
}

/// The console's own three settings: this browser's display choices, Black & Ivory's finish
/// (which also sets light or dark), its accent, and the motion.
pub fn display_settings(d: Display) -> Vec<Setting> {
    let finish = |d: Display| d.finish.name();
    let accent = |d: Display| d.accent.name();
    let motion = |d: Display| match d.motion {
        Motion::On => "live",
        Motion::Paused => "paused",
    };
    // Each line is compared with the console's own default (Obsidian Rail + Ivory with Cobalt,
    // live), so a fresh browser reads "the default" on every line.
    let base = Display::default();
    let one = |id: &str, name: &str, what: &str, value: &str, default: &str, allowed: &str| Setting {
        id: id.into(),
        key: "the display cookie (sg_display)".into(),
        place: Place::Browser,
        name: name.into(),
        what: what.into(),
        value: Value::Words(value.into()),
        default: Value::Words(default.into()),
        differs: value != default,
        allowed: Some(allowed.into()),
        restart: false,
        common: true,
        caution: None,
        secret: false,
        acting: None,
        line: None,
        change: None,
        last_change: None,
    };
    vec![
        one("display.finish", "Finish", "How this console looks in this browser: the rail and the workspace, light or dark. It changes nothing on the manager.", finish(d), finish(base), "Obsidian Rail + Ivory, Obsidian & Ivory Dark or Warm Ivory Studio"),
        one("display.accent", "Accent", "The colour of links, the current choice and the charts' marks in this browser. Every status keeps its words and drawn mark whatever the accent.", accent(d), accent(base), "Cobalt, Harvest Gold or Pure Ink"),
        one("display.motion", "Motion", "Whether the background moves. A device that asks for less motion is always still.", motion(d), motion(base), "live or paused"),
    ]
}

/// The console's own entry in "About this build".
pub fn console_version() -> Setting {
    Setting {
        id: "about.console_version".into(),
        key: "built in".into(),
        place: Place::BuiltIn,
        name: "This console's version".into(),
        what: "The version of the console program drawing this page.".into(),
        value: Value::Words(env!("CARGO_PKG_VERSION").into()),
        default: Value::Words(env!("CARGO_PKG_VERSION").into()),
        differs: false,
        allowed: None,
        restart: false,
        common: false,
        caution: None,
        secret: false,
        acting: None,
        line: None,
        change: None,
        last_change: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_query_takes_q_and_open_and_leaves_out_the_rest() {
        assert_eq!(SettingsQuery::parse(None), SettingsQuery::default());
        let q = SettingsQuery::parse(Some("q=++Hour++&open=models&x=1&open=nothing&q=other"));
        assert_eq!((q.q.as_str(), q.open), ("Hour", Some(Group::Models)), "the first of each counts");
        assert_eq!(SettingsQuery::parse(Some("open=nothing")).open, None);
        assert_eq!(SettingsQuery::parse(Some("q=a%0Ab%09%09c")).q, "a b c");
        let q = SettingsQuery::parse(Some("open=models&q=a%3Cb"));
        assert_eq!((q.q.as_str(), q.open), ("a<b", Some(Group::Models)));
        assert_eq!(q.href(), "/settings?q=a%3Cb&open=models");
        assert_eq!(SettingsQuery::parse(Some(&format!("q={}", "x".repeat(200)))).q.chars().count(), MAX_QUERY_CHARS);
        assert_eq!(SettingsQuery::default().href(), "/settings");
    }

    /// Wave 30D: `?open=` also names one of the page's own folds; a group wins, nothing else is
    /// taken, and the fold is kept in the page's address.
    #[test]
    fn open_also_names_a_fold_of_the_page() {
        for f in PageFold::ALL {
            let q = SettingsQuery::parse(Some(&format!("open={}", f.id())));
            assert_eq!((q.open, q.fold), (None, Some(f)), "{f:?}");
            assert_eq!(q.href(), format!("/settings?open={}", f.id()));
            assert!(Group::from_id(f.id()).is_none(), "{f:?} is no group's name");
        }
        assert_eq!(SettingsQuery::parse(Some("open=models")).fold, None);
        assert_eq!(SettingsQuery::parse(Some("open=nowhere")), SettingsQuery::default());
        assert_eq!(SettingsQuery::parse(Some("open=schedules&open=resources")).fold, Some(PageFold::Schedules), "the first counts");
    }

    /// Wave 31: `?tab=` names a category, the first one counts, an unknown one is left out, and
    /// a recognised one is kept in the page's address after the rest.
    #[test]
    fn tab_names_a_category_and_round_trips() {
        for t in SettingsTab::ALL {
            let q = SettingsQuery::parse(Some(&format!("tab={}", t.word())));
            assert_eq!(q.tab, Some(t), "{t:?}");
            assert_eq!(q.href(), format!("/settings?tab={}", t.word()));
            assert_eq!(SettingsQuery::parse(Some(q.href().split_once('?').unwrap().1)), q);
            assert_eq!(q.effective_tab(), t);
        }
        assert_eq!(SettingsQuery::parse(Some("tab=nowhere")), SettingsQuery::default());
        assert_eq!(SettingsQuery::parse(Some("tab=THEME")).tab, None);
        assert_eq!(SettingsQuery::parse(Some("tab=theme&tab=mode")).tab, Some(SettingsTab::Theme), "the first counts");
        assert_eq!(SettingsQuery::parse(Some("q=hour&tab=theme")).href(), "/settings?q=hour&tab=theme");
        assert_eq!(SettingsQuery::parse(Some("admin_lock=queued&tab=admin")).href(), "/settings?tab=admin");
        // What the page shows first: a fold asked for, then a group or a search, then the tab.
        assert_eq!(SettingsQuery::default().effective_tab(), SettingsTab::Theme);
        assert_eq!(SettingsQuery::default().href(), "/settings");
        assert_eq!(SettingsQuery::parse(Some("tab=theme&open=resources")).effective_tab(), SettingsTab::Resources);
        assert_eq!(SettingsQuery::parse(Some("tab=theme&open=models")).effective_tab(), SettingsTab::All);
        assert_eq!(SettingsQuery::parse(Some("tab=theme&q=x")).effective_tab(), SettingsTab::All);
        // A fold's tab opens it, unless an explicit open names something else.
        assert_eq!(SettingsQuery::parse(Some("tab=drafts")).effective_fold(), Some(PageFold::Drafts));
        assert_eq!(SettingsQuery::parse(Some("tab=drafts&open=schedules")).effective_fold(), Some(PageFold::Schedules));
        assert_eq!(SettingsQuery::parse(Some("tab=drafts&open=models")).effective_fold(), None);
        assert_eq!(SettingsQuery::parse(Some("tab=theme")).effective_fold(), None);
    }

    /// Wave 37B: the display lines are Black & Ivory's finish, accent and motion, and stay three;
    /// nothing of the Classic palettes is named.
    #[test]
    fn the_display_lines_are_finish_accent_and_motion() {
        use crate::display::{Accent, Finish};
        let lines = display_settings(Display::new(Finish::Dark, Accent::Gold, Motion::Paused));
        let shown: Vec<String> = lines.iter().map(|s| s.shown(&s.value)).collect();
        assert_eq!(shown, ["Obsidian & Ivory Dark", "Harvest Gold", "paused"]);
        assert_eq!(lines.iter().map(|s| s.id.as_str()).collect::<Vec<_>>(), ["display.finish", "display.accent", "display.motion"]);
        assert_eq!(lines.iter().map(|s| s.name.as_str()).collect::<Vec<_>>(), ["Finish", "Accent", "Motion"]);
        assert!(lines.iter().all(|s| s.differs));
        // The default reads as the default on each line.
        let flagship = display_settings(Display::default());
        let shown: Vec<String> = flagship.iter().map(|s| s.shown(&s.value)).collect();
        assert_eq!(shown, ["Obsidian Rail + Ivory", "Cobalt", "live"]);
        assert!(flagship.iter().all(|s| !s.differs));
        let studio = display_settings(Display::new(Finish::Studio, Accent::Ink, Motion::On));
        assert_eq!(studio.iter().map(|s| s.shown(&s.value)).collect::<Vec<_>>(), ["Warm Ivory Studio", "Pure Ink", "live"]);
        assert_eq!(studio.iter().map(|s| s.differs).collect::<Vec<_>>(), [true, true, false]);
        for s in display_settings(Display::default()).iter().chain(&lines) {
            let all = format!("{} {} {:?}", s.name, s.what, s.allowed);
            for never in ["Classic", "alette", "sentinel", "amethyst", "graphite", "follow this device"] {
                assert!(!all.contains(never), "{never}: {all}");
            }
        }
    }

    #[test]
    fn a_secret_is_only_set_or_not_set() {
        let mut s = console_version();
        s.secret = true;
        assert_eq!(s.shown(&Value::Words("hunter2".into())), "set");
        assert_eq!(s.shown(&Value::NotSet), "not set");
    }
}
