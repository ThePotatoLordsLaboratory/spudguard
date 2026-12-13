//! The owner's check cards on Today: the daily sample ("Please check these N") and the
//! coordinator's checks set aside for the owner to confirm (the weekly brake).
//!
//! The rows come from the health record ([`crate::checks_reading`]); each card shown is read like
//! a case page ([`crate::server::case_view`]: the case and the four readings), so its answer
//! carries exactly the codes and the digest the case page's answer would, and is taken by the same
//! POST with the same checks ("This case changed. Look again." when it changed). Cards are bounded:
//! at most [`MAX_CARDS`] of each kind are read and given buttons; the rest are listed with a link
//! to their case.
//!
//! **An answered card leaves the list.** The manager keeps a sampled case "waiting" until a
//! disagreement is written to its closing row, and an agreement is never written there, so the
//! console looks in the owner's own answer inbox (read-only, its chain checked) and leaves out
//! every case it holds a person's answer about. Line 3's advice (`line3:<model>`) is no person's
//! answer: a card whose case has only advice stays (Astra R2 of Wave 33, P1). When the inbox
//! cannot be read, every card stays and the page says so.

use std::path::Path;

use crate::checks_reading::{BrakeRow, CaseRef, ChecksReading, Counting, SampleReading, SampleRow};
use crate::live::{LiveReading, LiveSource};
use crate::owner_answer::Subject;

/// Cards of each kind read and given buttons, at most.
pub const MAX_CARDS: usize = 5;

/// Who the visitor is, as far as answering goes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CardAccess<'a> {
    /// The console has no sign-in set up: cards are shown, without buttons.
    NoSignIn,
    /// Sign-in is set up but there is no answer inbox.
    NoInbox,
    /// Not signed in.
    SignedOut,
    /// Signed in more than 14 days ago.
    Stale,
    /// Signed in recently: the session's CSRF token.
    Session(&'a str),
}

/// What a card's case was, as read now.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Summary {
    /// Read: the sentence, and the machine the alert names when there was no evidence document
    /// (the watched machine's own text, shown fenced), and the alert signature for a retained shadow event.
    Read(String, Option<String>, Option<String>),
    /// No store holds the case any more.
    Gone,
    /// The store was busy.
    Busy,
    /// It could not be read.
    Unreadable,
    /// Not read: past [`MAX_CARDS`], or its id is not one this console can read.
    NotRead,
}

/// What the card offers to answer with.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CardAnswer {
    /// No buttons: the console has no sign-in, the case could not be read, or it is not one this
    /// console can link.
    None,
    /// Sign-in is set up but no inbox.
    NotSetUp,
    /// "Sign in to answer".
    SignedOut,
    /// "Sign in again to answer".
    Stale,
    /// Nothing decided that could be answered about.
    Nothing,
    /// The two buttons.
    Forms {
        /// What the answer is about.
        subject: Box<Subject>,
        /// The session's CSRF token.
        csrf: String,
        /// A fresh request id for the "right" form.
        request_id: String,
    },
}

/// Whose check a card asks the owner about.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CardKind {
    /// The daily sample: drawn at random from the would-closes of a day.
    Sample(SampleRow),
    /// One of the coordinator's checks set aside for the owner (the weekly brake).
    Coordinator(BrakeRow),
}

impl CardKind {
    /// The case.
    pub fn case(&self) -> &CaseRef {
        match self {
            CardKind::Sample(r) => &r.case,
            CardKind::Coordinator(r) => &r.case,
        }
    }

    /// The kind of closing.
    pub fn class(&self) -> Option<&str> {
        match self {
            CardKind::Sample(r) => r.class.as_deref(),
            CardKind::Coordinator(r) => r.class.as_deref(),
        }
    }
}

/// One card.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Card {
    /// The row it comes from.
    pub kind: CardKind,
    /// What the case was.
    pub summary: Summary,
    /// The answer it offers.
    pub answer: CardAnswer,
}

/// How the owner's answers were looked up.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Answered {
    /// No inbox is set up: nothing was left out.
    NoInbox,
    /// Read: this many cards were left out as answered.
    Read(usize),
    /// The inbox could not be read just now: nothing was left out.
    Unreadable,
    /// The inbox's chain does not hold: nothing was left out.
    Broken,
}

/// Everything Today's check cards show.
#[derive(Clone, Debug, PartialEq)]
pub struct CheckCards {
    /// The daily sample as the manager reports it.
    pub samples: SampleReading,
    /// The coordinator's checks, brakes and progress as the manager reports them.
    pub checks: ChecksReading,
    /// Whether the owner's answers count.
    pub counting: Counting,
    /// Sample cards still waiting, in the manager's order (newest first).
    pub sample_cards: Vec<Card>,
    /// The coordinator's checks waiting for the owner.
    pub coordinator_cards: Vec<Card>,
    /// How answered cards were found.
    pub answered: Answered,
    /// The console's clock.
    pub now: f64,
}

impl CheckCards {
    /// Read the cards. `health` is the record as written (`None` when it could not be read).
    pub fn read(live: &dyn LiveSource, health: Option<&serde_json::Value>, inbox: Option<&Path>, access: CardAccess<'_>, now: f64) -> Self {
        let (samples, checks, counting) = match health {
            Some(h) => (SampleReading::from_health(h), ChecksReading::from_health(h), Counting::from_health(h)),
            None => (SampleReading::Absent, ChecksReading::Absent, Counting::NotSaid),
        };
        let mut kinds: Vec<CardKind> = Vec::new();
        if let SampleReading::Reported(s) = &samples {
            kinds.extend(s.waiting.iter().cloned().map(CardKind::Sample));
        }
        if let ChecksReading::Reported(c) = &checks {
            kinds.extend(c.waiting.iter().cloned().map(CardKind::Coordinator));
        }
        let ids: Vec<&str> = kinds.iter().filter_map(|k| k.case().id()).collect();
        let (answered_ids, answered) = match inbox {
            None => (Default::default(), Answered::NoInbox),
            Some(_) if ids.is_empty() => (Default::default(), Answered::Read(0)),
            Some(path) => match crate::answers::answered_among(path, &ids) {
                Ok(found) => (found, Answered::Read(0)),
                Err(e) if crate::answers::is_integrity(&e) => (Default::default(), Answered::Broken),
                Err(_) => (Default::default(), Answered::Unreadable),
            },
        };
        let mut left_out = 0usize;
        let mut sample_cards = Vec::new();
        let mut coordinator_cards = Vec::new();
        for kind in kinds {
            if kind.case().id().is_some_and(|id| answered_ids.contains(id)) {
                left_out += 1;
                continue;
            }
            let list = match kind {
                CardKind::Sample(_) => &mut sample_cards,
                CardKind::Coordinator(_) => &mut coordinator_cards,
            };
            let card = if list.len() < MAX_CARDS { read_card(live, kind, access, now) } else { Card { kind, summary: Summary::NotRead, answer: CardAnswer::None } };
            list.push(card);
        }
        let answered = match answered {
            Answered::Read(_) => Answered::Read(left_out),
            other => other,
        };
        CheckCards { samples, checks, counting, sample_cards, coordinator_cards, answered, now }
    }
}

/// Read one card's case and say what it offers.
fn read_card(live: &dyn LiveSource, kind: CardKind, access: CardAccess<'_>, now: f64) -> Card {
    let Some(id) = kind.case().id().map(str::to_owned) else {
        return Card { kind, summary: Summary::NotRead, answer: CardAnswer::None };
    };
    let view = match crate::server::case_view(live, &id, now) {
        Ok(view) => view,
        Err(other) => {
            let summary = match *other {
                LiveReading::Available(_) => Summary::Gone,
                LiveReading::Busy => Summary::Busy,
                LiveReading::Unavailable(_) => Summary::Unreadable,
            };
            return Card { kind, summary, answer: CardAnswer::None };
        }
    };
    let (sentence, machine) = crate::views::case_live::card_summary(&view);
    let subject = Subject::of(&view);
    let closing_matches = kind.class().is_some_and(|class| subject.about.rules.strip_prefix("would_close:") == Some(class));
    let shadow_signature = (view.case.store == crate::live::CaseStore::ShadowSample)
        .then(|| view.case.fields.iter().find(|(name, _)| *name == "Signature").map(|(_, text)| text.clone())).flatten();
    let answer = match access {
        _ if !view.case.digest_verified || !closing_matches => CardAnswer::Nothing,
        CardAccess::NoSignIn => CardAnswer::None,
        CardAccess::NoInbox => CardAnswer::NotSetUp,
        CardAccess::SignedOut => CardAnswer::SignedOut,
        CardAccess::Stale => CardAnswer::Stale,
        CardAccess::Session(csrf) => {
            match crate::phone::new_request_id() {
                Ok(request_id) => CardAnswer::Forms { subject: Box::new(subject), csrf: csrf.to_owned(), request_id },
                Err(_) => CardAnswer::NotSetUp,
            }
        }
    };
    Card { kind, summary: Summary::Read(sentence, machine, shadow_signature), answer }
}
