//! Today: the first page of both consoles. Five questions, each answered on one line: a status
//! in words with its drawn mark, one plain sentence, the number that matters with what it counts
//! and since when, and a link to the page that explains it (`UI-DESIGN.md` sections 2 and 3).
//!
//! The rules of the old home page still hold: a positive answer needs a link to its evidence,
//! missing or old data is "Can't tell" and never good, and a number that could not be read is
//! "unknown", never zero. The builders live beside the pages they read (`today_live`,
//! `today_offline`); this module holds the shape every line has and draws it.

use maud::{Markup, html};

use super::line_mark;
use crate::logic::Tone;

/// The five questions, in the design's order: key (the line's id) and the question.
pub const QUESTIONS: [(&str, &str); 5] = [
    ("wrong", "Anything wrong?"),
    ("needs", "What needs you?"),
    ("decided", "Decided without you?"),
    ("alive", "Sensors and inputs alive?"),
    ("model", "What is the model doing?"),
];

/// Longest answer of one line in characters: the question, the status word and the sentence
/// together, so that they fit two lines of a 390 px phone (about 40 characters a line of text
/// inside the panel). The builders word their answers to fit; a test holds every fixture state.
pub const MAX_ANSWER_CHARS: usize = 78;
/// Longest figure line (the number, what it counts, since when, and the link text) in
/// characters: two lines of small text on a 390 px phone (about 50 characters a line).
pub const MAX_FIGURE_CHARS: usize = 100;

/// The number that matters, with what it counts and since when. Never a bare number.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Figure {
    /// The number, or "unknown" when it could not be read (never a zero in its place).
    pub value: String,
    /// What it counts, in plain words.
    pub counts: String,
    /// Since when, or as of when.
    pub since: String,
}

impl Figure {
    /// A known count.
    pub fn count(n: u64, counts: &str, since: &str) -> Self {
        Figure { value: n.to_string(), counts: counts.into(), since: since.into() }
    }

    /// A count that could not be read.
    pub fn unknown(counts: &str, since: &str) -> Self {
        Figure { value: "unknown".into(), counts: counts.into(), since: since.into() }
    }

    /// A value that is not a count ("8 of 8", "Off").
    pub fn text(value: &str, counts: &str, since: &str) -> Self {
        Figure { value: value.into(), counts: counts.into(), since: since.into() }
    }

    /// The figure as one line of text.
    pub fn line(&self) -> String {
        format!("{} {}, {}.", self.value, self.counts, self.since)
    }
}

/// One of the five answers.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Line {
    /// Which question ([`QUESTIONS`]).
    pub key: &'static str,
    /// Its tone: the colour and shape of the mark.
    pub tone: Tone,
    /// The status in words ("Nothing wrong", "Can't tell").
    pub word: String,
    /// One plain sentence after the status word.
    pub sentence: String,
    /// The number that matters.
    pub figure: Figure,
    /// Where it is explained: link text and a console path.
    pub link: (String, String),
}

impl Line {
    /// A line. A good answer without a link to its evidence is not allowed: it becomes
    /// "Can't tell".
    pub fn new(key: &'static str, tone: Tone, word: &str, sentence: &str, figure: Figure, link: (&str, &str)) -> Self {
        if tone == Tone::Ok && link.1.is_empty() {
            return Line {
                key,
                tone: Tone::Unknown,
                word: "Can't tell".into(),
                sentence: "A good answer needs its evidence, and there is no link to it.".into(),
                figure,
                link: (String::new(), String::new()),
            };
        }
        Line { key, tone, word: word.into(), sentence: sentence.into(), figure, link: (link.0.into(), link.1.into()) }
    }

    /// The question this line answers.
    pub fn question(&self) -> &'static str {
        QUESTIONS.iter().find(|(k, _)| *k == self.key).map_or("", |(_, q)| q)
    }

    /// How long the answer reads, in characters: question, status word and sentence.
    pub fn answer_chars(&self) -> usize {
        self.question().chars().count() + 1 + self.word.chars().count() + 2 + self.sentence.chars().count()
    }

    /// How long the figure line reads, in characters, with its link.
    pub fn figure_chars(&self) -> usize {
        self.figure.line().chars().count() + 1 + self.link.0.chars().count()
    }
}

/// The five lines, in order. Each is a list item: the question (a heading), the status and
/// sentence on the same run of text, then the figure and the link.
pub fn render_lines(lines: &[Line]) -> Markup {
    html! {
        section.today aria-label="Today at a glance" {
            ol.today-lines {
                @for l in lines {
                    li class={ "today-line " (l.tone.class()) } id={ "today-" (l.key) } {
                        h2.today-q { (l.question()) }
                        " "
                        p.today-a {
                            span class={ "status " (l.tone.class()) } { (line_mark(l.tone)) (l.word) }
                            ". " (l.sentence)
                        }
                        p.today-fig {
                            data.num value=(l.figure.value) { (l.figure.value) }
                            " " span.fig-label { (l.figure.counts) ", " (l.figure.since) "." }
                            @if !l.link.1.is_empty() { " " a href=(l.link.1) { (l.link.0) } }
                        }
                    }
                }
            }
        }
    }
}

/// Today in two parts, for the Overview (Wave 30E): what is read first (the five lines and what
/// comes straight after them) and the detail that goes below the Overview's panels. Each
/// console's `render_today` still draws the two together.
#[derive(Clone, Debug)]
pub struct TodayParts {
    /// The five lines, with what each console puts directly after them.
    pub primary: Markup,
    /// The longer detail, folded where it was.
    pub details: Markup,
}

/// "1 high case", "3 high cases".
pub fn counted(n: u64, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_good_line_without_evidence_cannot_stay_good() {
        let l = Line::new("wrong", Tone::Ok, "Nothing wrong", "Checked.", Figure::count(0, "problems", "now"), ("", ""));
        assert_eq!((l.tone, l.word.as_str()), (Tone::Unknown, "Can't tell"));
        let l = Line::new("wrong", Tone::Ok, "Nothing wrong", "Checked.", Figure::count(0, "problems", "now"), ("Proof", "/x"));
        assert_eq!(l.tone, Tone::Ok);
    }

    #[test]
    fn lines_render_in_order_with_question_mark_words_figure_and_link() {
        let lines: Vec<Line> = QUESTIONS
            .iter()
            .map(|(k, _)| Line::new(k, Tone::Info, "Word", "A sentence", Figure::text("8 of 8", "things", "now"), ("More", "/more")))
            .collect();
        let html = render_lines(&lines).into_string();
        let mut at = 0;
        for (key, question) in QUESTIONS {
            let found = html[at..].find(&format!("id=\"today-{key}\"")).unwrap_or_else(|| panic!("{key} out of order"));
            at += found;
            assert!(html[at..].starts_with(&format!("id=\"today-{key}\"><h2 class=\"today-q\">{question}</h2>")));
        }
        assert_eq!(html.matches("<span class=\"mark mark-info\" aria-hidden=\"true\"></span>Word</span>. A sentence").count(), 5);
        assert_eq!(html.matches("<data class=\"num\" value=\"8 of 8\">8 of 8</data> <span class=\"fig-label\">things, now.</span> <a href=\"/more\">More</a>").count(), 5);
    }
}
