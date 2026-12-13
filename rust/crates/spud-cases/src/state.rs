//! Legacy queue states. Review-only completion grants no execution authority.
use crate::error::Result;
use crate::sql::reject;
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State {
    Pending,
    Processing,
    NeedsReview,
    Incomplete,
}
impl State {
    pub fn parse(s: &str) -> Result<Self> {
        match s {
            "pending" => Ok(Self::Pending),
            "processing" => Ok(Self::Processing),
            "needs_review" => Ok(Self::NeedsReview),
            "incomplete" => Ok(Self::Incomplete),
            _ => Err(reject("invalid_state")),
        }
    }
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Processing => "processing",
            Self::NeedsReview => "needs_review",
            Self::Incomplete => "incomplete",
        }
    }
    pub fn finish(status: &str, execution: &str) -> Result<Self> {
        if execution != "none" {
            return Err(reject("invalid_work_result"));
        }
        match status {
            "investigated" => Ok(Self::NeedsReview),
            "incomplete" => Ok(Self::Incomplete),
            _ => Err(reject("invalid_work_result")),
        }
    }
}
