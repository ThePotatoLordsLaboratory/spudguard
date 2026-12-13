//! Bounded inference metadata, never prompts or replies.
use super::ModelName;
use crate::error::{AiResult, ensure};
use std::collections::VecDeque;
#[derive(Debug, Clone)]
pub struct Sample {
    pub model: ModelName,
    pub elapsed_ms: u64,
    pub code: &'static str,
}
#[derive(Debug, Default)]
pub struct History {
    samples: VecDeque<Sample>,
}
impl History {
    pub fn record(&mut self, sample: Sample) -> AiResult<()> {
        ensure(spud_proto::Rejected::is_valid_code(sample.code), "invalid_inference_code")?;
        if self.samples.len() >= 256 {
            self.samples.pop_front();
        }
        self.samples.push_back(sample);
        Ok(())
    }
    pub fn samples(&self) -> &VecDeque<Sample> {
        &self.samples
    }
}
