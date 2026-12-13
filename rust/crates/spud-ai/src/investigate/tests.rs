use super::*;
#[test]
fn incomplete_result_retains_source_and_never_executes() {
    let result = incomplete("inference_backend_unavailable", "evt-test");
    assert_eq!(result.get("source_alert_retained"), Some(&Value::Bool(true)));
    assert_eq!(result.get("execution"), Some(&Value::from("none")));
}

struct FailingModel {
    calls: usize,
}
impl crate::inference::ChatModel for FailingModel {
    fn name(&self) -> &str {
        "fixture"
    }
    fn timeout_secs(&self) -> f64 {
        1.0
    }
    fn complete(&mut self, _: &[crate::budget::Message]) -> crate::error::AiResult<Value> {
        self.calls += 1;
        Err(AiError::rejected("inference_backend_unavailable"))
    }
}
#[test]
fn actual_investigator_retains_original_alert_on_failure_and_budget_overflow() {
    let evidence = crate::testkit::lab();
    let seed = evidence.events().first().unwrap().get("event_id").unwrap().as_str().unwrap();
    let mut model = FailingModel { calls: 0 };
    let mut ledger = crate::audit::MemoryAudit::default();
    let now = spud_proto::types::Timestamp::from_secs(2000).unwrap();
    let opts = InvestigateOptions::new(now);
    let result = investigate(&mut model, &evidence, seed, &mut ledger, &opts).unwrap();
    assert_eq!(result.get("source_alert_retained"), Some(&Value::Bool(true)));
    assert_eq!(model.calls, 1);
    assert_eq!(evidence.event(seed).unwrap().get("severity").and_then(Value::as_str), Some("high"));
    let budget = crate::budget::TokenBudget { context_tokens: 1, ..Default::default() };
    let guard = PromptGuard::new(&crate::budget::CHAR_ESTIMATE, budget);
    let mut opts = InvestigateOptions::new(now);
    opts.guard = Some(&guard);
    model.calls = 0;
    let result = investigate(&mut model, &evidence, seed, &mut ledger, &opts).unwrap();
    assert_eq!(result.get("reason").and_then(Value::as_str), Some("inference_context_overflow"));
    assert_eq!(model.calls, 0);
    assert_eq!(ledger.count("source_alert"), 2);
}
