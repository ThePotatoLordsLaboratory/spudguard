//! The list of action classes a model's verdict may propose (`spud_proto`) and the list of
//! classes this crate decides (`auto::ActionClass`) are two lists in two crates. A verdict
//! that names a class this crate does not know, or a class here that no verdict can name,
//! would go unnoticed: this test keeps them the same, code for code and in the same order.

use spud_proto::types::verdict::ActionClassCode;
use spud_response::auto::ActionClass;

#[test]
fn a_verdict_can_propose_exactly_the_classes_this_crate_decides() {
    let proposed: Vec<&str> = ActionClassCode::ALL.iter().map(|c| c.code()).collect();
    let decided: Vec<&str> = ActionClass::ALL.iter().map(|c| c.code()).collect();
    assert_eq!(proposed, decided);
}
