use cadenza_cell::{CellLifecycle, CellLifecycleState};

#[test]
fn cell_lifecycle_is_monotonic() {
    let mut lifecycle = CellLifecycle::new();
    lifecycle.transition(CellLifecycleState::Starting).unwrap();
    lifecycle.transition(CellLifecycleState::Ready).unwrap();
    lifecycle.transition(CellLifecycleState::Draining).unwrap();
    lifecycle.transition(CellLifecycleState::Stopped).unwrap();
    assert_eq!(lifecycle.state(), CellLifecycleState::Stopped);
    assert!(lifecycle.transition(CellLifecycleState::Ready).is_err());
}

#[test]
fn failed_cell_can_only_stop() {
    let mut lifecycle = CellLifecycle::new();
    lifecycle.transition(CellLifecycleState::Failed).unwrap();
    assert!(lifecycle.transition(CellLifecycleState::Ready).is_err());
    lifecycle.transition(CellLifecycleState::Stopped).unwrap();
}
