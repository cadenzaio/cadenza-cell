use crate::{CellError, CellFailureCode, CellLifecycleState};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CellLifecycle {
    state: CellLifecycleState,
}

impl Default for CellLifecycle {
    fn default() -> Self {
        Self::new()
    }
}

impl CellLifecycle {
    pub fn new() -> Self {
        Self {
            state: CellLifecycleState::Created,
        }
    }

    pub fn state(&self) -> CellLifecycleState {
        self.state
    }

    pub fn transition(&mut self, next: CellLifecycleState) -> Result<(), CellError> {
        use CellLifecycleState::*;
        let allowed = matches!(
            (self.state, next),
            (Created, Starting)
                | (Created, Failed)
                | (Starting, Ready)
                | (Starting, Failed)
                | (Ready, Draining)
                | (Ready, Failed)
                | (Draining, Stopped)
                | (Draining, Failed)
                | (Failed, Stopped)
        );
        if !allowed {
            return Err(CellError::new(
                CellFailureCode::LifecycleInvalid,
                format!("cannot transition cell from {:?} to {next:?}", self.state),
            ));
        }
        self.state = next;
        Ok(())
    }
}
