use cadenza_chamber::{
    ActorMutationCommitRequest, ActorMutationCommitResult, ActorMutationOutcomeRequest,
    ActorMutationOutcomeResult, ActorStateHydrationRequest, ActorStateHydrationResult,
};

use crate::CellError;

pub trait ActorStatePersistenceProvider {
    fn hydrate(
        &self,
        request: &ActorStateHydrationRequest,
    ) -> Result<ActorStateHydrationResult, CellError>;

    fn commit(
        &self,
        request: &ActorMutationCommitRequest,
    ) -> Result<ActorMutationCommitResult, CellError>;

    fn resolve_outcome(
        &self,
        request: &ActorMutationOutcomeRequest,
    ) -> Result<ActorMutationOutcomeResult, CellError>;
}

impl<T: ActorStatePersistenceProvider + ?Sized> ActorStatePersistenceProvider for Box<T> {
    fn hydrate(
        &self,
        request: &ActorStateHydrationRequest,
    ) -> Result<ActorStateHydrationResult, CellError> {
        (**self).hydrate(request)
    }

    fn commit(
        &self,
        request: &ActorMutationCommitRequest,
    ) -> Result<ActorMutationCommitResult, CellError> {
        (**self).commit(request)
    }

    fn resolve_outcome(
        &self,
        request: &ActorMutationOutcomeRequest,
    ) -> Result<ActorMutationOutcomeResult, CellError> {
        (**self).resolve_outcome(request)
    }
}
