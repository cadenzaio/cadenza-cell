use std::io::{Read, Write};

use cadenza_chamber::{
    ActivationAuthorityReader, ActivationEnvelope, ChamberAuthorityProjection,
    ChamberError, ChamberHostPort, ContainmentAttestation, DelegationOutcome,
    DelegationRequest, ProjectionAcknowledgement, ResolvedArtifact, RuntimeImageManifest,
};

use crate::{
    AuthorityGatewayProvider, CellAuthoritySession, CellError, CellFailureCode,
    CellLifecycle, CellLifecycleState, ChamberClient, ChamberEvidenceSource,
    RuntimeActivationProofs,
};

pub struct CellActivationCoordinator<T, H, R, P> {
    client: ChamberClient<T>,
    host: H,
    reader: Option<R>,
    provider: Option<P>,
    authority_session: Option<CellAuthoritySession<R, P>>,
    lifecycle: CellLifecycle,
    image: Option<RuntimeImageManifest>,
}

impl<T, H, R, P> CellActivationCoordinator<T, H, R, P>
where
    T: Read + Write,
    H: ChamberHostPort,
    R: ActivationAuthorityReader,
    P: AuthorityGatewayProvider,
{
    pub fn new(client: ChamberClient<T>, host: H, reader: R, provider: P) -> Self {
        Self {
            client,
            host,
            reader: Some(reader),
            provider: Some(provider),
            authority_session: None,
            lifecycle: CellLifecycle::new(),
            image: None,
        }
    }

    pub fn activate(
        &mut self,
        envelope: ActivationEnvelope,
        artifact: &ResolvedArtifact,
        slice_key: &str,
    ) -> Result<&RuntimeImageManifest, CellError> {
        if self.lifecycle.state() != CellLifecycleState::Created
            || self.image.is_some()
            || self.authority_session.is_some()
        {
            return Err(invalid(
                "cell activation is accepted only from created state",
            ));
        }
        self.lifecycle.transition(CellLifecycleState::Starting)?;
        let result = self.activate_inner(envelope, artifact, slice_key);
        match result {
            Ok(image) => {
                self.image = Some(image);
                self.lifecycle.transition(CellLifecycleState::Ready)?;
                Ok(self.image.as_ref().expect("image was assigned"))
            }
            Err(error) => {
                self.lifecycle.transition(CellLifecycleState::Failed)?;
                Err(error)
            }
        }
    }

    pub fn delegate(
        &mut self,
        request: DelegationRequest,
    ) -> Result<DelegationOutcome, CellError> {
        if self.lifecycle.state() != CellLifecycleState::Ready {
            return Err(invalid("cell must be ready before delegation"));
        }
        let session = self
            .authority_session
            .as_mut()
            .ok_or_else(|| invalid("ready cell omitted its authority session"))?;
        self.client.delegate(request, &mut self.host, session)
    }

    pub fn apply_projection(
        &mut self,
        projection: ChamberAuthorityProjection,
    ) -> Result<ProjectionAcknowledgement, CellError> {
        if self.lifecycle.state() != CellLifecycleState::Ready {
            return Err(invalid("cell must be ready before projection publication"));
        }
        self.client.apply_projection(projection)
    }

    pub fn stop(&mut self) -> Result<(), CellError> {
        match self.lifecycle.state() {
            CellLifecycleState::Ready => {
                self.lifecycle.transition(CellLifecycleState::Draining)?;
                if let Err(error) = self.client.stop_with_host(&mut self.host) {
                    self.lifecycle.transition(CellLifecycleState::Failed)?;
                    return Err(error);
                }
                self.lifecycle.transition(CellLifecycleState::Stopped)
            }
            CellLifecycleState::Failed => {
                self.client.stop_with_host(&mut self.host)?;
                self.lifecycle.transition(CellLifecycleState::Stopped)
            }
            _ => Err(invalid(
                "cell stop requires a ready or failed activation lifecycle",
            )),
        }
    }

    pub fn lifecycle(&self) -> &CellLifecycle {
        &self.lifecycle
    }

    pub fn image(&self) -> Option<&RuntimeImageManifest> {
        self.image.as_ref()
    }

    pub fn host(&self) -> &H {
        &self.host
    }

    pub fn host_mut(&mut self) -> &mut H {
        &mut self.host
    }

    pub fn activation_proofs(
        &self,
        attestation: &ContainmentAttestation,
        recorded_by: &str,
    ) -> Result<RuntimeActivationProofs, ChamberError>
    where
        H: ChamberEvidenceSource,
    {
        let image = self.image.as_ref().ok_or_else(|| {
            ChamberError::new(
                cadenza_chamber::ChamberFailureCode::EvidenceRejected,
                "cell has no activated runtime image",
            )
        })?;
        RuntimeActivationProofs::from_evidence(
            image,
            attestation,
            self.host.chamber_evidence(),
            recorded_by,
        )
    }

    fn activate_inner(
        &mut self,
        envelope: ActivationEnvelope,
        artifact: &ResolvedArtifact,
        slice_key: &str,
    ) -> Result<RuntimeImageManifest, CellError> {
        self.client.hello()?;
        let image = self.client.prepare(envelope, &mut self.host)?;
        if image.artifact != artifact.reference {
            return Err(invalid(
                "cell authority artifact differs from the prepared chamber image",
            ));
        }
        let reader = self
            .reader
            .take()
            .ok_or_else(|| invalid("cell activation reader was already consumed"))?;
        let provider = self
            .provider
            .take()
            .ok_or_else(|| invalid("cell gateway provider was already consumed"))?;
        let session = CellAuthoritySession::establish(
            reader, provider, &image, artifact, slice_key,
        )
        .map_err(authority_error)?;
        let ready_digest = self.client.activate(&mut self.host)?;
        if ready_digest != image.image_digest {
            return Err(invalid(
                "contained chamber readiness digest differs from prepared image",
            ));
        }
        self.authority_session = Some(session);
        Ok(image)
    }
}

fn authority_error(error: ChamberError) -> CellError {
    CellError::new(
        CellFailureCode::PlanInvalid,
        format!("cell authority session failed: {error}"),
    )
}

fn invalid(message: impl Into<String>) -> CellError {
    CellError::new(CellFailureCode::LifecycleInvalid, message)
}
