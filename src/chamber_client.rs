use std::io::{Read, Write};

use cadenza_chamber::{
    ActivationEnvelope, ActorOwnerDelegationRequest, AuthorityAccessBroker,
    CanonicalFrameTransport, CapabilityFacadeBroker, CapabilityFacadeInvocation,
    CellCommand, ChamberAuthorityProjection, ChamberError, ChamberFailureCode,
    ChamberHostPort, ChamberMessage, DelegationOutcome, DelegationRequest, HostOperation,
    HostRequest, HostResponse, ProjectionAcknowledgement, RouteDelegationRequest,
    RouteSignalRequest, RouteTransportBroker, RuntimeImageManifest, SignalOutcome,
    SignalRequest, CELL_PROTOCOL_VERSION,
};

use crate::{CellError, CellFailureCode};

pub struct ChamberClient<T> {
    transport: CanonicalFrameTransport<T>,
    next_request: u64,
}

impl<T: Read + Write> ChamberClient<T> {
    pub fn new(io: T, maximum_frame_bytes: usize) -> Result<Self, CellError> {
        Ok(Self {
            transport: CanonicalFrameTransport::new(io, maximum_frame_bytes)
                .map_err(protocol_error)?,
            next_request: 1,
        })
    }

    pub fn hello(&mut self) -> Result<(), CellError> {
        let request_id = self.request_id()?;
        self.transport
            .send(&CellCommand::Hello {
                request_id: request_id.clone(),
                protocol_version: CELL_PROTOCOL_VERSION.to_owned(),
            })
            .map_err(protocol_error)?;
        match self
            .transport
            .receive::<ChamberMessage>()
            .map_err(protocol_error)?
        {
            ChamberMessage::Hello {
                request_id: response_id,
                protocol_version,
            } if response_id == request_id
                && protocol_version == CELL_PROTOCOL_VERSION =>
            {
                Ok(())
            }
            ChamberMessage::Failure { failure, .. } => Err(remote_failure(failure)),
            _ => Err(invalid("chamber hello response is invalid")),
        }
    }

    pub fn prepare<H: ChamberHostPort>(
        &mut self,
        envelope: ActivationEnvelope,
        host: &mut H,
    ) -> Result<RuntimeImageManifest, CellError> {
        let request_id = self.request_id()?;
        self.transport
            .send(&CellCommand::Prepare {
                request_id: request_id.clone(),
                envelope,
            })
            .map_err(protocol_error)?;
        loop {
            match self
                .transport
                .receive::<ChamberMessage>()
                .map_err(protocol_error)?
            {
                ChamberMessage::HostRequest(request) => {
                    let response = dispatch_host_request(*request, host)?;
                    self.transport
                        .send(&CellCommand::HostResponse(response))
                        .map_err(protocol_error)?;
                }
                ChamberMessage::Prepared {
                    request_id: response_id,
                    image,
                    lifecycle_state,
                } if response_id == request_id && lifecycle_state == "materializing" => {
                    return Ok(*image);
                }
                ChamberMessage::Failure {
                    request_id: response_id,
                    failure,
                } if response_id == request_id => return Err(remote_failure(failure)),
                _ => {
                    return Err(invalid("unexpected chamber message during preparation"))
                }
            }
        }
    }

    pub fn status(&mut self) -> Result<(String, Option<String>), CellError> {
        let request_id = self.request_id()?;
        self.transport
            .send(&CellCommand::Status {
                request_id: request_id.clone(),
            })
            .map_err(protocol_error)?;
        match self
            .transport
            .receive::<ChamberMessage>()
            .map_err(protocol_error)?
        {
            ChamberMessage::Status {
                request_id: response_id,
                lifecycle_state,
                image_digest,
                ..
            } if response_id == request_id => Ok((lifecycle_state, image_digest)),
            ChamberMessage::Failure { failure, .. } => Err(remote_failure(failure)),
            _ => Err(invalid("chamber status response is invalid")),
        }
    }

    pub fn drain_with_host<H: ChamberHostPort>(
        &mut self,
        host: &mut H,
    ) -> Result<(), CellError> {
        let request_id = self.request_id()?;
        self.transport
            .send(&CellCommand::Drain {
                request_id: request_id.clone(),
            })
            .map_err(protocol_error)?;
        loop {
            match self
                .transport
                .receive::<ChamberMessage>()
                .map_err(protocol_error)?
            {
                ChamberMessage::HostRequest(request) => {
                    let response = dispatch_host_request(*request, host)?;
                    self.transport
                        .send(&CellCommand::HostResponse(response))
                        .map_err(protocol_error)?;
                }
                ChamberMessage::Draining {
                    request_id: response_id,
                } if response_id == request_id => return Ok(()),
                ChamberMessage::Failure {
                    request_id: response_id,
                    failure,
                } if response_id == request_id => return Err(remote_failure(failure)),
                _ => return Err(invalid("unexpected chamber message during drain")),
            }
        }
    }

    pub fn apply_projection(
        &mut self,
        projection: ChamberAuthorityProjection,
    ) -> Result<ProjectionAcknowledgement, CellError> {
        let request_id = self.request_id()?;
        self.transport
            .send(&CellCommand::ApplyProjection {
                request_id: request_id.clone(),
                projection,
            })
            .map_err(protocol_error)?;
        match self
            .transport
            .receive::<ChamberMessage>()
            .map_err(protocol_error)?
        {
            ChamberMessage::ProjectionApplied {
                request_id: response_id,
                acknowledgement,
            } if response_id == request_id => Ok(acknowledgement),
            ChamberMessage::Failure { failure, .. } => Err(remote_failure(failure)),
            _ => Err(invalid("chamber projection response is invalid")),
        }
    }

    pub fn activate<H: ChamberHostPort>(
        &mut self,
        host: &mut H,
    ) -> Result<String, CellError> {
        let request_id = self.request_id()?;
        self.transport
            .send(&CellCommand::Activate {
                request_id: request_id.clone(),
            })
            .map_err(protocol_error)?;
        loop {
            match self
                .transport
                .receive::<ChamberMessage>()
                .map_err(protocol_error)?
            {
                ChamberMessage::HostRequest(request) => {
                    let response = dispatch_host_request(*request, host)?;
                    self.transport
                        .send(&CellCommand::HostResponse(response))
                        .map_err(protocol_error)?;
                }
                ChamberMessage::Ready {
                    request_id: response_id,
                    image_digest,
                    lifecycle_state,
                } if response_id == request_id && lifecycle_state == "ready" => {
                    return Ok(image_digest);
                }
                ChamberMessage::Failure {
                    request_id: response_id,
                    failure,
                } if response_id == request_id => return Err(remote_failure(failure)),
                _ => return Err(invalid("unexpected chamber message during activation")),
            }
        }
    }

    pub fn delegate<H, B>(
        &mut self,
        request: DelegationRequest,
        host: &mut H,
        authority_broker: &mut B,
    ) -> Result<DelegationOutcome, CellError>
    where
        H: ChamberHostPort,
        B: AuthorityAccessBroker,
    {
        let mut route_transport = RejectRouteTransport;
        let mut capability_broker = RejectCapabilityFacade;
        self.delegate_with_runtime_access(
            request,
            host,
            authority_broker,
            &mut route_transport,
            &mut capability_broker,
        )
    }

    pub fn delegate_with_route_transport<H, B, L>(
        &mut self,
        request: DelegationRequest,
        host: &mut H,
        authority_broker: &mut B,
        route_transport: &mut L,
    ) -> Result<DelegationOutcome, CellError>
    where
        H: ChamberHostPort,
        B: AuthorityAccessBroker,
        L: RouteTransportBroker + ?Sized,
    {
        let mut capability_broker = RejectCapabilityFacade;
        self.delegate_with_runtime_access(
            request,
            host,
            authority_broker,
            route_transport,
            &mut capability_broker,
        )
    }

    pub fn delegate_with_runtime_access<H, B, L, C>(
        &mut self,
        request: DelegationRequest,
        host: &mut H,
        authority_broker: &mut B,
        route_transport: &mut L,
        capability_broker: &mut C,
    ) -> Result<DelegationOutcome, CellError>
    where
        H: ChamberHostPort,
        B: AuthorityAccessBroker,
        L: RouteTransportBroker + ?Sized,
        C: CapabilityFacadeBroker,
    {
        let request_id = self.request_id()?;
        self.transport
            .send(&CellCommand::Delegate {
                request_id: request_id.clone(),
                request,
            })
            .map_err(protocol_error)?;
        loop {
            match self
                .transport
                .receive::<ChamberMessage>()
                .map_err(protocol_error)?
            {
                ChamberMessage::HostRequest(request) => {
                    let response = dispatch_runtime_host_request(
                        *request,
                        host,
                        authority_broker,
                        route_transport,
                        capability_broker,
                    )?;
                    self.transport
                        .send(&CellCommand::HostResponse(response))
                        .map_err(protocol_error)?;
                }
                ChamberMessage::Delegated {
                    request_id: response_id,
                    outcome,
                } if response_id == request_id => return Ok(outcome),
                ChamberMessage::Failure {
                    request_id: response_id,
                    failure,
                } if response_id == request_id => return Err(remote_failure(failure)),
                _ => return Err(invalid("unexpected chamber message during delegation")),
            }
        }
    }

    pub fn delegate_actor_owner_with_runtime_access<H, B, L, C>(
        &mut self,
        request: ActorOwnerDelegationRequest,
        host: &mut H,
        authority_broker: &mut B,
        route_transport: &mut L,
        capability_broker: &mut C,
    ) -> Result<DelegationOutcome, CellError>
    where
        H: ChamberHostPort,
        B: AuthorityAccessBroker,
        L: RouteTransportBroker + ?Sized,
        C: CapabilityFacadeBroker,
    {
        let request_id = self.request_id()?;
        self.transport
            .send(&CellCommand::DelegateActorOwner {
                request_id: request_id.clone(),
                request: Box::new(request),
            })
            .map_err(protocol_error)?;
        loop {
            match self
                .transport
                .receive::<ChamberMessage>()
                .map_err(protocol_error)?
            {
                ChamberMessage::HostRequest(request) => {
                    let response = dispatch_runtime_host_request(
                        *request,
                        host,
                        authority_broker,
                        route_transport,
                        capability_broker,
                    )?;
                    self.transport
                        .send(&CellCommand::HostResponse(response))
                        .map_err(protocol_error)?;
                }
                ChamberMessage::Delegated {
                    request_id: response_id,
                    outcome,
                } if response_id == request_id => return Ok(outcome),
                ChamberMessage::Failure {
                    request_id: response_id,
                    failure,
                } if response_id == request_id => return Err(remote_failure(failure)),
                _ => {
                    return Err(invalid(
                        "unexpected chamber message during actor owner delegation",
                    ))
                }
            }
        }
    }

    pub fn deliver_signal<H: ChamberHostPort>(
        &mut self,
        request: SignalRequest,
        no_forward: bool,
        host: &mut H,
    ) -> Result<SignalOutcome, CellError> {
        let mut capability_broker = RejectCapabilityFacade;
        let mut route_transport = RejectRouteTransport;
        self.deliver_signal_with_capabilities(
            request,
            no_forward,
            host,
            &mut capability_broker,
            &mut route_transport,
        )
    }

    pub fn deliver_signal_with_capabilities<H, C, L>(
        &mut self,
        request: SignalRequest,
        no_forward: bool,
        host: &mut H,
        capability_broker: &mut C,
        route_transport: &mut L,
    ) -> Result<SignalOutcome, CellError>
    where
        H: ChamberHostPort,
        C: CapabilityFacadeBroker,
        L: RouteTransportBroker + ?Sized,
    {
        let request_id = self.request_id()?;
        self.transport
            .send(&CellCommand::DeliverSignal {
                request_id: request_id.clone(),
                request,
                no_forward,
            })
            .map_err(protocol_error)?;
        loop {
            match self
                .transport
                .receive::<ChamberMessage>()
                .map_err(protocol_error)?
            {
                ChamberMessage::HostRequest(request) => {
                    let response = dispatch_runtime_signal_request(
                        *request,
                        host,
                        capability_broker,
                        route_transport,
                    )?;
                    self.transport
                        .send(&CellCommand::HostResponse(response))
                        .map_err(protocol_error)?;
                }
                ChamberMessage::SignalDelivered {
                    request_id: response_id,
                    outcome,
                } if response_id == request_id => return Ok(outcome),
                ChamberMessage::Failure {
                    request_id: response_id,
                    failure,
                } if response_id == request_id => return Err(remote_failure(failure)),
                _ => {
                    return Err(invalid(
                        "unexpected chamber message during signal delivery",
                    ))
                }
            }
        }
    }

    pub fn stop_with_host<H: ChamberHostPort>(
        &mut self,
        host: &mut H,
    ) -> Result<(), CellError> {
        let request_id = self.request_id()?;
        self.transport
            .send(&CellCommand::Stop {
                request_id: request_id.clone(),
            })
            .map_err(protocol_error)?;
        loop {
            match self
                .transport
                .receive::<ChamberMessage>()
                .map_err(protocol_error)?
            {
                ChamberMessage::HostRequest(request) => {
                    let response = dispatch_host_request(*request, host)?;
                    self.transport
                        .send(&CellCommand::HostResponse(response))
                        .map_err(protocol_error)?;
                }
                ChamberMessage::Stopped {
                    request_id: response_id,
                } if response_id == request_id => return Ok(()),
                ChamberMessage::Failure {
                    request_id: response_id,
                    failure,
                } if response_id == request_id => return Err(remote_failure(failure)),
                _ => return Err(invalid("unexpected chamber message during stop")),
            }
        }
    }

    pub fn stop(&mut self) -> Result<(), CellError> {
        let request_id = self.request_id()?;
        self.transport
            .send(&CellCommand::Stop {
                request_id: request_id.clone(),
            })
            .map_err(protocol_error)?;
        match self
            .transport
            .receive::<ChamberMessage>()
            .map_err(protocol_error)?
        {
            ChamberMessage::Stopped {
                request_id: response_id,
            } if response_id == request_id => Ok(()),
            ChamberMessage::Failure { failure, .. } => Err(remote_failure(failure)),
            _ => Err(invalid("chamber stop response is invalid")),
        }
    }

    fn request_id(&mut self) -> Result<String, CellError> {
        let sequence = self.next_request;
        self.next_request = sequence.checked_add(1).ok_or_else(|| {
            CellError::new(
                CellFailureCode::IdentityInvalid,
                "cell request sequence exhausted",
            )
        })?;
        Ok(format!("cell-request.{sequence:08}"))
    }
}

fn dispatch_host_request<H: ChamberHostPort>(
    request: HostRequest,
    host: &mut H,
) -> Result<HostResponse, CellError> {
    let result = match request.operation {
        HostOperation::ResolvePublicKey { public_key_ref } => host
            .resolve_public_key(&public_key_ref)
            .and_then(|value| HostResponse::success(request.request_id.clone(), &value)),
        HostOperation::ReadActivationAuthority {
            environment_key,
            slice_key,
        } => host
            .read_activation_authority(&environment_key, &slice_key)
            .and_then(|value| HostResponse::success(request.request_id.clone(), &value)),
        HostOperation::ReadContainmentAttestation => host
            .containment_attestation()
            .and_then(|value| HostResponse::success(request.request_id.clone(), &value)),
        HostOperation::ReadCapabilityMounts => host
            .capability_mounts()
            .and_then(|value| HostResponse::success(request.request_id.clone(), &value)),
        HostOperation::ReadRuntimeComponentDigests => host
            .runtime_component_digests()
            .and_then(|value| HostResponse::success(request.request_id.clone(), &value)),
        HostOperation::ResolveArtifact { reference } => host
            .resolve_artifact(&reference)
            .and_then(|value| HostResponse::success(request.request_id.clone(), &value)),
        HostOperation::AppendEvidence { evidence } => {
            host.append_evidence(evidence).and_then(|()| {
                HostResponse::success(
                    request.request_id.clone(),
                    &serde_json::json!({ "accepted": true }),
                )
            })
        }
        HostOperation::InvokeAuthority { .. } => Err(ChamberError::new(
            ChamberFailureCode::CapabilityDenied,
            "authority invocation is valid only during delegated execution",
        )),
        HostOperation::InvokeCapabilityFacade { .. } => Err(ChamberError::new(
            ChamberFailureCode::CapabilityDenied,
            "capability facade invocation is valid only during runtime execution",
        )),
        HostOperation::DelegateRoute { .. }
        | HostOperation::ForwardSignal { .. }
        | HostOperation::InvokeActor { .. }
        | HostOperation::HydrateActor { .. }
        | HostOperation::CommitActorMutation { .. }
        | HostOperation::ResolveActorMutation { .. } => Err(ChamberError::new(
            ChamberFailureCode::CapabilityDenied,
            "route transport is valid only during delegated execution",
        )),
    };
    Ok(result.unwrap_or_else(|error| {
        HostResponse::failure(
            request.request_id,
            error.code.protocol_code(),
            error.message,
        )
    }))
}

fn dispatch_runtime_host_request<H, B, L, C>(
    request: HostRequest,
    host: &mut H,
    authority_broker: &mut B,
    route_transport: &mut L,
    capability_broker: &mut C,
) -> Result<HostResponse, CellError>
where
    H: ChamberHostPort,
    B: AuthorityAccessBroker,
    L: RouteTransportBroker + ?Sized,
    C: CapabilityFacadeBroker,
{
    let HostRequest {
        request_id,
        operation,
    } = request;
    let result = match operation {
        HostOperation::InvokeAuthority { request } => authority_broker
            .invoke(request.as_ref())
            .and_then(|value| HostResponse::success(request_id.clone(), &value)),
        HostOperation::InvokeCapabilityFacade { invocation } => capability_broker
            .invoke(invocation.as_ref())
            .and_then(|value| HostResponse::success(request_id.clone(), &value)),
        HostOperation::DelegateRoute { request } => route_transport
            .delegate_route(request.as_ref())
            .and_then(|value| HostResponse::success(request_id.clone(), &value)),
        HostOperation::ForwardSignal { request } => route_transport
            .forward_signal(request.as_ref())
            .and_then(|value| HostResponse::success(request_id.clone(), &value)),
        HostOperation::InvokeActor { request } => route_transport
            .invoke_actor(request.as_ref())
            .and_then(|value| HostResponse::success(request_id.clone(), &value)),
        HostOperation::HydrateActor { request } => route_transport
            .hydrate_actor(request.as_ref())
            .and_then(|value| HostResponse::success(request_id.clone(), &value)),
        HostOperation::CommitActorMutation { request } => route_transport
            .commit_actor_mutation(request.as_ref())
            .and_then(|value| HostResponse::success(request_id.clone(), &value)),
        HostOperation::ResolveActorMutation { request } => route_transport
            .resolve_actor_mutation(request.as_ref())
            .and_then(|value| HostResponse::success(request_id.clone(), &value)),
        operation => {
            return dispatch_host_request(
                HostRequest {
                    request_id,
                    operation,
                },
                host,
            )
        }
    };
    Ok(result.unwrap_or_else(|error| {
        HostResponse::failure(request_id, error.code.protocol_code(), error.message)
    }))
}

fn dispatch_runtime_signal_request<H, C, L>(
    request: HostRequest,
    host: &mut H,
    capability_broker: &mut C,
    route_transport: &mut L,
) -> Result<HostResponse, CellError>
where
    H: ChamberHostPort,
    C: CapabilityFacadeBroker,
    L: RouteTransportBroker + ?Sized,
{
    let HostRequest {
        request_id,
        operation,
    } = request;
    let result = match operation {
        HostOperation::InvokeCapabilityFacade { invocation } => capability_broker
            .invoke(invocation.as_ref())
            .and_then(|value| HostResponse::success(request_id.clone(), &value)),
        HostOperation::DelegateRoute { request } => route_transport
            .delegate_route(request.as_ref())
            .and_then(|value| HostResponse::success(request_id.clone(), &value)),
        HostOperation::ForwardSignal { request } => route_transport
            .forward_signal(request.as_ref())
            .and_then(|value| HostResponse::success(request_id.clone(), &value)),
        HostOperation::InvokeActor { request } => route_transport
            .invoke_actor(request.as_ref())
            .and_then(|value| HostResponse::success(request_id.clone(), &value)),
        HostOperation::HydrateActor { request } => route_transport
            .hydrate_actor(request.as_ref())
            .and_then(|value| HostResponse::success(request_id.clone(), &value)),
        HostOperation::CommitActorMutation { request } => route_transport
            .commit_actor_mutation(request.as_ref())
            .and_then(|value| HostResponse::success(request_id.clone(), &value)),
        HostOperation::ResolveActorMutation { request } => route_transport
            .resolve_actor_mutation(request.as_ref())
            .and_then(|value| HostResponse::success(request_id.clone(), &value)),
        operation => {
            return dispatch_host_request(
                HostRequest {
                    request_id,
                    operation,
                },
                host,
            )
        }
    };
    Ok(result.unwrap_or_else(|error| {
        HostResponse::failure(request_id, error.code.protocol_code(), error.message)
    }))
}

struct RejectRouteTransport;

pub struct RejectCapabilityFacade;

impl CapabilityFacadeBroker for RejectCapabilityFacade {
    fn invoke(
        &mut self,
        _invocation: &CapabilityFacadeInvocation,
    ) -> Result<serde_json::Value, ChamberError> {
        Err(ChamberError::new(
            ChamberFailureCode::CapabilityDenied,
            "capability facade provider is unavailable",
        ))
    }
}

impl RouteTransportBroker for RejectRouteTransport {
    fn delegate_route(
        &mut self,
        _request: &RouteDelegationRequest,
    ) -> Result<DelegationOutcome, ChamberError> {
        Err(ChamberError::new(
            ChamberFailureCode::CapabilityDenied,
            "route delegation transport is unavailable",
        ))
    }

    fn forward_signal(
        &mut self,
        _request: &RouteSignalRequest,
    ) -> Result<SignalOutcome, ChamberError> {
        Err(ChamberError::new(
            ChamberFailureCode::CapabilityDenied,
            "route signal transport is unavailable",
        ))
    }
}

fn protocol_error(error: cadenza_chamber::ChamberError) -> CellError {
    CellError::new(
        CellFailureCode::PlanInvalid,
        format!("cell-chamber protocol failed: {error}"),
    )
}

fn remote_failure(failure: cadenza_chamber::ProtocolFailure) -> CellError {
    CellError::new(
        CellFailureCode::PlanInvalid,
        format!(
            "contained chamber rejected request: {}: {}",
            failure.code, failure.message
        ),
    )
}

fn invalid(message: impl Into<String>) -> CellError {
    CellError::new(CellFailureCode::PlanInvalid, message)
}
