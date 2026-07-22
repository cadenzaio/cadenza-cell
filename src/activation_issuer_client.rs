use std::io::{Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

use cadenza_chamber::canonical_bytes;
use cadenza_chamber::{BootstrapKeyResolution, OperationalActivationGrant};
use serde::{de::DeserializeOwned, Serialize};

use crate::{
    ActivationIssueRequest, ActivationIssuerCommand, ActivationIssuerResponse,
    AuthorityMountPromotionReceipt, AuthorityMountPromotionRequest, CellError,
    CellFailureCode,
};

const MAXIMUM_RESPONSE_BYTES: usize = 16 * 1024 * 1024;

pub struct ActivationIssuerClient {
    stream: std::os::unix::net::UnixStream,
    maximum_response_bytes: usize,
}

impl ActivationIssuerClient {
    pub fn from_owned_fd(
        socket: OwnedFd,
        maximum_response_bytes: usize,
    ) -> Result<Self, CellError> {
        if maximum_response_bytes == 0 || maximum_response_bytes > MAXIMUM_RESPONSE_BYTES
        {
            return Err(protocol_invalid(
                "activation issuer response bound is outside client limits",
            ));
        }
        let mut socket_type = 0_i32;
        let mut length = std::mem::size_of::<i32>() as libc::socklen_t;
        let result = unsafe {
            libc::getsockopt(
                socket.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_TYPE,
                (&mut socket_type as *mut i32).cast(),
                &mut length,
            )
        };
        if result != 0 || socket_type != libc::SOCK_STREAM {
            return Err(protocol_invalid(
                "activation issuer descriptor is not a Unix stream socket",
            ));
        }
        Ok(Self {
            stream: unsafe {
                std::os::unix::net::UnixStream::from_raw_fd(socket.into_raw_fd())
            },
            maximum_response_bytes,
        })
    }

    pub fn issue(
        &mut self,
        request: ActivationIssueRequest,
    ) -> Result<(OperationalActivationGrant, BootstrapKeyResolution), CellError> {
        let request_key = request.request_key.clone();
        write_frame(
            &mut self.stream,
            &ActivationIssuerCommand::Issue(request),
            self.maximum_response_bytes,
        )?;
        match read_frame::<ActivationIssuerResponse>(
            &mut self.stream,
            self.maximum_response_bytes,
        )? {
            ActivationIssuerResponse::Issued {
                request_key: response_key,
                grant,
                issuer_public_key,
            } if response_key == request_key => Ok((*grant, issuer_public_key)),
            ActivationIssuerResponse::Failure {
                request_key: response_key,
                code,
                message,
            } if response_key == request_key => Err(remote_failure(&code, message)),
            _ => Err(protocol_invalid(
                "activation issuer response identity is invalid",
            )),
        }
    }

    pub fn promote_authority_mount(
        &mut self,
        request: AuthorityMountPromotionRequest,
    ) -> Result<AuthorityMountPromotionReceipt, CellError> {
        let request_key = request.request_key.clone();
        write_frame(
            &mut self.stream,
            &ActivationIssuerCommand::PromoteAuthorityMount(request),
            self.maximum_response_bytes,
        )?;
        match read_frame::<ActivationIssuerResponse>(
            &mut self.stream,
            self.maximum_response_bytes,
        )? {
            ActivationIssuerResponse::AuthorityMountPromoted {
                request_key: response_key,
                receipt,
            } if response_key == request_key => Ok(*receipt),
            ActivationIssuerResponse::Failure {
                request_key: response_key,
                code,
                message,
            } if response_key == request_key => Err(remote_failure(&code, message)),
            _ => Err(protocol_invalid(
                "activation issuer response identity is invalid",
            )),
        }
    }
}

use std::os::fd::IntoRawFd;

fn write_frame<T: Serialize>(
    stream: &mut impl Write,
    value: &T,
    maximum: usize,
) -> Result<(), CellError> {
    let value = serde_json::to_value(value)
        .map_err(|_| protocol_invalid("activation issuer request is not serializable"))?;
    let bytes = canonical_bytes(&value)
        .map_err(|_| protocol_invalid("activation issuer request is not canonical"))?;
    if bytes.is_empty() || bytes.len() > maximum {
        return Err(protocol_invalid("activation issuer request exceeds bounds"));
    }
    let length = u32::try_from(bytes.len())
        .map_err(|_| protocol_invalid("activation issuer request is too large"))?;
    stream
        .write_all(&length.to_be_bytes())
        .and_then(|()| stream.write_all(&bytes))
        .and_then(|()| stream.flush())
        .map_err(|_| unavailable("activation issuer request write failed"))
}

fn read_frame<T: DeserializeOwned + Serialize>(
    stream: &mut impl Read,
    maximum: usize,
) -> Result<T, CellError> {
    let mut length = [0_u8; 4];
    stream
        .read_exact(&mut length)
        .map_err(|_| unavailable("activation issuer response read failed"))?;
    let length = usize::try_from(u32::from_be_bytes(length))
        .map_err(|_| protocol_invalid("activation issuer response length is invalid"))?;
    if length == 0 || length > maximum {
        return Err(protocol_invalid(
            "activation issuer response exceeds bounds",
        ));
    }
    let mut bytes = vec![0_u8; length];
    stream
        .read_exact(&mut bytes)
        .map_err(|_| unavailable("activation issuer response is truncated"))?;
    let value: serde_json::Value = serde_json::from_slice(&bytes)
        .map_err(|_| protocol_invalid("activation issuer response is invalid JSON"))?;
    if canonical_bytes(&value)
        .map_err(|_| protocol_invalid("activation issuer response is not canonical"))?
        != bytes
    {
        return Err(protocol_invalid(
            "activation issuer response is not canonical JSON",
        ));
    }
    serde_json::from_value(value)
        .map_err(|_| protocol_invalid("activation issuer response contract is invalid"))
}

fn remote_failure(code: &str, message: String) -> CellError {
    let failure = match code {
        "denied" => CellFailureCode::ActivationIssuerDenied,
        "protocol_invalid" => CellFailureCode::ActivationIssuerProtocolInvalid,
        _ => CellFailureCode::ActivationIssuerUnavailable,
    };
    CellError::new(failure, message)
}

fn protocol_invalid(message: impl Into<String>) -> CellError {
    CellError::new(CellFailureCode::ActivationIssuerProtocolInvalid, message)
}

fn unavailable(message: impl Into<String>) -> CellError {
    CellError::new(CellFailureCode::ActivationIssuerUnavailable, message)
}

#[cfg(test)]
mod tests {
    use std::os::fd::OwnedFd;

    use super::*;
    use crate::{AuthorityMountPromotionReceipt, AuthorityMountPromotionRequest};

    #[test]
    fn authority_mount_promotion_is_identity_bound() {
        let (client, mut service) = std::os::unix::net::UnixStream::pair().unwrap();
        let handle = std::thread::spawn(move || {
            let command =
                read_frame::<ActivationIssuerCommand>(&mut service, 1_048_576).unwrap();
            let ActivationIssuerCommand::PromoteAuthorityMount(request) = command else {
                panic!("expected promotion command");
            };
            write_frame(
                &mut service,
                &ActivationIssuerResponse::AuthorityMountPromoted {
                    request_key: request.request_key,
                    receipt: Box::new(receipt()),
                },
                1_048_576,
            )
            .unwrap();
        });
        let owned: OwnedFd = client.into();
        let mut client = ActivationIssuerClient::from_owned_fd(owned, 1_048_576).unwrap();
        assert_eq!(
            client.promote_authority_mount(request()).unwrap(),
            receipt()
        );
        handle.join().unwrap();
    }

    #[test]
    fn authority_mount_promotion_rejects_another_request_identity() {
        let (client, mut service) = std::os::unix::net::UnixStream::pair().unwrap();
        let handle = std::thread::spawn(move || {
            let _ =
                read_frame::<ActivationIssuerCommand>(&mut service, 1_048_576).unwrap();
            write_frame(
                &mut service,
                &ActivationIssuerResponse::AuthorityMountPromoted {
                    request_key: "authority-mount-promotion.another".to_owned(),
                    receipt: Box::new(receipt()),
                },
                1_048_576,
            )
            .unwrap();
        });
        let owned: OwnedFd = client.into();
        let mut client = ActivationIssuerClient::from_owned_fd(owned, 1_048_576).unwrap();
        let error = client.promote_authority_mount(request()).unwrap_err();
        assert_eq!(error.code, CellFailureCode::ActivationIssuerProtocolInvalid);
        handle.join().unwrap();
    }

    fn request() -> AuthorityMountPromotionRequest {
        AuthorityMountPromotionRequest {
            request_key: format!("authority-mount-promotion.{}", "a".repeat(64)),
            environment_key: "environment.local.primary".to_owned(),
            cell_key: "cell.local.control.1".to_owned(),
            cell_generation_key: "cell-generation.local.control.0001".to_owned(),
            replica_key: "replica.meta.reconciliation-stem.0001".to_owned(),
            assignment_epoch: 1,
            slice_key: "slice.authority-access.v0".to_owned(),
            member_chamber_key: "chamber.member.authority".to_owned(),
            image_digest: format!("sha256:{}", "b".repeat(64)),
            image_epoch: 1,
            capability_mount_key: "mount.authority.1".to_owned(),
            residency_digest: format!("sha256:{}", "c".repeat(64)),
            deadline_unix_ms: 1,
        }
    }

    fn receipt() -> AuthorityMountPromotionReceipt {
        AuthorityMountPromotionReceipt {
            contract: "cadenza.authority-mount-promotion-receipt".to_owned(),
            version: "0.1.0".to_owned(),
            environment_key: "environment.local.primary".to_owned(),
            capability_mount_key: "mount.authority.1".to_owned(),
            cell_key: "cell.local.control.1".to_owned(),
            cell_generation_key: "cell-generation.local.control.0001".to_owned(),
            replica_key: "replica.meta.reconciliation-stem.0001".to_owned(),
            assignment_epoch: 1,
            slice_key: "slice.authority-access.v0".to_owned(),
            member_chamber_key: "chamber.member.authority".to_owned(),
            image_digest: format!("sha256:{}", "b".repeat(64)),
            image_epoch: 1,
            authority_revision: 7,
            promotion_evidence_key: Some(
                "evidence.authority-mount-promotion.1".to_owned(),
            ),
            promotion_evidence_digest: Some(format!("sha256:{}", "d".repeat(64))),
            transitioned: true,
        }
    }
}
