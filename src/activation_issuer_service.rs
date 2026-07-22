use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, RawFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::str::FromStr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use base64::Engine;
use cadenza_chamber::{canonical_bytes, canonical_sha256};
use ed25519_dalek::pkcs8::DecodePrivateKey;
use ed25519_dalek::{Signer, SigningKey};
use serde::{de::DeserializeOwned, Serialize};
use sha2::{Digest, Sha256};

use crate::{
    ActivationIssueRequest, ActivationIssuerCommand, ActivationIssuerResponse,
    ActivationIssuerServiceConfig, AuthorityMountPromotionRequest, CellError,
    CellFailureCode, PostgresOperationalActivationIssuer,
    ACTIVATION_ISSUER_PROTOCOL_VERSION,
};

const MAXIMUM_CONFIG_BYTES: u64 = 1_048_576;
const MAXIMUM_PRIVATE_KEY_BYTES: u64 = 16_384;
const MAXIMUM_DATABASE_CREDENTIAL_BYTES: u64 = 16_384;

pub fn serve_activation_issuer(
    listener_fd: RawFd,
    config_fd: RawFd,
    private_key_fd: RawFd,
    database_credential_fd: RawFd,
) -> Result<(), CellError> {
    let descriptors = [
        listener_fd,
        config_fd,
        private_key_fd,
        database_credential_fd,
    ];
    if descriptors.iter().any(|fd| *fd < 0)
        || descriptors
            .iter()
            .enumerate()
            .any(|(index, fd)| descriptors[index + 1..].contains(fd))
    {
        return Err(denied("activation issuer descriptors must be distinct"));
    }
    let config_bytes = read_owned_fd(config_fd, MAXIMUM_CONFIG_BYTES, "config")?;
    let config: ActivationIssuerServiceConfig = parse_canonical(&config_bytes, "config")?;
    validate_config(&config)?;
    let private_key = read_owned_fd(
        private_key_fd,
        MAXIMUM_PRIVATE_KEY_BYTES,
        "private signing key",
    )?;
    let signing_key = Arc::new(
        SigningKey::from_pkcs8_der(&private_key)
            .map_err(|_| denied("activation issuer private key is invalid"))?,
    );
    verify_signing_identity(&config, &signing_key)?;
    let database_credential = read_owned_fd(
        database_credential_fd,
        MAXIMUM_DATABASE_CREDENTIAL_BYTES,
        "database credential",
    )?;
    let database_credential = String::from_utf8(database_credential)
        .map_err(|_| denied("activation issuer database credential is not UTF-8"))?;
    validate_database_credential(&database_credential)?;
    let listener = unsafe { UnixListener::from_raw_fd(listener_fd) };
    validate_listener(&listener)?;
    let active = Arc::new(AtomicUsize::new(0));
    let config = Arc::new(config);
    for accepted in listener.incoming() {
        let stream =
            accepted.map_err(|_| unavailable("activation issuer accept failed"))?;
        verify_peer(&stream, config.allowed_cell_uid)?;
        if active.fetch_add(1, Ordering::AcqRel) >= config.maximum_active_sessions {
            active.fetch_sub(1, Ordering::AcqRel);
            continue;
        }
        let session_active = Arc::clone(&active);
        let session_config = Arc::clone(&config);
        let session_key = Arc::clone(&signing_key);
        let session_database = database_credential.clone();
        std::thread::spawn(move || {
            let _guard = ActiveSession(session_active);
            if let Err(error) =
                serve_session(stream, &session_config, &session_key, &session_database)
            {
                eprintln!("cadenza activation issuer rejected session: {error}");
            }
        });
    }
    Ok(())
}

struct ActiveSession(Arc<AtomicUsize>);

impl Drop for ActiveSession {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

fn serve_session(
    mut stream: UnixStream,
    config: &ActivationIssuerServiceConfig,
    signing_key: &SigningKey,
    database_credential: &str,
) -> Result<(), CellError> {
    let provider = PostgresOperationalActivationIssuer::connect(database_credential)?;
    loop {
        let command = match read_frame::<ActivationIssuerCommand>(
            &mut stream,
            config.maximum_request_bytes,
        ) {
            Ok(command) => command,
            Err(error) if error.code == CellFailureCode::ActivationIssuerUnavailable => {
                return Ok(())
            }
            Err(error) => return Err(error),
        };
        let response = match command {
            ActivationIssuerCommand::Issue(request) => {
                let request_key = request.request_key.clone();
                match issue(&provider, config, signing_key, request) {
                    Ok((grant, issuer_public_key)) => ActivationIssuerResponse::Issued {
                        request_key,
                        grant: Box::new(grant),
                        issuer_public_key,
                    },
                    Err(error) => ActivationIssuerResponse::Failure {
                        request_key,
                        code: failure_code(error.code).to_owned(),
                        message: public_message(error.code).to_owned(),
                    },
                }
            }
            ActivationIssuerCommand::PromoteAuthorityMount(request) => {
                let request_key = request.request_key.clone();
                match promote_authority_mount(&provider, config, request) {
                    Ok(receipt) => ActivationIssuerResponse::AuthorityMountPromoted {
                        request_key,
                        receipt: Box::new(receipt),
                    },
                    Err(error) => ActivationIssuerResponse::Failure {
                        request_key,
                        code: failure_code(error.code).to_owned(),
                        message: public_message(error.code).to_owned(),
                    },
                }
            }
        };
        write_frame(&mut stream, &response, config.maximum_request_bytes)?;
    }
}

fn promote_authority_mount(
    provider: &PostgresOperationalActivationIssuer,
    config: &ActivationIssuerServiceConfig,
    request: AuthorityMountPromotionRequest,
) -> Result<crate::AuthorityMountPromotionReceipt, CellError> {
    if request.environment_key != config.environment_key {
        return Err(denied(
            "authority-mount promotion environment differs from issuer custody",
        ));
    }
    provider.promote_authority_mount(&request)
}

fn issue(
    provider: &PostgresOperationalActivationIssuer,
    config: &ActivationIssuerServiceConfig,
    signing_key: &SigningKey,
    request: ActivationIssueRequest,
) -> Result<
    (
        cadenza_chamber::OperationalActivationGrant,
        cadenza_chamber::BootstrapKeyResolution,
    ),
    CellError,
> {
    if request.environment_key != config.environment_key {
        return Err(denied(
            "activation request environment differs from issuer custody",
        ));
    }
    let reservation = provider.reserve(&request)?;
    if reservation.issuer_key_id != config.issuer_key_id
        || reservation.issuer_public_key_ref != config.issuer_public_key.public_key_ref
        || reservation.issuer_public_key_digest != config.issuer_public_key_digest
    {
        return Err(denied(
            "activation reservation differs from issuer signing custody",
        ));
    }
    let grant_digest = reservation
        .grant
        .get("grant_digest")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| protocol_invalid("activation reservation digest is absent"))?;
    let mut unsigned = reservation.grant.clone();
    unsigned
        .as_object_mut()
        .ok_or_else(|| protocol_invalid("activation reservation is not an object"))?
        .remove("grant_digest");
    let expected = canonical_sha256(&unsigned)
        .map_err(|_| protocol_invalid("activation reservation is not canonical"))?;
    if expected != grant_digest {
        return Err(denied("activation reservation digest is invalid"));
    }
    let signature = format!(
        "base64:{}",
        base64::engine::general_purpose::STANDARD
            .encode(signing_key.sign(grant_digest.as_bytes()).to_bytes())
    );
    let grant =
        provider.record_signature(&request.environment_key, &reservation, &signature)?;
    if grant.grant_digest != grant_digest
        || grant.attestation.signing_key_id != config.issuer_key_id
        || grant.attestation.algorithm != "ed25519"
        || grant.attestation.signature != signature
        || grant.chamber.environment_key != request.environment_key
        || grant.chamber.cell_key != request.cell_key
        || grant.chamber.cell_generation_key != request.cell_generation_key
        || grant.replica_key != request.replica_key
        || grant.assignment_epoch != request.assignment_epoch
        || grant.slice_key != request.slice_key
    {
        return Err(denied(
            "signed activation grant differs from the requested authority",
        ));
    }
    Ok((grant, config.issuer_public_key.clone()))
}

fn validate_config(config: &ActivationIssuerServiceConfig) -> Result<(), CellError> {
    if config.contract != "cadenza.activation-issuer-service-config"
        || config.version != ACTIVATION_ISSUER_PROTOCOL_VERSION
        || config.environment_key.is_empty()
        || config.issuer_key_id.is_empty()
        || config.issuer_public_key_digest.len() != 71
        || !config.issuer_public_key_digest.starts_with("sha256:")
        || config.issuer_public_key.algorithm != "ed25519"
        || config.issuer_public_key.public_key_ref.is_empty()
        || config.issuer_public_key.public_key_spki_base64.is_empty()
        || config.service_uid == 0
        || config.allowed_cell_uid == 0
        || unsafe { libc::geteuid() } != config.service_uid
        || config.maximum_request_bytes == 0
        || config.maximum_request_bytes > 16 * 1024 * 1024
        || config.maximum_active_sessions == 0
        || config.maximum_active_sessions > 256
    {
        return Err(denied("activation issuer service config is invalid"));
    }
    Ok(())
}

fn verify_signing_identity(
    config: &ActivationIssuerServiceConfig,
    signing_key: &SigningKey,
) -> Result<(), CellError> {
    let spki = base64::engine::general_purpose::STANDARD
        .decode(&config.issuer_public_key.public_key_spki_base64)
        .map_err(|_| denied("activation issuer public key is invalid"))?;
    const PREFIX: &[u8] = &[
        0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
    ];
    if spki.strip_prefix(PREFIX) != Some(signing_key.verifying_key().as_bytes()) {
        return Err(denied(
            "activation issuer private and public keys do not match",
        ));
    }
    let digest = format!("sha256:{}", hex::encode(Sha256::digest(&spki)));
    if digest != config.issuer_public_key_digest {
        return Err(denied("activation issuer public key digest differs"));
    }
    Ok(())
}

fn validate_listener(listener: &UnixListener) -> Result<(), CellError> {
    let mut socket_type = 0_i32;
    let mut length = std::mem::size_of::<i32>() as libc::socklen_t;
    let result = unsafe {
        libc::getsockopt(
            listener.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_TYPE,
            (&mut socket_type as *mut i32).cast(),
            &mut length,
        )
    };
    if result != 0 || socket_type != libc::SOCK_STREAM {
        return Err(denied("activation issuer listener is not a stream socket"));
    }
    Ok(())
}

fn verify_peer(stream: &UnixStream, allowed_uid: u32) -> Result<(), CellError> {
    let mut credentials: libc::ucred = unsafe { std::mem::zeroed() };
    let mut length = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    let result = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut credentials as *mut libc::ucred).cast(),
            &mut length,
        )
    };
    if result != 0 || credentials.uid != allowed_uid {
        return Err(denied("activation issuer peer identity is not authorized"));
    }
    Ok(())
}

fn validate_database_credential(parameters: &str) -> Result<(), CellError> {
    if parameters.is_empty()
        || parameters.contains('\0')
        || parameters.ends_with('\n')
        || parameters.ends_with('\r')
    {
        return Err(denied(
            "activation issuer database credential framing is invalid",
        ));
    }
    let config = postgres::Config::from_str(parameters)
        .map_err(|_| denied("activation issuer database credential is invalid"))?;
    if config.get_hosts().is_empty()
        || config.get_hosts().iter().any(|host| match host {
            postgres::config::Host::Tcp(host) => {
                !matches!(host.as_str(), "127.0.0.1" | "::1" | "localhost")
            }
            postgres::config::Host::Unix(path) => {
                path != std::path::Path::new("/run/postgresql")
                    && path != std::path::Path::new("/var/run/postgresql")
            }
        })
    {
        return Err(denied(
            "activation issuer NoTls custody requires a local database transport",
        ));
    }
    Ok(())
}

fn read_owned_fd(fd: RawFd, maximum: u64, label: &str) -> Result<Vec<u8>, CellError> {
    let mut file = unsafe { File::from_raw_fd(fd) };
    let mut bytes = Vec::new();
    Read::by_ref(&mut file)
        .take(maximum + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| unavailable(format!("activation issuer {label} read failed")))?;
    if bytes.is_empty() || bytes.len() as u64 > maximum {
        return Err(denied(format!("activation issuer {label} exceeds bounds")));
    }
    Ok(bytes)
}

fn parse_canonical<T: DeserializeOwned + Serialize>(
    bytes: &[u8],
    label: &str,
) -> Result<T, CellError> {
    let value: serde_json::Value = serde_json::from_slice(bytes)
        .map_err(|_| denied(format!("activation issuer {label} is invalid JSON")))?;
    if canonical_bytes(&value)
        .map_err(|_| denied(format!("activation issuer {label} is not canonical")))?
        != bytes
    {
        return Err(denied(format!(
            "activation issuer {label} is not canonical JSON"
        )));
    }
    serde_json::from_value(value)
        .map_err(|_| denied(format!("activation issuer {label} contract is invalid")))
}

fn read_frame<T: DeserializeOwned + Serialize>(
    stream: &mut impl Read,
    maximum: usize,
) -> Result<T, CellError> {
    let mut length = [0_u8; 4];
    stream
        .read_exact(&mut length)
        .map_err(|_| unavailable("activation issuer request read failed"))?;
    let length = usize::try_from(u32::from_be_bytes(length))
        .map_err(|_| protocol_invalid("activation issuer request length is invalid"))?;
    if length == 0 || length > maximum {
        return Err(protocol_invalid("activation issuer request exceeds bounds"));
    }
    let mut bytes = vec![0_u8; length];
    stream
        .read_exact(&mut bytes)
        .map_err(|_| unavailable("activation issuer request is truncated"))?;
    parse_canonical(&bytes, "request")
}

fn write_frame<T: Serialize>(
    stream: &mut impl Write,
    value: &T,
    maximum: usize,
) -> Result<(), CellError> {
    let value = serde_json::to_value(value).map_err(|_| {
        protocol_invalid("activation issuer response is not serializable")
    })?;
    let bytes = canonical_bytes(&value)
        .map_err(|_| protocol_invalid("activation issuer response is not canonical"))?;
    if bytes.is_empty() || bytes.len() > maximum {
        return Err(protocol_invalid(
            "activation issuer response exceeds bounds",
        ));
    }
    let length = u32::try_from(bytes.len())
        .map_err(|_| protocol_invalid("activation issuer response is too large"))?;
    stream
        .write_all(&length.to_be_bytes())
        .and_then(|()| stream.write_all(&bytes))
        .and_then(|()| stream.flush())
        .map_err(|_| unavailable("activation issuer response write failed"))
}

fn failure_code(code: CellFailureCode) -> &'static str {
    match code {
        CellFailureCode::ActivationIssuerProtocolInvalid => "protocol_invalid",
        CellFailureCode::ActivationIssuerDenied
        | CellFailureCode::ProjectionInvalid
        | CellFailureCode::SignatureFailed => "denied",
        _ => "unavailable",
    }
}

fn public_message(code: CellFailureCode) -> &'static str {
    match failure_code(code) {
        "protocol_invalid" => "activation issuer request is invalid",
        "denied" => "activation issuer denied the request",
        _ => "activation issuer is unavailable",
    }
}

fn denied(message: impl Into<String>) -> CellError {
    CellError::new(CellFailureCode::ActivationIssuerDenied, message)
}

fn protocol_invalid(message: impl Into<String>) -> CellError {
    CellError::new(CellFailureCode::ActivationIssuerProtocolInvalid, message)
}

fn unavailable(message: impl Into<String>) -> CellError {
    CellError::new(CellFailureCode::ActivationIssuerUnavailable, message)
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;

    use super::*;

    #[test]
    fn issuer_database_custody_accepts_only_local_transport() {
        validate_database_credential(
            "host=/var/run/postgresql user=cadenza_activation_issuer dbname=cadenza",
        )
        .unwrap();
        validate_database_credential(
            "host=127.0.0.1 user=cadenza_activation_issuer dbname=cadenza",
        )
        .unwrap();

        assert!(validate_database_credential(
            "host=192.0.2.10 user=cadenza_activation_issuer dbname=cadenza"
        )
        .is_err());
        assert!(validate_database_credential(
            "host=127.0.0.1 user=cadenza_activation_issuer\n"
        )
        .is_err());
    }

    #[test]
    fn issuer_frames_require_bounded_canonical_json() {
        let bytes = br#"{"payload":{"b":1,"a":2}}"#;
        let mut frame = Vec::new();
        frame.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
        frame.extend_from_slice(bytes);
        assert!(read_frame::<serde_json::Value>(&mut Cursor::new(frame), 1024).is_err());

        let mut oversized = Cursor::new([0_u8, 0, 4, 1]);
        assert!(read_frame::<serde_json::Value>(&mut oversized, 1024).is_err());
    }

    #[test]
    fn issuer_private_key_must_match_the_digest_bound_public_key() {
        let signing_key = SigningKey::from_bytes(&[7_u8; 32]);
        let mut spki = vec![
            0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
        ];
        spki.extend_from_slice(signing_key.verifying_key().as_bytes());
        let digest = format!("sha256:{}", hex::encode(Sha256::digest(&spki)));
        let mut config = ActivationIssuerServiceConfig {
            contract: "cadenza.activation-issuer-service-config".to_owned(),
            version: ACTIVATION_ISSUER_PROTOCOL_VERSION.to_owned(),
            environment_key: "environment.test".to_owned(),
            issuer_key_id: "key.activation-issuer.test.1".to_owned(),
            issuer_public_key_digest: digest,
            issuer_public_key: cadenza_chamber::BootstrapKeyResolution {
                public_key_ref: "key://activation-issuer/test".to_owned(),
                algorithm: "ed25519".to_owned(),
                public_key_spki_base64: base64::engine::general_purpose::STANDARD
                    .encode(&spki),
            },
            service_uid: 1,
            allowed_cell_uid: 2,
            maximum_request_bytes: 1024,
            maximum_active_sessions: 1,
        };

        verify_signing_identity(&config, &signing_key).unwrap();
        config.issuer_public_key_digest = format!("sha256:{}", "0".repeat(64));
        assert!(verify_signing_identity(&config, &signing_key).is_err());
    }

    #[test]
    fn issuer_failures_do_not_expose_provider_details() {
        assert_eq!(
            public_message(CellFailureCode::ActivationIssuerDenied),
            "activation issuer denied the request"
        );
        assert_eq!(
            public_message(CellFailureCode::ProviderUnavailable),
            "activation issuer is unavailable"
        );
    }
}
