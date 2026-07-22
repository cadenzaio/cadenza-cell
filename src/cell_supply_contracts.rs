use std::collections::BTreeMap;

use base64::Engine;
use cadenza_chamber::{canonical_bytes, canonical_sha256};
use ed25519_dalek::{Signer, SigningKey};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::{CellError, CellFailureCode};

pub const CELL_SUPPLY_VERSION: &str = "0.1.0";
pub const CELL_SUPPLY_PROTOCOL_KEY: &str = "protocol.cadenza.cell-supply.local";
pub const CELL_SUPPLY_SAFETY_CADENCE_MS: u64 = 5_000;
pub const CELL_SUPPLY_OBSERVATION_TTL_MS: u64 = 55_000;

pub const PROFILE_FILE_NAMES: [&str; 22] = [
    "activation-issuer-address",
    "actor-assignment-database-credential",
    "actor-commit-database-credential",
    "actor-hydration-database-credential",
    "actor-outcome-database-credential",
    "authority-gateway-database-credential",
    "cadenza-cell",
    "certificate",
    "control-signing-key",
    "convergence-database-credential",
    "database-credential",
    "evidence-signing-key",
    "host-config-template",
    "launcher-address",
    "ledger-database-credential",
    "listener-address",
    "observation-database-credential",
    "reconciliation-database-credential",
    "supply-lifecycle-database-credential",
    "stem-recovery-database-credential",
    "transport-key",
    "journal-root",
];

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CellSupplySupervisorConfig {
    pub contract: String,
    pub version: String,
    pub environment_key: String,
    pub provider_key: String,
    pub provider_generation_key: String,
    pub public_key_ref: String,
    pub public_key_digest: String,
    pub expected_owner_uid: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum LocalProfileMember {
    File {
        digest: String,
        size: u64,
        mode: u32,
    },
    Directory {
        mode: u32,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalCellSupplyProfile {
    pub contract: String,
    pub version: String,
    pub environment_key: String,
    pub provider_key: String,
    pub profile_key: String,
    pub cell_key: String,
    pub members: BTreeMap<String, LocalProfileMember>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SupplyProviderAuthority {
    pub contract: String,
    pub version: String,
    pub environment_key: String,
    pub provider_key: String,
    pub registration_revision: u64,
    pub public_key_ref: String,
    pub public_key_digest: String,
    pub status: String,
    pub maximum_profile_count: u64,
    pub protocol_key: String,
    pub protocol_version: String,
    pub current_generation: Option<CurrentSupplyProviderGeneration>,
    pub profile_catalog_digest: String,
    pub next_generation_epoch: u64,
    pub profiles: Vec<SupplyProfileAuthority>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CurrentSupplyProviderGeneration {
    pub provider_generation_key: String,
    pub generation_epoch: u64,
    pub lifecycle: String,
    pub expires_at_unix_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SupplyProfileAuthority {
    pub profile_key: String,
    pub profile_revision: u64,
    pub cell_key: String,
    pub launch_profile_digest: String,
    pub release_policy: String,
    pub status: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SupplyProviderProjection {
    pub contract: String,
    pub version: String,
    pub environment_key: String,
    pub provider_key: String,
    pub provider_generation_key: String,
    pub generation_epoch: u64,
    pub read_at_unix_ms: u64,
    pub directives: Vec<SupplyDirectiveProjection>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SupplyDirectiveProjection {
    pub profile_key: String,
    pub profile_revision: u64,
    pub cell_key: String,
    pub launch_profile_digest: String,
    pub release_policy: String,
    pub directive_key: Option<String>,
    pub directive_epoch: Option<u64>,
    pub target_disposition: Option<String>,
    pub cell_generation: Option<SupplyCellGenerationProjection>,
    pub observation: Option<Value>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SupplyCellGenerationProjection {
    pub cell_generation_key: String,
    pub lifecycle: String,
    pub expires_at_unix_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SupplyAttestation {
    pub public_key_ref: String,
    pub algorithm: String,
    pub signature: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SupplyProviderGenerationObservation {
    pub contract: String,
    pub version: String,
    pub environment_key: String,
    pub provider_key: String,
    pub provider_registration_revision: u64,
    pub provider_generation_key: String,
    pub generation_epoch: u64,
    pub lifecycle: String,
    pub observed_at_unix_ms: u64,
    pub expires_at_unix_ms: u64,
    pub profile_catalog_digest: String,
    pub observation_digest: String,
    pub attestation: SupplyAttestation,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CellSupplyObservation {
    pub contract: String,
    pub version: String,
    pub environment_key: String,
    pub provider_key: String,
    pub provider_generation_key: String,
    pub provider_generation_epoch: u64,
    pub profile_key: String,
    pub profile_revision: u64,
    pub launch_profile_digest: String,
    pub directive_key: String,
    pub directive_epoch: u64,
    pub cell_key: String,
    pub cell_generation_key: Option<String>,
    pub state: String,
    pub attempt_sequence: u64,
    pub observed_at_unix_ms: u64,
    pub expires_at_unix_ms: u64,
    pub failure_reason: Option<String>,
    pub observation_digest: String,
    pub attestation: SupplyAttestation,
}

pub struct CellSupplySigner {
    public_key_ref: String,
    public_key_digest: String,
    signing_key: SigningKey,
}

impl CellSupplySigner {
    pub fn from_seed(
        public_key_ref: String,
        expected_public_key_digest: String,
        seed: [u8; 32],
    ) -> Result<Self, CellError> {
        let signing_key = SigningKey::from_bytes(&seed);
        let mut spki = vec![
            0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
        ];
        spki.extend_from_slice(signing_key.verifying_key().as_bytes());
        let public_key_digest = format!("sha256:{}", hex::encode(Sha256::digest(spki)));
        if public_key_digest != expected_public_key_digest {
            return Err(invalid(
                "provider signing key differs from configured authority",
            ));
        }
        Ok(Self {
            public_key_ref,
            public_key_digest,
            signing_key,
        })
    }

    pub fn public_key_ref(&self) -> &str {
        &self.public_key_ref
    }

    pub fn public_key_digest(&self) -> &str {
        &self.public_key_digest
    }

    pub fn seal<T>(&self, body: Value) -> Result<T, CellError>
    where
        T: for<'de> Deserialize<'de>,
    {
        let digest = canonical_sha256(&body)
            .map_err(|_| invalid("supply observation body is not canonical"))?;
        let signature = self.signing_key.sign(
            &canonical_bytes(&body)
                .map_err(|_| invalid("supply observation body is not canonical"))?,
        );
        let mut object = body
            .as_object()
            .cloned()
            .ok_or_else(|| invalid("supply observation body must be an object"))?;
        object.insert("observation_digest".to_owned(), Value::String(digest));
        object.insert(
            "attestation".to_owned(),
            serde_json::json!({
                "public_key_ref": self.public_key_ref,
                "algorithm": "ed25519",
                "signature": format!(
                    "base64:{}",
                    base64::engine::general_purpose::STANDARD.encode(signature.to_bytes())
                )
            }),
        );
        serde_json::from_value(Value::Object(object))
            .map_err(|_| invalid("sealed supply observation has an invalid shape"))
    }
}

pub fn validate_supervisor_config(
    config: &CellSupplySupervisorConfig,
) -> Result<(), CellError> {
    if config.contract != "cadenza.cell-supply-supervisor-config"
        || config.version != CELL_SUPPLY_VERSION
        || !valid_key(&config.environment_key)
        || !valid_key(&config.provider_key)
        || !valid_key(&config.provider_generation_key)
        || config.public_key_ref.is_empty()
        || !valid_digest(&config.public_key_digest)
        || config.expected_owner_uid == 0
    {
        return Err(invalid("cell supply supervisor config is invalid"));
    }
    Ok(())
}

pub fn local_profile_digest(
    profile: &LocalCellSupplyProfile,
) -> Result<String, CellError> {
    validate_local_profile(profile)?;
    canonical_sha256(
        &serde_json::to_value(profile)
            .map_err(|_| invalid("local supply profile cannot be serialized"))?,
    )
    .map_err(|_| invalid("local supply profile is not canonical"))
}

pub fn validate_local_profile(profile: &LocalCellSupplyProfile) -> Result<(), CellError> {
    if profile.contract != "cadenza.cell-supply-local-profile"
        || profile.version != CELL_SUPPLY_VERSION
        || !valid_key(&profile.environment_key)
        || !valid_key(&profile.provider_key)
        || !valid_key(&profile.profile_key)
        || !valid_key(&profile.cell_key)
        || profile.members.len() != PROFILE_FILE_NAMES.len()
        || PROFILE_FILE_NAMES
            .iter()
            .any(|name| !profile.members.contains_key(*name))
    {
        return Err(invalid("local cell supply profile is invalid"));
    }
    for (name, member) in &profile.members {
        match (name.as_str(), member) {
            ("journal-root", LocalProfileMember::Directory { mode })
                if *mode == 0o700 => {}
            ("cadenza-cell", LocalProfileMember::File { digest, size, mode })
                if valid_digest(digest)
                    && *size > 0
                    && *size <= 67_108_864
                    && *mode == 0o500 => {}
            (_, LocalProfileMember::File { digest, size, mode })
                if valid_digest(digest)
                    && *size > 0
                    && *size <= 16_777_216
                    && *mode == 0o400 => {}
            _ => {
                return Err(invalid(
                    "local cell supply profile member policy is invalid",
                ))
            }
        }
    }
    Ok(())
}

pub fn validate_provider_authority(
    config: &CellSupplySupervisorConfig,
    authority: &SupplyProviderAuthority,
) -> Result<(), CellError> {
    if authority.contract != "cadenza.cell-supply-provider-authority"
        || authority.version != CELL_SUPPLY_VERSION
        || authority.environment_key != config.environment_key
        || authority.provider_key != config.provider_key
        || authority.public_key_ref != config.public_key_ref
        || authority.public_key_digest != config.public_key_digest
        || authority.status != "active"
        || authority.protocol_key != CELL_SUPPLY_PROTOCOL_KEY
        || authority.protocol_version != CELL_SUPPLY_VERSION
        || authority.registration_revision == 0
        || authority.next_generation_epoch == 0
        || authority.profiles.len() > authority.maximum_profile_count as usize
    {
        return Err(invalid(
            "cell supply provider authority differs from configuration",
        ));
    }
    Ok(())
}

fn valid_key(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 256
        && value.bytes().all(|byte| {
            byte.is_ascii_lowercase()
                || byte.is_ascii_digit()
                || byte == b'.'
                || byte == b'-'
        })
        && !value.starts_with(['.', '-'])
        && !value.ends_with(['.', '-'])
        && !value.contains("..")
        && !value.contains("--")
        && !value.contains(".-")
        && !value.contains("-.")
}

fn valid_digest(value: &str) -> bool {
    value.len() == 71
        && value.starts_with("sha256:")
        && value[7..]
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn invalid(message: impl Into<String>) -> CellError {
    CellError::new(CellFailureCode::HostAuthorityInvalid, message)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_profile_is_closed_and_digest_stable() {
        let mut members = BTreeMap::new();
        for name in PROFILE_FILE_NAMES {
            let member = if name == "journal-root" {
                LocalProfileMember::Directory { mode: 0o700 }
            } else if name == "cadenza-cell" {
                LocalProfileMember::File {
                    digest: digest('a'),
                    size: 10,
                    mode: 0o500,
                }
            } else {
                LocalProfileMember::File {
                    digest: digest('b'),
                    size: 10,
                    mode: 0o400,
                }
            };
            members.insert(name.to_owned(), member);
        }
        let profile = LocalCellSupplyProfile {
            contract: "cadenza.cell-supply-local-profile".to_owned(),
            version: CELL_SUPPLY_VERSION.to_owned(),
            environment_key: "environment.local".to_owned(),
            provider_key: "provider.local".to_owned(),
            profile_key: "profile.local".to_owned(),
            cell_key: "cell.local".to_owned(),
            members,
        };
        assert_eq!(
            local_profile_digest(&profile),
            local_profile_digest(&profile)
        );
        let mut extra = profile;
        extra.members.insert(
            "shell".to_owned(),
            LocalProfileMember::File {
                digest: digest('c'),
                size: 1,
                mode: 0o400,
            },
        );
        assert!(validate_local_profile(&extra).is_err());
    }

    fn digest(value: char) -> String {
        format!("sha256:{}", value.to_string().repeat(64))
    }
}
