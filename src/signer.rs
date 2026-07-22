use base64::Engine;
use cadenza_chamber::{
    canonical_bytes, BootstrapKeyResolution, ContainmentAttestation, ContainmentMode,
};
use ed25519_dalek::{Signer, SigningKey};

use crate::{
    CellError, CellFailureCode, ContainmentPlan, LauncherAuthorization,
    LAUNCHER_PROTOCOL_VERSION,
};

pub struct Ed25519CellSigner {
    public_key_ref: String,
    signing_key: SigningKey,
}

impl Ed25519CellSigner {
    pub fn from_seed(public_key_ref: impl Into<String>, seed: [u8; 32]) -> Self {
        Self {
            public_key_ref: public_key_ref.into(),
            signing_key: SigningKey::from_bytes(&seed),
        }
    }

    pub fn attest(
        &self,
        plan: &ContainmentPlan,
    ) -> Result<ContainmentAttestation, CellError> {
        let value = serde_json::to_value(&plan.measurement).map_err(|error| {
            CellError::new(
                CellFailureCode::SignatureFailed,
                format!("measurement cannot be serialized: {error}"),
            )
        })?;
        let bytes = canonical_bytes(&value).map_err(|error| {
            CellError::new(
                CellFailureCode::SignatureFailed,
                format!("measurement is not canonical: {error}"),
            )
        })?;
        let signature = self.signing_key.sign(&bytes);
        Ok(ContainmentAttestation {
            mode: ContainmentMode::HostContained,
            host_key: plan.measurement.cell_key.clone(),
            profile: plan.profile.clone(),
            attestation_ref: format!(
                "attestation://{}/{}",
                plan.measurement.cell_key, plan.measurement.activation_nonce
            ),
            measurement: Some(plan.measurement.clone()),
            signature_algorithm: Some("ed25519".to_owned()),
            signature_base64: Some(format!(
                "base64:{}",
                base64::engine::general_purpose::STANDARD.encode(signature.to_bytes())
            )),
        })
    }

    pub fn public_key_resolution(&self) -> BootstrapKeyResolution {
        let mut spki = vec![
            0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
        ];
        spki.extend_from_slice(self.signing_key.verifying_key().as_bytes());
        BootstrapKeyResolution {
            public_key_ref: self.public_key_ref.clone(),
            algorithm: "ed25519".to_owned(),
            public_key_spki_base64: base64::engine::general_purpose::STANDARD
                .encode(spki),
        }
    }

    pub fn public_key_ref(&self) -> &str {
        &self.public_key_ref
    }

    pub fn authorize_launcher(
        &self,
        plan: ContainmentPlan,
        custody_deadline_unix_ms: u64,
    ) -> Result<LauncherAuthorization, CellError> {
        let value = serde_json::json!({
            "contract": "cadenza.launcher-authorization",
            "version": LAUNCHER_PROTOCOL_VERSION,
            "cell_public_key_ref": self.public_key_ref,
            "custody_deadline_unix_ms": custody_deadline_unix_ms,
            "plan": plan,
        });
        let bytes = canonical_bytes(&value).map_err(|error| {
            CellError::new(
                CellFailureCode::SignatureFailed,
                format!("launcher authorization is not canonical: {error}"),
            )
        })?;
        let signature = self.signing_key.sign(&bytes);
        Ok(LauncherAuthorization {
            contract: "cadenza.launcher-authorization".to_owned(),
            version: LAUNCHER_PROTOCOL_VERSION.to_owned(),
            cell_public_key_ref: self.public_key_ref.clone(),
            custody_deadline_unix_ms,
            plan: serde_json::from_value(value["plan"].clone())
                .expect("plan round trips"),
            signature_algorithm: "ed25519".to_owned(),
            signature_base64: format!(
                "base64:{}",
                base64::engine::general_purpose::STANDARD.encode(signature.to_bytes())
            ),
        })
    }
}
