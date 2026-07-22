use crate::{CellError, CellFailureCode};

pub(crate) fn random_execution_key(namespace: &str) -> Result<String, CellError> {
    if !matches!(
        namespace,
        "trace" | "distribution-execution" | "transport-attempt"
    ) {
        return Err(CellError::new(
            CellFailureCode::PeerProtocolInvalid,
            "cell execution-key namespace is not owned by the cell",
        ));
    }
    let mut bytes = [0_u8; 16];
    getrandom::fill(&mut bytes).map_err(|_| {
        CellError::new(
            CellFailureCode::ProviderUnavailable,
            "operating-system randomness failed",
        )
    })?;
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    Ok(format!(
        "{namespace}.{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        bytes[0],
        bytes[1],
        bytes[2],
        bytes[3],
        bytes[4],
        bytes[5],
        bytes[6],
        bytes[7],
        bytes[8],
        bytes[9],
        bytes[10],
        bytes[11],
        bytes[12],
        bytes[13],
        bytes[14],
        bytes[15]
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn creates_contract_execution_keys() {
        for namespace in ["trace", "distribution-execution", "transport-attempt"] {
            let key = random_execution_key(namespace).unwrap();
            assert!(cadenza_chamber::valid_execution_key(&key, namespace));
        }
        assert!(random_execution_key("graph-execution").is_err());
    }
}
