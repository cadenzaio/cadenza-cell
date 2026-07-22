#[test]
fn cell_contract_schemas_are_valid_json() {
    let schema: serde_json::Value = serde_json::from_str(include_str!(
        "../contracts/schemas/containment-plan-v0.schema.json"
    ))
    .unwrap();
    assert_eq!(
        schema["$schema"],
        "https://json-schema.org/draft/2020-12/schema"
    );
    assert_eq!(
        schema["$id"],
        "https://cadenza.io/contracts/cell/containment-plan-v0.schema.json"
    );

    let launcher_schema: serde_json::Value = serde_json::from_str(include_str!(
        "../contracts/schemas/launcher-service-v0.schema.json"
    ))
    .unwrap();
    assert_eq!(
        launcher_schema["$schema"],
        "https://json-schema.org/draft/2020-12/schema"
    );
    assert_eq!(
        launcher_schema["$id"],
        "https://cadenza.io/contracts/cell/launcher-service-v0.schema.json"
    );

    let host_schema: serde_json::Value = serde_json::from_str(include_str!(
        "../contracts/schemas/cell-host-v0.schema.json"
    ))
    .unwrap();
    assert_eq!(
        host_schema["$id"],
        "https://cadenza.io/contracts/cell/cell-host-v0.schema.json"
    );

    let issuer_schema: serde_json::Value = serde_json::from_str(include_str!(
        "../contracts/schemas/activation-issuer-service-v0.schema.json"
    ))
    .unwrap();
    assert_eq!(
        issuer_schema["$id"],
        "https://cadenza.io/contracts/cell/activation-issuer-service-v0.schema.json"
    );

    let peer_schema: serde_json::Value = serde_json::from_str(include_str!(
        "../contracts/schemas/peer-transport-v0.schema.json"
    ))
    .unwrap();
    assert_eq!(
        peer_schema["$id"],
        "https://cadenza.io/contracts/cell/peer-transport-v0.schema.json"
    );

    let peer_evidence_schema: serde_json::Value = serde_json::from_str(include_str!(
        "../contracts/schemas/peer-transport-evidence-v0.schema.json"
    ))
    .unwrap();
    assert_eq!(
        peer_evidence_schema["$id"],
        "https://cadenza.io/contracts/cell/peer-transport-evidence-v0.schema.json"
    );
}
