//! `api-gen`: deterministic generator for `api/openapi-v1.json`.
//!
//! The authoring surface is the Rust DTOs in `api-types` (with `serde`/`schemars`
//! annotations). This binary derives a JSON Schema for every public DTO, wires
//! them into an OpenAPI 3.1 document with the frozen v1 operation set, and
//! writes the result to `api/openapi-v1.json`.
//!
//! OpenAPI 3.1 is used because schemars emits JSON Schema 2020-12 constructs
//! (nullable `type` arrays and `anyOf` with `{"type":"null"}`), which are not
//! valid in OpenAPI 3.0. Every `#/definitions/X` reference is rewritten to the
//! components namespace and every reference resolves within the document.
//!
//! Generation is deterministic: the document is built from sorted maps
//! (BTreeMap-backed) and pretty-printed with a fixed indentation, so two
//! consecutive runs are byte-identical.

use api_types::*;
use schemars::schema::RootSchema;
use schemars::JsonSchema;
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;
use std::path::PathBuf;

const OUT: &str = "api/openapi-v1.json";

/// Constraint metadata for a `txid` path parameter (lowercase 64-hex).
const TXID_PATTERN: &str = HASH64_PATTERN;
const TXID_DESCRIPTION: &str = "Lowercase 64-character transaction id (hex).";

/// Constraint metadata for the `vout` path parameter (integer 0..=u32::MAX).
const VOUT_MAX: f64 = 4_294_967_295.0;
const VOUT_DESCRIPTION: &str = "Output index (integer 0..=4294967295).";

struct Gen {
    definitions: BTreeMap<String, Value>,
}

impl Gen {
    fn new() -> Self {
        Gen {
            definitions: BTreeMap::new(),
        }
    }

    /// Register a component schema from a Rust type, merging any `$ref`
    /// definitions it needs. Returns the top-level schema value.
    fn add<T: JsonSchema>(&mut self) -> Value {
        let root: RootSchema = schemars::schema_for!(T);
        for (k, v) in root.definitions {
            self.definitions
                .entry(k)
                .or_insert_with(|| serde_json::to_value(v).expect("definition serialize"));
        }
        serde_json::to_value(root.schema).expect("schema serialize")
    }
}

/// Rewrite every `#/definitions/X` reference to `#/components/schemas/X`.
fn rewrite_refs(v: &mut Value) {
    match v {
        Value::Object(map) => {
            if let Some(Value::String(r)) = map.get_mut("$ref") {
                if let Some(stripped) = r.strip_prefix("#/definitions/") {
                    *r = format!("#/components/schemas/{stripped}");
                }
            }
            for child in map.values_mut() {
                rewrite_refs(child);
            }
        }
        Value::Array(arr) => {
            for child in arr.iter_mut() {
                rewrite_refs(child);
            }
        }
        _ => {}
    }
}

fn ref_schema(name: &str) -> Value {
    json!({ "$ref": format!("#/components/schemas/{name}") })
}

struct Param {
    name: &'static str,
    ty: &'static str,
    required: bool,
    description: &'static str,
    minimum: Option<f64>,
    maximum: Option<f64>,
    pattern: Option<&'static str>,
}

struct Op {
    id: &'static str,
    method: &'static str,
    path: &'static str,
    tag: &'static str,
    summary: &'static str,
    request: Option<&'static str>,
    request_example: Option<Value>,
    response: &'static str,
    response_example: Value,
    sse: bool,
    path_params: Vec<Param>,
    query_params: Vec<Param>,
    header_params: Vec<Param>,
}

fn json_content(schema: Value, example: Value) -> Value {
    json!({
        "application/json": {
            "schema": schema,
            "example": example,
        }
    })
}

fn build_operation(op: &Op) -> Value {
    let mut parameters: Vec<Value> = Vec::new();
    for p in &op.path_params {
        let mut schema = json!({ "type": p.ty });
        if let Some(min) = p.minimum {
            schema["minimum"] = json!(min);
        }
        if let Some(max) = p.maximum {
            schema["maximum"] = json!(max);
        }
        if let Some(pat) = p.pattern {
            schema["pattern"] = json!(pat);
        }
        parameters.push(json!({
            "name": p.name, "in": "path", "required": true,
            "description": p.description,
            "schema": schema,
        }));
    }
    for p in &op.query_params {
        let mut schema = json!({ "type": p.ty });
        if let Some(min) = p.minimum {
            schema["minimum"] = json!(min);
        }
        if let Some(max) = p.maximum {
            schema["maximum"] = json!(max);
        }
        if let Some(pat) = p.pattern {
            schema["pattern"] = json!(pat);
        }
        parameters.push(json!({
            "name": p.name, "in": "query", "required": p.required,
            "description": p.description,
            "schema": schema,
        }));
    }
    for p in &op.header_params {
        parameters.push(json!({
            "name": p.name, "in": "header", "required": p.required,
            "description": p.description,
            "schema": { "type": p.ty },
        }));
    }

    let mut operation = Map::new();
    operation.insert("operationId".to_string(), json!(op.id));
    operation.insert("tags".to_string(), json!([op.tag]));
    operation.insert("summary".to_string(), json!(op.summary));
    if !parameters.is_empty() {
        operation.insert("parameters".to_string(), Value::Array(parameters));
    }

    if let Some(req) = op.request {
        let mut body = Map::new();
        body.insert("required".to_string(), json!(true));
        body.insert(
            "content".to_string(),
            json_content(
                ref_schema(req),
                op.request_example.clone().unwrap_or(Value::Null),
            ),
        );
        operation.insert("requestBody".to_string(), Value::Object(body));
    }

    let content = if op.sse {
        json!({
            "text/event-stream": {
                "schema": ref_schema(op.response),
                "example": op.response_example,
            }
        })
    } else {
        json_content(ref_schema(op.response), op.response_example.clone())
    };

    let mut responses = Map::new();
    responses.insert(
        "200".to_string(),
        json!({
            "description": "Success",
            "content": content,
        }),
    );
    responses.insert(
        "default".to_string(),
        json!({
            "description": "Error response (versioned ApiErrorEnvelope)",
            "$ref": "#/components/responses/ApiErrorEnvelope",
        }),
    );
    operation.insert("responses".to_string(), Value::Object(responses));

    Value::Object(operation)
}

/// Freeze every version marker to an OpenAPI 3.1 literal `const`.
///
/// Every envelope/response/event/receipt schema's `schemaVersion` property is
/// frozen to the literal integer 1, and the health payload's `schema`
/// (`"ctv-vault-health"`) and `version` (1) fields are frozen too. This is the
/// OpenAPI counterpart of the Rust `deserialize_*` runtime checks and the
/// generated `z.literal(1)` zod decoders.
fn freeze_constants(schemas: &mut Map<String, Value>) {
    for (_name, schema) in schemas.iter_mut() {
        let Some(props) = schema.get_mut("properties").and_then(|p| p.as_object_mut()) else {
            continue;
        };
        if props.contains_key("schemaVersion") {
            props.insert(
                "schemaVersion".to_string(),
                json!({ "const": 1, "type": "integer" }),
            );
        }
    }
    if let Some(props) = schemas
        .get_mut("HealthResponse")
        .and_then(|s| s.get_mut("properties"))
        .and_then(|p| p.as_object_mut())
    {
        props.insert(
            "schema".to_string(),
            json!({ "const": "ctv-vault-health", "type": "string" }),
        );
        props.insert(
            "version".to_string(),
            json!({ "const": 1, "type": "integer" }),
        );
    }
}

fn main() {
    let mut gen = Gen::new();

    // ------------------------------------------------------------------
    // Components (schemas): register every required public DTO.
    // ------------------------------------------------------------------
    let mut schemas: Map<String, Value> = Map::new();

    macro_rules! reg {
        ($name:literal, $ty:ty) => {
            let schema = gen.add::<$ty>();
            let mut schema = schema;
            rewrite_refs(&mut schema);
            schemas.insert($name.to_string(), schema);
        };
    }

    reg!("HealthResponse", HealthResponse);
    reg!("ServiceKind", ServiceKind);
    reg!("HealthStatus", HealthStatus);
    reg!("Network", Network);
    reg!("NetworkResponse", NetworkResponse);
    reg!("CtvDeploymentState", CtvDeploymentState);
    reg!("CtvDeployment", CtvDeployment);
    reg!("PeerHealth", PeerHealth);
    reg!("FeeResponse", FeeResponse);
    reg!("OutPointDto", OutPointDto);
    reg!("ApiErrorEnvelope", ApiErrorEnvelope);
    reg!("ApiError", ApiError);
    reg!("ErrorCode", ErrorCode);
    reg!("BroadcastTransactionRequest", BroadcastTransactionRequest);
    reg!("BroadcastTransactionResponse", BroadcastTransactionResponse);
    reg!("TestTransactionRequest", TestTransactionRequest);
    reg!("TransactionAcceptance", TransactionAcceptance);
    reg!("NodeRejection", NodeRejection);
    reg!("ParentChildPackageRequest", ParentChildPackageRequest);
    reg!("PackageTestResponse", PackageTestResponse);
    reg!("PackageSubmitResponse", PackageSubmitResponse);
    reg!("SubmittedTransaction", SubmittedTransaction);
    reg!("TransactionState", TransactionState);
    reg!("TransactionResponse", TransactionResponse);
    reg!("OutpointState", OutpointState);
    reg!("OutpointResponse", OutpointResponse);
    reg!("WatchTarget", WatchTarget);
    reg!("CreateWatchRequest", CreateWatchRequest);
    reg!("WatchResponse", WatchResponse);
    reg!("DeleteWatchResponse", DeleteWatchResponse);
    reg!("FaucetRequest", FaucetRequest);
    reg!("FaucetResponse", FaucetResponse);
    reg!("MineRequest", MineRequest);
    reg!("MineResponse", MineResponse);
    reg!("EventEnvelope", EventEnvelope);
    reg!("Event", Event);
    reg!("ProviderResponse", ProviderResponse);
    reg!("RecoveryAllocationRequest", RecoveryAllocationRequest);
    reg!("RecoveryAllocationResponse", RecoveryAllocationResponse);
    reg!("RegisterVaultRequest", RegisterVaultRequest);
    reg!("GuardianReceipt", GuardianReceipt);
    reg!("GuardianValidation", GuardianValidation);
    reg!("VaultResponse", VaultResponse);
    reg!("GuardianVaultStatus", GuardianVaultStatus);
    reg!("VaultListResponse", VaultListResponse);
    reg!("CancelVaultRequest", CancelVaultRequest);
    reg!("CancelVaultResponse", CancelVaultResponse);

    // Register every helper definition (e.g. OutPointDto referenced inside
    // WatchTarget/Event) that schemars emitted, if not already present.
    for (name, schema) in std::mem::take(&mut gen.definitions) {
        if !schemas.contains_key(&name) {
            let mut schema = schema;
            rewrite_refs(&mut schema);
            schemas.insert(name, schema);
        }
    }

    // Freeze version markers to literal OpenAPI 3.1 `const` values.
    freeze_constants(&mut schemas);

    // ------------------------------------------------------------------
    // Components (responses): shared error envelope.
    // ------------------------------------------------------------------
    let mut responses = Map::new();
    responses.insert(
        "ApiErrorEnvelope".to_string(),
        json!({
            "description": "A versioned error envelope. Returned for every non-2xx response.",
            "content": {
                "application/json": {
                    "schema": ref_schema("ApiErrorEnvelope"),
                }
            }
        }),
    );

    // ------------------------------------------------------------------
    // Paths (frozen v1 operation set).
    // ------------------------------------------------------------------
    let mut paths: Map<String, Value> = Map::new();

    let ops: Vec<Op> = vec![
        Op {
            id: "getHealth",
            method: "get",
            path: "/healthz",
            tag: "health",
            summary: "Service liveness and identity.",
            request: None,
            request_example: None,
            response: "HealthResponse",
            response_example: json!({
                "schema": "ctv-vault-health", "version": 1, "service": "node_gateway",
                "status": "ok", "network": "regtest", "coreVersion": "0.1.0",
                "capabilities": ["health", "workspace-bootstrap"], "timeUnixMs": 1700000000000i64,
            }),
            sse: false,
            path_params: vec![],
            query_params: vec![],
            header_params: vec![],
        },
        Op {
            id: "getNetwork",
            method: "get",
            path: "/v1/network",
            tag: "network",
            summary: "Network identity, tip, node version, CTV activation, and peer health.",
            request: None,
            request_example: None,
            response: "NetworkResponse",
            response_example: json!({
                "schemaVersion": 1, "network": "regtest", "tipHeight": 101,
                "bestBlockHash": "1111111111111111111111111111111111111111111111111111111111111111",
                "nodeVersion": 290400, "nodeSubversion": "/Satoshi:29.4.0(inquisition)/",
                "synchronized": true,
                "ctv": { "state": "active", "sinceHeight": 0 },
                "peers": { "total": 1, "inquisitionCapable": 1 },
            }),
            sse: false,
            path_params: vec![],
            query_params: vec![],
            header_params: vec![],
        },
        Op {
            id: "getFees",
            method: "get",
            path: "/v1/fees",
            tag: "fees",
            summary: "Prototype fee recommendation and relay minimum.",
            request: None,
            request_example: None,
            response: "FeeResponse",
            response_example: json!({
                "schemaVersion": 1, "targetBlocks": 6,
                "targetSatPerVbyte": 2, "minimumRelaySatPerVbyte": 1,
            }),
            sse: false,
            path_params: vec![],
            query_params: vec![],
            header_params: vec![],
        },
        Op {
            id: "broadcastTransaction",
            method: "post",
            path: "/v1/transactions/broadcast",
            tag: "transactions",
            summary: "Broadcast one raw transaction.",
            request: Some("BroadcastTransactionRequest"),
            request_example: Some(json!({
                "rawTransactionHex": "02000000000101ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff0000000000ffffffff02000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
            })),
            response: "BroadcastTransactionResponse",
            response_example: json!({
                "schemaVersion": 1,
                "txid": "2222222222222222222222222222222222222222222222222222222222222222",
            }),
            sse: false,
            path_params: vec![],
            query_params: vec![],
            header_params: vec![],
        },
        Op {
            id: "testTransaction",
            method: "post",
            path: "/v1/transactions/test",
            tag: "transactions",
            summary: "Proxy testmempoolaccept with normalized errors.",
            request: Some("TestTransactionRequest"),
            request_example: Some(json!({
                "rawTransactionHex": "02000000000101ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff0000000000ffffffff02000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
            })),
            response: "TransactionAcceptance",
            response_example: json!({
                "txid": "2222222222222222222222222222222222222222222222222222222222222222",
                "wtxid": "3333333333333333333333333333333333333333333333333333333333333333",
                "allowed": true, "vsize": 141, "feeSat": 0, "rejection": null,
            }),
            sse: false,
            path_params: vec![],
            query_params: vec![],
            header_params: vec![],
        },
        Op {
            id: "testPackage",
            method: "post",
            path: "/v1/packages/test",
            tag: "packages",
            summary: "Test a parent/child (P2A) package for relay acceptance.",
            request: Some("ParentChildPackageRequest"),
            request_example: Some(json!({
                "parentHex": "02000000000101ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff0000000000ffffffff02000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
                "childHex": "02000000000101ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff0000000000ffffffff02000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
            })),
            response: "PackageTestResponse",
            response_example: json!({
                "schemaVersion": 1, "packageAllowed": true,
                "transactions": [{
                    "txid": "2222222222222222222222222222222222222222222222222222222222222222",
                    "wtxid": "3333333333333333333333333333333333333333333333333333333333333333",
                    "allowed": true, "vsize": 100, "feeSat": 240, "rejection": null,
                }],
            }),
            sse: false,
            path_params: vec![],
            query_params: vec![],
            header_params: vec![],
        },
        Op {
            id: "submitPackage",
            method: "post",
            path: "/v1/packages/submit",
            tag: "packages",
            summary: "Submit a parent/child (P2A) package for relay.",
            request: Some("ParentChildPackageRequest"),
            request_example: Some(json!({
                "parentHex": "02000000000101ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff0000000000ffffffff02000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
                "childHex": "02000000000101ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff0000000000ffffffff02000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
            })),
            response: "PackageSubmitResponse",
            response_example: json!({
                "schemaVersion": 1, "packageMessage": "success", "accepted": true,
                "transactions": [{
                    "txid": "2222222222222222222222222222222222222222222222222222222222222222",
                    "wtxid": "3333333333333333333333333333333333333333333333333333333333333333",
                    "vsize": 100, "feeSat": 240,
                    "effectiveFeerateSatPerVbyte": 3, "rejection": null,
                }],
            }),
            sse: false,
            path_params: vec![],
            query_params: vec![],
            header_params: vec![],
        },
        Op {
            id: "getTransaction",
            method: "get",
            path: "/v1/transactions/{txid}",
            tag: "transactions",
            summary: "Raw/decoded transaction and confirmation status.",
            request: None,
            request_example: None,
            response: "TransactionResponse",
            response_example: json!({
                "schemaVersion": 1,
                "txid": "2222222222222222222222222222222222222222222222222222222222222222",
                "rawTransactionHex": "02000000000101ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff0000000000ffffffff02000000000000000000000000000000000000000000000000000000000000000000000000000000000000",
                "state": "confirmed", "confirmationHeight": 105,
                "blockHash": "1111111111111111111111111111111111111111111111111111111111111111",
                "confirmations": 2, "replacedBy": null,
            }),
            sse: false,
            path_params: vec![Param {
                name: "txid",
                ty: "string",
                required: true,
                description: TXID_DESCRIPTION,
                minimum: None,
                maximum: None,
                pattern: Some(TXID_PATTERN),
            }],
            query_params: vec![],
            header_params: vec![],
        },
        Op {
            id: "getOutpoint",
            method: "get",
            path: "/v1/outpoints/{txid}/{vout}",
            tag: "outpoints",
            summary: "UTXO/spend status for an outpoint.",
            request: None,
            request_example: None,
            response: "OutpointResponse",
            response_example: json!({
                "schemaVersion": 1,
                "outpoint": {
                    "txid": "2222222222222222222222222222222222222222222222222222222222222222",
                    "vout": 0,
                },
                "state": "spent", "valueSat": 100000,
                "scriptPubkeyHex": "5120aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "confirmationHeight": 100,
                "spendingTxid": "3333333333333333333333333333333333333333333333333333333333333333",
            }),
            sse: false,
            path_params: vec![
                Param {
                    name: "txid",
                    ty: "string",
                    required: true,
                    description: TXID_DESCRIPTION,
                    minimum: None,
                    maximum: None,
                    pattern: Some(TXID_PATTERN),
                },
                Param {
                    name: "vout",
                    ty: "integer",
                    required: true,
                    description: VOUT_DESCRIPTION,
                    minimum: Some(0.0),
                    maximum: Some(VOUT_MAX),
                    pattern: None,
                },
            ],
            query_params: vec![],
            header_params: vec![],
        },
        Op {
            id: "createWatch",
            method: "post",
            path: "/v1/watches",
            tag: "watches",
            summary: "Register txids, outpoints, or scripts for event hints.",
            request: Some("CreateWatchRequest"),
            request_example: Some(json!({
                "targets": [
                    { "kind": "txid", "txid": "2222222222222222222222222222222222222222222222222222222222222222" },
                    { "kind": "outpoint", "outpoint": { "txid": "2222222222222222222222222222222222222222222222222222222222222222", "vout": 0 } },
                    { "kind": "script_pubkey", "scriptPubkeyHex": "5120aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" },
                ],
                "birthdayHeight": 90,
            })),
            response: "WatchResponse",
            response_example: json!({
                "schemaVersion": 1, "id": "watch-1",
                "targets": [
                    { "kind": "txid", "txid": "2222222222222222222222222222222222222222222222222222222222222222" },
                ],
                "createdAtUnixMs": 1700000000000i64,
            }),
            sse: false,
            path_params: vec![],
            query_params: vec![],
            header_params: vec![],
        },
        Op {
            id: "deleteWatch",
            method: "delete",
            path: "/v1/watches/{id}",
            tag: "watches",
            summary: "Remove a watch.",
            request: None,
            request_example: None,
            response: "DeleteWatchResponse",
            response_example: json!({ "schemaVersion": 1, "deleted": true }),
            sse: false,
            path_params: vec![Param {
                name: "id",
                ty: "string",
                required: true,
                description: "Watch id.",
                minimum: None,
                maximum: None,
                pattern: None,
            }],
            query_params: vec![],
            header_params: vec![],
        },
        Op {
            id: "getEvents",
            method: "get",
            path: "/v1/events",
            tag: "events",
            summary: "SSE event stream; resumes strictly after Last-Event-ID.",
            request: None,
            request_example: None,
            response: "EventEnvelope",
            response_example: json!({
                "schemaVersion": 1, "id": 42, "network": "regtest",
                "observedAtUnixMs": 1700000000000i64,
                "event": {
                    "type": "block_connected", "height": 102,
                    "blockHash": "1111111111111111111111111111111111111111111111111111111111111111",
                },
            }),
            sse: true,
            path_params: vec![],
            query_params: vec![Param {
                name: "cursor",
                ty: "integer",
                required: false,
                description:
                    "Resume strictly after this envelope id (nonnegative integer; alternative to Last-Event-ID).",
                minimum: Some(0.0),
                maximum: None,
                pattern: None,
            }],
            header_params: vec![Param {
                name: "Last-Event-ID",
                ty: "string",
                required: false,
                description: "Resume strictly after this envelope id.",
                minimum: None,
                maximum: None,
                pattern: None,
            }],
        },
        Op {
            id: "regtestFaucet",
            method: "post",
            path: "/v1/regtest/faucet",
            tag: "regtest",
            summary: "Fund an address (Regtest only).",
            request: Some("FaucetRequest"),
            request_example: Some(
                json!({ "address": "bcrt1qexampleexampleexampleexampleexampleexampleexamplex", "amountSat": 500000 }),
            ),
            response: "FaucetResponse",
            response_example: json!({
                "schemaVersion": 1,
                "txid": "4444444444444444444444444444444444444444444444444444444444444444",
                "vout": 0, "amountSat": 500000,
            }),
            sse: false,
            path_params: vec![],
            query_params: vec![],
            header_params: vec![],
        },
        Op {
            id: "regtestMine",
            method: "post",
            path: "/v1/regtest/mine",
            tag: "regtest",
            summary: "Mine blocks (Regtest only).",
            request: Some("MineRequest"),
            request_example: Some(
                json!({ "blocks": 3, "address": "bcrt1qexampleexampleexampleexampleexampleexampleexamplex" }),
            ),
            response: "MineResponse",
            response_example: json!({
                "schemaVersion": 1, "startHeight": 101, "endHeight": 104,
                "blockHashes": [
                    "1111111111111111111111111111111111111111111111111111111111111111",
                ],
            }),
            sse: false,
            path_params: vec![],
            query_params: vec![],
            header_params: vec![],
        },
        Op {
            id: "getProvider",
            method: "get",
            path: "/v1/provider",
            tag: "provider",
            summary: "Guardian public identity, capabilities, and network.",
            request: None,
            request_example: None,
            response: "ProviderResponse",
            response_example: json!({
                "schemaVersion": 1, "serviceId": "guardian-1", "network": "regtest",
                "guardianXonlyPublicKey": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "capabilities": ["validate-manifest", "cancel", "cpfp-cancellation"],
                "feeReserveAddress": "bcrt1pqvqf0h4pqk8v0jz7c8d9a0qk2w6r3e0m9y5t2n0v7u3f",
                "feeReserveBalanceSat": 200000,
                "feeReserveWarnSat": 100000,
                "feeReserveLowBalance": false,
            }),
            sse: false,
            path_params: vec![],
            query_params: vec![],
            header_params: vec![],
        },
        Op {
            id: "allocateRecovery",
            method: "post",
            path: "/v1/recovery-allocations",
            tag: "recovery",
            summary: "Allocate a unique demo-custody safety script.",
            request: Some("RecoveryAllocationRequest"),
            request_example: Some(json!({
                "accountPublicKey": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            })),
            response: "RecoveryAllocationResponse",
            response_example: json!({
                "schemaVersion": 1, "allocationId": "alloc-1",
                "safetyAddress": "bcrt1qexampleexampleexampleexampleexampleexampleexamplex",
                "safetyScriptPubkeyHex": "5120aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            }),
            sse: false,
            path_params: vec![],
            query_params: vec![],
            header_params: vec![],
        },
        Op {
            id: "registerVault",
            method: "post",
            path: "/v1/vaults",
            tag: "vaults",
            summary: "Register and independently validate a manifest.",
            request: Some("RegisterVaultRequest"),
            request_example: Some(json!({
                "manifestSchema": "ctv-vault-manifest", "manifestVersion": 1,
                "manifest": { "version": 1, "stages": 2, "safetyScript": "..." },
                "accountSignature": "bbbbbbbbbbbb",
            })),
            response: "VaultResponse",
            response_example: json!({
                "schemaVersion": 1,
                "receipt": {
                    "schemaVersion": 1, "vaultId": "vault-1",
                    "manifestHash": "5555555555555555555555555555555555555555555555555555555555555555",
                    "guardianServiceId": "guardian-1",
                    "safetyScriptHash": "6666666666666666666666666666666666666666666666666666666666666666",
                    "validation": "valid", "registeredAtUnixMs": 1700000000000i64,
                    "receiptSignature": "cccccccccc",
                },
                "currentTransitionId": null,
                "status": "registered",
            }),
            sse: false,
            path_params: vec![],
            query_params: vec![],
            header_params: vec![],
        },
        Op {
            id: "listVaults",
            method: "get",
            path: "/v1/vaults",
            tag: "vaults",
            summary: "List registered vaults for the demo account.",
            request: None,
            request_example: None,
            response: "VaultListResponse",
            response_example: json!({ "schemaVersion": 1, "vaults": [] }),
            sse: false,
            path_params: vec![],
            query_params: vec![],
            header_params: vec![],
        },
        Op {
            id: "getVault",
            method: "get",
            path: "/v1/vaults/{vaultId}",
            tag: "vaults",
            summary: "Registration, validation, and observed state for one vault.",
            request: None,
            request_example: None,
            response: "VaultResponse",
            response_example: json!({
                "schemaVersion": 1,
                "receipt": {
                    "schemaVersion": 1, "vaultId": "vault-1",
                    "manifestHash": "5555555555555555555555555555555555555555555555555555555555555555",
                    "guardianServiceId": "guardian-1",
                    "safetyScriptHash": "6666666666666666666666666666666666666666666666666666666666666666",
                    "validation": "valid", "registeredAtUnixMs": 1700000000000i64,
                    "receiptSignature": "cccccccccc",
                },
                "currentTransitionId": null,
                "status": "monitoring",
            }),
            sse: false,
            path_params: vec![Param {
                name: "vaultId",
                ty: "string",
                required: true,
                description: "Vault id.",
                minimum: None,
                maximum: None,
                pattern: None,
            }],
            query_params: vec![],
            header_params: vec![],
        },
        Op {
            id: "cancelVault",
            method: "post",
            path: "/v1/vaults/{vaultId}/cancel",
            tag: "vaults",
            summary: "Select current state, sign if needed, and broadcast panic.",
            request: Some("CancelVaultRequest"),
            request_example: Some(json!({ "transitionId": "transition-1" })),
            response: "CancelVaultResponse",
            response_example: json!({
                "schemaVersion": 1, "vaultId": "vault-1", "transitionId": "transition-1",
                "txid": "7777777777777777777777777777777777777777777777777777777777777777",
                "packageAccepted": true,
                "childTxid": "8888888888888888888888888888888888888888888888888888888888888888",
            }),
            sse: false,
            path_params: vec![Param {
                name: "vaultId",
                ty: "string",
                required: true,
                description: "Vault id.",
                minimum: None,
                maximum: None,
                pattern: None,
            }],
            query_params: vec![],
            header_params: vec![],
        },
    ];

    for op in &ops {
        paths
            .entry(op.path.to_string())
            .or_insert_with(|| json!({}));
        let path_item = paths.get_mut(op.path).unwrap().as_object_mut().unwrap();
        path_item.insert(op.method.to_string(), build_operation(op));
    }

    // ------------------------------------------------------------------
    // Assemble the document.
    // ------------------------------------------------------------------
    let mut components = Map::new();
    components.insert("schemas".to_string(), Value::Object(schemas));
    components.insert("responses".to_string(), Value::Object(responses));

    let mut document = Map::new();
    document.insert("openapi".to_string(), json!("3.1.0"));
    document.insert("info".to_string(), json!({
        "title": "CTV Vault Wallet API",
        "version": "1",
        "description": "Version-one HTTP and event contract shared by the node gateway, guardian, and browser. Mainnet is impossible; Network admits only regtest and signet.",
    }));
    document.insert("paths".to_string(), Value::Object(paths));
    document.insert("components".to_string(), Value::Object(components));

    let out_path = PathBuf::from(std::env::var("API_GEN_OUT").unwrap_or_else(|_| OUT.to_string()));
    let parent = out_path.parent().unwrap();
    std::fs::create_dir_all(parent).expect("create api dir");
    let json_text = serde_json::to_string_pretty(&Value::Object(document)).expect("serialize");
    std::fs::write(&out_path, json_text + "\n").expect("write openapi");
    eprintln!("wrote {}", out_path.display());
}
