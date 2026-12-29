//! Public data-contract tests for `gate-runtime/v1`.
//!
//! These exercise only the implemented protocol surface. They do not claim
//! transport, dispatch counts, persisted intent/unknown state, artifact
//! verification or real engine behavior.

use super::*;
use serde_json::{json, Value};

const ID_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const ID_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

fn binding_value() -> Value {
    json!({
        "protocol": "gate-runtime/v1",
        "adapter_sha256": ID_A,
        "adapter_version": "1.0.0",
        "invocation": "inv-1",
        "operation_key": "op-1",
        "generation": "gen-1",
        "namespace": {
            "engine": "docker",
            "endpoint": "unix:///run/docker.sock",
            "context": "ctx-1",
            "principal": "uid:1000",
            "rootless": true,
            "scope": "scope-1"
        }
    })
}

fn request_value(operation: Value) -> Value {
    json!({"binding": binding_value(), "operation": operation})
}

fn response_value(binding: &Value, operation: Value, outcome: Value) -> Value {
    json!({"binding": binding.clone(), "operation": operation, "outcome": outcome})
}

fn inspect_op(id: &str) -> Value {
    json!({"inspect": {"object_id": id}})
}

fn remove_op(id: &str) -> Value {
    json!({"remove": {"object_id": id}})
}

fn present_outcome(id: &str) -> Value {
    json!({"present": {"object": {
        "object_id": id,
        "labels": [{"key": "harness-gate.owner", "value": "harness-gate"}]
    }}})
}

fn bytes(value: &Value) -> Vec<u8> {
    serde_json::to_vec(value).unwrap()
}

fn request(value: &Value) -> Request {
    parse_request(&bytes(value)).expect("valid request fixture")
}

fn response(value: &Value, expected: &Request) -> Response {
    parse_response(&bytes(value), expected).expect("valid response fixture")
}

fn reject_request(value: &Value) {
    assert!(parse_request(&bytes(value)).is_err(), "accepted {value}");
}

fn reject_response(value: &Value, expected: &Request) {
    assert!(
        parse_response(&bytes(value), expected).is_err(),
        "accepted {value}"
    );
}

fn raw_request(operation: &str) -> String {
    format!(
        r#"{{"binding":{},"operation":{operation}}}"#,
        serde_json::to_string(&binding_value()).unwrap()
    )
}

#[test]
fn duplicate_and_unknown_fields_are_rejected() {
    let binding = serde_json::to_string(&binding_value()).unwrap();
    let op = format!(r#"{{"inspect":{{"object_id":"{ID_A}"}}}}"#);
    for text in [
        format!(r#"{{"binding":{binding},"binding":{binding},"operation":{op}}}"#),
        format!(r#"{{"binding":{binding},"operation":{op},"extra":1}}"#),
        format!(
            r#"{{"binding":{},"operation":{op}}}"#,
            binding.replace(r#""rootless":true"#, r#""rootless":true,"extra":1"#)
        ),
        raw_request(&format!(
            r#"{{"inspect":{{"object_id":"{ID_A}","extra":1}}}}"#
        )),
        raw_request(&format!(
            r#"{{"inspect":{{"object_id":"{ID_A}"}},"extra":1}}"#
        )),
    ] {
        assert!(
            parse_request(text.as_bytes()).is_err(),
            "accepted request duplicate/unknown fields: {text}"
        );
    }
    let request = request(&request_value(inspect_op(ID_A)));
    let good_binding = binding_value();
    for outcome in [
        json!({"present": {"object": {
            "object_id": ID_A,
            "labels": [{"key": "k", "value": "v", "extra": 1}]
        }}}),
        json!({"present": {"object": {
            "object_id": ID_A,
            "labels": [{"key": "k", "value": "v"}],
            "extra": 1
        }}}),
        json!({"present": {"object": {
            "object_id": ID_A,
            "labels": [{"key": "k", "value": "v"}]
        }, "extra": 1}}),
    ] {
        reject_response(
            &response_value(&good_binding, inspect_op(ID_A), outcome),
            &request,
        );
    }
    let binding_text = serde_json::to_string(&good_binding).unwrap();
    let duplicate_label = format!(
        r#"{{"binding":{binding_text},"operation":{{"inspect":{{"object_id":"{ID_A}"}}}},"outcome":{{"present":{{"object":{{"object_id":"{ID_A}","labels":[{{"key":"k","key":"k2","value":"v"}}]}}}}}}}}"#
    );
    assert!(
        parse_response(duplicate_label.as_bytes(), &request).is_err(),
        "accepted duplicate label field"
    );
}

#[test]
fn multiple_or_duplicate_operation_and_outcome_variants_are_rejected() {
    for text in [
        raw_request(&format!(
            r#"{{"inspect":{{"object_id":"{ID_A}"}},"remove":{{"object_id":"{ID_A}"}}}}"#
        )),
        raw_request(&format!(
            r#"{{"inspect":{{"object_id":"{ID_A}"}},"inspect":{{"object_id":"{ID_A}"}}}}"#
        )),
    ] {
        assert!(parse_request(text.as_bytes()).is_err(), "accepted {text}");
    }
    let request = request(&request_value(inspect_op(ID_A)));
    let binding = serde_json::to_string(&binding_value()).unwrap();
    for text in [
        format!(
            r#"{{"binding":{binding},"operation":{{"inspect":{{"object_id":"{ID_A}"}}}},"outcome":{{"absent":null,"unknown":null}}}}"#
        ),
        format!(
            r#"{{"binding":{binding},"operation":{{"inspect":{{"object_id":"{ID_A}"}}}},"outcome":{{"absent":null,"absent":null}}}}"#
        ),
    ] {
        assert!(
            parse_response(text.as_bytes(), &request).is_err(),
            "accepted {text}"
        );
    }
}

#[test]
fn trailing_json_and_non_object_messages_are_rejected() {
    let mut valid = raw_request(&format!(r#"{{"inspect":{{"object_id":"{ID_A}"}}}}"#));
    assert!(parse_request(valid.as_bytes()).is_ok());
    valid.push_str(" \n\t ");
    assert!(parse_request(valid.as_bytes()).is_ok());
    for suffix in [r#"{}"#, "1", "[", r#""x""#] {
        let text = format!(
            "{}{suffix}",
            raw_request(&format!(r#"{{"inspect":{{"object_id":"{ID_A}"}}}}"#))
        );
        assert!(
            parse_request(text.as_bytes()).is_err(),
            "accepted trailing {suffix}"
        );
    }
    for text in ["", "null", "[]", "1", r#""request""#, "{}", "true"] {
        assert!(
            parse_request(text.as_bytes()).is_err(),
            "accepted non-object {text}"
        );
    }
    let mut invalid_utf8 =
        raw_request(&format!(r#"{{"inspect":{{"object_id":"{ID_A}"}}}}"#)).into_bytes();
    invalid_utf8.push(0xff);
    assert!(parse_request(&invalid_utf8).is_err());
}

#[test]
fn wrong_types_are_rejected() {
    let cases = [
        json!({"binding": binding_value(), "operation": {"inspect": {"object_id": 1}}}),
        json!({"binding": binding_value(), "operation": {"inspect": {"object_id": ID_A}}, "extra": true}),
    ];
    for case in cases {
        reject_request(&case);
    }
    let mut cases = Vec::new();
    for (field, value) in [
        ("protocol", json!(1)),
        ("adapter_sha256", json!(true)),
        ("adapter_version", json!(1)),
        ("invocation", json!([])),
        ("operation_key", json!({})),
        ("generation", json!(1)),
        ("namespace", json!("docker")),
    ] {
        let mut binding = binding_value();
        binding[field] = value;
        cases.push(json!({"binding": binding, "operation": inspect_op(ID_A)}));
    }
    for (field, value) in [
        ("engine", json!("Docker")),
        ("endpoint", json!(1)),
        ("context", json!([])),
        ("principal", json!(true)),
        ("rootless", json!("true")),
        ("scope", json!(1)),
    ] {
        let mut binding = binding_value();
        binding["namespace"][field] = value;
        cases.push(json!({"binding": binding, "operation": inspect_op(ID_A)}));
    }
    for case in cases {
        reject_request(&case);
    }
    let request = request(&request_value(inspect_op(ID_A)));
    let binding = binding_value();
    for outcome in [
        json!({"present": {"object": {"object_id": ID_A, "labels": "nope"}}}),
        json!({"present": {"object": {"object_id": ID_A, "labels": [{"key": 1, "value": "v"}]}}}),
        json!({"capabilities": {"supported": "inspect"}}),
        json!({"capabilities": {"supported": [1]}}),
    ] {
        reject_response(
            &response_value(&binding, inspect_op(ID_A), outcome),
            &request,
        );
    }
}

#[test]
fn object_ids_require_exact_lowercase_hex() {
    for id in [ID_A, ID_B] {
        assert!(parse_request(&bytes(&request_value(inspect_op(id)))).is_ok());
        assert!(parse_request(&bytes(&request_value(remove_op(id)))).is_ok());
    }
    for bad in [
        "a".repeat(63),
        "a".repeat(65),
        "A".repeat(64),
        format!("sha256:{}", "a".repeat(64)),
        "g".repeat(64),
        String::new(),
    ] {
        reject_request(&request_value(inspect_op(&bad)));
        reject_request(&request_value(remove_op(&bad)));
    }
    let request = request(&request_value(inspect_op(ID_A)));
    reject_response(
        &response_value(&binding_value(), inspect_op(ID_A), present_outcome(ID_B)),
        &request,
    );
    let mut uppercase = present_outcome(ID_A);
    uppercase["present"]["object"]["object_id"] = json!(ID_A.to_uppercase());
    reject_response(
        &response_value(&binding_value(), inspect_op(ID_A), uppercase),
        &request,
    );
}

#[test]
fn identity_strings_reject_empty_and_control_characters() {
    for (field, path) in [
        ("adapter_version", "top"),
        ("invocation", "top"),
        ("operation_key", "top"),
        ("generation", "top"),
        ("endpoint", "namespace"),
        ("context", "namespace"),
        ("principal", "namespace"),
        ("scope", "namespace"),
    ] {
        for value in ["", " ", "\u{0}", "line\nfeed"] {
            let mut binding = binding_value();
            if path == "top" {
                binding[field] = json!(value);
            } else {
                binding["namespace"][field] = json!(value);
            }
            reject_request(&json!({"binding": binding, "operation": inspect_op(ID_A)}));
        }
    }
}

#[test]
fn message_size_boundary_is_enforced() {
    let base = raw_request(&format!(r#"{{"inspect":{{"object_id":"{ID_A}"}}}}"#));
    let pad = MAX_MESSAGE_BYTES.saturating_sub(base.len());
    assert!(pad > 1);
    let exact = format!("{base}{}", " ".repeat(pad));
    assert_eq!(exact.len(), MAX_MESSAGE_BYTES);
    assert!(parse_request(exact.as_bytes()).is_ok());
    let over = format!("{exact} ");
    assert_eq!(over.len(), MAX_MESSAGE_BYTES + 1);
    assert!(parse_request(over.as_bytes()).is_err());
}

#[test]
fn response_binding_must_match_every_field() {
    let expected = request(&request_value(inspect_op(ID_A)));
    let operation = inspect_op(ID_A);
    let outcome = json!("absent");
    let valid = response_value(&binding_value(), operation.clone(), outcome.clone());
    assert!(parse_response(&bytes(&valid), &expected).is_ok());

    let mutations: [fn(&mut Value); 12] = [
        |b| b["protocol"] = json!("gate-runtime/v2"),
        |b| b["adapter_sha256"] = json!(ID_B),
        |b| b["adapter_version"] = json!("1.0.1"),
        |b| b["invocation"] = json!("inv-2"),
        |b| b["operation_key"] = json!("op-2"),
        |b| b["generation"] = json!("gen-2"),
        |b| b["namespace"]["engine"] = json!("podman"),
        |b| b["namespace"]["endpoint"] = json!("unix:///run/podman.sock"),
        |b| b["namespace"]["context"] = json!("ctx-2"),
        |b| b["namespace"]["principal"] = json!("uid:1001"),
        |b| b["namespace"]["rootless"] = json!(false),
        |b| b["namespace"]["scope"] = json!("scope-2"),
    ];
    for mutate in mutations {
        let mut binding = binding_value();
        mutate(&mut binding);
        reject_response(
            &response_value(&binding, operation.clone(), outcome.clone()),
            &expected,
        );
    }
    reject_response(
        &response_value(&binding_value(), inspect_op(ID_B), json!("absent")),
        &expected,
    );
    reject_response(
        &response_value(&binding_value(), remove_op(ID_A), json!("completed")),
        &expected,
    );
}

#[test]
fn operation_and_outcome_matrix_rejects_contradictions() {
    let binding = binding_value();
    let inspect = request(&request_value(inspect_op(ID_A)));
    for outcome in [
        json!("completed"),
        json!("rejected-before-effect"),
        json!("unknown"),
        json!({"capabilities": {"supported": ["inspect"]}}),
    ] {
        reject_response(
            &response_value(&binding, inspect_op(ID_A), outcome),
            &inspect,
        );
    }
    let valid_inspect = [json!("absent"), json!("unavailable"), present_outcome(ID_A)];
    for outcome in valid_inspect {
        assert!(parse_response(
            &bytes(&response_value(&binding, inspect_op(ID_A), outcome)),
            &inspect
        )
        .is_ok());
    }
    let remove = request(&request_value(remove_op(ID_A)));
    for outcome in [
        json!("absent"),
        json!("unavailable"),
        present_outcome(ID_A),
        json!({"capabilities": {"supported": ["remove"]}}),
    ] {
        reject_response(&response_value(&binding, remove_op(ID_A), outcome), &remove);
    }
    for outcome in [
        json!("completed"),
        json!("rejected-before-effect"),
        json!("unknown"),
    ] {
        assert!(parse_response(
            &bytes(&response_value(&binding, remove_op(ID_A), outcome)),
            &remove
        )
        .is_ok());
    }
    let capabilities = request(&request_value(json!("capabilities")));
    for outcome in [
        json!("absent"),
        json!("unavailable"),
        json!("completed"),
        json!("rejected-before-effect"),
        json!("unknown"),
        present_outcome(ID_A),
    ] {
        reject_response(
            &response_value(&binding, json!("capabilities"), outcome),
            &capabilities,
        );
    }
}

#[test]
fn labels_are_unique_nonempty_and_ownership_is_subset_checked() {
    let expected = request(&request_value(inspect_op(ID_A)));
    for labels in [
        json!([]),
        json!([{"key": "k", "value": "v"}, {"key": "k", "value": "v2"}]),
        json!([{"key": "", "value": "v"}]),
        json!([{"key": "k", "value": ""}]),
        json!([{"key": "k", "value": "line\nfeed"}]),
    ] {
        let outcome = json!({"present": {"object": {"object_id": ID_A, "labels": labels}}});
        reject_response(
            &response_value(&binding_value(), inspect_op(ID_A), outcome),
            &expected,
        );
    }
    let valid = response(
        &response_value(&binding_value(), inspect_op(ID_A), present_outcome(ID_A)),
        &expected,
    );
    let required = [Label {
        key: "harness-gate.owner".into(),
        value: "harness-gate".into(),
    }];
    assert!(valid.require_ownership(&expected, &required).is_ok());
    let extended_outcome = json!({"present": {"object": {
        "object_id": ID_A,
        "labels": [
            {"key": "harness-gate.owner", "value": "harness-gate"},
            {"key": "extra", "value": "allowed"}
        ]
    }}});
    let extended = response(
        &response_value(&binding_value(), inspect_op(ID_A), extended_outcome),
        &expected,
    );
    assert!(extended.require_ownership(&expected, &required).is_ok());
    let extra_expected = [
        Label {
            key: "harness-gate.owner".into(),
            value: "harness-gate".into(),
        },
        Label {
            key: "extra".into(),
            value: "allowed".into(),
        },
    ];
    for missing in [
        vec![Label {
            key: "harness-gate.owner".into(),
            value: "other".into(),
        }],
        vec![Label {
            key: "missing".into(),
            value: "v".into(),
        }],
        Vec::new(),
        vec![
            Label {
                key: "harness-gate.owner".into(),
                value: "harness-gate".into(),
            },
            Label {
                key: "harness-gate.owner".into(),
                value: "harness-gate".into(),
            },
        ],
        extra_expected.to_vec(),
    ] {
        assert!(valid.require_ownership(&expected, &missing).is_err());
    }
    let absent = response(
        &response_value(&binding_value(), inspect_op(ID_A), json!("absent")),
        &expected,
    );
    assert!(absent.require_ownership(&expected, &required).is_err());
}

#[test]
fn capabilities_are_unique_and_nonempty() {
    let request = request(&request_value(json!("capabilities")));
    for supported in [
        json!([]),
        json!(["inspect", "inspect"]),
        json!(["start"]),
        json!([]),
    ] {
        reject_response(
            &response_value(
                &binding_value(),
                json!("capabilities"),
                json!({"capabilities": {"supported": supported}}),
            ),
            &request,
        );
    }
    let valid = response(
        &response_value(
            &binding_value(),
            json!("capabilities"),
            json!({"capabilities": {"supported": ["inspect", "remove"]}}),
        ),
        &request,
    );
    assert!(valid.validate(&request).is_ok());
}

#[test]
fn require_same_intent_rejects_any_change() {
    let current = request(&request_value(inspect_op(ID_A)));
    assert!(current.require_same_intent(&current.clone()).is_ok());
    let mut changed = current.clone();
    changed.binding.adapter_sha256 = ID_B.into();
    assert!(current.require_same_intent(&changed).is_err());
    let mut changed = current.clone();
    changed.binding.adapter_version = "2".into();
    assert!(current.require_same_intent(&changed).is_err());
    let mut changed = current.clone();
    changed.binding.invocation = "inv-2".into();
    assert!(current.require_same_intent(&changed).is_err());
    let mut changed = current.clone();
    changed.binding.operation_key = "op-2".into();
    assert!(current.require_same_intent(&changed).is_err());
    let mut changed = current.clone();
    changed.binding.generation = "gen-2".into();
    assert!(current.require_same_intent(&changed).is_err());
    let mut changed = current.clone();
    changed.binding.namespace.endpoint = "unix:///other".into();
    assert!(current.require_same_intent(&changed).is_err());
    let mut changed = current.clone();
    changed.binding.namespace.rootless = false;
    assert!(current.require_same_intent(&changed).is_err());
    let mut changed = current.clone();
    changed.operation = Operation::Remove {
        object_id: ID_A.into(),
    };
    assert!(current.require_same_intent(&changed).is_err());
    let mut invalid = current.clone();
    invalid.binding.invocation.clear();
    assert!(current.require_same_intent(&invalid).is_err());
}

#[test]
fn require_absence_needs_separate_exact_id_inspection() {
    let remove = request(&request_value(remove_op(ID_A)));
    let inspect_expected = Request {
        binding: remove.binding.clone(),
        operation: Operation::Inspect {
            object_id: ID_A.into(),
        },
    };
    let binding = binding_value();
    let inspect = inspect_op(ID_A);
    let absent = response(
        &response_value(&binding, inspect.clone(), json!("absent")),
        &inspect_expected,
    );
    assert!(require_absence(&remove, &absent).is_ok());

    let unavailable = response(
        &response_value(&binding, inspect.clone(), json!("unavailable")),
        &inspect_expected,
    );
    assert!(require_absence(&remove, &unavailable).is_err());
    let present = response(
        &response_value(&binding, inspect.clone(), present_outcome(ID_A)),
        &inspect_expected,
    );
    assert!(require_absence(&remove, &present).is_err());

    let inspect_expected_b = Request {
        binding: remove.binding.clone(),
        operation: Operation::Inspect {
            object_id: ID_B.into(),
        },
    };
    let wrong_id = response(
        &response_value(&binding, inspect_op(ID_B), json!("absent")),
        &inspect_expected_b,
    );
    assert!(require_absence(&remove, &wrong_id).is_err());

    let mut changed_generation = absent.clone();
    changed_generation.binding.generation = "gen-2".into();
    assert!(require_absence(&remove, &changed_generation).is_err());
    let mut changed_namespace = absent.clone();
    changed_namespace.binding.namespace.context = "ctx-2".into();
    assert!(require_absence(&remove, &changed_namespace).is_err());
    let mut changed_key = absent.clone();
    changed_key.binding.operation_key = "op-2".into();
    assert!(require_absence(&remove, &changed_key).is_err());

    let completed = response(
        &response_value(&binding, remove_op(ID_A), json!("completed")),
        &remove,
    );
    assert!(require_absence(&remove, &completed).is_err());

    let not_remove = request(&request_value(inspect_op(ID_A)));
    assert!(require_absence(&not_remove, &absent).is_err());
}

#[test]
fn legacy_v2_lease_json_is_rejected_without_backfill() {
    let legacy = json!({
        "owner_marker": "harness-gate",
        "schema_version": 2,
        "project_identity": "sha256:project",
        "resource_id": "service:postgres",
        "resource_kind": "container",
        "invocation_id": "inv-1",
        "pid": 1000,
        "process_start_identity": "linux:1",
        "created_at": 1,
        "heartbeat_at": 1,
        "expires_at": 2,
        "resource_name": "harness-gate-postgres",
        "runtime": "docker",
        "runtime_labels": {"harness-gate.owner": "harness-gate"},
        "runtime_object_id": ID_A
    });
    assert!(parse_request(&bytes(&legacy)).is_err());
    for missing in [
        "adapter_sha256",
        "adapter_version",
        "invocation",
        "operation_key",
        "generation",
        "namespace",
    ] {
        let mut binding = binding_value();
        binding.as_object_mut().unwrap().remove(missing);
        reject_request(&json!({"binding": binding, "operation": inspect_op(ID_A)}));
    }
    let mut namespace = binding_value();
    namespace["namespace"]
        .as_object_mut()
        .unwrap()
        .remove("principal");
    reject_request(&json!({"binding": namespace, "operation": inspect_op(ID_A)}));
}

#[test]
fn errors_do_not_echo_untrusted_values() {
    let sentinel = "SECRET-ECHO-SENTINEL";
    let cases = [
        format!(r#"{{"binding":{{}},"operation":"{sentinel}"}}"#),
        raw_request(&format!(
            r#"{{"inspect":{{"object_id":"{ID_A}","leak":"{sentinel}"}}}}"#
        )),
        raw_request(&format!(r#"{{"inspect":{{"object_id":"{sentinel}"}}}}"#)),
        sentinel.to_string(),
    ];
    for text in cases {
        let error = parse_request(text.as_bytes()).expect_err("invalid message");
        assert!(!error.to_string().contains(sentinel), "{error}");
    }
    let mut binding = binding_value();
    binding["invocation"] = json!(format!("{sentinel}\n"));
    let request = json!({"binding": binding, "operation": inspect_op(ID_A)});
    let error = parse_request(&bytes(&request)).expect_err("invalid identity");
    assert!(!error.to_string().contains(sentinel), "{error}");
}

#[test]
fn canonical_unit_and_struct_shapes_roundtrip() {
    let capabilities = request(&request_value(json!("capabilities")));
    let text = serde_json::to_string(&capabilities).unwrap();
    assert!(text.contains(r#""operation":"capabilities""#), "{text}");
    assert!(parse_request(text.as_bytes()).is_ok());

    let inspect = request(&request_value(inspect_op(ID_A)));
    let text = serde_json::to_string(&inspect).unwrap();
    assert!(text.contains(r#""inspect":{"object_id""#), "{text}");
    assert!(parse_request(text.as_bytes()).is_ok());

    let absent = response(
        &response_value(&binding_value(), inspect_op(ID_A), json!("absent")),
        &inspect,
    );
    let text = serde_json::to_string(&absent).unwrap();
    assert!(text.contains(r#""outcome":"absent""#), "{text}");
    assert!(parse_response(text.as_bytes(), &inspect).is_ok());

    let supported = response(
        &response_value(
            &binding_value(),
            json!("capabilities"),
            json!({"capabilities": {"supported": ["inspect"]}}),
        ),
        &capabilities,
    );
    let text = serde_json::to_string(&supported).unwrap();
    assert!(
        text.contains(r#""outcome":{"capabilities":{"supported":["inspect"]}}"#),
        "{text}"
    );
}

#[test]
fn protocol_engine_and_capability_map_encodings_are_rejected() {
    let mut binding = binding_value();
    binding["protocol"] = json!({"gate-runtime/v1": null});
    reject_request(&json!({"binding": binding, "operation": inspect_op(ID_A)}));

    let mut binding = binding_value();
    binding["namespace"]["engine"] = json!({"docker": null});
    reject_request(&json!({"binding": binding, "operation": inspect_op(ID_A)}));

    let request = request(&request_value(json!("capabilities")));
    reject_response(
        &response_value(
            &binding_value(),
            json!("capabilities"),
            json!({"capabilities": {"supported": [{"inspect": null}]}}),
        ),
        &request,
    );
}

/// Unit operations must have exactly one canonical string encoding, never a
/// map carrying `null`.
#[test]
fn unit_operation_map_null_encoding_is_rejected() {
    let binding = serde_json::to_string(&binding_value()).unwrap();
    let text = format!(r#"{{"binding":{binding},"operation":{{"capabilities":null}}}}"#);
    assert!(
        parse_request(text.as_bytes()).is_err(),
        "accepted map+null unit operation"
    );
}

/// Unit outcomes must have exactly one canonical string encoding, never a map
/// carrying `null`.
#[test]
fn unit_outcome_map_null_encoding_is_rejected() {
    let inspect = request(&request_value(inspect_op(ID_A)));
    let binding = serde_json::to_string(&binding_value()).unwrap();
    let mut accepted = Vec::new();
    for outcome in ["absent", "unavailable"] {
        let text = format!(
            r#"{{"binding":{binding},"operation":{{"inspect":{{"object_id":"{ID_A}"}}}},"outcome":{{"{outcome}":null}}}}"#
        );
        if parse_response(text.as_bytes(), &inspect).is_ok() {
            accepted.push(format!("inspect:{outcome}"));
        }
    }
    let remove = request(&request_value(remove_op(ID_A)));
    for outcome in ["completed", "rejected-before-effect", "unknown"] {
        let text = format!(
            r#"{{"binding":{binding},"operation":{{"remove":{{"object_id":"{ID_A}"}}}},"outcome":{{"{outcome}":null}}}}"#
        );
        if parse_response(text.as_bytes(), &remove).is_ok() {
            accepted.push(format!("remove:{outcome}"));
        }
    }
    assert!(
        accepted.is_empty(),
        "accepted map+null unit outcome encodings: {accepted:?}"
    );
}

#[cfg(test)]
mod generation_matrix_tests {

    use crate::{
        self as v1,
        lifecycle::wire::{
            self as lifecycle_v1, Binding as LifecycleBinding, EngineBinding, Entry,
            Operation as LifecycleOp, Request as LifecycleRequest, Target as LifecycleTarget,
        },
        lifecycle_v2::profile::{
            Profile as PodmanProfile, SlotIdentity as PodmanSlotIdentity,
            PRODUCT as PODMAN_PRODUCT, PROTOCOL as LIFECYCLE_V2_PROTOCOL,
            VERSION as PODMAN_CAPTURE_VERSION,
        },
        v2, v3,
    };
    use serde_json::json;

    const HEX64_A: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const HEX64_B: &str = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    const HEX64_C: &str = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc";
    const HEX64_D: &str = "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd";
    const HEX32_1: &str = "11111111111111111111111111111111";
    const HEX32_2: &str = "22222222222222222222222222222222";

    fn v1_request_bytes() -> Vec<u8> {
        serde_json::to_vec(&json!({
            "binding": {
                "protocol": "gate-runtime/v1",
                "adapter_sha256": HEX64_A,
                "adapter_version": "1.0.0",
                "invocation": "inv-1",
                "operation_key": "op-1",
                "generation": "gen-1",
                "namespace": {
                    "engine": "docker",
                    "endpoint": "unix:///run/docker.sock",
                    "context": "ctx-1",
                    "principal": "uid:1000",
                    "rootless": true,
                    "scope": "scope-1"
                }
            },
            "operation": "capabilities"
        }))
        .unwrap()
    }

    fn v2_request_bytes() -> Vec<u8> {
        serde_json::to_vec(&json!({
            "binding": {
                "protocol": "gate-runtime/v2",
                "adapter_sha256": HEX64_A,
                "adapter_version": "0.1.1",
                "invocation": "inv-1",
                "operation_key": "op-1",
                "generation": "gen-1",
                "adapter_config_sha256": HEX64_B,
                "engine": "docker",
                "transport": "unix-http",
                "socket_path": "/run/docker.sock",
                "socket_uid": 0,
                "principal_uid": 1000,
                "rootless": false,
                "api_version": "1.47",
                "server_version": "27.0.1",
                "daemon_id": "daemon-1",
                "scope": "scope-1"
            },
            "operation": "capabilities"
        }))
        .unwrap()
    }

    fn v3_request_bytes() -> Vec<u8> {
        serde_json::to_vec(&json!({
            "binding": {
                "protocol": "gate-runtime/v3",
                "adapter_sha256": HEX64_A,
                "adapter_version": "0.2.0",
                "invocation": HEX32_1,
                "operation_key": HEX64_B,
                "generation": HEX64_C,
                "adapter_config_sha256": HEX64_D,
                "engine": "docker",
                "transport": "unix-http",
                "socket_path": "/run/docker.sock",
                "socket_uid": 1000,
                "principal_uid": 1000,
                "rootless": false,
                "api_version": "1.47",
                "server_version": "27.0.1",
                "daemon_id": "daemon-1",
                "scope": "scope-1"
            },
            "operation": {
                "readiness": {
                    "image": "registry:5000/repo:tag"
                }
            }
        }))
        .unwrap()
    }

    fn lifecycle_v1_request(engine: &str) -> LifecycleRequest {
        let engine_binding = if engine == "podman" {
            EngineBinding {
                engine: "podman".into(),
                transport: "unix-http".into(),
                socket_path: "/run/user/1000/podman/podman.sock".into(),
                socket_uid: 1000,
                principal_uid: 1000,
                rootless: true,
                api_version: "5.7.0".into(),
                server_version: "5.7.0".into(),
                daemon_id: "host-a".into(),
                scope: "/home/u/.local/share/containers/storage".into(),
            }
        } else {
            EngineBinding {
                engine: "docker".into(),
                transport: "unix-http".into(),
                socket_path: "/run/docker.sock".into(),
                socket_uid: 0,
                principal_uid: 1000,
                rootless: false,
                api_version: "1.47".into(),
                server_version: "27.0.1".into(),
                daemon_id: "daemon-1".into(),
                scope: "scope-1".into(),
            }
        };
        let mut req = LifecycleRequest {
            protocol: lifecycle_v1::PROTOCOL.into(),
            binding: LifecycleBinding {
                installation_sha256: HEX64_A.into(),
                executable_sha256: HEX64_B.into(),
                config_sha256: HEX64_C.into(),
                engine_binding,
                project_id: "proj-1".into(),
                resource_id: "service:db".into(),
                lease_invocation: HEX32_1.into(),
                invocation: HEX32_2.into(),
                generation: 1,
                operation_key: String::new(),
            },
            operation: LifecycleOp::ResolveImage {
                image: "postgres:16".into(),
            },
        };
        req.binding.operation_key = req.operation_key().unwrap();
        req
    }

    fn legacy_lease_v2_bytes() -> Vec<u8> {
        serde_json::to_vec(&json!({
            "owner_marker": "harness-gate",
            "schema_version": 2,
            "project_identity": "sha256:project",
            "resource_id": "service:postgres",
            "resource_kind": "container",
            "invocation_id": "inv-1",
            "pid": 1234,
            "process_start_identity": "linux:1",
            "created_at": 1,
            "heartbeat_at": 1,
            "expires_at": 2,
            "resource_name": "harness-gate-postgres",
            "runtime": "docker",
            "runtime_labels": {"harness-gate.owner": "harness-gate"},
            "runtime_object_id": HEX64_A
        }))
        .unwrap()
    }

    #[cfg(target_os = "linux")]
    fn lifecycle_v2_capture_request_bytes() -> Vec<u8> {
        use crate::lifecycle_v2::{capture_wire::CaptureRequest, plan_record::PlanInputs};
        let req = CaptureRequest {
            schema: "gate-runtime/podman-capture-v1".into(),
            profile: PodmanProfile {
                protocol: LIFECYCLE_V2_PROTOCOL.into(),
                product: PODMAN_PRODUCT.into(),
                version: PODMAN_CAPTURE_VERSION.into(),
                engine: "podman".into(),
            },
            invocation: HEX32_1.into(),
            image_id: HEX64_A.into(),
            inputs: PlanInputs {
                name: "gatehouse-capture".into(),
                labels: std::collections::BTreeMap::new(),
                port: None,
            },
            timeout_ms: 5000,
        };
        req.encode().unwrap()
    }

    #[test]
    fn pairwise_cross_generation_parsers_forbid_silent_downgrade_or_crossover() {
        let v1_bytes = v1_request_bytes();
        let v2_bytes = v2_request_bytes();
        let v3_bytes = v3_request_bytes();
        let lc_docker_bytes = lifecycle_v1_request("docker").canonical_bytes().unwrap();
        let lc_podman_bytes = lifecycle_v1_request("podman").canonical_bytes().unwrap();
        let legacy_bytes = legacy_lease_v2_bytes();

        // Positive sanity checks: each generation accepts its own canonical payload.
        assert!(v1::parse_request(&v1_bytes).is_ok());
        assert!(v2::parse_request(&v2_bytes).is_ok());
        assert!(v3::parse_request(&v3_bytes).is_ok());
        assert!(lifecycle_v1::parse_request(&lc_docker_bytes).is_ok());
        assert!(lifecycle_v1::parse_request(&lc_podman_bytes).is_ok());

        // v1 rejects all other generations & legacy lease records.
        for (name, bytes) in [
            ("v2", &v2_bytes),
            ("v3", &v3_bytes),
            ("lifecycle-v1-docker", &lc_docker_bytes),
            ("lifecycle-v1-podman", &lc_podman_bytes),
            ("legacy-lease-v2", &legacy_bytes),
        ] {
            assert!(v1::parse_request(bytes).is_err(), "v1 accepted {name}");
        }

        // v2 rejects all other generations & legacy lease records.
        for (name, bytes) in [
            ("v1", &v1_bytes),
            ("v3", &v3_bytes),
            ("lifecycle-v1-docker", &lc_docker_bytes),
            ("lifecycle-v1-podman", &lc_podman_bytes),
            ("legacy-lease-v2", &legacy_bytes),
        ] {
            assert!(v2::parse_request(bytes).is_err(), "v2 accepted {name}");
        }

        // v3 rejects all other generations & legacy lease records.
        for (name, bytes) in [
            ("v1", &v1_bytes),
            ("v2", &v2_bytes),
            ("lifecycle-v1-docker", &lc_docker_bytes),
            ("lifecycle-v1-podman", &lc_podman_bytes),
            ("legacy-lease-v2", &legacy_bytes),
        ] {
            assert!(v3::parse_request(bytes).is_err(), "v3 accepted {name}");
        }

        // lifecycle-v1 rejects v1/v2/v3 & legacy lease records.
        for (name, bytes) in [
            ("v1", &v1_bytes),
            ("v2", &v2_bytes),
            ("v3", &v3_bytes),
            ("legacy-lease-v2", &legacy_bytes),
        ] {
            assert!(
                lifecycle_v1::parse_request(bytes).is_err(),
                "lifecycle-v1 accepted {name}"
            );
        }

        // On Linux, lifecycle-v2 CaptureRequest is also mutually exclusive with every other generation.
        #[cfg(target_os = "linux")]
        {
            use crate::lifecycle_v2::capture_wire::CaptureRequest;
            let lc2_bytes = lifecycle_v2_capture_request_bytes();
            assert!(CaptureRequest::decode(&lc2_bytes).is_ok());
            assert!(v1::parse_request(&lc2_bytes).is_err());
            assert!(v2::parse_request(&lc2_bytes).is_err());
            assert!(v3::parse_request(&lc2_bytes).is_err());
            assert!(lifecycle_v1::parse_request(&lc2_bytes).is_err());
            for (name, bytes) in [
                ("v1", &v1_bytes),
                ("v2", &v2_bytes),
                ("v3", &v3_bytes),
                ("lifecycle-v1-docker", &lc_docker_bytes),
                ("lifecycle-v1-podman", &lc_podman_bytes),
                ("legacy-lease-v2", &legacy_bytes),
            ] {
                assert!(
                    CaptureRequest::decode(bytes).is_err(),
                    "lifecycle-v2 accepted {name}"
                );
            }
        }
    }

    #[test]
    fn readonly_v3_and_lifecycle_v2_forbid_mutation_and_protocol_downgrade() {
        // v3 structurally rejects every non-readiness operation and protocol downgrade.
        let mut v3_val: serde_json::Value = serde_json::from_slice(&v3_request_bytes()).unwrap();
        for bad_proto in [
            "gate-runtime/v1",
            "gate-runtime/v2",
            "gate-runtime/lifecycle-v1",
            "gate-runtime/lifecycle-v2",
        ] {
            let mut downgraded = v3_val.clone();
            downgraded["binding"]["protocol"] = json!(bad_proto);
            assert!(v3::parse_request(&serde_json::to_vec(&downgraded).unwrap()).is_err());
        }
        for mutation_op in [
            json!({"remove": {"object_id": HEX64_A}}),
            json!({"inspect": {"object_id": HEX64_A}}),
            json!("capabilities"),
            json!({"kind": "create", "name": "c"}),
            json!({"kind": "start", "target": {}}),
            json!({"kind": "stop", "target": {}, "grace_seconds": 5}),
        ] {
            v3_val["operation"] = mutation_op;
            assert!(v3::parse_request(&serde_json::to_vec(&v3_val).unwrap()).is_err());
        }

        // lifecycle-v2 profile refuses escalation to lifecycle-v1 / 0.3.0 / docker.
        for (protocol, product, version, engine) in [
            (
                "gate-runtime/lifecycle-v1",
                "podman-lifecycle",
                "0.2.0",
                "podman",
            ),
            (
                "gate-runtime/lifecycle-v2",
                "podman-lifecycle",
                "0.3.0",
                "podman",
            ),
            (
                "gate-runtime/lifecycle-v2",
                "docker-lifecycle",
                "0.1.0",
                "docker",
            ),
            ("gate-runtime/v3", "docker-readiness", "0.2.0", "docker"),
        ] {
            let identity = PodmanSlotIdentity {
                profile: PodmanProfile {
                    protocol: protocol.into(),
                    product: product.into(),
                    version: version.into(),
                    engine: engine.into(),
                },
                installation_sha256: HEX64_A.into(),
                config_sha256: HEX64_B.into(),
                executable_sha256: HEX64_C.into(),
            };
            let err = identity.validate().unwrap_err();
            assert_eq!(err, "unsupported Podman lifecycle profile");
        }

        // lifecycle-v1 refuses rootful Podman or non-5.7.0 Podman profiles.
        let mut podman = lifecycle_v1_request("podman");
        podman.binding.engine_binding.rootless = false;
        assert_eq!(
            podman.binding.validate().unwrap_err().0,
            "unsupported Podman lifecycle profile"
        );
        let mut podman_ver = lifecycle_v1_request("podman");
        podman_ver.binding.engine_binding.api_version = "6.1.4".into();
        assert_eq!(
            podman_ver.binding.validate().unwrap_err().0,
            "unsupported Podman lifecycle profile"
        );
        let mut podman_root = lifecycle_v1_request("podman");
        podman_root.binding.engine_binding.principal_uid = 0;
        assert_eq!(
            podman_root.binding.validate().unwrap_err().0,
            "unsupported Podman lifecycle profile"
        );
    }

    #[test]
    fn protocol_rejection_diagnostics_never_echo_untrusted_values() {
        let sentinel = "UNTRUSTED-PROTOCOL-SENTINEL-216";
        let payload = format!(r#"{{"protocol":"{sentinel}","binding":{{"secret":"{sentinel}"}}}}"#);
        let bytes = payload.as_bytes();
        for err in [
            v1::parse_request(bytes).unwrap_err().to_string(),
            v2::parse_request(bytes).unwrap_err().to_string(),
            v3::parse_request(bytes).unwrap_err().to_string(),
            lifecycle_v1::parse_request(bytes).unwrap_err().to_string(),
        ] {
            assert!(!err.contains(sentinel), "error leaked sentinel: {err}");
        }
        #[cfg(target_os = "linux")]
        {
            use crate::lifecycle_v2::capture_wire::CaptureRequest;
            let err = CaptureRequest::decode(bytes)
                .err()
                .expect("capture decode must fail");
            assert!(
                !err.contains(sentinel),
                "capture error leaked sentinel: {err}"
            );
        }
    }

    #[cfg(target_os = "linux")]
    mod linux_installation_and_recovery_matrix {
        use super::*;
        use crate::lifecycle::{
            installation::VerifiedInstallation,
            journal::{CreatePlan, OperatorRecovery, ServiceSlot},
            wire::{ContainerState, Object, Observation, Observations, Outcome, Response},
        };
        use crate::lifecycle_v2::installation::VerifiedPodmanInstallation;
        use sha2::{Digest, Sha256};
        use std::fs;
        use std::os::unix::fs::PermissionsExt;
        use std::path::{Path, PathBuf};

        fn sha256(bytes: &[u8]) -> String {
            format!("{:x}", Sha256::digest(bytes))
        }

        fn write_private(path: &Path, bytes: &[u8], mode: u32) {
            fs::write(path, bytes).unwrap();
            fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
        }

        fn protected_dir(prefix: &str) -> (tempfile::TempDir, PathBuf) {
            let home = PathBuf::from(std::env::var_os("HOME").expect("HOME"));
            let dir = tempfile::Builder::new()
                .prefix(prefix)
                .tempdir_in(home)
                .unwrap();
            fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
            let canonical = fs::canonicalize(dir.path()).unwrap();
            (dir, canonical)
        }

        fn canonical_json(value: &serde_json::Value) -> Vec<u8> {
            fn sort(v: &serde_json::Value) -> serde_json::Value {
                match v {
                    serde_json::Value::Object(map) => {
                        let mut keys: Vec<_> = map.keys().collect();
                        keys.sort();
                        let mut out = serde_json::Map::new();
                        for k in keys {
                            out.insert(k.clone(), sort(&map[k]));
                        }
                        serde_json::Value::Object(out)
                    }
                    serde_json::Value::Array(items) => {
                        serde_json::Value::Array(items.iter().map(sort).collect())
                    }
                    other => other.clone(),
                }
            }
            serde_json::to_vec(&sort(value)).unwrap()
        }

        fn write_lifecycle_v1_bundle(
            dir: &Path,
            product: &str,
            version: &str,
            protocol: &str,
            engine: &str,
        ) -> PathBuf {
            let exe = dir.join("adapter.elf");
            let mut elf = b"\x7fELF".to_vec();
            elf.extend_from_slice(&[0u8; 64]);
            write_private(&exe, &elf, 0o700);
            let exe_sha = sha256(&elf);
            let uid = unsafe { libc::geteuid() };

            let engine_binding = if engine == "podman" {
                json!({
                    "api_version": "5.7.0",
                    "daemon_id": "host-a",
                    "engine": "podman",
                    "principal_uid": uid,
                    "rootless": true,
                    "scope": "/home/u/.local/share/containers/storage",
                    "server_version": "5.7.0",
                    "socket_path": "/run/user/1000/podman/podman.sock",
                    "socket_uid": uid,
                    "transport": "unix-http"
                })
            } else {
                json!({
                    "api_version": "1.47",
                    "daemon_id": "daemon-1",
                    "engine": "docker",
                    "principal_uid": uid,
                    "rootless": false,
                    "scope": "scope-1",
                    "server_version": "27.0.1",
                    "socket_path": "/run/docker.sock",
                    "socket_uid": 0,
                    "transport": "unix-http"
                })
            };
            let cfg_bytes = canonical_json(&json!({
                "schema": "gate-runtime/lifecycle-config-v1",
                "engine_binding": engine_binding
            }));
            let cfg_path = dir.join("config.json");
            write_private(&cfg_path, &cfg_bytes, 0o600);

            let inst_bytes = canonical_json(&json!({
                "schema": "gate-runtime/lifecycle-installation-v1",
                "product": product,
                "version": version,
                "protocol": protocol,
                "executable_path": exe,
                "executable_sha256": exe_sha,
                "config_schema": "gate-runtime/lifecycle-config-v1"
            }));
            let inst_path = dir.join("installation.json");
            write_private(&inst_path, &inst_bytes, 0o600);

            let host_bytes = canonical_json(&json!({
                "schema": "gate-runtime/lifecycle-host-v1",
                "installation_path": inst_path,
                "installation_sha256": sha256(&inst_bytes),
                "config_path": cfg_path,
                "config_sha256": sha256(&cfg_bytes)
            }));
            let host_path = dir.join("host.json");
            write_private(&host_path, &host_bytes, 0o600);
            host_path
        }

        #[test]
        fn lifecycle_v1_installation_rejects_readonly_capture_and_cross_engine_tuples() {
            // Valid active profiles: docker-lifecycle 0.1.0 and podman-lifecycle 0.3.0.
            let (_g1, d1) = protected_dir("gh216-lc-docker-");
            let docker_host = write_lifecycle_v1_bundle(
                &d1,
                "docker-lifecycle",
                "0.1.0",
                "gate-runtime/lifecycle-v1",
                "docker",
            );
            let docker_inst = VerifiedInstallation::load(&docker_host).unwrap();
            assert_eq!(docker_inst.engine_binding().unwrap().engine, "docker");

            let (_g2, d2) = protected_dir("gh216-lc-podman-");
            let podman_host = write_lifecycle_v1_bundle(
                &d2,
                "podman-lifecycle",
                "0.3.0",
                "gate-runtime/lifecycle-v1",
                "podman",
            );
            let podman_inst = VerifiedInstallation::load(&podman_host).unwrap();
            assert_eq!(podman_inst.engine_binding().unwrap().engine, "podman");

            // Neither lifecycle-v1 host may be loaded as a read-only Podman capture host.
            assert!(VerifiedPodmanInstallation::load(&docker_host).is_err());
            assert!(VerifiedPodmanInstallation::load(&podman_host).is_err());

            // Read-only capture profile (podman-lifecycle 0.2.0 / lifecycle-v2),
            // historical v2/v3 adapters, and cross-engine mismatches must be rejected.
            for (product, version, protocol, engine, expected_err) in [
                (
                    "podman-lifecycle",
                    "0.2.0",
                    "gate-runtime/lifecycle-v2",
                    "podman",
                    "unsupported lifecycle installation",
                ),
                (
                    "podman-lifecycle",
                    "0.2.0",
                    "gate-runtime/lifecycle-v1",
                    "podman",
                    "unsupported lifecycle installation",
                ),
                (
                    "podman-lifecycle",
                    "0.3.0",
                    "gate-runtime/lifecycle-v2",
                    "podman",
                    "unsupported lifecycle installation",
                ),
                (
                    "docker-readiness",
                    "0.2.0",
                    "gate-runtime/v3",
                    "docker",
                    "unsupported lifecycle installation",
                ),
                (
                    "docker-runtime",
                    "0.1.1",
                    "gate-runtime/v2",
                    "docker",
                    "unsupported lifecycle installation",
                ),
                (
                    "docker-lifecycle",
                    "0.1.0",
                    "gate-runtime/lifecycle-v1",
                    "podman",
                    "lifecycle product/engine mismatch",
                ),
                (
                    "podman-lifecycle",
                    "0.3.0",
                    "gate-runtime/lifecycle-v1",
                    "docker",
                    "lifecycle product/engine mismatch",
                ),
            ] {
                let (_g, d) = protected_dir("gh216-lc-reject-");
                let host = write_lifecycle_v1_bundle(&d, product, version, protocol, engine);
                let err = VerifiedInstallation::load(&host)
                    .err()
                    .expect("invalid tuple must fail");
                assert_eq!(
                    err.0, expected_err,
                    "{product}/{version}/{protocol}/{engine}"
                );
            }
        }

        #[test]
        fn operator_recovery_enforces_operation_fence_and_engine_boundaries() {
            let (_g_inst, d_inst) = protected_dir("gh216-rec-inst-");
            let docker_host = write_lifecycle_v1_bundle(
                &d_inst,
                "docker-lifecycle",
                "0.1.0",
                "gate-runtime/lifecycle-v1",
                "docker",
            );
            let docker_inst = VerifiedInstallation::load(&docker_host).unwrap();
            let snap = docker_inst.snapshot().unwrap();

            let (_g_pod, d_pod) = protected_dir("gh216-rec-pod-");
            let podman_host = write_lifecycle_v1_bundle(
                &d_pod,
                "podman-lifecycle",
                "0.3.0",
                "gate-runtime/lifecycle-v1",
                "podman",
            );
            let podman_inst = VerifiedInstallation::load(&podman_host).unwrap();

            let (_g_slot, slot_base) = protected_dir("gh216-rec-slot-");
            let mut resolve = LifecycleRequest {
                protocol: lifecycle_v1::PROTOCOL.into(),
                binding: LifecycleBinding {
                    installation_sha256: snap.installation_sha256,
                    executable_sha256: snap.executable_sha256,
                    config_sha256: snap.config_sha256,
                    engine_binding: snap.engine_binding.clone(),
                    project_id: "proj-216".into(),
                    resource_id: "service:db".into(),
                    lease_invocation: HEX32_1.into(),
                    invocation: HEX32_2.into(),
                    generation: 1,
                    operation_key: String::new(),
                },
                operation: LifecycleOp::ResolveImage {
                    image: "postgres:16".into(),
                },
            };
            resolve.binding.operation_key = resolve.operation_key().unwrap();

            let plan = CreatePlan {
                name: "gatehouse-rec-216".into(),
                labels: vec![
                    Entry {
                        key: "gatehouse.lifecycle.authority".into(),
                        value: "container-lifecycle/mutate".into(),
                    },
                    Entry {
                        key: "gatehouse.lifecycle.invocation".into(),
                        value: HEX32_1.into(),
                    },
                    Entry {
                        key: "gatehouse.lifecycle.project".into(),
                        value: "proj-216".into(),
                    },
                    Entry {
                        key: "gatehouse.lifecycle.resource".into(),
                        value: "service:db".into(),
                    },
                ],
                environment: vec![],
                container_port: 5432,
                command: None,
            };

            let mut slot =
                ServiceSlot::acquire_mapped(&slot_base, resolve.clone(), plan.clone(), vec![])
                    .unwrap();
            let mut reservation = slot.reserve().unwrap();
            let obs = Observations {
                observed_before: Observation {
                    api_version: snap.engine_binding.api_version.clone(),
                    server_version: snap.engine_binding.server_version.clone(),
                    daemon_id: snap.engine_binding.daemon_id.clone(),
                },
                observed_after: Observation {
                    api_version: snap.engine_binding.api_version.clone(),
                    server_version: snap.engine_binding.server_version.clone(),
                    daemon_id: snap.engine_binding.daemon_id.clone(),
                },
            };
            let img_resp = canonical_json(
                &serde_json::to_value(Response {
                    protocol: lifecycle_v1::PROTOCOL.into(),
                    binding: resolve.binding.clone(),
                    operation: resolve.operation.clone(),
                    outcome: Outcome::Image {
                        image_id: format!("sha256:{HEX64_A}"),
                        repo_digests: vec![],
                    },
                    observations: Some(obs.clone()),
                })
                .unwrap(),
            );
            reservation
                .dispatch()
                .unwrap()
                .observe(Some(&img_resp))
                .unwrap();
            let mut journal = reservation
                .into_journal("33333333333333333333333333333333")
                .unwrap();
            let token = journal.dispatch().unwrap();
            let create_req = token.request().clone();
            let created_resp = canonical_json(
                &serde_json::to_value(Response {
                    protocol: lifecycle_v1::PROTOCOL.into(),
                    binding: create_req.binding.clone(),
                    operation: create_req.operation.clone(),
                    outcome: Outcome::Created {
                        object: Object {
                            image_id: format!("sha256:{HEX64_A}"),
                            object_id: HEX64_D.into(),
                            name: plan.name.clone(),
                            labels: plan.labels.clone(),
                            state: ContainerState::Created,
                            ports: vec![],
                        },
                    },
                    observations: Some(obs),
                })
                .unwrap(),
            );
            token.observe(Some(&created_resp)).unwrap();
            drop(journal);
            drop(slot);

            // Wrong fence or wrong lease invocation must fail before opening recovery.
            assert!(OperatorRecovery::open_mapped(
                &slot_base,
                "proj-216",
                "service:db",
                2,
                HEX32_1,
                "44444444444444444444444444444444"
            )
            .is_err());
            assert!(OperatorRecovery::open_mapped(
                &slot_base,
                "proj-216",
                "service:db",
                1,
                HEX32_2,
                "44444444444444444444444444444444"
            )
            .is_err());

            let mut recovery = OperatorRecovery::open_mapped(
                &slot_base,
                "proj-216",
                "service:db",
                1,
                HEX32_1,
                "55555555555555555555555555555555",
            )
            .unwrap();

            // Cross-engine installation swap (Podman installation against Docker slot) fails closed.
            assert!(docker_inst
                .validate_request(recovery.resolve_request())
                .is_ok());
            assert!(podman_inst
                .validate_request(recovery.resolve_request())
                .is_err());

            // OperatorRecovery strictly forbids Create/Start/HealthExec/ResolveImage.
            let target: LifecycleTarget = recovery.target().unwrap();
            for forbidden in [
                LifecycleOp::ResolveImage {
                    image: "postgres:16".into(),
                },
                LifecycleOp::Create {
                    name: plan.name.clone(),
                    image_id: format!("sha256:{HEX64_A}"),
                    labels: plan.labels.clone(),
                    environment: vec![],
                    container_port: 5432,
                    command: None,
                },
                LifecycleOp::Start {
                    target: target.clone(),
                },
                LifecycleOp::HealthExec {
                    target,
                    argv: vec!["true".into()],
                    timeout_ms: 1000,
                },
            ] {
                let err = recovery
                    .begin(forbidden, "66666666666666666666666666666666")
                    .err()
                    .expect("operator recovery must forbid non-cleanup operations");
                assert_eq!(
                    err.0,
                    "operator recovery forbids start/create/health/resolution"
                );
            }
        }
    }
}
