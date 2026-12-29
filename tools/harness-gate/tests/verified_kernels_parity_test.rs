//! Behavioral parity tests between `gatehouse-verified-kernels` and
//! GateHouse's quality comparison, waiver, and verification verdict semantics.

use gatehouse_verified_kernels::adapter::{
    accepted_until_u128, evaluate_nonce_claim, evaluate_time_window, nonce_is_retained,
    u64_add_u128, NonceClaimDecision, TimeWindowDecision,
};
use gatehouse_verified_kernels::comparison::{
    check_fraction_threshold, compare_fraction_u64, eval_cmp_op, order_from_len_and_lex,
    ratio_within_total, CmpOp, CmpOrder,
};
use gatehouse_verified_kernels::evidence::{
    classify_declaration_merge, classify_path_membership, combine_evidence_verdict,
    decide_evidence_complete, evidence_is_complete, path_membership_ok, verify_artifact_binding,
    verify_manifest_consistency, BindingVerdict, DeclarationMerge, EvidenceVerdict, PathMembership,
};
use gatehouse_verified_kernels::lease::{
    classify_lease_state, decide_acquire_existing, decide_cleanup, lease_is_expired,
    owner_fields_match, AcquireExistingDecision, CleanupDecision, LeaseState, OwnerFields,
    ProcessObservation, ReportGuardState,
};
use gatehouse_verified_kernels::plan::{
    check_plan_certificate, check_plan_edge, check_plan_node, combine_plan_check,
    plan_cert_is_valid, PlanCertVerdict, PlanNodeClass,
};
use gatehouse_verified_kernels::policy::{
    contribution, join_blockers, policy_combination_valid, BlockerContribution, PolicyGate,
    Violation,
};
use gatehouse_verified_kernels::ratchet::{
    ratchet_decision, ratchet_trend, Prior, RatchetAction, RatchetDebt, RatchetTrend,
};
use gatehouse_verified_kernels::scheduler::{
    can_dispatch_node, evaluate_dispatch, evaluate_node_waiver_policy, should_block_descendant,
    transition_descendant_on_ancestor, transition_on_cancel, transition_on_completion,
    transition_on_dispatch, waiver_policy_allows_apply, CompletionInput, DispatchVerdict,
    NodeWaiverPolicy, SchedulerNodeState,
};
use gatehouse_verified_kernels::verdict::{
    can_apply_waiver, combine_step_verdict, decide_gate_verdict, evaluate_required_step,
    evaluate_waiver, finalize_gate_verdict, parser_count_meets_minimum, waiver_is_valid,
    GateVerdict, StepOutcome, WaiverDecision,
};
use harness_gate::quality::evidence::ValidationContext;
use harness_gate::quality::policy::{
    aggregate, compare, evaluate, validate_policy, validate_policy_document, EvaluationOptions,
    GateResult, GateState,
};
use harness_gate::quality::project_report;
use harness_gate::quality::ratchet;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::fs;
use std::path::Path;

fn verdict_name(verdict: GateVerdict) -> &'static str {
    match verdict {
        GateVerdict::Pass => "PASS",
        GateVerdict::Waived => "WAIVED",
        GateVerdict::Cancelled => "CANCELLED",
        GateVerdict::Fail => "FAIL",
    }
}

#[test]
fn comparison_kernel_matches_quality_core_across_metric_types() {
    let cases = [
        (
            json!({"type": "ratio", "covered": 4, "total": 5}),
            "ge",
            json!({"type": "ratio", "covered": 80, "total": 100}),
            true,
        ),
        (
            json!({"type": "ratio", "covered": 79, "total": 100}),
            "ge",
            json!({"type": "ratio", "covered": 4, "total": 5}),
            false,
        ),
        (
            json!({"type": "rational", "numerator": 30, "denominator": 1}),
            "le",
            json!({"type": "rational", "numerator": 60, "denominator": 2}),
            true,
        ),
        (
            json!({"type": "decimal", "value": "29.999999"}),
            "lt",
            json!({"type": "decimal", "value": "30"}),
            true,
        ),
        (
            json!({"type": "decimal", "value": "30.000001"}),
            "le",
            json!({"type": "decimal", "value": "30"}),
            false,
        ),
        (
            json!({"type": "count", "value": 42}),
            "eq",
            json!({"type": "count", "value": 42}),
            true,
        ),
        (
            json!({"type": "boolean", "value": true}),
            "ne",
            json!({"type": "boolean", "value": false}),
            true,
        ),
    ];

    for (obs, op, lim, expected) in cases {
        assert_eq!(compare(&obs, op, &lim).unwrap(), expected);
    }

    // Direct kernel parity on exact u64 boundary including u64::MAX.
    assert!(matches!(
        compare_fraction_u64(u64::MAX, u64::MAX, 1, 1),
        Some(CmpOrder::Equal)
    ));
    assert_eq!(
        check_fraction_threshold(u64::MAX - 1, u64::MAX, CmpOp::Lt, 1, 1),
        Some(true)
    );
    assert_eq!(check_fraction_threshold(1, 0, CmpOp::Ge, 1, 1), None);

    // Arbitrary-precision (> u64::MAX) fallback preserves exact ordering across <, ==, >.
    let huge_a: serde_json::Value = serde_json::from_str(&"9".repeat(80)).unwrap();
    let huge_b: serde_json::Value = serde_json::from_str(&format!("1{}", "0".repeat(80))).unwrap();
    assert!(compare(
        &json!({"type": "count", "value": huge_a}),
        "lt",
        &json!({"type": "count", "value": huge_b})
    )
    .unwrap());
    assert!(compare(
        &json!({"type": "count", "value": huge_a}),
        "eq",
        &json!({"type": "count", "value": huge_a})
    )
    .unwrap());
    assert!(compare(
        &json!({"type": "count", "value": huge_b}),
        "gt",
        &json!({"type": "count", "value": huge_a})
    )
    .unwrap());
    assert!(matches!(
        order_from_len_and_lex(80, 81, CmpOrder::Greater),
        CmpOrder::Less
    ));
    assert!(eval_cmp_op(CmpOrder::Less, CmpOp::Lt));
    assert!(ratio_within_total(80, 100));
    assert!(!ratio_within_total(101, 100));
    assert!(!ratio_within_total(0, 0));
}

#[test]
fn verdict_and_waiver_kernel_enforces_fail_closed_gatehouse_rules() {
    // Waiver exact expiry boundary (`now == expires`) fails closed.
    assert!(matches!(
        evaluate_waiver(false, true, false, 1_700_000_000, 0, 1_700_000_000, 0),
        WaiverDecision::Expired
    ));
    assert!(!waiver_is_valid(
        false,
        true,
        false,
        1_700_000_000,
        0,
        1_700_000_000,
        0
    ));
    // Self-approval fails closed.
    assert!(matches!(
        evaluate_waiver(false, true, true, 1_700_000_000, 0, 1_800_000_000, 0),
        WaiverDecision::SelfApproved
    ));
    // Cancelled or already-passed steps cannot be waived.
    assert!(!can_apply_waiver(
        false,
        true,
        false,
        true,
        false,
        1_700_000_000,
        0,
        1_800_000_000,
        0
    ));
    assert!(!can_apply_waiver(
        true,
        false,
        false,
        true,
        false,
        1_700_000_000,
        0,
        1_800_000_000,
        0
    ));

    // Parser minimum & required step evaluation fail closed.
    assert!(!parser_count_meets_minimum(0, 1, true));
    assert!(!parser_count_meets_minimum(5, 5, false));
    assert!(parser_count_meets_minimum(5, 5, true));
    assert!(matches!(
        evaluate_required_step(true, false, false, true, true, 3, 4, false),
        StepOutcome::Fail
    ));
    // Waived failure NEVER becomes Pass.
    assert!(matches!(
        evaluate_required_step(false, false, false, false, true, 0, 0, true),
        StepOutcome::Waived
    ));
    assert!(matches!(
        evaluate_required_step(true, false, true, false, true, 0, 0, true),
        StepOutcome::Cancelled
    ));
    assert!(matches!(
        evaluate_required_step(true, false, false, false, true, 0, 0, false),
        StepOutcome::Pass
    ));

    // Top-level gate verdict: incomplete evidence always FAIL; WAIVED != PASS.
    assert_eq!(
        verdict_name(decide_gate_verdict(false, true, false, false)),
        "FAIL"
    );
    assert_eq!(
        verdict_name(decide_gate_verdict(false, true, true, false)),
        "FAIL"
    );
    assert_eq!(
        verdict_name(decide_gate_verdict(true, true, true, false)),
        "WAIVED"
    );
    assert_eq!(
        verdict_name(decide_gate_verdict(true, true, false, false)),
        "PASS"
    );
    assert_eq!(
        verdict_name(decide_gate_verdict(true, false, false, true)),
        "CANCELLED"
    );
    assert_eq!(
        verdict_name(decide_gate_verdict(true, false, false, false)),
        "FAIL"
    );

    // Associative fold + finalize matches fail-closed severity lattice.
    let fold = [StepOutcome::Pass, StepOutcome::Waived, StepOutcome::Pass]
        .into_iter()
        .fold(GateVerdict::Pass, combine_step_verdict);
    assert_eq!(verdict_name(finalize_gate_verdict(fold, true)), "WAIVED");
    assert_eq!(
        verdict_name(finalize_gate_verdict(GateVerdict::Waived, false)),
        "FAIL"
    );

    let with_fail = combine_step_verdict(GateVerdict::Waived, StepOutcome::Fail);
    assert_eq!(verdict_name(finalize_gate_verdict(with_fail, true)), "FAIL");

    // Exhaustive combine_step_verdict lattice across all 16 combinations.
    let expected_lattice = [
        (GateVerdict::Pass, StepOutcome::Pass, "PASS"),
        (GateVerdict::Pass, StepOutcome::Waived, "WAIVED"),
        (GateVerdict::Pass, StepOutcome::Cancelled, "CANCELLED"),
        (GateVerdict::Pass, StepOutcome::Fail, "FAIL"),
        (GateVerdict::Waived, StepOutcome::Pass, "WAIVED"),
        (GateVerdict::Waived, StepOutcome::Waived, "WAIVED"),
        (GateVerdict::Waived, StepOutcome::Cancelled, "CANCELLED"),
        (GateVerdict::Waived, StepOutcome::Fail, "FAIL"),
        (GateVerdict::Cancelled, StepOutcome::Pass, "CANCELLED"),
        (GateVerdict::Cancelled, StepOutcome::Waived, "CANCELLED"),
        (GateVerdict::Cancelled, StepOutcome::Cancelled, "CANCELLED"),
        (GateVerdict::Cancelled, StepOutcome::Fail, "FAIL"),
        (GateVerdict::Fail, StepOutcome::Pass, "FAIL"),
        (GateVerdict::Fail, StepOutcome::Waived, "FAIL"),
        (GateVerdict::Fail, StepOutcome::Cancelled, "FAIL"),
        (GateVerdict::Fail, StepOutcome::Fail, "FAIL"),
    ];
    for (acc, step, expected) in expected_lattice {
        assert_eq!(verdict_name(combine_step_verdict(acc, step)), expected);
    }
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(bytes);
    format!("{:x}", h.finalize())
}

fn make_crap_rule(
    required: bool,
    on_violation: &str,
    op: &str,
    limit: &str,
    ratchet_cfg: Option<(bool, bool)>,
) -> Value {
    let mut rule = json!({
        "id": "risk.crap",
        "metric": "risk.crap",
        "scope": {"kind": "project"},
        "operator": op,
        "limit": {"type": "decimal", "value": limit},
        "required": required,
        "on_violation": on_violation,
        "remediation_classes": ["reduce_complexity"]
    });
    if let Some((allow_legacy, deny_regression)) = ratchet_cfg {
        rule["ratchet"] = json!({
            "allow_legacy_debt": allow_legacy,
            "deny_regression": deny_regression
        });
    }
    rule
}

fn make_policy(rules: Vec<Value>) -> Value {
    json!({
        "schema": "harness-policy/v1",
        "rules": rules
    })
}

fn make_commit_fixture(
    root: &Path,
    tag: &str,
    commit: &str,
    base_commit: &str,
    crap_value: &str,
    source_rel: &str,
    discriminator: &str,
) -> (
    Value,
    Value,
    Value,
    String,
    std::path::PathBuf,
    std::path::PathBuf,
) {
    let src_root = root.join(tag).join("src");
    let art_root = root.join(tag).join("art");
    fs::create_dir_all(&src_root).unwrap();
    fs::create_dir_all(&art_root).unwrap();

    let source_bytes = format!("fn {discriminator}() {{ /* {crap_value} */ }}\n").into_bytes();
    let source_path = src_root.join(source_rel);
    fs::create_dir_all(source_path.parent().unwrap()).unwrap();
    fs::write(&source_path, &source_bytes).unwrap();
    let source_sha = sha256_hex(&source_bytes);

    let artifact_bytes =
        format!("{{\"metric\":\"risk.crap\",\"value\":\"{crap_value}\"}}\n").into_bytes();
    let artifact_rel = format!("raw-{tag}.json");
    fs::write(art_root.join(&artifact_rel), &artifact_bytes).unwrap();
    let artifact_sha = sha256_hex(&artifact_bytes);

    let expected = json!({
        "commit": commit,
        "base_commit": base_commit,
        "target": "default",
        "run": format!("run-{tag}")
    });
    let series_body = json!({
        "name": "rust-crap-series",
        "collector": {"name": "rust-fixture", "version": "1"},
        "tool": {"name": "harness-gate-rust-measure", "version": "0.4.0"},
        "rule": {"name": "mccabe-rust-3", "version": "1"},
        "normalization": {"name": "fixture", "version": "1"},
        "runtime": {"name": "rust", "version": "1"},
        "source_identity": {"name": "subject-identity", "version": "1"},
        "target": "default",
        "metrics": [{"name": "risk.crap", "type": "decimal"}]
    });
    let series_id = harness_gate::quality::evidence::series_id(&series_body).unwrap();
    let mut series = series_body;
    series["id"] = json!(series_id);

    let mut subject = json!({
        "id": "subject-identity/v1:0000000000000000000000000000000000000000000000000000000000000000",
        "identity_version": "subject-identity/v1",
        "component": "core",
        "target": "default",
        "boundary": "source",
        "kind": "file/v1",
        "path": source_rel,
        "discriminator": discriminator,
        "source_sha256": source_sha,
        "metadata": {}
    });
    let subject_id = harness_gate::quality::project::subject_id("demo-project", &subject).unwrap();
    subject["id"] = json!(subject_id);
    let project = json!({
        "schema": "harness-project/v1",
        "id": "demo-project",
        "components": [{
            "id": "core",
            "path": ".",
            "metadata": {"ecosystem": "rust", "language": "rust"},
            "source_boundaries": [{
                "id": "source",
                "path": "app",
                "role": "production",
                "metadata": {}
            }],
            "targets": [{
                "id": "default",
                "boundaries": ["source"],
                "metadata": {}
            }]
        }],
        "subjects": [subject.clone()],
        "relationships": [],
        "metadata": {}
    });
    let records = json!([{
        "schema": "harness-evidence/v1",
        "id": format!("ev-{tag}"),
        "project": "demo-project",
        "component": "core",
        "collector": {"name": "rust-fixture", "version": "1"},
        "status": "measured",
        "source": {"path": source_rel, "sha256": source_sha},
        "subject": subject,
        "context": expected,
        "series": series,
        "capabilities": [{
            "metric": "risk.crap",
            "state": "supported",
            "reason": "fixture",
            "artifacts": ["raw"]
        }],
        "metrics": [{
            "name": "risk.crap",
            "artifacts": ["raw"],
            "value": {"type": "decimal", "value": crap_value}
        }],
        "artifacts": [{
            "id": "raw",
            "kind": "raw",
            "media_type": "application/json",
            "path": artifact_rel,
            "sha256": artifact_sha,
            "bytes": artifact_bytes.len(),
            "context": expected,
            "source": {"path": source_rel, "sha256": source_sha}
        }]
    }]);
    (project, expected, records, subject_id, src_root, art_root)
}

#[test]
fn policy_aggregation_kernel_p1_enforcement_and_lattice_laws() {
    // P1: required=true && on_violation=informational rejected across ALL entry points.
    let bad_policy = make_policy(vec![make_crap_rule(
        true,
        "informational",
        "le",
        "30",
        None,
    )]);
    let err_doc = validate_policy_document(&bad_policy).unwrap_err();
    assert!(err_doc.message.contains("risk.crap"), "{err_doc:?}");
    assert!(err_doc.message.contains("required=true"), "{err_doc:?}");
    assert!(
        err_doc.message.contains("on_violation=informational"),
        "{err_doc:?}"
    );
    assert!(err_doc.message.contains("required=false"), "{err_doc:?}");

    let temp = tempfile::tempdir().unwrap();
    let (project, expected, records, subject_id, src_root, art_root) = make_commit_fixture(
        temp.path(),
        "p1",
        "1111111111111111111111111111111111111111",
        "0000000000000000000000000000000000000000",
        "40",
        "app/lib.rs",
        "demo::hot",
    );
    assert!(validate_policy(&bad_policy, &project).is_err());
    let gate_res = GateResult {
        policy: "risk.crap".into(),
        subject: Some(subject_id),
        state: GateState::Informational,
        reason: "test".into(),
        record: json!({"component": "core"}),
    };
    assert!(aggregate(&bad_policy, std::slice::from_ref(&gate_res)).is_err());
    let ctx = ValidationContext {
        project: &project,
        expected: &expected,
        source_root: &src_root,
        artifact_root: &art_root,
    };
    assert!(evaluate(&bad_policy, &records, &ctx, &EvaluationOptions::default()).is_err());
    let synthetic_eval = json!({
        "aggregate": {"state": "pass", "blockers": []},
        "results": [gate_res]
    });
    assert!(project_report::report(&synthetic_eval, &project, &bad_policy).is_err());

    // Optional informational and required warning remain legal; required warning blocks!
    let opt_info_policy = make_policy(vec![make_crap_rule(
        false,
        "informational",
        "le",
        "30",
        None,
    )]);
    validate_policy_document(&opt_info_policy).unwrap();
    let eval_opt = evaluate(
        &opt_info_policy,
        &records,
        &ctx,
        &EvaluationOptions::default(),
    )
    .unwrap();
    assert_eq!(eval_opt["aggregate"]["state"], "pass");
    assert_eq!(eval_opt["results"][0]["state"], "informational");

    let req_warn_policy = make_policy(vec![make_crap_rule(true, "warning", "le", "30", None)]);
    validate_policy_document(&req_warn_policy).unwrap();
    let eval_warn = evaluate(
        &req_warn_policy,
        &records,
        &ctx,
        &EvaluationOptions::default(),
    )
    .unwrap();
    assert_eq!(eval_warn["aggregate"]["state"], "blocked");
    assert_eq!(eval_warn["results"][0]["state"], "warning");

    // Exhaustive 2x10 contribution parity + error precedence after MeasurementError.
    let req_policy = make_policy(vec![
        make_crap_rule(true, "fail", "le", "30", None),
        {
            let mut r = make_crap_rule(true, "warning", "le", "30", None);
            r["id"] = json!("risk.second");
            r
        },
        {
            let mut r = make_crap_rule(false, "fail", "le", "30", None);
            r["id"] = json!("risk.optional");
            r
        },
    ]);
    let all_states = [
        (GateState::Pass, PolicyGate::Pass, "pass"),
        (GateState::Informational, PolicyGate::Informational, "pass"),
        (GateState::Warning, PolicyGate::Warning, "blocked"),
        (GateState::Skipped, PolicyGate::Skipped, "blocked"),
        (GateState::Unsupported, PolicyGate::Unsupported, "blocked"),
        (
            GateState::NotApplicable,
            PolicyGate::NotApplicable,
            "blocked",
        ),
        (GateState::Blocked, PolicyGate::Blocked, "blocked"),
        (GateState::Cancelled, PolicyGate::Cancelled, "blocked"),
        (GateState::Fail, PolicyGate::Fail, "fail"),
        (
            GateState::MeasurementError,
            PolicyGate::MeasurementError,
            "measurement_error",
        ),
    ];
    for (gs, pg, expected_agg) in all_states {
        let single_req = make_policy(vec![make_crap_rule(true, "fail", "le", "30", None)]);
        let agg = aggregate(
            &single_req,
            &[GateResult {
                policy: "risk.crap".into(),
                subject: Some("s1".into()),
                state: gs,
                reason: String::new(),
                record: json!({}),
            }],
        )
        .unwrap();
        assert_eq!(agg["state"], expected_agg);
        let c = contribution(true, pg);
        assert_eq!(
            match c {
                BlockerContribution::NonBlocking => "pass",
                BlockerContribution::Blocked => "blocked",
                BlockerContribution::Fail => "fail",
                BlockerContribution::MeasurementError => "measurement_error",
            },
            expected_agg
        );
    }

    // Missing required rule preserves policy order, permutation preserves aggregate state.
    let g_err = GateResult {
        policy: "risk.crap".into(),
        subject: Some("s1".into()),
        state: GateState::MeasurementError,
        reason: String::new(),
        record: json!({}),
    };
    let g_fail = GateResult {
        policy: "risk.crap".into(),
        subject: Some("s2".into()),
        state: GateState::Fail,
        reason: String::new(),
        record: json!({}),
    };
    let g_opt = GateResult {
        policy: "risk.optional".into(),
        subject: Some("s1".into()),
        state: GateState::MeasurementError,
        reason: String::new(),
        record: json!({}),
    };
    let agg_ab = aggregate(&req_policy, &[g_err.clone(), g_fail.clone(), g_opt.clone()]).unwrap();
    let agg_ba = aggregate(&req_policy, &[g_fail.clone(), g_opt.clone(), g_err.clone()]).unwrap();
    assert_eq!(agg_ab["state"], "measurement_error");
    assert_eq!(agg_ba["state"], "measurement_error");
    assert_eq!(
        agg_ab["blockers"].as_array().unwrap().last().unwrap(),
        &json!({"policy": "risk.second", "subject": null, "state": "blocked"})
    );

    // Must not short-circuit on MeasurementError before rejecting trailing unknown/duplicate.
    let unknown_after_err = GateResult {
        policy: "unknown.rule".into(),
        subject: Some("s1".into()),
        state: GateState::Pass,
        reason: String::new(),
        record: json!({}),
    };
    assert_eq!(
        aggregate(&req_policy, &[g_err.clone(), unknown_after_err])
            .unwrap_err()
            .message,
        "unknown result policy"
    );
    assert_eq!(
        aggregate(&req_policy, &[g_err.clone(), g_err])
            .unwrap_err()
            .message,
        "duplicate gate result"
    );
    assert!(policy_combination_valid(true, Violation::Fail));
    assert!(!policy_combination_valid(true, Violation::Informational));
    assert!(matches!(
        join_blockers(
            BlockerContribution::Fail,
            BlockerContribution::MeasurementError
        ),
        BlockerContribution::MeasurementError
    ));
}

#[test]
fn ratchet_three_commit_no_rebound_and_full_matrix() {
    let temp = tempfile::tempdir().unwrap();
    let sha_0 = "0000000000000000000000000000000000000000";
    let sha_a = "1111111111111111111111111111111111111111";
    let sha_b = "2222222222222222222222222222222222222222";
    let sha_c = "3333333333333333333333333333333333333333";

    let (proj_a, exp_a, rec_a, subject_id_a, src_a, art_a) = make_commit_fixture(
        temp.path(),
        "a40",
        sha_a,
        sha_0,
        "40",
        "app/f.rs",
        "demo::f",
    );
    let (proj_b, exp_b, rec_b, subject_id_b, src_b, art_b) = make_commit_fixture(
        temp.path(),
        "b35",
        sha_b,
        sha_a,
        "35",
        "app/f.rs",
        "demo::f",
    );
    let (proj_c, exp_c, rec_c, subject_id_c, src_c, art_c) = make_commit_fixture(
        temp.path(),
        "c38",
        sha_c,
        sha_b,
        "38",
        "app/f.rs",
        "demo::f",
    );

    let map_a_to_b = json!({
        "schema": "subject-mappings/v1",
        "project": "demo-project",
        "mappings": [{
            "from": subject_id_a,
            "to": [subject_id_b],
            "kind": "modify",
            "reason": "commit b reduces crap from 40 to 35"
        }]
    });
    let map_b_to_c = json!({
        "schema": "subject-mappings/v1",
        "project": "demo-project",
        "mappings": [{
            "from": subject_id_b,
            "to": [subject_id_c],
            "kind": "modify",
            "reason": "commit c rebounds crap from 35 to 38"
        }]
    });

    let policy = make_policy(vec![make_crap_rule(
        true,
        "fail",
        "le",
        "30",
        Some((true, true)),
    )]);

    let ctx_a = ValidationContext {
        project: &proj_a,
        expected: &exp_a,
        source_root: &src_a,
        artifact_root: &art_a,
    };
    let ctx_b = ValidationContext {
        project: &proj_b,
        expected: &exp_b,
        source_root: &src_b,
        artifact_root: &art_b,
    };
    let ctx_c = ValidationContext {
        project: &proj_c,
        expected: &exp_c,
        source_root: &src_c,
        artifact_root: &art_c,
    };

    // Step 1: B=35 pointing to A=40 -> improved legacy debt, informational (non-blocking), visible in debt_ledger.
    let eval_b = evaluate(
        &policy,
        &rec_b,
        &ctx_b,
        &EvaluationOptions {
            base_records: Some(&rec_a),
            base_context: Some(&ctx_a),
            mappings: Some(&map_a_to_b),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(eval_b["aggregate"]["state"], "pass");
    assert_eq!(eval_b["results"][0]["state"], "informational");
    assert_eq!(
        eval_b["results"][0]["record"]["ratchet"]["trend"],
        "improved"
    );
    assert_eq!(
        eval_b["results"][0]["record"]["ratchet"]["debt"],
        "improved"
    );
    assert_eq!(
        eval_b["results"][0]["record"]["ratchet"]["legacy_debt_allowed"],
        true
    );
    assert_eq!(
        eval_b["results"][0]["record"]["ratchet"]["remaining_debt"],
        true
    );
    assert_eq!(eval_b["debt_ledger"].as_array().unwrap().len(), 1);

    // Step 2: C=38 pointing to B=35 -> regressed, remaining_debt, NO legacy, FAIL blocker!
    let eval_c = evaluate(
        &policy,
        &rec_c,
        &ctx_c,
        &EvaluationOptions {
            base_records: Some(&rec_b),
            base_context: Some(&ctx_b),
            mappings: Some(&map_b_to_c),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(eval_c["aggregate"]["state"], "fail");
    assert_eq!(eval_c["results"][0]["state"], "fail");
    assert_eq!(
        eval_c["results"][0]["record"]["ratchet"]["trend"],
        "regressed"
    );
    assert_eq!(
        eval_c["results"][0]["record"]["ratchet"]["debt"],
        "regressed"
    );
    assert_eq!(
        eval_c["results"][0]["record"]["ratchet"]["regression"],
        true
    );
    assert_eq!(
        eval_c["results"][0]["record"]["ratchet"]["legacy_debt_allowed"],
        false
    );
    assert_eq!(eval_c["debt_ledger"].as_array().unwrap().len(), 1);

    // Step 3: Swapping A's evidence in place of declared base B must fail base provenance!
    let eval_swapped = evaluate(
        &policy,
        &rec_c,
        &ctx_c,
        &EvaluationOptions {
            base_records: Some(&rec_a),
            base_context: Some(&ctx_a),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(eval_swapped["aggregate"]["state"], "measurement_error");
    assert!(eval_swapped["results"][0]["reason"]
        .as_str()
        .unwrap()
        .contains("base commit does not match head provenance"));

    // Step 4: Split lineage does NOT inherit legacy debt (40 -> 35 after split is new debt => fail!).
    let (mut proj_s, exp_s, mut rec_s, split_s1, src_s, art_s) = make_commit_fixture(
        temp.path(),
        "split",
        sha_b,
        sha_a,
        "35",
        "app/f1.rs",
        "demo::f1",
    );
    let (_, _, rec_s2, split_s2, src_s2, art_s2) = make_commit_fixture(
        temp.path(),
        "split2",
        sha_b,
        sha_a,
        "20",
        "app/f2.rs",
        "demo::f2",
    );
    fs::copy(src_s2.join("app/f2.rs"), src_s.join("app/f2.rs")).unwrap();
    fs::copy(
        art_s2.join("raw-split2.json"),
        art_s.join("raw-split2.json"),
    )
    .unwrap();
    let sub2 = rec_s2[0]["subject"].clone();
    proj_s["subjects"].as_array_mut().unwrap().push(sub2);
    let mut r2 = rec_s2[0].clone();
    r2["id"] = json!("ev-split-2");
    r2["context"] = exp_s.clone();
    r2["artifacts"][0]["context"] = exp_s.clone();
    rec_s.as_array_mut().unwrap().push(r2);
    let mappings = json!({
        "schema": "subject-mappings/v1",
        "project": "demo-project",
        "mappings": [{
            "from": subject_id_a,
            "to": [split_s1, split_s2],
            "kind": "split",
            "reason": "split module into two files"
        }]
    });
    let ctx_s = ValidationContext {
        project: &proj_s,
        expected: &exp_s,
        source_root: &src_s,
        artifact_root: &art_s,
    };
    let eval_split = evaluate(
        &policy,
        &rec_s,
        &ctx_s,
        &EvaluationOptions {
            base_records: Some(&rec_a),
            base_context: Some(&ctx_a),
            mappings: Some(&mappings),
            ..Default::default()
        },
    )
    .unwrap();
    assert_eq!(eval_split["aggregate"]["state"], "fail");
    assert_eq!(eval_split["results"][0]["state"], "fail");
    assert_eq!(
        eval_split["results"][0]["record"]["baseline"]["inherits_history"],
        false
    );
    assert_eq!(eval_split["results"][0]["record"]["ratchet"]["debt"], "new");
    assert_eq!(
        eval_split["results"][0]["record"]["ratchet"]["legacy_debt_allowed"],
        false
    );

    // Step 5: ge mirror (60 -> 65 -> 62 under ge 80), 40 -> 30 -> 31, 20 -> 25 (toggle deny), equal, no-prior, boolean eq/ne.
    let ge_rule = make_crap_rule(true, "fail", "ge", "80", Some((true, true)));
    let (s_ge_imp, info_ge_imp) = ratchet::decision(
        &ge_rule,
        &json!({"type":"decimal","value":"65"}),
        Some(&json!({"type":"decimal","value":"60"})),
    )
    .unwrap();
    assert_eq!(s_ge_imp, "informational");
    assert_eq!(info_ge_imp["trend"], "improved");
    let (s_ge_reg, info_ge_reg) = ratchet::decision(
        &ge_rule,
        &json!({"type":"decimal","value":"62"}),
        Some(&json!({"type":"decimal","value":"65"})),
    )
    .unwrap();
    assert_eq!(s_ge_reg, "fail");
    assert_eq!(info_ge_reg["trend"], "regressed");

    // 40 -> 30 (resolved) -> 31 (new debt fail)
    let le_rule = make_crap_rule(true, "fail", "le", "30", Some((true, true)));
    let (s_res, info_res) = ratchet::decision(
        &le_rule,
        &json!({"type":"decimal","value":"30"}),
        Some(&json!({"type":"decimal","value":"40"})),
    )
    .unwrap();
    assert_eq!(s_res, "pass");
    assert_eq!(info_res["debt"], "resolved");
    let (s_re_fail, info_re_fail) = ratchet::decision(
        &le_rule,
        &json!({"type":"decimal","value":"31"}),
        Some(&json!({"type":"decimal","value":"30"})),
    )
    .unwrap();
    assert_eq!(s_re_fail, "fail");
    assert_eq!(info_re_fail["debt"], "new");

    // 20 -> 25 (both compliant, toggle deny_regression)
    let (s_25_deny, _) = ratchet::decision(
        &le_rule,
        &json!({"type":"decimal","value":"25"}),
        Some(&json!({"type":"decimal","value":"20"})),
    )
    .unwrap();
    assert_eq!(s_25_deny, "fail");
    let le_allow_reg = make_crap_rule(true, "fail", "le", "30", Some((true, false)));
    let (s_25_allow, _) = ratchet::decision(
        &le_allow_reg,
        &json!({"type":"decimal","value":"25"}),
        Some(&json!({"type":"decimal","value":"20"})),
    )
    .unwrap();
    assert_eq!(s_25_allow, "pass");
    // Legacy regression loses legacy even when deny_regression=false!
    let (s_38_allow, info_38_allow) = ratchet::decision(
        &le_allow_reg,
        &json!({"type":"decimal","value":"38"}),
        Some(&json!({"type":"decimal","value":"35"})),
    )
    .unwrap();
    assert_eq!(s_38_allow, "fail");
    assert_eq!(info_38_allow["legacy_debt_allowed"], false);

    // Equal 35 -> 35 with allow_legacy=true vs false
    let (s_eq_allow, info_eq_allow) = ratchet::decision(
        &le_rule,
        &json!({"type":"decimal","value":"35"}),
        Some(&json!({"type":"decimal","value":"35"})),
    )
    .unwrap();
    assert_eq!(s_eq_allow, "informational");
    assert_eq!(info_eq_allow["trend"], "unchanged");
    let le_no_legacy = make_crap_rule(true, "fail", "le", "30", Some((false, true)));
    let (s_eq_deny, _) = ratchet::decision(
        &le_no_legacy,
        &json!({"type":"decimal","value":"35"}),
        Some(&json!({"type":"decimal","value":"35"})),
    )
    .unwrap();
    assert_eq!(s_eq_deny, "fail");

    // No prior
    let (s_new_fail, info_new_fail) =
        ratchet::decision(&le_rule, &json!({"type":"decimal","value":"40"}), None).unwrap();
    assert_eq!(s_new_fail, "fail");
    assert_eq!(info_new_fail["trend"], "new");
    assert_eq!(info_new_fail["debt"], "new");
    assert!(info_new_fail["base_absolute_compliant"].is_null());

    // Boolean eq/ne and numeric ne non-equal same-side
    let bool_rule = json!({
        "id": "contract.ok",
        "metric": "contract.compatible",
        "scope": {"kind": "project"},
        "operator": "eq",
        "limit": {"type": "boolean", "value": true},
        "required": true,
        "on_violation": "fail",
        "remediation_classes": ["fix"],
        "ratchet": {"allow_legacy_debt": true, "deny_regression": true}
    });
    let (sb_imp, ib_imp) = ratchet::decision(
        &bool_rule,
        &json!({"type":"boolean","value":true}),
        Some(&json!({"type":"boolean","value":false})),
    )
    .unwrap();
    assert_eq!(sb_imp, "pass");
    assert_eq!(ib_imp["trend"], "improved");
    assert_eq!(ib_imp["debt"], "resolved");
    let (sb_reg, ib_reg) = ratchet::decision(
        &bool_rule,
        &json!({"type":"boolean","value":false}),
        Some(&json!({"type":"boolean","value":true})),
    )
    .unwrap();
    assert_eq!(sb_reg, "fail");
    assert_eq!(ib_reg["trend"], "regressed");

    let ne_rule = make_crap_rule(true, "fail", "ne", "0", Some((true, true)));
    let (sne_same, ine_same) = ratchet::decision(
        &ne_rule,
        &json!({"type":"decimal","value":"5"}),
        Some(&json!({"type":"decimal","value":"3"})),
    )
    .unwrap();
    assert_eq!(sne_same, "pass");
    assert_eq!(ine_same["trend"], "unchanged");

    // B1: Public single-rule entry `ratchet::decision` must reject `required=true && on_violation=informational`
    // while retaining legal `LegacyInfo` ("informational") for required=true/fail rules.
    let bad_direct_rule = make_crap_rule(true, "informational", "le", "30", Some((true, true)));
    let bad_err = ratchet::decision(
        &bad_direct_rule,
        &json!({"type":"decimal","value":"38"}),
        Some(&json!({"type":"decimal","value":"35"})),
    )
    .expect_err(
        "public ratchet::decision must reject required=true with on_violation=informational",
    );
    assert!(
        bad_err
            .message
            .contains("required=true with on_violation=informational"),
        "unexpected error: {}",
        bad_err.message
    );
    let optional_info_rule = make_crap_rule(false, "informational", "le", "30", Some((true, true)));
    let (opt_state, _) = ratchet::decision(
        &optional_info_rule,
        &json!({"type":"decimal","value":"38"}),
        Some(&json!({"type":"decimal","value":"35"})),
    )
    .unwrap();
    assert_eq!(opt_state, "informational");

    // Direct kernel sanity
    assert!(matches!(
        ratchet_trend(CmpOp::Le, false, Prior::New),
        RatchetTrend::New
    ));
    let dec = ratchet_decision(
        CmpOp::Le,
        false,
        Prior::Existing {
            base_pass: false,
            order: CmpOrder::Less,
        },
        true,
        true,
    );
    assert!(matches!(dec.action, RatchetAction::LegacyInfo));
    assert!(matches!(dec.debt, RatchetDebt::Improved));
}

#[test]
fn phase2_evidence_plan_and_scheduler_kernels_enforce_fail_closed_invariants() {
    // Evidence closed-set R ⊆ F ⊆ D, merge conflicts, bindings, and gate composition.
    for r in [false, true] {
        for d in [false, true] {
            for f in [false, true] {
                assert_eq!(
                    path_membership_ok(r, d, f),
                    (!r || f) && (!f || d) && (!r || d)
                );
            }
        }
    }
    assert!(matches!(
        classify_path_membership(true, true, false),
        PathMembership::MissingRequired
    ));
    assert!(matches!(
        classify_path_membership(false, false, true),
        PathMembership::UndeclaredActual
    ));
    assert!(matches!(
        classify_declaration_merge(false, false, false, false, false, false),
        DeclarationMerge::ConflictKind
    ));
    assert!(matches!(
        classify_declaration_merge(true, true, true, true, true, false),
        DeclarationMerge::ConflictStepBinding
    ));
    assert!(matches!(
        verify_artifact_binding(true, true, true, true, true, false),
        BindingVerdict::DigestOrSizeMismatch
    ));
    let incomplete = decide_evidence_complete(true, true, true, true, true, false, true);
    assert!(!evidence_is_complete(incomplete));
    assert_eq!(
        verdict_name(decide_gate_verdict(
            evidence_is_complete(decide_evidence_complete(
                true, true, true, true, true, false, true
            )),
            true,
            false,
            false
        )),
        "FAIL"
    );
    assert!(matches!(
        combine_evidence_verdict(EvidenceVerdict::Complete, EvidenceVerdict::Incomplete),
        EvidenceVerdict::Incomplete
    ));
    assert!(evidence_is_complete(verify_manifest_consistency(
        true, true, true, true, true, true, true
    )));
    assert!(!evidence_is_complete(verify_manifest_consistency(
        true, true, true, true, false, true, true
    )));

    // Plan certificate checker: mandatory built-in dominance, acyclicity, closure, unique IDs.
    let nodes_ok = combine_plan_check(
        combine_plan_check(
            check_plan_node(0, 3, PlanNodeClass::SecretScan, 0, false, false),
            check_plan_node(1, 3, PlanNodeClass::ArchitectureAudit, 1, true, false),
        ),
        check_plan_node(2, 3, PlanNodeClass::External, 1, false, true),
    );
    let edges_ok = combine_plan_check(
        check_plan_edge(1, Some(0), 3),
        check_plan_edge(2, Some(1), 3),
    );
    assert!(plan_cert_is_valid(check_plan_certificate(
        3, 1, 1, 3, nodes_ok, edges_ok
    )));
    assert!(matches!(
        check_plan_edge(2, Some(2), 3),
        PlanCertVerdict::NonAcyclicEdge
    ));
    assert!(matches!(
        check_plan_edge(2, None, 3),
        PlanCertVerdict::MissingDependency
    ));
    assert!(matches!(
        check_plan_node(2, 3, PlanNodeClass::External, 1, false, false),
        PlanCertVerdict::MissingMandatoryAuditDependency
    ));

    // Scheduler transitions: at-most-once dispatch, prereqs, concurrency, cancel, blocking, waivers.
    assert!(matches!(
        evaluate_dispatch(SchedulerNodeState::Pending, 0, false, 1, 2),
        DispatchVerdict::AllowDispatch
    ));
    assert!(matches!(
        evaluate_dispatch(SchedulerNodeState::Pending, 0, false, 2, 2),
        DispatchVerdict::RejectConcurrencyLimit
    ));
    let running = transition_on_dispatch(SchedulerNodeState::Pending, 0, false, 0, 2);
    assert!(!can_dispatch_node(running, 0, false, 0, 2));
    let failed =
        transition_on_completion(SchedulerNodeState::Running, CompletionInput::Failed, false);
    assert!(should_block_descendant(
        SchedulerNodeState::Failed,
        SchedulerNodeState::Pending
    ));
    let blocked = transition_descendant_on_ancestor(failed, SchedulerNodeState::Pending);
    assert!(matches!(blocked, SchedulerNodeState::Skipped));
    assert!(matches!(
        transition_on_cancel(SchedulerNodeState::Pending),
        SchedulerNodeState::Cancelled
    ));
    assert!(matches!(
        evaluate_node_waiver_policy(true, 1, 1),
        NodeWaiverPolicy::BuiltinWaiverForbidden
    ));
    assert!(matches!(
        evaluate_node_waiver_policy(false, 2, 1),
        NodeWaiverPolicy::AmbiguousMultipleWaivers
    ));
    assert!(!waiver_policy_allows_apply(true, false, false, 1, 1));
    assert!(!waiver_policy_allows_apply(false, false, false, 2, 1));
    assert!(waiver_policy_allows_apply(false, false, false, 1, 1));
}

#[test]
fn lease_kernel_enforces_owner_fields_strict_expiry_and_report_guard() {
    let base_fields = || OwnerFields {
        owner_marker_matches: true,
        schema_version_matches: true,
        resource_id_matches: true,
        project_identity_matches: true,
        resource_kind_matches: true,
        invocation_id_matches: true,
        pid_matches: true,
        process_start_identity_matches: true,
    };
    assert!(owner_fields_match(base_fields()));
    for idx in 0..8 {
        let mut f = base_fields();
        match idx {
            0 => f.owner_marker_matches = false,
            1 => f.schema_version_matches = false,
            2 => f.resource_id_matches = false,
            3 => f.project_identity_matches = false,
            4 => f.resource_kind_matches = false,
            5 => f.invocation_id_matches = false,
            6 => f.pid_matches = false,
            _ => f.process_start_identity_matches = false,
        }
        assert!(!owner_fields_match(f), "field {idx} mismatch must fail");
    }

    // Strict inequality: now == expires_at is NOT expired (distinct from waiver).
    assert!(!lease_is_expired(1_700_000_000, 1_700_000_000));
    assert!(lease_is_expired(1_700_000_001, 1_700_000_000));
    assert!(!lease_is_expired(u64::MAX, u64::MAX));

    // Live holder and unreadable start identity (#311) survive expiry.
    assert!(matches!(
        classify_lease_state(u64::MAX, 0, ProcessObservation::AliveSameIdentity),
        LeaseState::Active
    ));
    assert!(matches!(
        classify_lease_state(u64::MAX, 0, ProcessObservation::AliveIdentityUnknown),
        LeaseState::AliveIdentityUnknown
    ));
    assert!(matches!(
        classify_lease_state(100, 100, ProcessObservation::Unknown),
        LeaseState::Active
    ));
    assert!(matches!(
        classify_lease_state(101, 100, ProcessObservation::Unknown),
        LeaseState::Stale
    ));

    // Report-directory acquire never falls back to expiry reclaim.
    assert!(matches!(
        decide_acquire_existing(true, u64::MAX, 0, ProcessObservation::Dead, true),
        AcquireExistingDecision::RejectRetainedReport
    ));
    assert!(matches!(
        decide_acquire_existing(false, 101, 100, ProcessObservation::Unknown, true),
        AcquireExistingDecision::ReclaimStale
    ));
    assert!(matches!(
        decide_acquire_existing(false, 101, 100, ProcessObservation::Unknown, false),
        AcquireExistingDecision::RejectOwnershipUncertain
    ));

    // Report-directory cleanup ignores clock expiry and requires acquired guard + proven death.
    assert!(matches!(
        decide_cleanup(
            ReportGuardState::GuardHeldByOther,
            u64::MAX,
            0,
            ProcessObservation::Dead,
            true
        ),
        CleanupDecision::RetainActive
    ));
    assert!(matches!(
        decide_cleanup(
            ReportGuardState::GuardAcquired,
            u64::MAX,
            0,
            ProcessObservation::Unknown,
            true
        ),
        CleanupDecision::RetainReportOwnerUncertain
    ));
    assert!(matches!(
        decide_cleanup(
            ReportGuardState::GuardAcquired,
            0,
            u64::MAX,
            ProcessObservation::Dead,
            true
        ),
        CleanupDecision::ReclaimStale
    ));
}

#[test]
fn adapter_kernel_enforces_saturating_inclusive_window_and_nonce_retention() {
    // Exact u64 addition and saturating accepted_until at u64::MAX boundaries.
    assert_eq!(
        u64_add_u128(u64::MAX, u64::MAX),
        (u64::MAX as u128) + (u64::MAX as u128)
    );
    assert_eq!(accepted_until_u128(u64::MAX - 1, 30_000), u64::MAX as u128);
    assert_eq!(accepted_until_u128(101_000, 30_000), 131_000u128);

    // Inclusive == boundaries are Valid (distinct from waiver's strict <).
    assert!(matches!(
        evaluate_time_window(100_000, 101_000, 131_000, 30_000, Some(1_000)),
        TimeWindowDecision::Valid
    ));
    assert!(matches!(
        evaluate_time_window(100_000, 101_000, 131_001, 30_000, Some(1_000)),
        TimeWindowDecision::Expired
    ));
    assert!(matches!(
        evaluate_time_window(130_000, 131_000, 100_000, 30_000, Some(1_000)),
        TimeWindowDecision::Valid
    ));
    assert!(matches!(
        evaluate_time_window(130_001, 131_000, 100_000, 30_000, Some(1_000)),
        TimeWindowDecision::IssuedInFuture
    ));
    assert!(matches!(
        evaluate_time_window(100_000, 101_001, 100_500, 30_000, Some(1_000)),
        TimeWindowDecision::ExceedsMaxAge
    ));
    assert!(matches!(
        evaluate_time_window(100_000, 100_000, 100_000, 30_000, Some(1_000)),
        TimeWindowDecision::InvalidWindow
    ));

    // Saturating bounds at u64::MAX and 0 never wrap.
    assert!(matches!(
        evaluate_time_window(u64::MAX - 1000, u64::MAX - 1, u64::MAX, 30_000, Some(1_000)),
        TimeWindowDecision::Valid
    ));
    assert!(matches!(
        evaluate_time_window(0, 1, 5, 30_000, Some(1_000)),
        TimeWindowDecision::Valid
    ));

    // Retention covers the entire accepted window including exact equality and u64::MAX saturation.
    let accepted_until = accepted_until_u128(101_000, 30_000) as u64;
    assert!(nonce_is_retained(accepted_until, 131_000));
    assert!(!nonce_is_retained(accepted_until, 131_001));
    assert!(matches!(
        evaluate_nonce_claim(true, Some(accepted_until), 131_000, false),
        NonceClaimDecision::AlreadyUsed
    ));
    assert!(matches!(
        evaluate_nonce_claim(false, None, 100_000, false),
        NonceClaimDecision::ScopeMismatch
    ));
    assert!(matches!(
        evaluate_nonce_claim(true, None, 100_000, true),
        NonceClaimDecision::AlreadyUsed
    ));
    assert!(matches!(
        evaluate_nonce_claim(true, Some(131_000), 131_001, false),
        NonceClaimDecision::Accept
    ));
}
