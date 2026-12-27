//! Behavioral parity tests between `gatehouse-verified-kernels` and
//! GateHouse's quality comparison, waiver, and verification verdict semantics.

use gatehouse_verified_kernels::comparison::{
    check_fraction_threshold, compare_fraction_u64, eval_cmp_op, order_from_len_and_lex,
    ratio_within_total, CmpOp, CmpOrder,
};
use gatehouse_verified_kernels::verdict::{
    can_apply_waiver, combine_step_verdict, decide_gate_verdict, evaluate_required_step,
    evaluate_waiver, finalize_gate_verdict, parser_count_meets_minimum, waiver_is_valid,
    GateVerdict, StepOutcome, WaiverDecision,
};
use harness_gate::quality::policy::compare;
use serde_json::json;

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
    assert_eq!(
        compare_fraction_u64(u64::MAX, u64::MAX, 1, 1),
        Some(CmpOrder::Equal)
    );
    assert_eq!(
        check_fraction_threshold(u64::MAX - 1, u64::MAX, CmpOp::Lt, 1, 1),
        Some(true)
    );
    assert_eq!(check_fraction_threshold(1, 0, CmpOp::Ge, 1, 1), None);

    // Arbitrary-precision (> u64::MAX) fallback preserves exact ordering.
    let huge_a: serde_json::Value = serde_json::from_str(&"9".repeat(80)).unwrap();
    let huge_b: serde_json::Value = serde_json::from_str(&format!("1{}", "0".repeat(80))).unwrap();
    assert!(compare(
        &json!({"type": "count", "value": huge_a}),
        "lt",
        &json!({"type": "count", "value": huge_b})
    )
    .unwrap());
    assert_eq!(
        order_from_len_and_lex(80, 81, CmpOrder::Greater),
        CmpOrder::Less
    );
    assert!(eval_cmp_op(CmpOrder::Less, CmpOp::Lt));
    assert!(ratio_within_total(80, 100));
    assert!(!ratio_within_total(101, 100));
    assert!(!ratio_within_total(0, 0));
}

#[test]
fn verdict_and_waiver_kernel_enforces_fail_closed_gatehouse_rules() {
    // Waiver exact expiry boundary (`now == expires`) fails closed.
    assert_eq!(
        evaluate_waiver(false, true, false, 1_700_000_000, 0, 1_700_000_000, 0),
        WaiverDecision::Expired
    );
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
    assert_eq!(
        evaluate_waiver(false, true, true, 1_700_000_000, 0, 1_800_000_000, 0),
        WaiverDecision::SelfApproved
    );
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
    assert_eq!(
        evaluate_required_step(true, false, false, true, true, 3, 4, false),
        StepOutcome::Fail
    );
    // Waived failure NEVER becomes Pass.
    assert_eq!(
        evaluate_required_step(false, false, false, false, true, 0, 0, true),
        StepOutcome::Waived
    );
    assert_ne!(
        evaluate_required_step(false, false, false, false, true, 0, 0, true),
        StepOutcome::Pass
    );

    // Top-level gate verdict: incomplete evidence always FAIL; WAIVED != PASS.
    assert_eq!(
        decide_gate_verdict(false, true, false, false),
        GateVerdict::Fail
    );
    assert_eq!(
        decide_gate_verdict(false, true, true, false),
        GateVerdict::Fail
    );
    assert_eq!(
        decide_gate_verdict(true, true, true, false),
        GateVerdict::Waived
    );
    assert_eq!(
        decide_gate_verdict(true, true, false, false),
        GateVerdict::Pass
    );
    assert_eq!(
        decide_gate_verdict(true, false, false, true),
        GateVerdict::Cancelled
    );

    // Associative fold + finalize matches fail-closed severity lattice.
    let fold = [StepOutcome::Pass, StepOutcome::Waived, StepOutcome::Pass]
        .into_iter()
        .fold(GateVerdict::Pass, combine_step_verdict);
    assert_eq!(fold, GateVerdict::Waived);
    assert_eq!(finalize_gate_verdict(fold, true), GateVerdict::Waived);
    assert_eq!(finalize_gate_verdict(fold, false), GateVerdict::Fail);

    let with_fail = combine_step_verdict(fold, StepOutcome::Fail);
    assert_eq!(with_fail, GateVerdict::Fail);
    assert_eq!(finalize_gate_verdict(with_fail, true), GateVerdict::Fail);

    // Exhaustive combine_step_verdict lattice and canonical status strings.
    let expected_lattice = [
        (GateVerdict::Pass, StepOutcome::Pass, GateVerdict::Pass),
        (GateVerdict::Pass, StepOutcome::Waived, GateVerdict::Waived),
        (
            GateVerdict::Pass,
            StepOutcome::Cancelled,
            GateVerdict::Cancelled,
        ),
        (GateVerdict::Pass, StepOutcome::Fail, GateVerdict::Fail),
        (GateVerdict::Waived, StepOutcome::Pass, GateVerdict::Waived),
        (
            GateVerdict::Waived,
            StepOutcome::Waived,
            GateVerdict::Waived,
        ),
        (
            GateVerdict::Waived,
            StepOutcome::Cancelled,
            GateVerdict::Cancelled,
        ),
        (GateVerdict::Waived, StepOutcome::Fail, GateVerdict::Fail),
        (
            GateVerdict::Cancelled,
            StepOutcome::Pass,
            GateVerdict::Cancelled,
        ),
        (
            GateVerdict::Cancelled,
            StepOutcome::Waived,
            GateVerdict::Cancelled,
        ),
        (
            GateVerdict::Cancelled,
            StepOutcome::Cancelled,
            GateVerdict::Cancelled,
        ),
        (GateVerdict::Cancelled, StepOutcome::Fail, GateVerdict::Fail),
        (GateVerdict::Fail, StepOutcome::Pass, GateVerdict::Fail),
        (GateVerdict::Fail, StepOutcome::Waived, GateVerdict::Fail),
        (GateVerdict::Fail, StepOutcome::Cancelled, GateVerdict::Fail),
        (GateVerdict::Fail, StepOutcome::Fail, GateVerdict::Fail),
    ];
    for (acc, step, expected) in expected_lattice {
        assert_eq!(combine_step_verdict(acc, step), expected);
    }

    assert_eq!(StepOutcome::Pass.as_str(), "PASS");
    assert_eq!(StepOutcome::Waived.as_str(), "WAIVED");
    assert_eq!(StepOutcome::Cancelled.as_str(), "CANCELLED");
    assert_eq!(StepOutcome::Fail.as_str(), "FAIL");
    assert_eq!(GateVerdict::Pass.as_str(), "PASS");
    assert_eq!(GateVerdict::Waived.as_str(), "WAIVED");
    assert_eq!(GateVerdict::Cancelled.as_str(), "CANCELLED");
    assert_eq!(GateVerdict::Fail.as_str(), "FAIL");
    assert_eq!(
        evaluate_required_step(true, false, true, false, true, 0, 0, true),
        StepOutcome::Cancelled
    );
    assert_eq!(
        evaluate_required_step(true, false, false, false, true, 0, 0, false),
        StepOutcome::Pass
    );
}
