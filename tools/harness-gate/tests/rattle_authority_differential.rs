//! Exhaustive differential parity test suite between the Rattle verified
//! authority binary (`GHRA` v1) and `gatehouse_verified_kernels`.
//!
//! - When `GATEHOUSE_RATTLE_AUTHORITY` is unset, verifies `from_env()` returns
//!   `Ok(None)` so default CI runs cleanly without requiring Bazel/Rattle.
//! - When `GATEHOUSE_RATTLE_AUTHORITY` IS set, spawns the configured binary
//!   (enforcing `GATEHOUSE_RATTLE_AUTHORITY_SHA256` if set) and verifies
//!   differential parity across thousands of comparison, ratchet, waiver, and
//!   gate-step cases.

use gatehouse_verified_kernels::comparison::{CmpOp, CmpOrder};
use gatehouse_verified_kernels::ratchet::Prior;
use gatehouse_verified_kernels::verdict::StepOutcome;
use harness_gate::quality::rattle_authority::{
    RattleAuthorityClient, RattleAuthorityError, ENV_AUTHORITY_BIN, MAX_GATE_STEPS,
};
use std::env;

fn cmp_op_from_idx(idx: u8) -> CmpOp {
    match idx {
        0 => CmpOp::Lt,
        1 => CmpOp::Le,
        2 => CmpOp::Eq,
        3 => CmpOp::Ne,
        4 => CmpOp::Ge,
        _ => CmpOp::Gt,
    }
}

fn cmp_order_from_idx(idx: u8) -> CmpOrder {
    match idx {
        0 => CmpOrder::Less,
        1 => CmpOrder::Equal,
        _ => CmpOrder::Greater,
    }
}

fn step_from_idx(idx: u8) -> StepOutcome {
    match idx {
        0 => StepOutcome::Pass,
        1 => StepOutcome::Waived,
        2 => StepOutcome::Cancelled,
        _ => StepOutcome::Fail,
    }
}

fn verify_comparison_corpus(client: &mut RattleAuthorityClient) -> usize {
    let mut count = 0usize;

    // Zero denominators + extreme u64 boundaries + exact equivalences.
    let pairs: &[(u64, u64)] = &[
        (0, 0),
        (1, 0),
        (u64::MAX, 0),
        (0, 1),
        (0, u64::MAX),
        (1, 1),
        (1, 2),
        (2, 3),
        (4, 5),
        (79, 100),
        (80, 100),
        (81, 100),
        (1 << 32, (1 << 32) + 1),
        (u64::MAX - 2, u64::MAX - 1),
        (u64::MAX - 1, u64::MAX),
        (u64::MAX, u64::MAX),
        (u64::MAX - 1, 1),
        (u64::MAX, 1),
    ];

    for &(obs_n, obs_d) in pairs {
        for &(lim_n, lim_d) in pairs {
            for op_idx in 0..6u8 {
                client
                    .check_fraction_threshold_parity(
                        obs_n,
                        obs_d,
                        cmp_op_from_idx(op_idx),
                        lim_n,
                        lim_d,
                    )
                    .expect("fraction threshold parity must hold");
                count += 1;
            }
        }
    }
    // 18 * 18 * 6 = 1,944 fraction threshold cases.

    let ratio_vals: &[u64] = &[
        0,
        1,
        2,
        3,
        4,
        5,
        79,
        80,
        100,
        1 << 31,
        1 << 32,
        u64::MAX - 2,
        u64::MAX - 1,
        u64::MAX,
    ];
    for &covered in ratio_vals {
        for &total in ratio_vals {
            client
                .ratio_within_total_parity(covered, total)
                .expect("ratio_within_total parity must hold");
            count += 1;
        }
    }
    // + 14 * 14 = 196 ratio cases => 2,140 total comparison cases.
    assert!(count >= 1_000);
    count
}

fn verify_ratchet_exhaustive(client: &mut RattleAuthorityClient) -> usize {
    let mut count = 0usize;
    for op_idx in 0..6u8 {
        for head_pass in [false, true] {
            for allow_legacy in [false, true] {
                for deny_regression in [false, true] {
                    // Prior::New
                    client
                        .ratchet_decision_parity(
                            cmp_op_from_idx(op_idx),
                            head_pass,
                            Prior::New,
                            allow_legacy,
                            deny_regression,
                        )
                        .expect("ratchet New parity must hold");
                    count += 1;

                    // Prior::Existing (all 2 * 3 combinations)
                    for base_pass in [false, true] {
                        for ord_idx in 0..3u8 {
                            client
                                .ratchet_decision_parity(
                                    cmp_op_from_idx(op_idx),
                                    head_pass,
                                    Prior::Existing {
                                        base_pass,
                                        order: cmp_order_from_idx(ord_idx),
                                    },
                                    allow_legacy,
                                    deny_regression,
                                )
                                .expect("ratchet Existing parity must hold");
                            count += 1;
                        }
                    }
                }
            }
        }
    }
    assert_eq!(count, 336, "must cover all 336 valid ratchet combinations");
    count
}

fn verify_waiver_corpus(client: &mut RattleAuthorityClient) -> usize {
    let mut count = 0usize;
    let timestamps: &[(i64, u32)] = &[
        (i64::MIN, 0),
        (i64::MIN, 1),
        (i64::MIN, 999_999_999),
        (-1_000_000, 500_000_000),
        (-1, 0),
        (-1, 999_999_999),
        (0, 0),
        (0, 1),
        (1, 0),
        (1_700_000_000, 0),
        (1_700_000_000, 1),
        (i64::MAX - 1, 999_999_999),
        (i64::MAX, 0),
        (i64::MAX, 999_999_999),
        (i64::MAX, u32::MAX),
    ];

    for revoked in [false, true] {
        for scope_matches in [false, true] {
            for self_approved in [false, true] {
                for &(now_s, now_n) in timestamps {
                    for &(exp_s, exp_n) in timestamps {
                        client
                            .evaluate_waiver_parity(
                                revoked,
                                scope_matches,
                                self_approved,
                                now_s,
                                now_n,
                                exp_s,
                                exp_n,
                            )
                            .expect("waiver parity must hold");
                        count += 1;
                    }
                }
            }
        }
    }
    // 8 * 15 * 15 = 1,800 waiver cases.
    assert!(count >= 1_000);
    count
}

fn verify_gate_steps_corpus(client: &mut RattleAuthorityClient) -> usize {
    let mut count = 0usize;

    // Length 0 (exhaustive: 2 cases)
    for complete in [false, true] {
        client
            .evaluate_gate_steps_parity(&[], complete)
            .expect("empty slice parity must hold");
        count += 1;
    }

    // Length 1 (exhaustive: 8 cases)
    for a in 0..4u8 {
        let steps = [step_from_idx(a)];
        for complete in [false, true] {
            client
                .evaluate_gate_steps_parity(&steps, complete)
                .expect("len-1 parity must hold");
            count += 1;
        }
    }

    // Length 2 (exhaustive: 32 cases)
    for a in 0..4u8 {
        for b in 0..4u8 {
            let steps = [step_from_idx(a), step_from_idx(b)];
            for complete in [false, true] {
                client
                    .evaluate_gate_steps_parity(&steps, complete)
                    .expect("len-2 parity must hold");
                count += 1;
            }
        }
    }

    // Length 3 (exhaustive: 128 cases)
    for a in 0..4u8 {
        for b in 0..4u8 {
            for c in 0..4u8 {
                let steps = [step_from_idx(a), step_from_idx(b), step_from_idx(c)];
                for complete in [false, true] {
                    client
                        .evaluate_gate_steps_parity(&steps, complete)
                        .expect("len-3 parity must hold");
                    count += 1;
                }
            }
        }
    }

    // Length 4 deterministic sweep (128 cases)
    for a in 0..4u8 {
        for b in 0..4u8 {
            for c in 0..4u8 {
                let d = (a + b + c) % 4;
                let steps = [
                    step_from_idx(a),
                    step_from_idx(b),
                    step_from_idx(c),
                    step_from_idx(d),
                ];
                for complete in [false, true] {
                    client
                        .evaluate_gate_steps_parity(&steps, complete)
                        .expect("len-4 parity must hold");
                    count += 1;
                }
            }
        }
    }

    // Larger slices including len 1000 with worst-case outcomes at start, middle, end.
    for len in [8usize, 64, 256, 1_000] {
        for worst in 0..4u8 {
            for pos in [0usize, len / 2, len - 1] {
                let mut steps: Vec<StepOutcome> = (0..len).map(|_| StepOutcome::Pass).collect();
                steps[pos] = step_from_idx(worst);
                for complete in [false, true] {
                    client
                        .evaluate_gate_steps_parity(&steps, complete)
                        .expect("large slice parity must hold");
                    count += 1;
                }
            }
        }
    }

    // Bounds check fails closed locally without poisoning the connection.
    let oversized: Vec<StepOutcome> = (0..=MAX_GATE_STEPS).map(|_| StepOutcome::Pass).collect();
    let err = client
        .evaluate_gate_steps(&oversized, true)
        .err()
        .expect("oversized steps must fail closed");
    assert!(matches!(err, RattleAuthorityError::InputOutOfBounds(_)));

    assert!(count >= 300);
    count
}

#[test]
fn rattle_authority_differential_parity() {
    let env_configured = env::var_os(ENV_AUTHORITY_BIN).is_some_and(|v| !v.is_empty());
    let maybe_client = RattleAuthorityClient::from_env()
        .expect("RattleAuthorityClient::from_env() must succeed when properly configured");

    if !env_configured {
        assert!(
            maybe_client.is_none(),
            "unset {ENV_AUTHORITY_BIN} must yield Ok(None)"
        );
        return;
    }

    let mut client = maybe_client.expect("configured authority must spawn a client");
    let smoke = client
        .verify_differential_parity()
        .expect("built-in smoke parity must pass");
    assert!(smoke.total_cases() > 0);

    let cmp_n = verify_comparison_corpus(&mut client);
    let rat_n = verify_ratchet_exhaustive(&mut client);
    let wai_n = verify_waiver_corpus(&mut client);
    let stp_n = verify_gate_steps_corpus(&mut client);

    client
        .close()
        .expect("rattle authority must exit 0 after clean EOF");

    assert!(cmp_n >= 1_000);
    assert_eq!(rat_n, 336);
    assert!(wai_n >= 1_000);
    assert!(stp_n >= 300);
}
