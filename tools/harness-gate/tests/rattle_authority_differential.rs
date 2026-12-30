//! Exhaustive differential parity test suite between the Rattle verified
//! authority binary (`GHRA` v2) and `gatehouse_verified_kernels` across all
//! 9 verified kernels and all 5 verified slice/graph loops.
//!
//! - When `GATEHOUSE_RATTLE_AUTHORITY` is unset, verifies `from_env()` returns
//!   `Ok(None)` so default CI runs cleanly without requiring Bazel/Rattle.
//! - When `GATEHOUSE_RATTLE_AUTHORITY` IS set, spawns the configured binary
//!   (enforcing `GATEHOUSE_RATTLE_AUTHORITY_SHA256` if set) and verifies
//!   differential parity across thousands of comparison, ratchet, verdict,
//!   policy, evidence, plan, scheduler, lease, and adapter cases.

use gatehouse_verified_kernels::comparison::{CmpOp, CmpOrder};
use gatehouse_verified_kernels::evidence::EvidenceVerdict;
use gatehouse_verified_kernels::lease::{ProcessObservation, ReportGuardState};
use gatehouse_verified_kernels::plan::PlanNodeClass;
use gatehouse_verified_kernels::policy::{PolicyGate, Violation};
use gatehouse_verified_kernels::ratchet::Prior;
use gatehouse_verified_kernels::scheduler::{CompletionInput, SchedulerNodeState};
use gatehouse_verified_kernels::verdict::StepOutcome;
use harness_gate::quality::rattle_authority::{
    PlanEdgeCheckInput, PlanNodeCheckInput, RattleAuthorityClient, RattleAuthorityError,
    ENV_AUTHORITY_BIN, MAX_GATE_STEPS,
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

fn policy_gate_from_idx(idx: u8) -> PolicyGate {
    match idx {
        0 => PolicyGate::Pass,
        1 => PolicyGate::Fail,
        2 => PolicyGate::Warning,
        3 => PolicyGate::Informational,
        4 => PolicyGate::Skipped,
        5 => PolicyGate::Unsupported,
        6 => PolicyGate::NotApplicable,
        7 => PolicyGate::MeasurementError,
        8 => PolicyGate::Blocked,
        _ => PolicyGate::Cancelled,
    }
}

fn violation_from_idx(idx: u8) -> Violation {
    match idx {
        0 => Violation::Fail,
        1 => Violation::Warning,
        _ => Violation::Informational,
    }
}

fn sched_state_from_idx(idx: u8) -> SchedulerNodeState {
    match idx {
        0 => SchedulerNodeState::Pending,
        1 => SchedulerNodeState::Running,
        2 => SchedulerNodeState::Passed,
        3 => SchedulerNodeState::Failed,
        4 => SchedulerNodeState::Cancelled,
        _ => SchedulerNodeState::Skipped,
    }
}

fn completion_from_idx(idx: u8) -> CompletionInput {
    match idx {
        0 => CompletionInput::Passed,
        1 => CompletionInput::Failed,
        _ => CompletionInput::Cancelled,
    }
}

fn observation_from_idx(idx: u8) -> ProcessObservation {
    match idx {
        0 => ProcessObservation::AliveSameIdentity,
        1 => ProcessObservation::AliveDifferentIdentity,
        2 => ProcessObservation::AliveIdentityUnknown,
        3 => ProcessObservation::Dead,
        _ => ProcessObservation::Unknown,
    }
}

fn guard_from_idx(idx: u8) -> ReportGuardState {
    match idx {
        0 => ReportGuardState::NotReport,
        1 => ReportGuardState::GuardHeldByOther,
        _ => ReportGuardState::GuardAcquired,
    }
}

fn verify_comparison_corpus(client: &mut RattleAuthorityClient) -> usize {
    let mut count = 0usize;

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

    // Verified loop #1: compare_canonical_digits across lengths, ties, and long vectors.
    let digit_samples: &[&[u8]] = &[
        b"",
        b"0",
        b"1",
        b"9",
        b"10",
        b"19",
        b"99",
        b"100",
        b"1234567890",
        b"1234567891",
        b"1234567899",
        b"999999999999999999999999999999",
    ];
    for &lhs in digit_samples {
        for &rhs in digit_samples {
            client
                .compare_canonical_digits_parity(lhs, rhs)
                .expect("compare_canonical_digits parity must hold");
            count += 1;
        }
    }
    let long_a = vec![b'5'; 512];
    for pos in [0usize, 256, 511] {
        let mut long_b = long_a.clone();
        long_b[pos] = b'6';
        client
            .compare_canonical_digits_parity(&long_a, &long_b)
            .expect("long canonical digits (<) parity must hold");
        client
            .compare_canonical_digits_parity(&long_b, &long_a)
            .expect("long canonical digits (>) parity must hold");
        count += 2;
    }
    client
        .compare_canonical_digits_parity(&long_a, &long_a)
        .expect("long canonical digits (=) parity must hold");
    count += 1;

    let oversized = vec![b'1'; MAX_GATE_STEPS + 1];
    assert!(matches!(
        client.compare_canonical_digits(&oversized, b"1"),
        Err(RattleAuthorityError::InputOutOfBounds(_))
    ));

    assert!(count >= 2_250);
    count
}

fn verify_ratchet_exhaustive(client: &mut RattleAuthorityClient) -> usize {
    let mut count = 0usize;
    for op_idx in 0..6u8 {
        for head_pass in [false, true] {
            for allow_legacy in [false, true] {
                for deny_regression in [false, true] {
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
    assert!(count >= 1_000);
    count
}

fn verify_gate_steps_corpus(client: &mut RattleAuthorityClient) -> usize {
    let mut count = 0usize;

    for complete in [false, true] {
        client
            .evaluate_gate_steps_parity(&[], complete)
            .expect("empty slice parity must hold");
        count += 1;
    }

    for a in 0..4u8 {
        let steps = [step_from_idx(a)];
        for complete in [false, true] {
            client
                .evaluate_gate_steps_parity(&steps, complete)
                .expect("len-1 parity must hold");
            count += 1;
        }
    }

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

    let oversized: Vec<StepOutcome> = (0..=MAX_GATE_STEPS).map(|_| StepOutcome::Pass).collect();
    let err = client
        .evaluate_gate_steps(&oversized, true)
        .err()
        .expect("oversized steps must fail closed");
    assert!(matches!(err, RattleAuthorityError::InputOutOfBounds(_)));

    assert!(count >= 300);
    count
}

fn verify_policy_corpus(client: &mut RattleAuthorityClient) -> usize {
    let mut count = 0usize;

    // Exhaustive policy_combination_valid (6 combinations).
    for required in [false, true] {
        for v_idx in 0..3u8 {
            client
                .policy_combination_valid_parity(required, violation_from_idx(v_idx))
                .expect("policy_combination_valid parity must hold");
            count += 1;
        }
    }

    // Verified loop #2: fold_policy_contributions (empty, all 20 singletons, all 10x10 required pairs, large slices).
    client
        .fold_policy_contributions_parity(&[])
        .expect("empty policy fold parity must hold");
    count += 1;

    for req in [false, true] {
        for g in 0..10u8 {
            client
                .fold_policy_contributions_parity(&[(req, policy_gate_from_idx(g))])
                .expect("singleton policy fold parity must hold");
            count += 1;
        }
    }

    for g1 in 0..10u8 {
        for g2 in 0..10u8 {
            client
                .fold_policy_contributions_parity(&[
                    (true, policy_gate_from_idx(g1)),
                    (true, policy_gate_from_idx(g2)),
                ])
                .expect("pair policy fold parity must hold");
            count += 1;
        }
    }

    for len in [16usize, 256] {
        for gate_idx in [0u8, 1, 2, 7, 9] {
            for pos in [0usize, len / 2, len - 1] {
                let mut entries: Vec<(bool, PolicyGate)> =
                    (0..len).map(|_| (true, PolicyGate::Pass)).collect();
                entries[pos] = (true, policy_gate_from_idx(gate_idx));
                client
                    .fold_policy_contributions_parity(&entries)
                    .expect("large policy fold parity must hold");
                count += 1;
            }
        }
    }

    let oversized: Vec<(bool, PolicyGate)> = (0..=MAX_GATE_STEPS)
        .map(|_| (true, PolicyGate::Pass))
        .collect();
    assert!(matches!(
        client.fold_policy_contributions(&oversized),
        Err(RattleAuthorityError::InputOutOfBounds(_))
    ));

    assert!(count >= 150);
    count
}

fn verify_evidence_corpus(client: &mut RattleAuthorityClient) -> usize {
    let mut count = 0usize;

    // Exhaustive verify_artifact_binding (2^6 = 64).
    for mask in 0..64u8 {
        client
            .verify_artifact_binding_parity(
                (mask & 1) != 0,
                (mask & 2) != 0,
                (mask & 4) != 0,
                (mask & 8) != 0,
                (mask & 16) != 0,
                (mask & 32) != 0,
            )
            .expect("verify_artifact_binding parity must hold");
        count += 1;
    }

    // Exhaustive classify_path_membership (2^3 = 8).
    for mask in 0..8u8 {
        client
            .classify_path_membership_parity((mask & 1) != 0, (mask & 2) != 0, (mask & 4) != 0)
            .expect("classify_path_membership parity must hold");
        count += 1;
    }

    // Exhaustive classify_declaration_merge (2^6 = 64).
    for mask in 0..64u8 {
        client
            .classify_declaration_merge_parity(
                (mask & 1) != 0,
                (mask & 2) != 0,
                (mask & 4) != 0,
                (mask & 8) != 0,
                (mask & 16) != 0,
                (mask & 32) != 0,
            )
            .expect("classify_declaration_merge parity must hold");
        count += 1;
    }

    // Verified loop #3: fold_evidence_verdicts (len 0..=4 exhaustive + large slices).
    client
        .fold_evidence_verdicts_parity(&[])
        .expect("empty evidence fold parity must hold");
    count += 1;

    for len in 1..=4usize {
        for mask in 0..(1usize << len) {
            let slice: Vec<EvidenceVerdict> = (0..len)
                .map(|i| {
                    if (mask & (1 << i)) == 0 {
                        EvidenceVerdict::Complete
                    } else {
                        EvidenceVerdict::Incomplete
                    }
                })
                .collect();
            client
                .fold_evidence_verdicts_parity(&slice)
                .expect("evidence fold parity must hold");
            count += 1;
        }
    }

    for len in [16usize, 256] {
        let all_ok: Vec<EvidenceVerdict> = (0..len).map(|_| EvidenceVerdict::Complete).collect();
        client
            .fold_evidence_verdicts_parity(&all_ok)
            .expect("large all-complete evidence fold must hold");
        count += 1;
        for pos in [0usize, len / 2, len - 1] {
            let mut slice: Vec<EvidenceVerdict> =
                (0..len).map(|_| EvidenceVerdict::Complete).collect();
            slice[pos] = EvidenceVerdict::Incomplete;
            client
                .fold_evidence_verdicts_parity(&slice)
                .expect("large incomplete evidence fold must hold");
            count += 1;
        }
    }

    let oversized: Vec<EvidenceVerdict> = (0..=MAX_GATE_STEPS)
        .map(|_| EvidenceVerdict::Complete)
        .collect();
    assert!(matches!(
        client.fold_evidence_verdicts(&oversized),
        Err(RattleAuthorityError::InputOutOfBounds(_))
    ));

    assert!(count >= 170);
    count
}

fn verify_plan_corpus(client: &mut RattleAuthorityClient) -> usize {
    let mut count = 0usize;

    let valid_3_nodes = [
        PlanNodeCheckInput {
            pos: 0,
            kind: PlanNodeClass::SecretScan,
            dep_count: 0,
            has_secret_dep: false,
            has_audit_dep: false,
        },
        PlanNodeCheckInput {
            pos: 1,
            kind: PlanNodeClass::ArchitectureAudit,
            dep_count: 1,
            has_secret_dep: true,
            has_audit_dep: false,
        },
        PlanNodeCheckInput {
            pos: 2,
            kind: PlanNodeClass::External,
            dep_count: 1,
            has_secret_dep: false,
            has_audit_dep: true,
        },
    ];
    let valid_3_edges = [
        PlanEdgeCheckInput {
            node_pos: 1,
            dep_pos: Some(0),
        },
        PlanEdgeCheckInput {
            node_pos: 2,
            dep_pos: Some(1),
        },
    ];

    // Certificate header variations (valid, empty/missing builtins, duplicate IDs).
    for (plan_len, sec, aud, uid) in [
        (3u64, 1u64, 1u64, 3u64),
        (1, 1, 1, 1),
        (3, 0, 1, 3),
        (3, 1, 0, 3),
        (3, 2, 1, 3),
        (3, 1, 2, 3),
        (3, 1, 1, 2),
        (3, 1, 1, 4),
    ] {
        client
            .verify_plan_certificate_batch_parity(
                plan_len,
                sec,
                aud,
                uid,
                &valid_3_nodes,
                &valid_3_edges,
            )
            .expect("plan header variant parity must hold");
        count += 1;
    }

    // Invalid node check cases (every failure mode of check_plan_node).
    let bad_node_cases = [
        PlanNodeCheckInput {
            pos: 3,
            kind: PlanNodeClass::External,
            dep_count: 1,
            has_secret_dep: false,
            has_audit_dep: true,
        },
        PlanNodeCheckInput {
            pos: 1,
            kind: PlanNodeClass::SecretScan,
            dep_count: 0,
            has_secret_dep: false,
            has_audit_dep: false,
        },
        PlanNodeCheckInput {
            pos: 0,
            kind: PlanNodeClass::SecretScan,
            dep_count: 1,
            has_secret_dep: false,
            has_audit_dep: false,
        },
        PlanNodeCheckInput {
            pos: 0,
            kind: PlanNodeClass::ArchitectureAudit,
            dep_count: 1,
            has_secret_dep: true,
            has_audit_dep: false,
        },
        PlanNodeCheckInput {
            pos: 1,
            kind: PlanNodeClass::ArchitectureAudit,
            dep_count: 1,
            has_secret_dep: false,
            has_audit_dep: false,
        },
        PlanNodeCheckInput {
            pos: 1,
            kind: PlanNodeClass::External,
            dep_count: 1,
            has_secret_dep: false,
            has_audit_dep: true,
        },
        PlanNodeCheckInput {
            pos: 2,
            kind: PlanNodeClass::External,
            dep_count: 1,
            has_secret_dep: false,
            has_audit_dep: false,
        },
        PlanNodeCheckInput {
            pos: 2,
            kind: PlanNodeClass::External,
            dep_count: 0,
            has_secret_dep: false,
            has_audit_dep: true,
        },
    ];
    for bad in bad_node_cases {
        let nodes = [bad];
        client
            .verify_plan_certificate_batch_parity(3, 1, 1, 3, &nodes, &valid_3_edges)
            .expect("bad plan node parity must hold");
        count += 1;
    }

    // Invalid edge check cases (out-of-bounds node, missing dep, out-of-bounds dep, self-loop, reverse cycle).
    for bad_edge in [
        PlanEdgeCheckInput {
            node_pos: 3,
            dep_pos: Some(0),
        },
        PlanEdgeCheckInput {
            node_pos: 2,
            dep_pos: None,
        },
        PlanEdgeCheckInput {
            node_pos: 2,
            dep_pos: Some(3),
        },
        PlanEdgeCheckInput {
            node_pos: 2,
            dep_pos: Some(2),
        },
        PlanEdgeCheckInput {
            node_pos: 1,
            dep_pos: Some(2),
        },
    ] {
        client
            .verify_plan_certificate_batch_parity(3, 1, 1, 3, &valid_3_nodes, &[bad_edge])
            .expect("bad plan edge parity must hold");
        count += 1;
    }

    // Larger 64-node valid topological DAG + single poisoned edge at end.
    let mut big_nodes = Vec::with_capacity(64);
    let mut big_edges = Vec::with_capacity(63);
    big_nodes.push(PlanNodeCheckInput {
        pos: 0,
        kind: PlanNodeClass::SecretScan,
        dep_count: 0,
        has_secret_dep: false,
        has_audit_dep: false,
    });
    big_nodes.push(PlanNodeCheckInput {
        pos: 1,
        kind: PlanNodeClass::ArchitectureAudit,
        dep_count: 1,
        has_secret_dep: true,
        has_audit_dep: false,
    });
    big_edges.push(PlanEdgeCheckInput {
        node_pos: 1,
        dep_pos: Some(0),
    });
    for pos in 2..64u64 {
        big_nodes.push(PlanNodeCheckInput {
            pos,
            kind: PlanNodeClass::External,
            dep_count: 2,
            has_secret_dep: false,
            has_audit_dep: true,
        });
        big_edges.push(PlanEdgeCheckInput {
            node_pos: pos,
            dep_pos: Some(1),
        });
        big_edges.push(PlanEdgeCheckInput {
            node_pos: pos,
            dep_pos: Some(pos - 1),
        });
    }
    client
        .verify_plan_certificate_batch_parity(64, 1, 1, 64, &big_nodes, &big_edges)
        .expect("64-node valid DAG parity must hold");
    count += 1;

    big_edges.push(PlanEdgeCheckInput {
        node_pos: 10,
        dep_pos: Some(63),
    });
    client
        .verify_plan_certificate_batch_parity(64, 1, 1, 64, &big_nodes, &big_edges)
        .expect("64-node cyclic DAG parity must hold");
    count += 1;

    let oversized_edges = vec![
        PlanEdgeCheckInput {
            node_pos: 1,
            dep_pos: Some(0),
        };
        MAX_GATE_STEPS + 1
    ];
    assert!(matches!(
        client.verify_plan_certificate_batch(2, 1, 1, 2, &[], &oversized_edges),
        Err(RattleAuthorityError::InputOutOfBounds(_))
    ));

    assert!(count >= 20);
    count
}

fn verify_scheduler_corpus(client: &mut RattleAuthorityClient) -> usize {
    let mut count = 0usize;

    for state_idx in 0..6u8 {
        for unmet in [0u64, 1, u64::MAX] {
            for cancelled in [false, true] {
                for running in [0u64, 1, 2] {
                    for max_p in [0u64, 1, 2] {
                        client
                            .evaluate_dispatch_parity(
                                sched_state_from_idx(state_idx),
                                unmet,
                                cancelled,
                                running,
                                max_p,
                            )
                            .expect("evaluate_dispatch parity must hold");
                        count += 1;
                    }
                }
            }
        }
    }

    for state_idx in 0..6u8 {
        for outcome_idx in 0..3u8 {
            for waiver in [false, true] {
                client
                    .transition_on_completion_parity(
                        sched_state_from_idx(state_idx),
                        completion_from_idx(outcome_idx),
                        waiver,
                    )
                    .expect("transition_on_completion parity must hold");
                count += 1;
            }
        }
    }

    for is_builtin in [false, true] {
        for total in [0u64, 1, 2, u64::MAX] {
            for valid in [0u64, 1, 2] {
                client
                    .evaluate_node_waiver_policy_parity(is_builtin, total, valid)
                    .expect("evaluate_node_waiver_policy parity must hold");
                count += 1;
            }
        }
    }

    assert!(count >= 380);
    count
}

fn verify_lease_corpus(client: &mut RattleAuthorityClient) -> usize {
    let mut count = 0usize;
    let time_pairs: &[(u64, u64)] = &[
        (0, 0),
        (0, 1),
        (100, 100),
        (101, 100),
        (u64::MAX, u64::MAX),
        (u64::MAX, u64::MAX - 1),
    ];

    for is_report in [false, true] {
        for &(now, exp) in time_pairs {
            for obs_idx in 0..5u8 {
                for id_proven in [false, true] {
                    client
                        .decide_acquire_existing_parity(
                            is_report,
                            now,
                            exp,
                            observation_from_idx(obs_idx),
                            id_proven,
                        )
                        .expect("decide_acquire_existing parity must hold");
                    count += 1;
                }
            }
        }
    }

    for guard_idx in 0..3u8 {
        for &(now, exp) in time_pairs {
            for obs_idx in 0..5u8 {
                for id_proven in [false, true] {
                    client
                        .decide_cleanup_parity(
                            guard_from_idx(guard_idx),
                            now,
                            exp,
                            observation_from_idx(obs_idx),
                            id_proven,
                        )
                        .expect("decide_cleanup parity must hold");
                    count += 1;
                }
            }
        }
    }

    assert_eq!(count, 300);
    count
}

fn verify_adapter_corpus(client: &mut RattleAuthorityClient) -> usize {
    let mut count = 0usize;

    let time_cases: &[(u64, u64, u64, u64, Option<u64>)] = &[
        (100, 100, 100, 30, Some(1000)),
        (101, 100, 100, 30, Some(1000)),
        (130, 200, 100, 30, Some(1000)),
        (131, 200, 100, 30, Some(1000)),
        (50, 70, 100, 30, Some(1000)),
        (50, 69, 100, 30, Some(1000)),
        (100, 200, 150, 30, Some(100)),
        (100, 201, 150, 30, Some(100)),
        (100, 201, 150, 30, None),
        (u64::MAX - 1, u64::MAX, u64::MAX - 5, 30, Some(1000)),
        (u64::MAX - 1, u64::MAX, u64::MAX, u64::MAX, Some(1)),
        (u64::MAX - 2, u64::MAX, u64::MAX, u64::MAX, Some(1)),
        (0, 1, 10, 30, Some(1000)),
        (0, u64::MAX, u64::MAX, 0, Some(u64::MAX)),
        (0, u64::MAX, u64::MAX, 0, Some(u64::MAX - 1)),
    ];
    for &(iss, exp, now, skew, max_age) in time_cases {
        client
            .evaluate_time_window_parity(iss, exp, now, skew, max_age)
            .expect("evaluate_time_window parity must hold");
        count += 1;
    }

    let now_vals = [0u64, 99, 100, 101, u64::MAX - 1, u64::MAX];
    let existing_vals = [None, Some(0u64), Some(99), Some(100), Some(u64::MAX)];
    for scope_matches in [false, true] {
        for existing in existing_vals {
            for &now in &now_vals {
                for ledger_dup in [false, true] {
                    client
                        .evaluate_nonce_claim_parity(scope_matches, existing, now, ledger_dup)
                        .expect("evaluate_nonce_claim parity must hold");
                    count += 1;
                }
            }
        }
    }

    assert!(count >= 135);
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
        .expect("built-in v2 smoke parity must pass");
    assert!(smoke.total_cases() >= 90);

    let cmp_n = verify_comparison_corpus(&mut client);
    let rat_n = verify_ratchet_exhaustive(&mut client);
    let wai_n = verify_waiver_corpus(&mut client);
    let stp_n = verify_gate_steps_corpus(&mut client);
    let pol_n = verify_policy_corpus(&mut client);
    let evi_n = verify_evidence_corpus(&mut client);
    let pln_n = verify_plan_corpus(&mut client);
    let sch_n = verify_scheduler_corpus(&mut client);
    let lse_n = verify_lease_corpus(&mut client);
    let adp_n = verify_adapter_corpus(&mut client);

    client
        .close()
        .expect("rattle authority must exit 0 after clean EOF");

    assert!(cmp_n >= 2_250);
    assert_eq!(rat_n, 336);
    assert!(wai_n >= 1_000);
    assert!(stp_n >= 300);
    assert!(pol_n >= 150);
    assert!(evi_n >= 170);
    assert!(pln_n >= 20);
    assert!(sch_n >= 380);
    assert_eq!(lse_n, 300);
    assert!(adp_n >= 135);
}
