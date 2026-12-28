//! Policy rule combination validation and required-gate blocker severity lattice.
//!
//! Encodes GateHouse's core quality-aggregation safety invariants:
//! - A required policy rule (`required = true`) cannot declare
//!   `on_violation = informational`, preventing required violations from passing
//!   aggregation silently while preserving ratchet-produced `Informational`
//!   outcomes for explicitly allowed legacy debt.
//! - Non-required rules always contribute `NonBlocking`.
//! - Required rules map `Pass` and legal `Informational` to `NonBlocking`,
//!   `MeasurementError` to `MeasurementError`, `Fail` to `Fail`, and all other
//!   incomplete/non-passing states (`Warning`, `Skipped`, `Unsupported`,
//!   `NotApplicable`, `Blocked`, `Cancelled`) to `Blocked`.
//! - Binary join is the associative, commutative, idempotent maximum on the
//!   total severity order `NonBlocking < Blocked < Fail < MeasurementError`.

/// Configured violation outcome of a policy rule (`on_violation`).
pub enum Violation {
    Fail,
    Warning,
    Informational,
}

/// Gate evaluation states corresponding 1-to-1 with `quality-core/policy.rs::GateState`.
pub enum PolicyGate {
    Pass,
    Fail,
    Warning,
    Informational,
    Skipped,
    Unsupported,
    NotApplicable,
    MeasurementError,
    Blocked,
    Cancelled,
}

/// Blocker severity lattice value (`NonBlocking < Blocked < Fail < MeasurementError`).
pub enum BlockerContribution {
    NonBlocking,
    Blocked,
    Fail,
    MeasurementError,
}

/// Returns `true` iff `(required, violation)` is a valid policy rule combination.
pub fn policy_combination_valid(required: bool, violation: Violation) -> bool {
    if required {
        match violation {
            Violation::Fail | Violation::Warning => true,
            Violation::Informational => false,
        }
    } else {
        true
    }
}

/// Maps a single `(required, state)` gate result into the blocker severity lattice.
pub fn contribution(required: bool, state: PolicyGate) -> BlockerContribution {
    if !required {
        return BlockerContribution::NonBlocking;
    }
    match state {
        PolicyGate::Pass | PolicyGate::Informational => BlockerContribution::NonBlocking,
        PolicyGate::MeasurementError => BlockerContribution::MeasurementError,
        PolicyGate::Fail => BlockerContribution::Fail,
        PolicyGate::Warning
        | PolicyGate::Skipped
        | PolicyGate::Unsupported
        | PolicyGate::NotApplicable
        | PolicyGate::Blocked
        | PolicyGate::Cancelled => BlockerContribution::Blocked,
    }
}

/// Joins two blocker contributions, returning the higher-severity blocker.
pub fn join_blockers(left: BlockerContribution, right: BlockerContribution) -> BlockerContribution {
    match left {
        BlockerContribution::MeasurementError => BlockerContribution::MeasurementError,
        BlockerContribution::Fail => match right {
            BlockerContribution::MeasurementError => BlockerContribution::MeasurementError,
            BlockerContribution::Fail
            | BlockerContribution::Blocked
            | BlockerContribution::NonBlocking => BlockerContribution::Fail,
        },
        BlockerContribution::Blocked => match right {
            BlockerContribution::MeasurementError => BlockerContribution::MeasurementError,
            BlockerContribution::Fail => BlockerContribution::Fail,
            BlockerContribution::Blocked | BlockerContribution::NonBlocking => {
                BlockerContribution::Blocked
            }
        },
        BlockerContribution::NonBlocking => right,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rank(c: &BlockerContribution) -> u8 {
        match c {
            BlockerContribution::NonBlocking => 0,
            BlockerContribution::Blocked => 1,
            BlockerContribution::Fail => 2,
            BlockerContribution::MeasurementError => 3,
        }
    }

    fn all_contributions() -> [BlockerContribution; 4] {
        [
            BlockerContribution::NonBlocking,
            BlockerContribution::Blocked,
            BlockerContribution::Fail,
            BlockerContribution::MeasurementError,
        ]
    }

    #[test]
    fn policy_combination_rejects_only_required_informational() {
        assert!(policy_combination_valid(true, Violation::Fail));
        assert!(policy_combination_valid(true, Violation::Warning));
        assert!(!policy_combination_valid(true, Violation::Informational));
        assert!(policy_combination_valid(false, Violation::Fail));
        assert!(policy_combination_valid(false, Violation::Warning));
        assert!(policy_combination_valid(false, Violation::Informational));
    }

    #[test]
    fn contribution_covers_all_20_required_state_pairs() {
        let states = || {
            [
                (PolicyGate::Pass, 0),
                (PolicyGate::Informational, 0),
                (PolicyGate::Warning, 1),
                (PolicyGate::Skipped, 1),
                (PolicyGate::Unsupported, 1),
                (PolicyGate::NotApplicable, 1),
                (PolicyGate::Blocked, 1),
                (PolicyGate::Cancelled, 1),
                (PolicyGate::Fail, 2),
                (PolicyGate::MeasurementError, 3),
            ]
        };
        for (gate, expected_req) in states() {
            assert_eq!(rank(&contribution(true, gate)), expected_req);
        }
        for (gate, _) in states() {
            assert_eq!(rank(&contribution(false, gate)), 0);
        }
    }

    #[test]
    fn join_blockers_is_exact_max_associative_commutative_idempotent() {
        for a in all_contributions() {
            let ra = rank(&a);
            for b in all_contributions() {
                let rb = rank(&b);
                let ab = join_blockers(
                    match ra {
                        0 => BlockerContribution::NonBlocking,
                        1 => BlockerContribution::Blocked,
                        2 => BlockerContribution::Fail,
                        _ => BlockerContribution::MeasurementError,
                    },
                    match rb {
                        0 => BlockerContribution::NonBlocking,
                        1 => BlockerContribution::Blocked,
                        2 => BlockerContribution::Fail,
                        _ => BlockerContribution::MeasurementError,
                    },
                );
                let ba = join_blockers(
                    match rb {
                        0 => BlockerContribution::NonBlocking,
                        1 => BlockerContribution::Blocked,
                        2 => BlockerContribution::Fail,
                        _ => BlockerContribution::MeasurementError,
                    },
                    match ra {
                        0 => BlockerContribution::NonBlocking,
                        1 => BlockerContribution::Blocked,
                        2 => BlockerContribution::Fail,
                        _ => BlockerContribution::MeasurementError,
                    },
                );
                assert_eq!(rank(&ab), ra.max(rb));
                assert_eq!(rank(&ba), ra.max(rb));
                for c in all_contributions() {
                    let rc = rank(&c);
                    let mk = |r: u8| match r {
                        0 => BlockerContribution::NonBlocking,
                        1 => BlockerContribution::Blocked,
                        2 => BlockerContribution::Fail,
                        _ => BlockerContribution::MeasurementError,
                    };
                    let lhs = join_blockers(join_blockers(mk(ra), mk(rb)), mk(rc));
                    let rhs = join_blockers(mk(ra), join_blockers(mk(rb), mk(rc)));
                    assert_eq!(rank(&lhs), rank(&rhs));
                }
            }
        }
    }
}
