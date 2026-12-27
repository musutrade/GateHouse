//! Fail-closed gate verdict and waiver safety algebra.
//!
//! Encodes GateHouse's core safety invariants:
//! - Required steps fail closed on process failure, timeout, cancellation,
//!   parser error, or observed result count below the configured minimum.
//! - Waivers require `!revoked`, `scope_matches`, `!self_approved`
//!   (`owner != approved_by`), and strict freshness (`now < expires_at`).
//! - Cancelled steps can never be waived; waived steps never become `Pass`.
//! - Incomplete evidence (`!evidence_complete`) always forces `Fail`.

/// Evaluation outcome of a policy waiver's eligibility.
#[cfg_attr(not(hax), derive(Debug, Clone, Copy, PartialEq, Eq))]
pub enum WaiverDecision {
    Valid,
    Revoked,
    ScopeMismatch,
    SelfApproved,
    Expired,
}

/// Authoritative outcome of a single required verification step.
#[cfg_attr(not(hax), derive(Debug, Clone, Copy, PartialEq, Eq))]
pub enum StepOutcome {
    Pass,
    Waived,
    Cancelled,
    Fail,
}

/// Authoritative top-level verification gate verdict.
#[cfg_attr(not(hax), derive(Debug, Clone, Copy, PartialEq, Eq))]
pub enum GateVerdict {
    Pass,
    Waived,
    Cancelled,
    Fail,
}

/// Checks whether a structured result parser observed at least `minimum`
/// results without parse errors.
pub fn parser_count_meets_minimum(observed: u64, minimum: u64, parse_ok: bool) -> bool {
    if !parse_ok {
        return false;
    }
    if observed < minimum {
        return false;
    }
    true
}

/// Evaluates whether a waiver is active and policy-compliant at timestamp
/// `(now_secs, now_nanos)` against expiry `(expires_secs, expires_nanos)`.
///
/// Strict inequality (`now < expires`) is enforced: a waiver at exact expiry
/// (`now == expires`) is treated as [`WaiverDecision::Expired`].
pub fn evaluate_waiver(
    revoked: bool,
    scope_matches: bool,
    self_approved: bool,
    now_secs: i64,
    now_nanos: u32,
    expires_secs: i64,
    expires_nanos: u32,
) -> WaiverDecision {
    if revoked {
        WaiverDecision::Revoked
    } else if !scope_matches {
        WaiverDecision::ScopeMismatch
    } else if self_approved {
        WaiverDecision::SelfApproved
    } else if now_secs < expires_secs || (now_secs == expires_secs && now_nanos < expires_nanos) {
        WaiverDecision::Valid
    } else {
        WaiverDecision::Expired
    }
}

/// Returns `true` iff [`evaluate_waiver`] returns [`WaiverDecision::Valid`].
pub fn waiver_is_valid(
    revoked: bool,
    scope_matches: bool,
    self_approved: bool,
    now_secs: i64,
    now_nanos: u32,
    expires_secs: i64,
    expires_nanos: u32,
) -> bool {
    matches!(
        evaluate_waiver(
            revoked,
            scope_matches,
            self_approved,
            now_secs,
            now_nanos,
            expires_secs,
            expires_nanos,
        ),
        WaiverDecision::Valid
    )
}

/// Returns `true` iff a waiver may be applied to a failed, non-cancelled step.
#[allow(clippy::too_many_arguments)]
pub fn can_apply_waiver(
    step_passed: bool,
    step_cancelled: bool,
    revoked: bool,
    scope_matches: bool,
    self_approved: bool,
    now_secs: i64,
    now_nanos: u32,
    expires_secs: i64,
    expires_nanos: u32,
) -> bool {
    if step_passed || step_cancelled {
        false
    } else {
        waiver_is_valid(
            revoked,
            scope_matches,
            self_approved,
            now_secs,
            now_nanos,
            expires_secs,
            expires_nanos,
        )
    }
}

/// Evaluates the authoritative outcome of a required verification step.
#[allow(clippy::too_many_arguments)]
pub fn evaluate_required_step(
    process_ok: bool,
    timed_out: bool,
    cancelled: bool,
    parser_required: bool,
    parser_ok: bool,
    parser_observed: u64,
    parser_minimum: u64,
    waiver_valid: bool,
) -> StepOutcome {
    if cancelled {
        StepOutcome::Cancelled
    } else {
        let raw_pass = process_ok
            && !timed_out
            && (!parser_required
                || parser_count_meets_minimum(parser_observed, parser_minimum, parser_ok));
        if raw_pass {
            StepOutcome::Pass
        } else if waiver_valid {
            StepOutcome::Waived
        } else {
            StepOutcome::Fail
        }
    }
}

/// Decides the authoritative top-level gate verdict from evidence completeness
/// and aggregated step states.
///
/// Mirrors GateHouse's machine report status rules:
/// - `!evidence_complete` ALWAYS produces `Fail`
/// - `all_required_satisfied && any_waived` produces `Waived` (never `Pass`)
/// - `all_required_satisfied && !any_waived` produces `Pass`
/// - `!all_required_satisfied && any_cancelled` produces `Cancelled`
/// - otherwise `Fail`
pub fn decide_gate_verdict(
    evidence_complete: bool,
    all_required_satisfied: bool,
    any_waived: bool,
    any_cancelled: bool,
) -> GateVerdict {
    if !evidence_complete {
        GateVerdict::Fail
    } else if all_required_satisfied {
        if any_waived {
            GateVerdict::Waived
        } else {
            GateVerdict::Pass
        }
    } else if any_cancelled {
        GateVerdict::Cancelled
    } else {
        GateVerdict::Fail
    }
}

/// Fail-closed associative fold combining a running gate verdict with the
/// outcome of an additional required step.
///
/// Severity lattice: `Pass < Waived < Cancelled < Fail` (with `Fail` absorbing).
pub fn combine_step_verdict(acc: GateVerdict, step: StepOutcome) -> GateVerdict {
    match acc {
        GateVerdict::Fail => GateVerdict::Fail,
        GateVerdict::Cancelled => match step {
            StepOutcome::Fail => GateVerdict::Fail,
            StepOutcome::Cancelled | StepOutcome::Waived | StepOutcome::Pass => {
                GateVerdict::Cancelled
            }
        },
        GateVerdict::Waived => match step {
            StepOutcome::Fail => GateVerdict::Fail,
            StepOutcome::Cancelled => GateVerdict::Cancelled,
            StepOutcome::Waived | StepOutcome::Pass => GateVerdict::Waived,
        },
        GateVerdict::Pass => match step {
            StepOutcome::Fail => GateVerdict::Fail,
            StepOutcome::Cancelled => GateVerdict::Cancelled,
            StepOutcome::Waived => GateVerdict::Waived,
            StepOutcome::Pass => GateVerdict::Pass,
        },
    }
}

/// Applies the evidence-completeness gate on top of an aggregated step verdict.
pub fn finalize_gate_verdict(steps_verdict: GateVerdict, evidence_complete: bool) -> GateVerdict {
    if !evidence_complete {
        GateVerdict::Fail
    } else {
        steps_verdict
    }
}

#[cfg(not(hax))]
impl StepOutcome {
    /// Returns GateHouse's canonical report status string for a step outcome.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pass => "PASS",
            Self::Waived => "WAIVED",
            Self::Cancelled => "CANCELLED",
            Self::Fail => "FAIL",
        }
    }
}

#[cfg(not(hax))]
impl GateVerdict {
    /// Returns GateHouse's canonical report status string for a gate verdict.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pass => "PASS",
            Self::Waived => "WAIVED",
            Self::Cancelled => "CANCELLED",
            Self::Fail => "FAIL",
        }
    }
}

#[cfg(all(test, not(hax)))]
mod tests {
    use super::*;

    #[test]
    fn waiver_boundary_and_self_approval_checks() {
        assert_eq!(
            evaluate_waiver(false, true, false, 100, 0, 100, 1),
            WaiverDecision::Valid
        );
        assert_eq!(
            evaluate_waiver(false, true, false, 100, 1, 100, 1),
            WaiverDecision::Expired
        );
        assert_eq!(
            evaluate_waiver(false, true, true, 90, 0, 100, 0),
            WaiverDecision::SelfApproved
        );
        assert_eq!(
            evaluate_waiver(true, true, false, 90, 0, 100, 0),
            WaiverDecision::Revoked
        );
        assert_eq!(
            evaluate_waiver(false, false, false, 90, 0, 100, 0),
            WaiverDecision::ScopeMismatch
        );
    }

    #[test]
    fn cancelled_and_passed_steps_cannot_be_waived() {
        assert!(!can_apply_waiver(
            true, false, false, true, false, 10, 0, 20, 0
        ));
        assert!(!can_apply_waiver(
            false, true, false, true, false, 10, 0, 20, 0
        ));
        assert!(can_apply_waiver(
            false, false, false, true, false, 10, 0, 20, 0
        ));
    }

    #[test]
    fn required_step_and_gate_verdict_fail_closed() {
        assert_eq!(
            evaluate_required_step(true, false, false, true, true, 3, 4, false),
            StepOutcome::Fail
        );
        assert_eq!(
            evaluate_required_step(true, false, false, true, true, 3, 4, true),
            StepOutcome::Waived
        );
        assert_eq!(
            evaluate_required_step(true, false, true, false, true, 4, 4, true),
            StepOutcome::Cancelled
        );
        assert_eq!(
            decide_gate_verdict(false, true, false, false),
            GateVerdict::Fail
        );
        assert_eq!(
            decide_gate_verdict(true, true, true, false),
            GateVerdict::Waived
        );
        assert_eq!(
            finalize_gate_verdict(GateVerdict::Pass, false),
            GateVerdict::Fail
        );
    }
}
