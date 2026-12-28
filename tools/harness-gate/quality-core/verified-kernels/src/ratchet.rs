//! Debt ratchet trend classification and monotonic no-regression decision kernel.
//!
//! Encodes GateHouse's pure post-comparison ratchet algebra:
//! - Host layers validate project/commit/target/series/lineage and perform exact
//!   value comparisons via [`crate::comparison`].
//! - [`ratchet_trend`] classifies movement relative to a prior baseline (`order`
//!   is `head` relative to `base`), respecting `lt`/`le` vs `gt`/`ge` direction
//!   duality and compliance-flip semantics for `eq`/`ne`.
//! - [`ratchet_decision`] computes debt status, remaining debt, regression flag,
//!   legacy debt allowance, and final action (`Pass`, `LegacyInfo`, `Violation`).

use crate::comparison::{CmpOp, CmpOrder};

/// Prior baseline state for an evaluated subject metric.
///
/// When [`Prior::Existing`] is supplied, `order` is the exact ordering of
/// `head` relative to `base` (`Less` means `head < base`, `Equal` means
/// `head == base`, `Greater` means `head > base`). For `eq`/`ne`, only
/// equality (`Equal`) vs inequality (`Less`/`Greater`) is significant.
pub enum Prior {
    New,
    Existing { base_pass: bool, order: CmpOrder },
}

/// Direction of metric movement from base to head.
pub enum RatchetTrend {
    New,
    Unchanged,
    Improved,
    Regressed,
}

/// Debt ledger classification for a ratchet-evaluated subject.
pub enum RatchetDebt {
    None,
    New,
    Resolved,
    Unchanged,
    Improved,
    Regressed,
}

/// Pure decision action mapped by the host to `pass`, `informational`, or
/// the rule's configured `on_violation` state.
pub enum RatchetAction {
    Pass,
    LegacyInfo,
    Violation,
}

/// Complete pure decision output of [`ratchet_decision`].
pub struct RatchetDecision {
    pub trend: RatchetTrend,
    pub debt: RatchetDebt,
    pub remaining_debt: bool,
    pub regression: bool,
    pub legacy_debt_allowed: bool,
    pub action: RatchetAction,
}

/// Classifies the ratchet trend from the rule operator, head compliance, and
/// prior baseline comparison.
pub fn ratchet_trend(op: CmpOp, head_pass: bool, prior: Prior) -> RatchetTrend {
    match prior {
        Prior::New => RatchetTrend::New,
        Prior::Existing { base_pass, order } => match order {
            CmpOrder::Equal => RatchetTrend::Unchanged,
            CmpOrder::Less => match op {
                CmpOp::Lt | CmpOp::Le => RatchetTrend::Improved,
                CmpOp::Gt | CmpOp::Ge => RatchetTrend::Regressed,
                CmpOp::Eq | CmpOp::Ne => {
                    if head_pass == base_pass {
                        RatchetTrend::Unchanged
                    } else if head_pass {
                        RatchetTrend::Improved
                    } else {
                        RatchetTrend::Regressed
                    }
                }
            },
            CmpOrder::Greater => match op {
                CmpOp::Lt | CmpOp::Le => RatchetTrend::Regressed,
                CmpOp::Gt | CmpOp::Ge => RatchetTrend::Improved,
                CmpOp::Eq | CmpOp::Ne => {
                    if head_pass == base_pass {
                        RatchetTrend::Unchanged
                    } else if head_pass {
                        RatchetTrend::Improved
                    } else {
                        RatchetTrend::Regressed
                    }
                }
            },
        },
    }
}

/// Computes the complete pure ratchet decision for a subject metric.
pub fn ratchet_decision(
    op: CmpOp,
    head_pass: bool,
    prior: Prior,
    allow_legacy: bool,
    deny_regression: bool,
) -> RatchetDecision {
    let (base_failed, trend) = match prior {
        Prior::New => (false, ratchet_trend(op, head_pass, Prior::New)),
        Prior::Existing { base_pass, order } => (
            !base_pass,
            ratchet_trend(op, head_pass, Prior::Existing { base_pass, order }),
        ),
    };
    let debt = if head_pass {
        if base_failed {
            RatchetDebt::Resolved
        } else {
            RatchetDebt::None
        }
    } else if base_failed {
        match trend {
            RatchetTrend::New => RatchetDebt::New,
            RatchetTrend::Unchanged => RatchetDebt::Unchanged,
            RatchetTrend::Improved => RatchetDebt::Improved,
            RatchetTrend::Regressed => RatchetDebt::Regressed,
        }
    } else {
        RatchetDebt::New
    };
    let remaining_debt = !head_pass;
    let regression = matches!(trend, RatchetTrend::Regressed);
    let legacy_debt_allowed = !head_pass && base_failed && !regression && allow_legacy;
    let violated = (!head_pass && !legacy_debt_allowed) || (regression && deny_regression);
    let action = if violated {
        RatchetAction::Violation
    } else if legacy_debt_allowed {
        RatchetAction::LegacyInfo
    } else {
        RatchetAction::Pass
    };
    RatchetDecision {
        trend,
        debt,
        remaining_debt,
        regression,
        legacy_debt_allowed,
        action,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trend_covers_new_equal_ordered_and_eq_ne_flips() {
        assert!(matches!(
            ratchet_trend(CmpOp::Le, false, Prior::New),
            RatchetTrend::New
        ));
        assert!(matches!(
            ratchet_trend(
                CmpOp::Le,
                false,
                Prior::Existing {
                    base_pass: false,
                    order: CmpOrder::Equal
                }
            ),
            RatchetTrend::Unchanged
        ));
        assert!(matches!(
            ratchet_trend(
                CmpOp::Le,
                false,
                Prior::Existing {
                    base_pass: false,
                    order: CmpOrder::Less
                }
            ),
            RatchetTrend::Improved
        ));
        assert!(matches!(
            ratchet_trend(
                CmpOp::Le,
                false,
                Prior::Existing {
                    base_pass: false,
                    order: CmpOrder::Greater
                }
            ),
            RatchetTrend::Regressed
        ));
        assert!(matches!(
            ratchet_trend(
                CmpOp::Ge,
                false,
                Prior::Existing {
                    base_pass: false,
                    order: CmpOrder::Greater
                }
            ),
            RatchetTrend::Improved
        ));
        assert!(matches!(
            ratchet_trend(
                CmpOp::Ge,
                false,
                Prior::Existing {
                    base_pass: false,
                    order: CmpOrder::Less
                }
            ),
            RatchetTrend::Regressed
        ));
        // eq/ne flips
        assert!(matches!(
            ratchet_trend(
                CmpOp::Eq,
                true,
                Prior::Existing {
                    base_pass: false,
                    order: CmpOrder::Greater
                }
            ),
            RatchetTrend::Improved
        ));
        assert!(matches!(
            ratchet_trend(
                CmpOp::Ne,
                false,
                Prior::Existing {
                    base_pass: true,
                    order: CmpOrder::Less
                }
            ),
            RatchetTrend::Regressed
        ));
        assert!(matches!(
            ratchet_trend(
                CmpOp::Ne,
                true,
                Prior::Existing {
                    base_pass: true,
                    order: CmpOrder::Greater
                }
            ),
            RatchetTrend::Unchanged
        ));
        assert!(matches!(
            ratchet_trend(
                CmpOp::Eq,
                false,
                Prior::Existing {
                    base_pass: false,
                    order: CmpOrder::Less
                }
            ),
            RatchetTrend::Unchanged
        ));
    }

    #[test]
    fn decision_enforces_no_rebound_and_legacy_regression_rules() {
        // 40 -> 35 under le 30: improved legacy debt -> LegacyInfo
        let d_35 = ratchet_decision(
            CmpOp::Le,
            false,
            Prior::Existing {
                base_pass: false,
                order: CmpOrder::Less,
            },
            true,
            true,
        );
        assert!(matches!(d_35.trend, RatchetTrend::Improved));
        assert!(matches!(d_35.debt, RatchetDebt::Improved));
        assert!(d_35.remaining_debt);
        assert!(!d_35.regression);
        assert!(d_35.legacy_debt_allowed);
        assert!(matches!(d_35.action, RatchetAction::LegacyInfo));

        // 35 -> 38 under le 30: regressed legacy debt loses legacy even if deny_regression=false
        let d_38 = ratchet_decision(
            CmpOp::Le,
            false,
            Prior::Existing {
                base_pass: false,
                order: CmpOrder::Greater,
            },
            true,
            false,
        );
        assert!(matches!(d_38.trend, RatchetTrend::Regressed));
        assert!(matches!(d_38.debt, RatchetDebt::Regressed));
        assert!(d_38.remaining_debt);
        assert!(d_38.regression);
        assert!(!d_38.legacy_debt_allowed);
        assert!(matches!(d_38.action, RatchetAction::Violation));

        // 20 -> 25 under le 30: both compliant, regressed -> Violation iff deny_regression
        let d_25_deny = ratchet_decision(
            CmpOp::Le,
            true,
            Prior::Existing {
                base_pass: true,
                order: CmpOrder::Greater,
            },
            true,
            true,
        );
        assert!(matches!(d_25_deny.debt, RatchetDebt::None));
        assert!(d_25_deny.regression);
        assert!(matches!(d_25_deny.action, RatchetAction::Violation));

        let d_25_allow = ratchet_decision(
            CmpOp::Le,
            true,
            Prior::Existing {
                base_pass: true,
                order: CmpOrder::Greater,
            },
            true,
            false,
        );
        assert!(matches!(d_25_allow.action, RatchetAction::Pass));

        // 40 -> 30 under le 30: resolved debt
        let d_30 = ratchet_decision(
            CmpOp::Le,
            true,
            Prior::Existing {
                base_pass: false,
                order: CmpOrder::Less,
            },
            true,
            true,
        );
        assert!(matches!(d_30.debt, RatchetDebt::Resolved));
        assert!(!d_30.remaining_debt);
        assert!(matches!(d_30.action, RatchetAction::Pass));

        // New failing subject: new debt -> Violation even if allow_legacy=true
        let d_new = ratchet_decision(CmpOp::Le, false, Prior::New, true, true);
        assert!(matches!(d_new.debt, RatchetDebt::New));
        assert!(!d_new.legacy_debt_allowed);
        assert!(matches!(d_new.action, RatchetAction::Violation));
    }
}
