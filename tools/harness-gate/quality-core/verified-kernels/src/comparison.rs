//! Exact nonnegative fraction and threshold comparison kernel.
//!
//! Never uses floating-point arithmetic. Exact `u64` fractions are compared via
//! `u128` cross-multiplication (mathematically overflow-free for all `u64`
//! inputs, since `(2^64 - 1)^2 < 2^128`) and fail closed (`None`) on any zero
//! denominator.

/// Total ordering outcome for exact numeric comparisons.
pub enum CmpOrder {
    Less,
    Equal,
    Greater,
}

/// Supported threshold comparison operators.
pub enum CmpOp {
    Lt,
    Le,
    Eq,
    Ne,
    Ge,
    Gt,
}

/// Evaluates a threshold comparison operator on an ordering outcome.
pub fn eval_cmp_op(order: CmpOrder, op: CmpOp) -> bool {
    match op {
        CmpOp::Lt => matches!(order, CmpOrder::Less),
        CmpOp::Le => matches!(order, CmpOrder::Less | CmpOrder::Equal),
        CmpOp::Eq => matches!(order, CmpOrder::Equal),
        CmpOp::Ne => matches!(order, CmpOrder::Less | CmpOrder::Greater),
        CmpOp::Ge => matches!(order, CmpOrder::Greater | CmpOrder::Equal),
        CmpOp::Gt => matches!(order, CmpOrder::Greater),
    }
}

/// Orders two canonical big-endian unsigned digit vectors (without leading
/// zeros) from their lengths and lexicographical order.
pub fn order_from_len_and_lex(lhs_len: u64, rhs_len: u64, lex: CmpOrder) -> CmpOrder {
    if lhs_len < rhs_len {
        CmpOrder::Less
    } else if lhs_len > rhs_len {
        CmpOrder::Greater
    } else {
        lex
    }
}

/// Compares two exact nonnegative fractions `obs_num / obs_den` and
/// `lim_num / lim_den`.
///
/// Fails closed with `None` if either denominator is `0`.
pub fn compare_fraction_u64(
    obs_num: u64,
    obs_den: u64,
    lim_num: u64,
    lim_den: u64,
) -> Option<CmpOrder> {
    if obs_den == 0 || lim_den == 0 {
        return None;
    }
    let lhs = (obs_num as u128) * (lim_den as u128);
    let rhs = (lim_num as u128) * (obs_den as u128);
    if lhs < rhs {
        Some(CmpOrder::Less)
    } else if lhs > rhs {
        Some(CmpOrder::Greater)
    } else {
        Some(CmpOrder::Equal)
    }
}

/// Evaluates `(obs_num / obs_den) <op> (lim_num / lim_den)`.
///
/// Fails closed with `None` if either denominator is `0`.
#[allow(clippy::manual_map)] // Explicit match avoids closure extraction in cargo-hax.
pub fn check_fraction_threshold(
    obs_num: u64,
    obs_den: u64,
    op: CmpOp,
    lim_num: u64,
    lim_den: u64,
) -> Option<bool> {
    match compare_fraction_u64(obs_num, obs_den, lim_num, lim_den) {
        Some(order) => Some(eval_cmp_op(order, op)),
        None => None,
    }
}

/// Validates that a `Ratio` metric has a positive total and `covered <= total`.
pub fn ratio_within_total(covered: u64, total: u64) -> bool {
    if total == 0 {
        return false;
    }
    if covered > total {
        return false;
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_zero_denominator() {
        assert!(compare_fraction_u64(1, 0, 1, 1).is_none());
        assert!(compare_fraction_u64(1, 1, 1, 0).is_none());
        assert!(check_fraction_threshold(1, 0, CmpOp::Ge, 1, 1).is_none());
    }

    #[test]
    fn exact_boundary_and_u64_max_no_overflow() {
        assert!(matches!(
            compare_fraction_u64(4, 5, 80, 100),
            Some(CmpOrder::Equal)
        ));
        assert!(matches!(
            compare_fraction_u64(79, 100, 4, 5),
            Some(CmpOrder::Less)
        ));
        assert!(matches!(
            compare_fraction_u64(81, 100, 4, 5),
            Some(CmpOrder::Greater)
        ));
        assert!(matches!(
            compare_fraction_u64(u64::MAX, u64::MAX, 1, 1),
            Some(CmpOrder::Equal)
        ));
        assert!(matches!(
            compare_fraction_u64(u64::MAX - 1, u64::MAX, 1, 1),
            Some(CmpOrder::Less)
        ));
        assert_eq!(
            check_fraction_threshold(u64::MAX, 1, CmpOp::Gt, u64::MAX - 1, 1),
            Some(true)
        );
    }

    #[test]
    fn operator_complements_and_len_lex_order() {
        for make_order in [|| CmpOrder::Less, || CmpOrder::Equal, || CmpOrder::Greater] {
            assert_eq!(
                eval_cmp_op(make_order(), CmpOp::Lt),
                !eval_cmp_op(make_order(), CmpOp::Ge)
            );
            assert_eq!(
                eval_cmp_op(make_order(), CmpOp::Le),
                !eval_cmp_op(make_order(), CmpOp::Gt)
            );
            assert_eq!(
                eval_cmp_op(make_order(), CmpOp::Eq),
                !eval_cmp_op(make_order(), CmpOp::Ne)
            );
        }
        assert!(matches!(
            order_from_len_and_lex(2, 3, CmpOrder::Greater),
            CmpOrder::Less
        ));
        assert!(matches!(
            order_from_len_and_lex(3, 2, CmpOrder::Less),
            CmpOrder::Greater
        ));
        assert!(matches!(
            order_from_len_and_lex(3, 3, CmpOrder::Less),
            CmpOrder::Less
        ));
    }

    #[test]
    fn ratio_bounds_checked() {
        assert!(!ratio_within_total(0, 0));
        assert!(ratio_within_total(0, 1));
        assert!(ratio_within_total(5, 5));
        assert!(!ratio_within_total(6, 5));
    }
}
