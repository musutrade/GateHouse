//! Signed adapter request time-window bounds and one-time nonce consumption
//! kernel.
//!
//! Encodes GateHouse's fail-closed adapter admission invariants:
//! - Saturating arithmetic bounds for `issued_at_ms`, `expires_at_ms`,
//!   `now_ms`, `clock_skew_ms`, and optional `max_age_ms` are evaluated using
//!   exact overflow-free `u128` sums (never wrapping at `u64::MAX` and never
//!   underflowing at `0`).
//! - Time-window boundaries explicitly preserve **inclusive `==` semantics**
//!   (`issued_at_ms <= now_ms.saturating_add(skew_ms)`,
//!   `expires_at_ms >= now_ms.saturating_sub(skew_ms)`, and
//!   `expires_at_ms - issued_at_ms <= max_age_ms`), distinct from waiver
//!   expiry's strict `<`.
//! - Nonce retention uses inclusive `accepted_until_ms >= now_ms`, ensuring a
//!   claimed nonce stays blocked across the entire accepted window including
//!   exact equality `now_ms == expires_at_ms.saturating_add(skew_ms)` and
//!   saturation at `u64::MAX`.
//! - Duplicate nonces and replay-ledger scope changes are rejected fail-closed.

/// Authoritative decision for an adapter request's validity time window.
pub enum TimeWindowDecision {
    Valid,
    InvalidWindow,
    IssuedInFuture,
    Expired,
    ExceedsMaxAge,
}

/// Authoritative decision for claiming a one-time adapter request nonce within
/// a fixed replay scope.
pub enum NonceClaimDecision {
    Accept,
    ScopeMismatch,
    AlreadyUsed,
}

/// Computes the exact overflow-free sum `(a as u128) + (b as u128)` for any
/// two `u64` inputs using a 6-stage Kogge-Stone parallel prefix adder.
///
/// Every intermediate multiplication is strictly below `2^96 < 2^128`, so
/// extraction to Lean 4 proves both overflow-freedom and exact equality with
/// mathematical natural-number addition `a.toNat + b.toNat` without extending
/// the protected baseline prelude.
pub fn u64_add_u128(a: u64, b: u64) -> u128 {
    let x = a as u128;
    let y = b as u128;
    let p0 = x ^ y;
    let g0 = x & y;
    let g1 = g0 | (p0 & (g0 * 2u128));
    let p1 = p0 & (p0 * 2u128);
    let g2 = g1 | (p1 & (g1 * 4u128));
    let p2 = p1 & (p1 * 4u128);
    let g3 = g2 | (p2 & (g2 * 16u128));
    let p3 = p2 & (p2 * 16u128);
    let g4 = g3 | (p3 & (g3 * 256u128));
    let p4 = p3 & (p3 * 256u128);
    let g5 = g4 | (p4 & (g4 * 65_536u128));
    let p5 = p4 & (p4 * 65_536u128);
    let g6 = g5 | (p5 & (g5 * 4_294_967_296u128));
    p0 ^ (g6 * 2u128)
}

/// Computes the saturating `u64` retention deadline
/// `expires_at_ms.saturating_add(skew_ms)`, returned as a `u128` proven to lie
/// in `[0, u64::MAX]`.
pub fn accepted_until_u128(expires_at_ms: u64, skew_ms: u64) -> u128 {
    let sum = u64_add_u128(expires_at_ms, skew_ms);
    if sum > 18_446_744_073_709_551_615u128 {
        18_446_744_073_709_551_615u128
    } else {
        sum
    }
}

/// Evaluates whether an adapter request's `(issued_at_ms, expires_at_ms)` time
/// window is valid at `now_ms` under `skew_ms` and optional `max_age_ms`.
///
/// Exact boundary equality (`issued == now + skew`, `expires == now - skew`,
/// `expires - issued == max_age`) is accepted (inclusive `==`), while
/// `expires <= issued` is rejected as `InvalidWindow`.
pub fn evaluate_time_window(
    issued_at_ms: u64,
    expires_at_ms: u64,
    now_ms: u64,
    skew_ms: u64,
    max_age_ms: Option<u64>,
) -> TimeWindowDecision {
    if expires_at_ms <= issued_at_ms {
        return TimeWindowDecision::InvalidWindow;
    }
    if (issued_at_ms as u128) > u64_add_u128(now_ms, skew_ms) {
        return TimeWindowDecision::IssuedInFuture;
    }
    if u64_add_u128(expires_at_ms, skew_ms) < (now_ms as u128) {
        return TimeWindowDecision::Expired;
    }
    if let Some(limit_ms) = max_age_ms {
        if (expires_at_ms as u128) > u64_add_u128(issued_at_ms, limit_ms) {
            return TimeWindowDecision::ExceedsMaxAge;
        }
    }
    TimeWindowDecision::Valid
}

/// Returns `true` iff a claimed nonce with retention deadline
/// `accepted_until_ms` must still be retained at `now_ms`.
///
/// Enforces inclusive `==` retention: at `now_ms == accepted_until_ms`, the
/// nonce is still retained and cannot be replayed.
pub fn nonce_is_retained(accepted_until_ms: u64, now_ms: u64) -> bool {
    accepted_until_ms >= now_ms
}

/// Evaluates whether a nonce claim is accepted within a fixed replay scope.
///
/// Rejects scope drift first, then active in-memory duplicates (inclusive of
/// `accepted_until_ms == now_ms`), then durable ledger duplicates.
pub fn evaluate_nonce_claim(
    scope_matches: bool,
    existing_accepted_until_ms: Option<u64>,
    now_ms: u64,
    ledger_duplicate: bool,
) -> NonceClaimDecision {
    if !scope_matches {
        return NonceClaimDecision::ScopeMismatch;
    }
    if let Some(accepted_until_ms) = existing_accepted_until_ms {
        if nonce_is_retained(accepted_until_ms, now_ms) {
            return NonceClaimDecision::AlreadyUsed;
        }
    }
    if ledger_duplicate {
        NonceClaimDecision::AlreadyUsed
    } else {
        NonceClaimDecision::Accept
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn u64_add_u128_and_accepted_until_match_exact_and_saturating_math() {
        let samples = [
            0u64,
            1,
            2,
            30_000,
            u32::MAX as u64,
            (u32::MAX as u64) + 1,
            u64::MAX / 2,
            u64::MAX - 1,
            u64::MAX,
        ];
        for &a in &samples {
            for &b in &samples {
                assert_eq!(u64_add_u128(a, b), (a as u128) + (b as u128));
                assert_eq!(accepted_until_u128(a, b), a.saturating_add(b) as u128);
            }
        }
    }

    #[test]
    fn time_window_enforces_inclusive_boundaries_and_saturation() {
        // Invalid window: expires <= issued
        assert!(matches!(
            evaluate_time_window(100, 100, 100, 30, Some(1000)),
            TimeWindowDecision::InvalidWindow
        ));
        assert!(matches!(
            evaluate_time_window(101, 100, 100, 30, Some(1000)),
            TimeWindowDecision::InvalidWindow
        ));

        // Inclusive upper bound on issued: issued == now + skew is Valid; +1 is IssuedInFuture.
        assert!(matches!(
            evaluate_time_window(130, 200, 100, 30, Some(1000)),
            TimeWindowDecision::Valid
        ));
        assert!(matches!(
            evaluate_time_window(131, 200, 100, 30, Some(1000)),
            TimeWindowDecision::IssuedInFuture
        ));

        // Inclusive lower bound on expires: expires == now - skew is Valid; -1 is Expired.
        assert!(matches!(
            evaluate_time_window(50, 70, 100, 30, Some(1000)),
            TimeWindowDecision::Valid
        ));
        assert!(matches!(
            evaluate_time_window(50, 69, 100, 30, Some(1000)),
            TimeWindowDecision::Expired
        ));

        // Inclusive max_age bound: expires - issued == max_age is Valid; +1 is ExceedsMaxAge.
        assert!(matches!(
            evaluate_time_window(100, 200, 150, 30, Some(100)),
            TimeWindowDecision::Valid
        ));
        assert!(matches!(
            evaluate_time_window(100, 201, 150, 30, Some(100)),
            TimeWindowDecision::ExceedsMaxAge
        ));
        assert!(matches!(
            evaluate_time_window(100, 201, 150, 30, None),
            TimeWindowDecision::Valid
        ));

        // Saturation at u64::MAX and 0 never wraps.
        assert!(matches!(
            evaluate_time_window(u64::MAX - 1, u64::MAX, u64::MAX - 5, 30, Some(1000)),
            TimeWindowDecision::Valid
        ));
        assert!(matches!(
            evaluate_time_window(0, 1, 10, 30, Some(1000)),
            TimeWindowDecision::Valid
        ));
    }

    #[test]
    fn nonce_retention_and_claim_reject_duplicates_and_scope_drift() {
        assert!(nonce_is_retained(131_000, 131_000));
        assert!(!nonce_is_retained(131_000, 131_001));
        assert!(nonce_is_retained(u64::MAX, u64::MAX));

        assert!(matches!(
            evaluate_nonce_claim(false, None, 100, false),
            NonceClaimDecision::ScopeMismatch
        ));
        assert!(matches!(
            evaluate_nonce_claim(true, Some(100), 100, false),
            NonceClaimDecision::AlreadyUsed
        ));
        assert!(matches!(
            evaluate_nonce_claim(true, Some(99), 100, false),
            NonceClaimDecision::Accept
        ));
        assert!(matches!(
            evaluate_nonce_claim(true, Some(99), 100, true),
            NonceClaimDecision::AlreadyUsed
        ));
        assert!(matches!(
            evaluate_nonce_claim(true, None, 100, true),
            NonceClaimDecision::AlreadyUsed
        ));
        assert!(matches!(
            evaluate_nonce_claim(true, None, 100, false),
            NonceClaimDecision::Accept
        ));
    }
}
