//! Lease ownership verification, expiry classification, and report-directory
//! guard decision table.
//!
//! Encodes GateHouse's fail-closed resource-lease safety invariants:
//! - Ownership match requires all 8 recorded identity fields to agree; any
//!   single field mismatch fails ownership verification.
//! - Generic expiry uses strict inequality (`now > expires_at`): exact
//!   equality (`now == expires_at`) is NOT expired, distinguishing lease
//!   liveness from waiver expiry (`now >= expires_at`).
//! - A live holder with matching start identity is always `Active`, and a live
//!   holder whose start identity cannot be read is always preserved as
//!   `AliveIdentityUnknown` — expiry never overrides live or uncertain
//!   ownership.
//! - Report-directory leases are never reclaimed through generic acquire expiry
//!   fallback, and during operator cleanup they require both an acquired
//!   report-directory guard lock and proven owner termination (ignoring clock
//!   expiry).

/// Exact per-field agreement flags comparing a persisted lease record against
/// the expected owner record.
pub struct OwnerFields {
    pub owner_marker_matches: bool,
    pub schema_version_matches: bool,
    pub resource_id_matches: bool,
    pub project_identity_matches: bool,
    pub resource_kind_matches: bool,
    pub invocation_id_matches: bool,
    pub pid_matches: bool,
    pub process_start_identity_matches: bool,
}

/// Host process-liveness and start-identity observation for a lease holder PID.
pub enum ProcessObservation {
    /// Holder PID is alive and its start identity matches the lease record.
    AliveSameIdentity,
    /// Holder PID is alive, but its start identity differs (PID was reused).
    AliveDifferentIdentity,
    /// Holder PID is alive, but its start identity cannot be read (#311).
    AliveIdentityUnknown,
    /// Holder PID is confirmed not running (e.g. `ESRCH` or `pid == 0`).
    Dead,
    /// Host cannot determine whether the holder PID is running.
    Unknown,
}

/// Classified liveness/expiry state of an existing generic lease.
pub enum LeaseState {
    Active,
    Stale,
    AliveIdentityUnknown,
}

/// Authoritative decision when `ResourceLease::acquire` encounters an existing
/// lease marker file.
pub enum AcquireExistingDecision {
    RejectRetainedReport,
    RejectConflict,
    RejectOwnershipUncertain,
    ReclaimStale,
}

/// Cross-process report-directory guard state observed during operator cleanup.
pub enum ReportGuardState {
    /// Lease is not a report-directory lease.
    NotReport,
    /// Report-directory guard lock is currently held by another live process.
    GuardHeldByOther,
    /// Cleanup acquired the exclusive report-directory guard lock.
    GuardAcquired,
}

/// Authoritative cleanup disposition for a validated lease marker.
pub enum CleanupDecision {
    /// Active lease; keep marker without error.
    RetainActive,
    /// Live holder with unreadable start identity; retain and record uncertainty.
    RetainAliveIdentityUnknown,
    /// Lease lacks proven platform process identity; retain and record uncertainty.
    RetainUnprovenIdentity { stale: bool },
    /// Report-directory owner termination is unproven; retain and record uncertainty.
    RetainReportOwnerUncertain,
    /// Lease is proven stale with proven identity; eligible for reclaim.
    ReclaimStale,
}

/// Returns `true` iff every lease ownership field matches the expected owner.
pub fn owner_fields_match(fields: OwnerFields) -> bool {
    fields.owner_marker_matches
        && fields.schema_version_matches
        && fields.resource_id_matches
        && fields.project_identity_matches
        && fields.resource_kind_matches
        && fields.invocation_id_matches
        && fields.pid_matches
        && fields.process_start_identity_matches
}

/// Returns `true` iff `now` is strictly greater than `expires_at`.
///
/// Exact equality (`now == expires_at`) is NOT expired.
pub fn lease_is_expired(now: u64, expires_at: u64) -> bool {
    now > expires_at
}

/// Classifies a lease from clock timestamps and host process observation.
///
/// Live owners (`AliveSameIdentity`) remain `Active` and live owners with
/// unreadable start identity (`AliveIdentityUnknown`) remain
/// `AliveIdentityUnknown` even when `now > expires_at`. Clock expiry is
/// consulted only when process liveness is `Unknown`.
pub fn classify_lease_state(
    now: u64,
    expires_at: u64,
    observation: ProcessObservation,
) -> LeaseState {
    match observation {
        ProcessObservation::AliveSameIdentity => LeaseState::Active,
        ProcessObservation::AliveDifferentIdentity => LeaseState::Stale,
        ProcessObservation::AliveIdentityUnknown => LeaseState::AliveIdentityUnknown,
        ProcessObservation::Dead => LeaseState::Stale,
        ProcessObservation::Unknown => {
            if lease_is_expired(now, expires_at) {
                LeaseState::Stale
            } else {
                LeaseState::Active
            }
        }
    }
}

/// Decides whether an existing lease marker blocks acquisition or may be
/// reclaimed.
///
/// Retained report-directory markers are always rejected regardless of clock
/// expiry or process observation; stale non-report leases additionally require
/// proven platform process identity before reclamation.
pub fn decide_acquire_existing(
    is_report_directory: bool,
    now: u64,
    expires_at: u64,
    observation: ProcessObservation,
    identity_proven: bool,
) -> AcquireExistingDecision {
    if is_report_directory {
        return AcquireExistingDecision::RejectRetainedReport;
    }
    match classify_lease_state(now, expires_at, observation) {
        LeaseState::AliveIdentityUnknown => AcquireExistingDecision::RejectOwnershipUncertain,
        LeaseState::Active => AcquireExistingDecision::RejectConflict,
        LeaseState::Stale => {
            if identity_proven {
                AcquireExistingDecision::ReclaimStale
            } else {
                AcquireExistingDecision::RejectOwnershipUncertain
            }
        }
    }
}

/// Decides the operator cleanup disposition for a validated lease marker.
///
/// Report-directory leases ignore clock expiry: a held guard retains the lease
/// as active, and an acquired guard permits reclamation only when platform
/// process identity is proven and the owner is confirmed dead or PID-reused.
pub fn decide_cleanup(
    guard: ReportGuardState,
    now: u64,
    expires_at: u64,
    observation: ProcessObservation,
    identity_proven: bool,
) -> CleanupDecision {
    match guard {
        ReportGuardState::GuardHeldByOther => CleanupDecision::RetainActive,
        ReportGuardState::GuardAcquired => {
            if !identity_proven {
                return CleanupDecision::RetainReportOwnerUncertain;
            }
            match observation {
                ProcessObservation::Dead | ProcessObservation::AliveDifferentIdentity => {
                    CleanupDecision::ReclaimStale
                }
                ProcessObservation::AliveSameIdentity => CleanupDecision::RetainActive,
                ProcessObservation::AliveIdentityUnknown | ProcessObservation::Unknown => {
                    CleanupDecision::RetainReportOwnerUncertain
                }
            }
        }
        ReportGuardState::NotReport => match classify_lease_state(now, expires_at, observation) {
            LeaseState::AliveIdentityUnknown => CleanupDecision::RetainAliveIdentityUnknown,
            LeaseState::Stale => {
                if identity_proven {
                    CleanupDecision::ReclaimStale
                } else {
                    CleanupDecision::RetainUnprovenIdentity { stale: true }
                }
            }
            LeaseState::Active => {
                if identity_proven {
                    CleanupDecision::RetainActive
                } else {
                    CleanupDecision::RetainUnprovenIdentity { stale: false }
                }
            }
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn all_true_fields() -> OwnerFields {
        OwnerFields {
            owner_marker_matches: true,
            schema_version_matches: true,
            resource_id_matches: true,
            project_identity_matches: true,
            resource_kind_matches: true,
            invocation_id_matches: true,
            pid_matches: true,
            process_start_identity_matches: true,
        }
    }

    #[test]
    fn owner_fields_match_rejects_any_single_field_mismatch() {
        assert!(owner_fields_match(all_true_fields()));
        for field_idx in 0..8 {
            let mut f = all_true_fields();
            match field_idx {
                0 => f.owner_marker_matches = false,
                1 => f.schema_version_matches = false,
                2 => f.resource_id_matches = false,
                3 => f.project_identity_matches = false,
                4 => f.resource_kind_matches = false,
                5 => f.invocation_id_matches = false,
                6 => f.pid_matches = false,
                _ => f.process_start_identity_matches = false,
            }
            assert!(!owner_fields_match(f));
        }
    }

    #[test]
    fn expiry_is_strictly_greater_and_live_or_unknown_identity_preserved() {
        assert!(!lease_is_expired(100, 101));
        assert!(!lease_is_expired(100, 100));
        assert!(lease_is_expired(101, 100));
        assert!(!lease_is_expired(u64::MAX, u64::MAX));

        assert!(matches!(
            classify_lease_state(200, 100, ProcessObservation::AliveSameIdentity),
            LeaseState::Active
        ));
        assert!(matches!(
            classify_lease_state(200, 100, ProcessObservation::AliveIdentityUnknown),
            LeaseState::AliveIdentityUnknown
        ));
        assert!(matches!(
            classify_lease_state(50, 100, ProcessObservation::AliveDifferentIdentity),
            LeaseState::Stale
        ));
        assert!(matches!(
            classify_lease_state(50, 100, ProcessObservation::Dead),
            LeaseState::Stale
        ));
        assert!(matches!(
            classify_lease_state(100, 100, ProcessObservation::Unknown),
            LeaseState::Active
        ));
        assert!(matches!(
            classify_lease_state(101, 100, ProcessObservation::Unknown),
            LeaseState::Stale
        ));
    }

    #[test]
    fn acquire_and_cleanup_enforce_report_guard_and_identity_proof() {
        // Report directory markers are never reclaimed during acquire.
        assert!(matches!(
            decide_acquire_existing(true, 999, 0, ProcessObservation::Dead, true),
            AcquireExistingDecision::RejectRetainedReport
        ));
        // Generic acquire decisions.
        assert!(matches!(
            decide_acquire_existing(
                false,
                999,
                0,
                ProcessObservation::AliveIdentityUnknown,
                true
            ),
            AcquireExistingDecision::RejectOwnershipUncertain
        ));
        assert!(matches!(
            decide_acquire_existing(false, 100, 100, ProcessObservation::Unknown, true),
            AcquireExistingDecision::RejectConflict
        ));
        assert!(matches!(
            decide_acquire_existing(false, 101, 100, ProcessObservation::Unknown, false),
            AcquireExistingDecision::RejectOwnershipUncertain
        ));
        assert!(matches!(
            decide_acquire_existing(false, 101, 100, ProcessObservation::Unknown, true),
            AcquireExistingDecision::ReclaimStale
        ));

        // Cleanup report-directory guard decisions ignore clock expiry.
        assert!(matches!(
            decide_cleanup(
                ReportGuardState::GuardHeldByOther,
                999,
                0,
                ProcessObservation::Dead,
                true
            ),
            CleanupDecision::RetainActive
        ));
        assert!(matches!(
            decide_cleanup(
                ReportGuardState::GuardAcquired,
                999,
                0,
                ProcessObservation::Dead,
                false
            ),
            CleanupDecision::RetainReportOwnerUncertain
        ));
        assert!(matches!(
            decide_cleanup(
                ReportGuardState::GuardAcquired,
                999,
                0,
                ProcessObservation::Unknown,
                true
            ),
            CleanupDecision::RetainReportOwnerUncertain
        ));
        assert!(matches!(
            decide_cleanup(
                ReportGuardState::GuardAcquired,
                999,
                0,
                ProcessObservation::AliveIdentityUnknown,
                true
            ),
            CleanupDecision::RetainReportOwnerUncertain
        ));
        assert!(matches!(
            decide_cleanup(
                ReportGuardState::GuardAcquired,
                999,
                0,
                ProcessObservation::AliveSameIdentity,
                true
            ),
            CleanupDecision::RetainActive
        ));
        assert!(matches!(
            decide_cleanup(
                ReportGuardState::GuardAcquired,
                0,
                999,
                ProcessObservation::Dead,
                true
            ),
            CleanupDecision::ReclaimStale
        ));
        assert!(matches!(
            decide_cleanup(
                ReportGuardState::GuardAcquired,
                0,
                999,
                ProcessObservation::AliveDifferentIdentity,
                true
            ),
            CleanupDecision::ReclaimStale
        ));

        // Cleanup non-report decisions.
        assert!(matches!(
            decide_cleanup(
                ReportGuardState::NotReport,
                999,
                0,
                ProcessObservation::AliveIdentityUnknown,
                true
            ),
            CleanupDecision::RetainAliveIdentityUnknown
        ));
        assert!(matches!(
            decide_cleanup(
                ReportGuardState::NotReport,
                101,
                100,
                ProcessObservation::Unknown,
                false
            ),
            CleanupDecision::RetainUnprovenIdentity { stale: true }
        ));
        assert!(matches!(
            decide_cleanup(
                ReportGuardState::NotReport,
                100,
                100,
                ProcessObservation::Unknown,
                false
            ),
            CleanupDecision::RetainUnprovenIdentity { stale: false }
        ));
        assert!(matches!(
            decide_cleanup(
                ReportGuardState::NotReport,
                100,
                100,
                ProcessObservation::Unknown,
                true
            ),
            CleanupDecision::RetainActive
        ));
        assert!(matches!(
            decide_cleanup(
                ReportGuardState::NotReport,
                101,
                100,
                ProcessObservation::Unknown,
                true
            ),
            CleanupDecision::ReclaimStale
        ));
    }
}
