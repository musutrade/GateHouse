-- Formal specification and proofs for `gatehouse_verified_kernels::lease`.
-- Proves exact 8-field ownership agreement, strict-greater expiry
-- (`now > expires_at`; equality `now == expires_at` is NOT expired),
-- live-holder and unknown-identity preservation, report-directory acquire
-- rejection, report-directory expiry independence during cleanup, and exact
-- bidirectional reclaim iff invariants.
-- All theorems depend ONLY on pure Lean 4 kernel axioms
-- `{propext, Classical.choice, Quot.sound}`.

section LeaseProofs

open gatehouse_verified_kernels

theorem owner_fields_match_exact
    (fields : lease.OwnerFields) :
    lease.owner_fields_match fields =
      ok (decide (
        fields.owner_marker_matches = true ∧
        fields.schema_version_matches = true ∧
        fields.resource_id_matches = true ∧
        fields.project_identity_matches = true ∧
        fields.resource_kind_matches = true ∧
        fields.invocation_id_matches = true ∧
        fields.pid_matches = true ∧
        fields.process_start_identity_matches = true)) := by
  rcases fields with ⟨f1, f2, f3, f4, f5, f6, f7, f8⟩
  cases f1 <;> cases f2 <;> cases f3 <;> cases f4 <;>
    cases f5 <;> cases f6 <;> cases f7 <;> cases f8 <;>
    simp [lease.owner_fields_match, ok]

theorem lease_is_expired_exact
    (now expires_at : Std.U64) :
    lease.lease_is_expired now expires_at =
      ok (decide (expires_at < now)) := by
  unfold lease.lease_is_expired
  simp [gt_iff_lt, ok]

theorem lease_not_expired_at_equality
    (t : Std.U64) :
    lease.lease_is_expired t t = ok false := by
  unfold lease.lease_is_expired
  have hnotlt : ¬(t < t) := by
    intro h
    have : t.toNat < t.toNat := UInt64.lt_iff_toNat_lt.mp h
    omega
  simp [gt_iff_lt, hnotlt, ok]

theorem classify_lease_state_exact
    (now expires_at : Std.U64) (observation : lease.ProcessObservation) :
    lease.classify_lease_state now expires_at observation =
      ok (match observation with
          | lease.ProcessObservation.AliveSameIdentity => lease.LeaseState.Active
          | lease.ProcessObservation.AliveDifferentIdentity => lease.LeaseState.Stale
          | lease.ProcessObservation.AliveIdentityUnknown => lease.LeaseState.AliveIdentityUnknown
          | lease.ProcessObservation.Dead => lease.LeaseState.Stale
          | lease.ProcessObservation.Unknown =>
            if expires_at < now then lease.LeaseState.Stale else lease.LeaseState.Active) := by
  cases observation with
  | AliveSameIdentity => simp [lease.classify_lease_state, ok]
  | AliveDifferentIdentity => simp [lease.classify_lease_state, ok]
  | AliveIdentityUnknown => simp [lease.classify_lease_state, ok]
  | Dead => simp [lease.classify_lease_state, ok]
  | Unknown =>
    unfold lease.classify_lease_state
    rw [lease_is_expired_exact]
    by_cases hlt : expires_at < now <;> simp [hlt, bind, Except.bind, ok]

theorem classify_live_and_unknown_identity_preserved
    (now expires_at : Std.U64) :
    lease.classify_lease_state now expires_at lease.ProcessObservation.AliveSameIdentity =
      ok lease.LeaseState.Active ∧
    lease.classify_lease_state now expires_at lease.ProcessObservation.AliveIdentityUnknown =
      ok lease.LeaseState.AliveIdentityUnknown := by
  constructor <;> simp [lease.classify_lease_state, ok]

theorem decide_acquire_existing_exact
    (is_report_directory : Bool) (now expires_at : Std.U64)
    (observation : lease.ProcessObservation) (identity_proven : Bool) :
    lease.decide_acquire_existing is_report_directory now expires_at observation identity_proven =
      ok (if is_report_directory = true then
            lease.AcquireExistingDecision.RejectRetainedReport
          else
            match observation with
            | lease.ProcessObservation.AliveIdentityUnknown =>
                lease.AcquireExistingDecision.RejectOwnershipUncertain
            | lease.ProcessObservation.AliveSameIdentity =>
                lease.AcquireExistingDecision.RejectConflict
            | lease.ProcessObservation.AliveDifferentIdentity =>
                if identity_proven = true then
                  lease.AcquireExistingDecision.ReclaimStale
                else
                  lease.AcquireExistingDecision.RejectOwnershipUncertain
            | lease.ProcessObservation.Dead =>
                if identity_proven = true then
                  lease.AcquireExistingDecision.ReclaimStale
                else
                  lease.AcquireExistingDecision.RejectOwnershipUncertain
            | lease.ProcessObservation.Unknown =>
                if expires_at < now then
                  if identity_proven = true then
                    lease.AcquireExistingDecision.ReclaimStale
                  else
                    lease.AcquireExistingDecision.RejectOwnershipUncertain
                else
                  lease.AcquireExistingDecision.RejectConflict) := by
  cases is_report_directory with
  | true => simp [lease.decide_acquire_existing, ok]
  | false =>
    unfold lease.decide_acquire_existing
    simp only [Bool.false_eq_true, ↓reduceIte]
    rw [classify_lease_state_exact]
    cases observation with
    | AliveSameIdentity => simp [bind, Except.bind, ok]
    | AliveDifferentIdentity => cases identity_proven <;> simp [bind, Except.bind, ok]
    | AliveIdentityUnknown => simp [bind, Except.bind, ok]
    | Dead => cases identity_proven <;> simp [bind, Except.bind, ok]
    | Unknown =>
      by_cases hlt : expires_at < now <;> cases identity_proven <;>
        simp [hlt, bind, Except.bind, ok]

theorem acquire_existing_reclaim_iff
    (is_report_directory : Bool) (now expires_at : Std.U64)
    (observation : lease.ProcessObservation) (identity_proven : Bool) :
    lease.decide_acquire_existing is_report_directory now expires_at observation identity_proven =
      ok lease.AcquireExistingDecision.ReclaimStale ↔
    (is_report_directory = false ∧
     identity_proven = true ∧
     (observation = lease.ProcessObservation.Dead ∨
      observation = lease.ProcessObservation.AliveDifferentIdentity ∨
      (observation = lease.ProcessObservation.Unknown ∧ expires_at < now))) := by
  cases is_report_directory with
  | true => simp [lease.decide_acquire_existing, ok]
  | false =>
    unfold lease.decide_acquire_existing
    simp only [Bool.false_eq_true, ↓reduceIte]
    rw [classify_lease_state_exact]
    cases observation with
    | AliveSameIdentity => simp [bind, Except.bind, ok]
    | AliveDifferentIdentity => cases identity_proven <;> simp [bind, Except.bind, ok]
    | AliveIdentityUnknown => simp [bind, Except.bind, ok]
    | Dead => cases identity_proven <;> simp [bind, Except.bind, ok]
    | Unknown =>
      by_cases hlt : expires_at < now <;> cases identity_proven <;>
        simp [hlt, bind, Except.bind, ok]

theorem decide_cleanup_exact
    (guard : lease.ReportGuardState) (now expires_at : Std.U64)
    (observation : lease.ProcessObservation) (identity_proven : Bool) :
    lease.decide_cleanup guard now expires_at observation identity_proven =
      ok (match guard with
          | lease.ReportGuardState.GuardHeldByOther => lease.CleanupDecision.RetainActive
          | lease.ReportGuardState.GuardAcquired =>
            if identity_proven = false then
              lease.CleanupDecision.RetainReportOwnerUncertain
            else
              match observation with
              | lease.ProcessObservation.Dead => lease.CleanupDecision.ReclaimStale
              | lease.ProcessObservation.AliveDifferentIdentity => lease.CleanupDecision.ReclaimStale
              | lease.ProcessObservation.AliveSameIdentity => lease.CleanupDecision.RetainActive
              | lease.ProcessObservation.AliveIdentityUnknown =>
                  lease.CleanupDecision.RetainReportOwnerUncertain
              | lease.ProcessObservation.Unknown =>
                  lease.CleanupDecision.RetainReportOwnerUncertain
          | lease.ReportGuardState.NotReport =>
            match observation with
            | lease.ProcessObservation.AliveIdentityUnknown =>
                lease.CleanupDecision.RetainAliveIdentityUnknown
            | lease.ProcessObservation.AliveSameIdentity =>
                if identity_proven = true then
                  lease.CleanupDecision.RetainActive
                else
                  lease.CleanupDecision.RetainUnprovenIdentity false
            | lease.ProcessObservation.AliveDifferentIdentity =>
                if identity_proven = true then
                  lease.CleanupDecision.ReclaimStale
                else
                  lease.CleanupDecision.RetainUnprovenIdentity true
            | lease.ProcessObservation.Dead =>
                if identity_proven = true then
                  lease.CleanupDecision.ReclaimStale
                else
                  lease.CleanupDecision.RetainUnprovenIdentity true
            | lease.ProcessObservation.Unknown =>
                if expires_at < now then
                  if identity_proven = true then
                    lease.CleanupDecision.ReclaimStale
                  else
                    lease.CleanupDecision.RetainUnprovenIdentity true
                else if identity_proven = true then
                  lease.CleanupDecision.RetainActive
                else
                  lease.CleanupDecision.RetainUnprovenIdentity false) := by
  cases guard with
  | GuardHeldByOther => simp [lease.decide_cleanup, ok]
  | GuardAcquired =>
    cases identity_proven <;> cases observation <;> simp [lease.decide_cleanup, ok]
  | NotReport =>
    unfold lease.decide_cleanup
    rw [classify_lease_state_exact]
    cases observation with
    | AliveSameIdentity => cases identity_proven <;> simp [bind, Except.bind, ok]
    | AliveDifferentIdentity => cases identity_proven <;> simp [bind, Except.bind, ok]
    | AliveIdentityUnknown => simp [bind, Except.bind, ok]
    | Dead => cases identity_proven <;> simp [bind, Except.bind, ok]
    | Unknown =>
      by_cases hlt : expires_at < now <;> cases identity_proven <;>
        simp [hlt, bind, Except.bind, ok]

theorem cleanup_report_ignores_expiry
    (guard : lease.ReportGuardState)
    (hrep : guard = lease.ReportGuardState.GuardHeldByOther ∨
            guard = lease.ReportGuardState.GuardAcquired)
    (now expires_at now' expires_at' : Std.U64)
    (observation : lease.ProcessObservation) (identity_proven : Bool) :
    lease.decide_cleanup guard now expires_at observation identity_proven =
      lease.decide_cleanup guard now' expires_at' observation identity_proven := by
  rcases hrep with rfl | rfl <;>
    simp [decide_cleanup_exact]

theorem cleanup_reclaim_iff
    (guard : lease.ReportGuardState) (now expires_at : Std.U64)
    (observation : lease.ProcessObservation) (identity_proven : Bool) :
    lease.decide_cleanup guard now expires_at observation identity_proven =
      ok lease.CleanupDecision.ReclaimStale ↔
    (identity_proven = true ∧
     match guard with
     | lease.ReportGuardState.GuardHeldByOther => False
     | lease.ReportGuardState.GuardAcquired =>
         observation = lease.ProcessObservation.Dead ∨
         observation = lease.ProcessObservation.AliveDifferentIdentity
     | lease.ReportGuardState.NotReport =>
         observation = lease.ProcessObservation.Dead ∨
         observation = lease.ProcessObservation.AliveDifferentIdentity ∨
         (observation = lease.ProcessObservation.Unknown ∧ expires_at < now)) := by
  rw [decide_cleanup_exact]
  cases guard with
  | GuardHeldByOther => simp [ok]
  | GuardAcquired =>
    cases identity_proven <;> cases observation <;> simp [ok]
  | NotReport =>
    cases observation with
    | AliveSameIdentity => cases identity_proven <;> simp [ok]
    | AliveDifferentIdentity => cases identity_proven <;> simp [ok]
    | AliveIdentityUnknown => cases identity_proven <;> simp [ok]
    | Dead => cases identity_proven <;> simp [ok]
    | Unknown =>
      by_cases hlt : expires_at < now <;> cases identity_proven <;> simp [hlt, ok]

#print axioms owner_fields_match_exact
#print axioms lease_is_expired_exact
#print axioms lease_not_expired_at_equality
#print axioms classify_lease_state_exact
#print axioms classify_live_and_unknown_identity_preserved
#print axioms decide_acquire_existing_exact
#print axioms acquire_existing_reclaim_iff
#print axioms decide_cleanup_exact
#print axioms cleanup_report_ignores_expiry
#print axioms cleanup_reclaim_iff

end LeaseProofs
