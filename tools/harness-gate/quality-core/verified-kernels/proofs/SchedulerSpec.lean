-- Formal specification and proofs for `gatehouse_verified_kernels::scheduler`.
-- Proves exact bidirectional (`↔`) specifications and trace safety invariants:
-- - Dispatch eligibility (`evaluate_dispatch` / `can_dispatch_node`) requires:
--   `Pending` state, `unmet_deps = 0`, `!cancelled`, and `running_count < max_parallel`
-- - Strict concurrency upper bound (`running_count.toNat + 1 ≤ max_parallel.toNat`)
-- - At-most-once dispatch per node across arbitrary finite transition traces
-- - Failure/cancel/skip blocks pending descendants (`Skipped`)
-- - Cancellation stops dispatch and transitions pending nodes to `Cancelled`
-- - Built-in node waiver boundary (`is_builtin = true` forbids any waiver)
--   and single-waiver-per-step policy (`total > 1` rejected as ambiguous).
-- All theorems depend ONLY on pure Lean 4 kernel axioms
-- `{propext, Classical.choice, Quot.sound}`.

section SchedulerProofs

open gatehouse_verified_kernels

private theorem sched_u64_zero_toNat : (0#u64).toNat = 0 := rfl
private theorem sched_u64_one_toNat : (1#u64).toNat = 1 := rfl

private theorem sched_u64_eq_of_toNat_eq {a b : Std.U64} (h : a.toNat = b.toNat) : a = b :=
  UInt64.toBitVec_inj.mp (BitVec.eq_of_toNat_eq h)

theorem evaluate_dispatch_allow_iff
    (state : scheduler.SchedulerNodeState) (unmet_deps : Std.U64)
    (cancelled : Bool) (running_count max_parallel : Std.U64) :
    scheduler.evaluate_dispatch state unmet_deps cancelled running_count max_parallel =
      ok scheduler.DispatchVerdict.AllowDispatch ↔
      (cancelled = false ∧
       state = scheduler.SchedulerNodeState.Pending ∧
       unmet_deps = 0#u64 ∧
       0 < max_parallel.toNat ∧
       running_count.toNat < max_parallel.toNat) := by
  unfold scheduler.evaluate_dispatch
  cases cancelled with
  | true => simp [ok]
  | false =>
    cases state with
    | Pending =>
      simp only [Bool.false_eq_true, ↓reduceIte, bind, Except.bind, ok, true_and]
      by_cases hu : unmet_deps = 0
      · by_cases hmp : max_parallel = 0
        · have hz : (0 : Std.U64).toNat = 0 := rfl
          simp only [hu, hmp]
          constructor
          · intro h; simp at h
          · rintro ⟨_, hpos, _⟩; omega
        · have hpos : 0 < max_parallel.toNat := by
            have hne0 : max_parallel.toNat ≠ 0 := fun h =>
              hmp (sched_u64_eq_of_toNat_eq (h.trans sched_u64_zero_toNat.symm))
            omega
          by_cases hrun : running_count >= max_parallel
          · have hge : max_parallel.toNat ≤ running_count.toNat :=
              UInt64.le_iff_toNat_le.mp hrun
            simp [hu, hmp, hrun]
            omega
          · have hlt : running_count.toNat < max_parallel.toNat := by
              have : ¬ max_parallel.toNat ≤ running_count.toNat :=
                fun h => hrun (UInt64.le_iff_toNat_le.mpr h)
              omega
            simp [hu, hmp, hrun, hpos, hlt]
      · simp [hu]
    | Running | Passed | Failed | Cancelled | Skipped =>
      simp [bind, Except.bind, ok]

theorem can_dispatch_node_iff
    (state : scheduler.SchedulerNodeState) (unmet_deps : Std.U64)
    (cancelled : Bool) (running_count max_parallel : Std.U64) :
    scheduler.can_dispatch_node state unmet_deps cancelled running_count max_parallel = ok true ↔
      (cancelled = false ∧
       state = scheduler.SchedulerNodeState.Pending ∧
       unmet_deps = 0#u64 ∧
       0 < max_parallel.toNat ∧
       running_count.toNat < max_parallel.toNat) := by
  have h1 := evaluate_dispatch_allow_iff state unmet_deps cancelled running_count max_parallel
  rw [← h1]
  unfold scheduler.can_dispatch_node
  cases h : scheduler.evaluate_dispatch state unmet_deps cancelled running_count max_parallel with
  | error e =>
    cases e
    simp [bind, Except.bind, ok]
  | ok dv =>
    cases dv <;> simp [bind, Except.bind, ok]

theorem dispatch_concurrency_upper_bound
    (state : scheduler.SchedulerNodeState) (unmet_deps : Std.U64)
    (cancelled : Bool) (running_count max_parallel : Std.U64)
    (hallow : scheduler.can_dispatch_node state unmet_deps cancelled running_count max_parallel = ok true) :
    running_count.toNat + 1 ≤ max_parallel.toNat ∧
    unmet_deps = 0#u64 ∧
    cancelled = false ∧
    state = scheduler.SchedulerNodeState.Pending := by
  have h := (can_dispatch_node_iff state unmet_deps cancelled running_count max_parallel).mp hallow
  rcases h with ⟨hc, hs, hu, _, hlt⟩
  exact ⟨by omega, hu, hc, hs⟩

theorem transition_on_dispatch_exact
    (state : scheduler.SchedulerNodeState) (unmet_deps : Std.U64)
    (cancelled : Bool) (running_count max_parallel : Std.U64) :
    (scheduler.transition_on_dispatch state unmet_deps cancelled running_count max_parallel =
      ok scheduler.SchedulerNodeState.Running ∧
      state = scheduler.SchedulerNodeState.Pending →
      scheduler.can_dispatch_node state unmet_deps cancelled running_count max_parallel = ok true) ∧
    (state ≠ scheduler.SchedulerNodeState.Pending →
      scheduler.transition_on_dispatch state unmet_deps cancelled running_count max_parallel = ok state) := by
  constructor
  · rintro ⟨htr, hpend⟩
    subst hpend
    unfold scheduler.transition_on_dispatch at htr
    cases hc : scheduler.can_dispatch_node scheduler.SchedulerNodeState.Pending
        unmet_deps cancelled running_count max_parallel with
    | error e =>
      cases e
      simp [hc, bind, Except.bind, ok] at htr
    | ok b =>
      cases b with
      | true => rfl
      | false => simp [hc, bind, Except.bind, ok] at htr
  · intro hne
    cases state with
    | Pending => exact absurd rfl hne
    | Running | Passed | Failed | Cancelled | Skipped =>
      simp [scheduler.transition_on_dispatch, ok]

theorem transition_on_completion_exact
    (state : scheduler.SchedulerNodeState) (outcome : scheduler.CompletionInput)
    (waiver_applied : Bool) :
    scheduler.transition_on_completion state outcome waiver_applied =
      ok (match state with
          | scheduler.SchedulerNodeState.Running =>
            match outcome with
            | scheduler.CompletionInput.Passed => scheduler.SchedulerNodeState.Passed
            | scheduler.CompletionInput.Failed =>
                if waiver_applied = true then scheduler.SchedulerNodeState.Passed
                else scheduler.SchedulerNodeState.Failed
            | scheduler.CompletionInput.Cancelled => scheduler.SchedulerNodeState.Cancelled
          | other => other) := by
  cases state <;> cases outcome <;> cases waiver_applied <;>
    simp [scheduler.transition_on_completion, ok]

theorem should_block_descendant_iff
    (ancestor_state descendant_state : scheduler.SchedulerNodeState) :
    scheduler.should_block_descendant ancestor_state descendant_state = ok true ↔
      (descendant_state = scheduler.SchedulerNodeState.Pending ∧
       (ancestor_state = scheduler.SchedulerNodeState.Failed ∨
        ancestor_state = scheduler.SchedulerNodeState.Cancelled ∨
        ancestor_state = scheduler.SchedulerNodeState.Skipped)) := by
  cases ancestor_state <;> cases descendant_state <;>
    simp [scheduler.should_block_descendant, bind, Except.bind, ok]

theorem transition_descendant_blocks_on_failure
    (ancestor_state descendant_state : scheduler.SchedulerNodeState) :
    scheduler.transition_descendant_on_ancestor ancestor_state descendant_state =
      ok (match descendant_state with
          | scheduler.SchedulerNodeState.Pending =>
            match ancestor_state with
            | scheduler.SchedulerNodeState.Failed
            | scheduler.SchedulerNodeState.Cancelled
            | scheduler.SchedulerNodeState.Skipped => scheduler.SchedulerNodeState.Skipped
            | _ => scheduler.SchedulerNodeState.Pending
          | other => other) := by
  cases ancestor_state <;> cases descendant_state <;>
    simp [scheduler.transition_descendant_on_ancestor, scheduler.should_block_descendant,
          bind, Except.bind, ok]

theorem transition_on_cancel_stops_pending
    (state : scheduler.SchedulerNodeState) :
    scheduler.transition_on_cancel state =
      ok (match state with
          | scheduler.SchedulerNodeState.Pending => scheduler.SchedulerNodeState.Cancelled
          | other => other) ∧
    (∀ unmet running max_p,
      scheduler.can_dispatch_node state unmet true running max_p = ok false) := by
  constructor
  · cases state <;> simp [scheduler.transition_on_cancel, ok]
  · intro unmet running max_p
    simp [scheduler.can_dispatch_node, scheduler.evaluate_dispatch, bind, Except.bind, ok]

private theorem non_pending_stays_non_pending
    (s s' : scheduler.SchedulerNodeState)
    (hne : s ≠ scheduler.SchedulerNodeState.Pending)
    (hstep :
      (∃ unmet cancelled running max_p,
        scheduler.transition_on_dispatch s unmet cancelled running max_p = ok s') ∨
      (∃ outcome waived,
        scheduler.transition_on_completion s outcome waived = ok s') ∨
      (∃ anc,
        scheduler.transition_descendant_on_ancestor anc s = ok s') ∨
      (scheduler.transition_on_cancel s = ok s')) :
    s' ≠ scheduler.SchedulerNodeState.Pending := by
  rcases hstep with ⟨u, c, r, m, h⟩ | ⟨o, w, h⟩ | ⟨a, h⟩ | h
  · have := (transition_on_dispatch_exact s u c r m).2 hne
    rw [this] at h
    injection h with hs
    subst hs
    exact hne
  · rw [transition_on_completion_exact] at h
    injection h with hs
    subst hs
    cases s with
    | Pending => exact absurd rfl hne
    | Running =>
      cases o <;> cases w <;> simp
    | Passed | Failed | Cancelled | Skipped => simp
  · rw [transition_descendant_blocks_on_failure] at h
    injection h with hs
    subst hs
    cases s with
    | Pending => exact absurd rfl hne
    | Running | Passed | Failed | Cancelled | Skipped => simp
  · have hc := (transition_on_cancel_stops_pending s).1
    rw [hc] at h
    injection h with hs
    subst hs
    cases s with
    | Pending => exact absurd rfl hne
    | Running | Passed | Failed | Cancelled | Skipped => simp

theorem scheduler_trace_at_most_once_dispatch
    (states : List scheduler.SchedulerNodeState)
    (hstep : ∀ (i : Nat) (hi : i < states.length) (hi1 : i + 1 < states.length),
      (∃ unmet cancelled running max_p,
        scheduler.transition_on_dispatch (states[i]'hi) unmet cancelled running max_p =
          ok (states[i + 1]'hi1)) ∨
      (∃ outcome waived,
        scheduler.transition_on_completion (states[i]'hi) outcome waived =
          ok (states[i + 1]'hi1)) ∨
      (∃ anc,
        scheduler.transition_descendant_on_ancestor anc (states[i]'hi) =
          ok (states[i + 1]'hi1)) ∨
      (scheduler.transition_on_cancel (states[i]'hi) =
        ok (states[i + 1]'hi1))) :
    ∀ (i j : Nat) (hi : i < states.length) (hi1 : i + 1 < states.length)
      (hj : j < states.length) (hj1 : j + 1 < states.length),
      states[i]'hi = scheduler.SchedulerNodeState.Pending →
      states[i + 1]'hi1 = scheduler.SchedulerNodeState.Running →
      i < j →
      ¬ (states[j]'hj = scheduler.SchedulerNodeState.Pending ∧
         states[j + 1]'hj1 = scheduler.SchedulerNodeState.Running) := by
  intro i j _ hi1 hj _ _ hrun hij
  have hnonpend : ∀ (k : Nat) (hk : k < states.length), i + 1 ≤ k →
      states[k]'hk ≠ scheduler.SchedulerNodeState.Pending := by
    intro k hk hle
    induction k with
    | zero => omega
    | succ m ih =>
      by_cases hm : m = i
      · subst hm
        rw [hrun]
        intro h; cases h
      · have hprev := ih (by omega) (by omega)
        exact non_pending_stays_non_pending (states[m]'(by omega)) (states[m + 1]'hk)
          hprev (hstep m (by omega) hk)
  rintro ⟨hpj, _⟩
  exact hnonpend j hj (by omega) hpj

theorem evaluate_node_waiver_policy_exact
    (is_builtin : Bool) (total_step_waivers valid_step_waivers : Std.U64) :
    scheduler.evaluate_node_waiver_policy is_builtin total_step_waivers valid_step_waivers =
      ok (if is_builtin = true then
            if total_step_waivers ≠ 0#u64 then
              scheduler.NodeWaiverPolicy.BuiltinWaiverForbidden
            else
              scheduler.NodeWaiverPolicy.NoWaiver
          else if total_step_waivers = 0#u64 then
            scheduler.NodeWaiverPolicy.NoWaiver
          else if 1 < total_step_waivers.toNat then
            scheduler.NodeWaiverPolicy.AmbiguousMultipleWaivers
          else if valid_step_waivers = 1#u64 then
            scheduler.NodeWaiverPolicy.ApplyUniqueWaiver
          else
            scheduler.NodeWaiverPolicy.InvalidWaiver) := by
  unfold scheduler.evaluate_node_waiver_policy
  cases is_builtin with
  | true =>
    by_cases hz : total_step_waivers = 0 <;> simp [hz, ok]
  | false =>
    simp only [Bool.false_eq_true, ↓reduceIte]
    by_cases hz : total_step_waivers = 0
    · simp [hz, ok]
    · by_cases hgt : (1 : Std.U64) < total_step_waivers
      · have hgt_nat : 1 < total_step_waivers.toNat := by
          have := UInt64.lt_iff_toNat_lt.mp hgt
          have h1 : (1 : Std.U64).toNat = 1 := rfl
          omega
        simp [hz, hgt, hgt_nat, ok]
      · have hle_nat : ¬ (1 < total_step_waivers.toNat) := by
          intro h
          have h1 : (1 : Std.U64).toNat = 1 := rfl
          exact hgt (UInt64.lt_iff_toNat_lt.mpr (by omega))
        by_cases hv : valid_step_waivers = 1 <;> simp [hz, hgt, hle_nat, hv, ok]

theorem waiver_policy_allows_apply_iff
    (is_builtin step_passed step_cancelled : Bool)
    (total_step_waivers valid_step_waivers : Std.U64) :
    scheduler.waiver_policy_allows_apply
      is_builtin step_passed step_cancelled total_step_waivers valid_step_waivers = ok true ↔
      (is_builtin = false ∧
       step_passed = false ∧
       step_cancelled = false ∧
       total_step_waivers = 1#u64 ∧
       valid_step_waivers = 1#u64) := by
  unfold scheduler.waiver_policy_allows_apply
  cases is_builtin with
  | true => simp [ok]
  | false =>
    cases step_passed with
    | true => simp [ok]
    | false =>
      cases step_cancelled with
      | true => simp [ok]
      | false =>
        simp only [Bool.false_eq_true, ↓reduceIte, true_and]
        rw [evaluate_node_waiver_policy_exact]
        by_cases hz : total_step_waivers = 0
        · simp [hz, bind, Except.bind, ok]
        · by_cases hgt : 1 < total_step_waivers.toNat
          · have hne1 : total_step_waivers ≠ 1 := by
              intro h; rw [h] at hgt; exact absurd hgt (by decide)
            simp [hz, hgt, hne1, bind, Except.bind, ok]
          · have heq1 : total_step_waivers = 1 := by
              have hne0 : total_step_waivers.toNat ≠ 0 := fun h =>
                hz (sched_u64_eq_of_toNat_eq (h.trans sched_u64_zero_toNat.symm))
              have h1 : (1 : Std.U64).toNat = 1 := rfl
              exact sched_u64_eq_of_toNat_eq (by omega)
            by_cases hv : valid_step_waivers = 1 <;>
              simp [heq1, hv, bind, Except.bind, ok]

#print axioms evaluate_dispatch_allow_iff
#print axioms can_dispatch_node_iff
#print axioms dispatch_concurrency_upper_bound
#print axioms transition_on_dispatch_exact
#print axioms transition_on_completion_exact
#print axioms should_block_descendant_iff
#print axioms transition_descendant_blocks_on_failure
#print axioms transition_on_cancel_stops_pending
#print axioms scheduler_trace_at_most_once_dispatch
#print axioms evaluate_node_waiver_policy_exact
#print axioms waiver_policy_allows_apply_iff

end SchedulerProofs
