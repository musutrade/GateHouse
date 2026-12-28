-- Formal specification and proofs for `gatehouse_verified_kernels::verdict`.
-- Proves fail-closed monotonicity, waiver expiry & self-approval rejection,
-- parser count minimum enforcement, and `WAIVED != PASS` safety invariants.
-- All theorems depend ONLY on pure Lean 4 kernel axioms
-- `{propext, Classical.choice, Quot.sound}`.

section VerdictProofs

open gatehouse_verified_kernels

theorem parser_count_under_minimum_fails
    (observed minimum : Std.U64) (parse_ok : Bool)
    (hfail : parse_ok = false ∨ observed < minimum) :
    verdict.parser_count_meets_minimum observed minimum parse_ok = ok false := by
  unfold verdict.parser_count_meets_minimum
  rcases hfail with rfl | hlt
  · simp [ok]
  · cases parse_ok <;> simp [hlt, ok]

theorem parser_count_monotone
    (observed observed' minimum : Std.U64) (parse_ok : Bool)
    (hpass : verdict.parser_count_meets_minimum observed minimum parse_ok = ok true)
    (hle : observed ≤ observed') :
    verdict.parser_count_meets_minimum observed' minimum parse_ok = ok true := by
  unfold verdict.parser_count_meets_minimum at hpass ⊢
  cases parse_ok
  · simp [ok] at hpass
  · simp only [↓reduceIte] at hpass ⊢
    by_cases hlt : observed < minimum
    · simp [hlt, ok] at hpass
    · have hnotlt' : ¬(observed' < minimum) := by
        intro hlt'
        have h1 : observed.toNat ≤ observed'.toNat := UInt64.le_iff_toNat_le.mp hle
        have h2 : observed'.toNat < minimum.toNat := UInt64.lt_iff_toNat_lt.mp hlt'
        exact hlt (UInt64.lt_iff_toNat_lt.mpr (by omega))
      simp [hnotlt', ok]

theorem waiver_rejects_expired
    (revoked scope_matches self_approved : Bool)
    (now_secs expires_secs : Std.I64) (now_nanos expires_nanos : Std.U32)
    (hexp : expires_secs < now_secs ∨ (now_secs = expires_secs ∧ expires_nanos ≤ now_nanos)) :
    verdict.waiver_is_valid revoked scope_matches self_approved
      now_secs now_nanos expires_secs expires_nanos = ok false := by
  unfold verdict.waiver_is_valid verdict.evaluate_waiver
  cases revoked
  · cases scope_matches
    · simp [bind, Except.bind, ok]
    · cases self_approved
      · simp only [Bool.false_eq_true, ↓reduceIte, bind, Except.bind, ok]
        rcases hexp with hlt | ⟨heq, hn⟩
        · have hnotlt : ¬(now_secs < expires_secs) := by
            intro h
            have h1 : expires_secs.toInt < now_secs.toInt := Int64.lt_iff_toInt_lt.mp hlt
            have h2 : now_secs.toInt < expires_secs.toInt := Int64.lt_iff_toInt_lt.mp h
            omega
          have hne : now_secs ≠ expires_secs := by
            intro h
            rw [h] at hlt
            have : expires_secs.toInt < expires_secs.toInt := Int64.lt_iff_toInt_lt.mp hlt
            omega
          simp [hnotlt, hne]
        · subst heq
          have hnotlt : ¬(now_secs < now_secs) := by
            intro h
            have : now_secs.toInt < now_secs.toInt := Int64.lt_iff_toInt_lt.mp h
            omega
          have hnotn : ¬(now_nanos < expires_nanos) := by
            intro h
            have h1 : expires_nanos.toNat ≤ now_nanos.toNat := UInt32.le_iff_toNat_le.mp hn
            have h2 : now_nanos.toNat < expires_nanos.toNat := UInt32.lt_iff_toNat_lt.mp h
            omega
          simp [hnotlt, hnotn]
      · simp [bind, Except.bind, ok]
  · simp [bind, Except.bind, ok]

theorem waiver_rejects_self_approval
    (revoked scope_matches : Bool)
    (now_secs expires_secs : Std.I64) (now_nanos expires_nanos : Std.U32) :
    verdict.waiver_is_valid revoked scope_matches true
      now_secs now_nanos expires_secs expires_nanos = ok false := by
  unfold verdict.waiver_is_valid verdict.evaluate_waiver
  cases revoked <;> cases scope_matches <;> simp [bind, Except.bind, ok]

theorem waiver_rejects_revoked_and_scope_mismatch
    (revoked scope_matches self_approved : Bool)
    (now_secs expires_secs : Std.I64) (now_nanos expires_nanos : Std.U32)
    (hbad : revoked = true ∨ scope_matches = false) :
    verdict.waiver_is_valid revoked scope_matches self_approved
      now_secs now_nanos expires_secs expires_nanos = ok false := by
  unfold verdict.waiver_is_valid verdict.evaluate_waiver
  rcases hbad with rfl | rfl
  · simp [bind, Except.bind, ok]
  · cases revoked <;> simp [bind, Except.bind, ok]

theorem waiver_never_applies_to_cancelled_or_passed
    (step_passed step_cancelled revoked scope_matches self_approved : Bool)
    (now_secs expires_secs : Std.I64) (now_nanos expires_nanos : Std.U32)
    (hblock : step_passed = true ∨ step_cancelled = true) :
    verdict.can_apply_waiver step_passed step_cancelled revoked scope_matches self_approved
      now_secs now_nanos expires_secs expires_nanos = ok false := by
  unfold verdict.can_apply_waiver
  rcases hblock with rfl | rfl
  · simp [ok]
  · cases step_passed <;> simp [ok]

theorem required_step_fail_closed_no_pass
    (process_ok timed_out cancelled parser_required parser_ok waiver_valid : Bool)
    (parser_observed parser_minimum : Std.U64)
    (hfail :
      process_ok = false ∨
      timed_out = true ∨
      cancelled = true ∨
      (parser_required = true ∧ parser_ok = false) ∨
      (parser_required = true ∧ parser_observed < parser_minimum)) :
    verdict.evaluate_required_step
      process_ok timed_out cancelled parser_required parser_ok
      parser_observed parser_minimum waiver_valid ≠ ok verdict.StepOutcome.Pass := by
  unfold verdict.evaluate_required_step
  rcases hfail with rfl | rfl | rfl | ⟨rfl, rfl⟩ | ⟨rfl, hlt⟩
  · cases cancelled <;> cases waiver_valid <;> simp [bind, Except.bind, ok]
  · cases cancelled <;> cases process_ok <;> cases waiver_valid <;> simp [bind, Except.bind, ok]
  · simp [ok]
  · cases cancelled <;> cases process_ok <;> cases timed_out <;>
      cases waiver_valid <;> simp [verdict.parser_count_meets_minimum, bind, Except.bind, ok]
  · cases cancelled <;> cases process_ok <;> cases timed_out <;>
      cases parser_ok <;> cases waiver_valid <;>
      simp [verdict.parser_count_meets_minimum, hlt, bind, Except.bind, ok]

theorem required_step_waived_never_pass
    (process_ok timed_out cancelled parser_required parser_ok : Bool)
    (parser_observed parser_minimum : Std.U64)
    (hraw_fail :
      process_ok = false ∨
      timed_out = true ∨
      (parser_required = true ∧ (parser_ok = false ∨ parser_observed < parser_minimum))) :
    verdict.evaluate_required_step
      process_ok timed_out cancelled parser_required parser_ok
      parser_observed parser_minimum true =
      ok (if cancelled then verdict.StepOutcome.Cancelled else verdict.StepOutcome.Waived) := by
  unfold verdict.evaluate_required_step
  cases cancelled
  · rcases hraw_fail with rfl | rfl | ⟨rfl, rfl | hlt⟩
    · simp [bind, Except.bind, ok]
    · cases process_ok <;> simp [bind, Except.bind, ok]
    · cases process_ok <;> cases timed_out <;>
        simp [verdict.parser_count_meets_minimum, bind, Except.bind, ok]
    · cases process_ok <;> cases timed_out <;> cases parser_ok <;>
        simp [verdict.parser_count_meets_minimum, hlt, bind, Except.bind, ok]
  · simp [ok]

theorem gate_verdict_incomplete_evidence_always_fail
    (all_required_satisfied any_waived any_cancelled : Bool) :
    verdict.decide_gate_verdict false all_required_satisfied any_waived any_cancelled =
      ok verdict.GateVerdict.Fail := by
  cases all_required_satisfied <;> cases any_waived <;> cases any_cancelled <;>
    simp [verdict.decide_gate_verdict, verdict.finalize_gate_verdict, bind, Except.bind, ok]

theorem gate_verdict_waived_never_pass
    (evidence_complete all_required_satisfied any_cancelled : Bool) :
    verdict.decide_gate_verdict evidence_complete all_required_satisfied true any_cancelled ≠
      ok verdict.GateVerdict.Pass := by
  cases evidence_complete <;> cases all_required_satisfied <;> cases any_cancelled <;>
    simp [verdict.decide_gate_verdict, verdict.finalize_gate_verdict, bind, Except.bind, ok]

theorem combine_step_verdict_fail_absorbing
    (acc : verdict.GateVerdict) (step : verdict.StepOutcome)
    (hfail : acc = verdict.GateVerdict.Fail ∨ step = verdict.StepOutcome.Fail) :
    verdict.combine_step_verdict acc step = ok verdict.GateVerdict.Fail := by
  rcases hfail with rfl | rfl
  · cases step <;> simp [verdict.combine_step_verdict, ok]
  · cases acc <;> simp [verdict.combine_step_verdict, ok]

theorem finalize_gate_verdict_fail_closed
    (steps_verdict : verdict.GateVerdict) (evidence_complete : Bool) :
    (evidence_complete = false →
      verdict.finalize_gate_verdict steps_verdict evidence_complete = ok verdict.GateVerdict.Fail) ∧
    (steps_verdict = verdict.GateVerdict.Waived →
      verdict.finalize_gate_verdict steps_verdict evidence_complete ≠ ok verdict.GateVerdict.Pass) := by
  constructor
  · intro h; subst h; simp [verdict.finalize_gate_verdict, ok]
  · intro h; subst h; cases evidence_complete <;> simp [verdict.finalize_gate_verdict, ok]

theorem parser_count_exact (observed minimum : Std.U64) (parse_ok : Bool) :
    verdict.parser_count_meets_minimum observed minimum parse_ok =
      ok (decide (parse_ok = true ∧ minimum ≤ observed)) := by
  unfold verdict.parser_count_meets_minimum
  cases parse_ok
  · simp [ok]
  · simp only [↓reduceIte, true_and]
    by_cases hlt : observed < minimum
    · have hnotle : ¬(minimum ≤ observed) := by
        rw [UInt64.le_iff_toNat_le]
        have : observed.toNat < minimum.toNat := UInt64.lt_iff_toNat_lt.mp hlt
        omega
      simp [hlt, hnotle, ok]
    · have hle : minimum ≤ observed := by
        rw [UInt64.le_iff_toNat_le]
        have : ¬(observed.toNat < minimum.toNat) := fun h => hlt (UInt64.lt_iff_toNat_lt.mpr h)
        omega
      simp [hlt, hle, ok]

theorem evaluate_waiver_exact
    (revoked scope_matches self_approved : Bool)
    (now_secs expires_secs : Std.I64) (now_nanos expires_nanos : Std.U32) :
    verdict.evaluate_waiver revoked scope_matches self_approved
      now_secs now_nanos expires_secs expires_nanos =
      ok (if revoked = true then
            verdict.WaiverDecision.Revoked
          else if scope_matches = false then
            verdict.WaiverDecision.ScopeMismatch
          else if self_approved = true then
            verdict.WaiverDecision.SelfApproved
          else if now_secs < expires_secs ∨ (now_secs = expires_secs ∧ now_nanos < expires_nanos) then
            verdict.WaiverDecision.Valid
          else
            verdict.WaiverDecision.Expired) := by
  unfold verdict.evaluate_waiver
  cases revoked
  · cases scope_matches
    · simp [ok]
    · cases self_approved
      · by_cases hlt : now_secs < expires_secs
        · simp [hlt, ok]
        · by_cases heq : now_secs = expires_secs
          · by_cases hn : now_nanos < expires_nanos
            · simp [heq, hn, ok]
            · simp [heq, hn, ok]
          · simp [hlt, heq, ok]
      · simp [ok]
  · simp [ok]

theorem waiver_is_valid_exact
    (revoked scope_matches self_approved : Bool)
    (now_secs expires_secs : Std.I64) (now_nanos expires_nanos : Std.U32) :
    verdict.waiver_is_valid revoked scope_matches self_approved
      now_secs now_nanos expires_secs expires_nanos =
      ok (decide (
        revoked = false ∧
        scope_matches = true ∧
        self_approved = false ∧
        (now_secs < expires_secs ∨ (now_secs = expires_secs ∧ now_nanos < expires_nanos)))) := by
  unfold verdict.waiver_is_valid
  rw [evaluate_waiver_exact]
  cases revoked
  · cases scope_matches
    · simp [bind, Except.bind, ok]
    · cases self_approved
      · simp only [Bool.false_eq_true, Bool.true_eq_false, ↓reduceIte, bind, Except.bind, ok, true_and]
        by_cases hfresh : now_secs < expires_secs ∨ (now_secs = expires_secs ∧ now_nanos < expires_nanos)
        · simp only [hfresh, ↓reduceIte, decide_true]
        · simp only [hfresh, ↓reduceIte, decide_false]
      · simp [bind, Except.bind, ok]
  · simp [bind, Except.bind, ok]

theorem can_apply_waiver_exact
    (step_passed step_cancelled revoked scope_matches self_approved : Bool)
    (now_secs expires_secs : Std.I64) (now_nanos expires_nanos : Std.U32) :
    verdict.can_apply_waiver step_passed step_cancelled revoked scope_matches self_approved
      now_secs now_nanos expires_secs expires_nanos =
      ok (decide (
        step_passed = false ∧
        step_cancelled = false ∧
        revoked = false ∧
        scope_matches = true ∧
        self_approved = false ∧
        (now_secs < expires_secs ∨ (now_secs = expires_secs ∧ now_nanos < expires_nanos)))) := by
  unfold verdict.can_apply_waiver
  cases step_passed
  · cases step_cancelled
    · simp only [Bool.false_eq_true, ↓reduceIte, true_and]
      exact waiver_is_valid_exact revoked scope_matches self_approved
        now_secs expires_secs now_nanos expires_nanos
    · simp [ok]
  · simp [ok]

theorem required_step_exact
    (process_ok timed_out cancelled parser_required parser_ok waiver_valid : Bool)
    (parser_observed parser_minimum : Std.U64) :
    verdict.evaluate_required_step
      process_ok timed_out cancelled parser_required parser_ok
      parser_observed parser_minimum waiver_valid =
      ok (if cancelled = true then
            verdict.StepOutcome.Cancelled
          else if process_ok = true ∧ timed_out = false ∧
                  (parser_required = false ∨ (parser_ok = true ∧ parser_minimum ≤ parser_observed)) then
            verdict.StepOutcome.Pass
          else if waiver_valid = true then
            verdict.StepOutcome.Waived
          else
            verdict.StepOutcome.Fail) := by
  unfold verdict.evaluate_required_step
  cases cancelled
  · cases process_ok
    · cases waiver_valid <;> simp [bind, Except.bind, ok]
    · cases timed_out
      · cases parser_required
        · simp [bind, Except.bind, ok]
        · rw [parser_count_exact]
          cases parser_ok
          · cases waiver_valid <;> simp [bind, Except.bind, ok]
          · by_cases hle : parser_minimum ≤ parser_observed
            · simp [hle, bind, Except.bind, ok]
            · cases waiver_valid <;> simp [hle, bind, Except.bind, ok]
      · cases waiver_valid <;> simp [bind, Except.bind, ok]
  · simp [ok]

theorem combine_step_verdict_exact
    (acc : verdict.GateVerdict) (step : verdict.StepOutcome) :
    verdict.combine_step_verdict acc step =
      ok (match acc, step with
          | verdict.GateVerdict.Fail, _ => verdict.GateVerdict.Fail
          | _, verdict.StepOutcome.Fail => verdict.GateVerdict.Fail
          | verdict.GateVerdict.Cancelled, _ => verdict.GateVerdict.Cancelled
          | _, verdict.StepOutcome.Cancelled => verdict.GateVerdict.Cancelled
          | verdict.GateVerdict.Waived, _ => verdict.GateVerdict.Waived
          | _, verdict.StepOutcome.Waived => verdict.GateVerdict.Waived
          | verdict.GateVerdict.Pass, verdict.StepOutcome.Pass => verdict.GateVerdict.Pass) := by
  cases acc <;> cases step <;> simp [verdict.combine_step_verdict, ok]

theorem finalize_gate_verdict_exact
    (steps_verdict : verdict.GateVerdict) (evidence_complete : Bool) :
    verdict.finalize_gate_verdict steps_verdict evidence_complete =
      ok (if evidence_complete = true then steps_verdict else verdict.GateVerdict.Fail) := by
  cases evidence_complete <;> simp [verdict.finalize_gate_verdict, ok]

theorem decide_gate_verdict_exact
    (evidence_complete all_required_satisfied any_waived any_cancelled : Bool) :
    verdict.decide_gate_verdict evidence_complete all_required_satisfied any_waived any_cancelled =
      ok (if evidence_complete = false then
            verdict.GateVerdict.Fail
          else if all_required_satisfied = true then
            if any_waived = true then verdict.GateVerdict.Waived else verdict.GateVerdict.Pass
          else if any_cancelled = true then
            verdict.GateVerdict.Cancelled
          else
            verdict.GateVerdict.Fail) := by
  cases evidence_complete <;> cases all_required_satisfied <;>
    cases any_waived <;> cases any_cancelled <;>
    simp [verdict.decide_gate_verdict, verdict.finalize_gate_verdict, bind, Except.bind, ok]

#print axioms parser_count_under_minimum_fails
#print axioms parser_count_monotone
#print axioms waiver_rejects_expired
#print axioms waiver_rejects_self_approval
#print axioms waiver_rejects_revoked_and_scope_mismatch
#print axioms waiver_never_applies_to_cancelled_or_passed
#print axioms required_step_fail_closed_no_pass
#print axioms required_step_waived_never_pass
#print axioms gate_verdict_incomplete_evidence_always_fail
#print axioms gate_verdict_waived_never_pass
#print axioms combine_step_verdict_fail_absorbing
#print axioms finalize_gate_verdict_fail_closed
#print axioms parser_count_exact
#print axioms evaluate_waiver_exact
#print axioms waiver_is_valid_exact
#print axioms can_apply_waiver_exact
#print axioms required_step_exact
#print axioms combine_step_verdict_exact
#print axioms finalize_gate_verdict_exact
#print axioms decide_gate_verdict_exact

end VerdictProofs
