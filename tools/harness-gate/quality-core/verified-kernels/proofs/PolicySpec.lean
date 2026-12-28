-- Formal specification and proofs for `gatehouse_verified_kernels::policy`.
-- Proves exact policy combination validation (`required=true && on_violation=informational`
-- rejected), exact blocker contribution table over all 20 `(required, PolicyGate)` pairs,
-- complete severity lattice algebra (`NonBlocking < Blocked < Fail < MeasurementError`),
-- and list-fold completeness/non-blocking iff invariants.
-- All theorems depend ONLY on pure Lean 4 kernel axioms
-- `{propext, Classical.choice, Quot.sound}`.

section PolicyProofs

open gatehouse_verified_kernels

theorem policy_combination_valid_exact
    (required : Bool) (violation : policy.Violation) :
    policy.policy_combination_valid required violation =
      ok (match required, violation with
          | true, policy.Violation.Informational => false
          | _, _ => true) := by
  cases required <;> cases violation <;> simp [policy.policy_combination_valid, ok]

theorem contribution_exact
    (required : Bool) (state : policy.PolicyGate) :
    policy.contribution required state =
      ok (if required = false then
            policy.BlockerContribution.NonBlocking
          else
            match state with
            | policy.PolicyGate.Pass => policy.BlockerContribution.NonBlocking
            | policy.PolicyGate.Informational => policy.BlockerContribution.NonBlocking
            | policy.PolicyGate.MeasurementError => policy.BlockerContribution.MeasurementError
            | policy.PolicyGate.Fail => policy.BlockerContribution.Fail
            | policy.PolicyGate.Warning => policy.BlockerContribution.Blocked
            | policy.PolicyGate.Skipped => policy.BlockerContribution.Blocked
            | policy.PolicyGate.Unsupported => policy.BlockerContribution.Blocked
            | policy.PolicyGate.NotApplicable => policy.BlockerContribution.Blocked
            | policy.PolicyGate.Blocked => policy.BlockerContribution.Blocked
            | policy.PolicyGate.Cancelled => policy.BlockerContribution.Blocked) := by
  cases required <;> cases state <;> simp [policy.contribution, ok]

theorem join_blockers_exact
    (left right : policy.BlockerContribution) :
    policy.join_blockers left right =
      ok (match left, right with
          | policy.BlockerContribution.MeasurementError, _ =>
              policy.BlockerContribution.MeasurementError
          | _, policy.BlockerContribution.MeasurementError =>
              policy.BlockerContribution.MeasurementError
          | policy.BlockerContribution.Fail, _ => policy.BlockerContribution.Fail
          | _, policy.BlockerContribution.Fail => policy.BlockerContribution.Fail
          | policy.BlockerContribution.Blocked, _ => policy.BlockerContribution.Blocked
          | _, policy.BlockerContribution.Blocked => policy.BlockerContribution.Blocked
          | policy.BlockerContribution.NonBlocking, policy.BlockerContribution.NonBlocking =>
              policy.BlockerContribution.NonBlocking) := by
  cases left <;> cases right <;> simp [policy.join_blockers, ok]

theorem join_assoc
    (a b c : policy.BlockerContribution) :
    (do let ab ← policy.join_blockers a b; policy.join_blockers ab c) =
      (do let bc ← policy.join_blockers b c; policy.join_blockers a bc) := by
  cases a <;> cases b <;> cases c <;> simp [policy.join_blockers, bind, Except.bind, ok]

theorem join_comm
    (a b : policy.BlockerContribution) :
    policy.join_blockers a b = policy.join_blockers b a := by
  cases a <;> cases b <;> simp [policy.join_blockers, ok]

theorem join_idem
    (a : policy.BlockerContribution) :
    policy.join_blockers a a = ok a := by
  cases a <;> simp [policy.join_blockers, ok]

theorem join_identity
    (a : policy.BlockerContribution) :
    policy.join_blockers policy.BlockerContribution.NonBlocking a = ok a ∧
    policy.join_blockers a policy.BlockerContribution.NonBlocking = ok a := by
  cases a <;> simp [policy.join_blockers, ok]

theorem join_top
    (a : policy.BlockerContribution) :
    policy.join_blockers policy.BlockerContribution.MeasurementError a =
      ok policy.BlockerContribution.MeasurementError ∧
    policy.join_blockers a policy.BlockerContribution.MeasurementError =
      ok policy.BlockerContribution.MeasurementError := by
  cases a <;> simp [policy.join_blockers, ok]

theorem join_monotone_left
    (a a' b : policy.BlockerContribution)
    (hle :
      (match a with
       | policy.BlockerContribution.NonBlocking => 0
       | policy.BlockerContribution.Blocked => 1
       | policy.BlockerContribution.Fail => 2
       | policy.BlockerContribution.MeasurementError => 3) ≤
      (match a' with
       | policy.BlockerContribution.NonBlocking => 0
       | policy.BlockerContribution.Blocked => 1
       | policy.BlockerContribution.Fail => 2
       | policy.BlockerContribution.MeasurementError => 3)) :
    ∃ x y,
      policy.join_blockers a b = ok x ∧
      policy.join_blockers a' b = ok y ∧
      (match x with
       | policy.BlockerContribution.NonBlocking => 0
       | policy.BlockerContribution.Blocked => 1
       | policy.BlockerContribution.Fail => 2
       | policy.BlockerContribution.MeasurementError => 3) ≤
      (match y with
       | policy.BlockerContribution.NonBlocking => 0
       | policy.BlockerContribution.Blocked => 1
       | policy.BlockerContribution.Fail => 2
       | policy.BlockerContribution.MeasurementError => 3) := by
  cases a <;> cases a' <;> cases b <;> simp [policy.join_blockers, ok] at hle ⊢

theorem join_monotone_right
    (a b b' : policy.BlockerContribution)
    (hle :
      (match b with
       | policy.BlockerContribution.NonBlocking => 0
       | policy.BlockerContribution.Blocked => 1
       | policy.BlockerContribution.Fail => 2
       | policy.BlockerContribution.MeasurementError => 3) ≤
      (match b' with
       | policy.BlockerContribution.NonBlocking => 0
       | policy.BlockerContribution.Blocked => 1
       | policy.BlockerContribution.Fail => 2
       | policy.BlockerContribution.MeasurementError => 3)) :
    ∃ x y,
      policy.join_blockers a b = ok x ∧
      policy.join_blockers a b' = ok y ∧
      (match x with
       | policy.BlockerContribution.NonBlocking => 0
       | policy.BlockerContribution.Blocked => 1
       | policy.BlockerContribution.Fail => 2
       | policy.BlockerContribution.MeasurementError => 3) ≤
      (match y with
       | policy.BlockerContribution.NonBlocking => 0
       | policy.BlockerContribution.Blocked => 1
       | policy.BlockerContribution.Fail => 2
       | policy.BlockerContribution.MeasurementError => 3) := by
  cases a <;> cases b <;> cases b' <;> simp [policy.join_blockers, ok] at hle ⊢

private def pureJoinBlocker :
    policy.BlockerContribution → policy.BlockerContribution → policy.BlockerContribution
  | policy.BlockerContribution.MeasurementError, _ =>
      policy.BlockerContribution.MeasurementError
  | _, policy.BlockerContribution.MeasurementError =>
      policy.BlockerContribution.MeasurementError
  | policy.BlockerContribution.Fail, _ => policy.BlockerContribution.Fail
  | _, policy.BlockerContribution.Fail => policy.BlockerContribution.Fail
  | policy.BlockerContribution.Blocked, _ => policy.BlockerContribution.Blocked
  | _, policy.BlockerContribution.Blocked => policy.BlockerContribution.Blocked
  | policy.BlockerContribution.NonBlocking, policy.BlockerContribution.NonBlocking =>
      policy.BlockerContribution.NonBlocking

private def specMaxBlocker (xs : List policy.BlockerContribution) : policy.BlockerContribution :=
  if xs.any (fun c => match c with
      | policy.BlockerContribution.NonBlocking => false
      | policy.BlockerContribution.Blocked => false
      | policy.BlockerContribution.Fail => false
      | policy.BlockerContribution.MeasurementError => true) then
    policy.BlockerContribution.MeasurementError
  else if xs.any (fun c => match c with
      | policy.BlockerContribution.NonBlocking => false
      | policy.BlockerContribution.Blocked => false
      | policy.BlockerContribution.Fail => true
      | policy.BlockerContribution.MeasurementError => false) then
    policy.BlockerContribution.Fail
  else if xs.any (fun c => match c with
      | policy.BlockerContribution.NonBlocking => false
      | policy.BlockerContribution.Blocked => true
      | policy.BlockerContribution.Fail => false
      | policy.BlockerContribution.MeasurementError => false) then
    policy.BlockerContribution.Blocked
  else
    policy.BlockerContribution.NonBlocking

private theorem join_blockers_eq_pure
    (a b : policy.BlockerContribution) :
    policy.join_blockers a b = ok (pureJoinBlocker a b) := by
  cases a <;> cases b <;> simp [policy.join_blockers, pureJoinBlocker, ok]

private theorem pureJoin_assoc
    (a b c : policy.BlockerContribution) :
    pureJoinBlocker (pureJoinBlocker a b) c = pureJoinBlocker a (pureJoinBlocker b c) := by
  cases a <;> cases b <;> cases c <;> rfl

private theorem specMaxBlocker_cons
    (hd : policy.BlockerContribution) (tl : List policy.BlockerContribution) :
    specMaxBlocker (hd :: tl) = pureJoinBlocker hd (specMaxBlocker tl) := by
  unfold specMaxBlocker
  by_cases hme : tl.any (fun c => match c with
      | policy.BlockerContribution.NonBlocking => false
      | policy.BlockerContribution.Blocked => false
      | policy.BlockerContribution.Fail => false
      | policy.BlockerContribution.MeasurementError => true) = true
  · cases hd <;> simp [List.any_cons, hme, pureJoinBlocker]
  · by_cases hf : tl.any (fun c => match c with
        | policy.BlockerContribution.NonBlocking => false
        | policy.BlockerContribution.Blocked => false
        | policy.BlockerContribution.Fail => true
        | policy.BlockerContribution.MeasurementError => false) = true
    · cases hd <;> simp [List.any_cons, hme, hf, pureJoinBlocker]
    · by_cases hb : tl.any (fun c => match c with
          | policy.BlockerContribution.NonBlocking => false
          | policy.BlockerContribution.Blocked => true
          | policy.BlockerContribution.Fail => false
          | policy.BlockerContribution.MeasurementError => false) = true
      · cases hd <;> simp [List.any_cons, hme, hf, hb, pureJoinBlocker]
      · cases hd <;> simp [List.any_cons, hme, hf, hb, pureJoinBlocker]

private theorem foldlM_join_from_acc
    (acc : policy.BlockerContribution) (xs : List policy.BlockerContribution) :
    xs.foldlM policy.join_blockers acc = ok (pureJoinBlocker acc (specMaxBlocker xs)) := by
  induction xs generalizing acc with
  | nil =>
    cases acc <;> simp [specMaxBlocker, pureJoinBlocker, ok, pure, Except.pure]
  | cons hd tl ih =>
    simp only [List.foldlM_cons, join_blockers_eq_pure, bind, Except.bind, ok]
    rw [ih, specMaxBlocker_cons, pureJoin_assoc]
    rfl

theorem fold_max_exact
    (xs : List policy.BlockerContribution) :
    xs.foldlM policy.join_blockers policy.BlockerContribution.NonBlocking =
      ok (if xs.any (fun c => match c with
            | policy.BlockerContribution.NonBlocking => false
            | policy.BlockerContribution.Blocked => false
            | policy.BlockerContribution.Fail => false
            | policy.BlockerContribution.MeasurementError => true) then
            policy.BlockerContribution.MeasurementError
          else if xs.any (fun c => match c with
            | policy.BlockerContribution.NonBlocking => false
            | policy.BlockerContribution.Blocked => false
            | policy.BlockerContribution.Fail => true
            | policy.BlockerContribution.MeasurementError => false) then
            policy.BlockerContribution.Fail
          else if xs.any (fun c => match c with
            | policy.BlockerContribution.NonBlocking => false
            | policy.BlockerContribution.Blocked => true
            | policy.BlockerContribution.Fail => false
            | policy.BlockerContribution.MeasurementError => false) then
            policy.BlockerContribution.Blocked
          else
            policy.BlockerContribution.NonBlocking) := by
  rw [foldlM_join_from_acc]
  have hp : ∀ c, pureJoinBlocker policy.BlockerContribution.NonBlocking c = c := by
    intro c; cases c <;> rfl
  rw [hp]
  rfl

theorem fold_nonblocking_iff
    (xs : List policy.BlockerContribution) :
    xs.foldlM policy.join_blockers policy.BlockerContribution.NonBlocking =
      ok policy.BlockerContribution.NonBlocking ↔
    (∀ c ∈ xs, c = policy.BlockerContribution.NonBlocking) := by
  rw [fold_max_exact]
  constructor
  · intro h c hc
    cases c with
    | NonBlocking => rfl
    | Blocked =>
      have hb : xs.any (fun x => match x with
          | policy.BlockerContribution.NonBlocking => false
          | policy.BlockerContribution.Blocked => true
          | policy.BlockerContribution.Fail => false
          | policy.BlockerContribution.MeasurementError => false) = true :=
        List.any_eq_true.mpr ⟨policy.BlockerContribution.Blocked, hc, rfl⟩
      by_cases hme : xs.any (fun x => match x with
          | policy.BlockerContribution.NonBlocking => false
          | policy.BlockerContribution.Blocked => false
          | policy.BlockerContribution.Fail => false
          | policy.BlockerContribution.MeasurementError => true) = true
      · simp [hme, ok] at h
      · by_cases hf : xs.any (fun x => match x with
            | policy.BlockerContribution.NonBlocking => false
            | policy.BlockerContribution.Blocked => false
            | policy.BlockerContribution.Fail => true
            | policy.BlockerContribution.MeasurementError => false) = true
        · simp [hme, hf, ok] at h
        · simp [hme, hf, hb, ok] at h
    | Fail =>
      have hf : xs.any (fun x => match x with
          | policy.BlockerContribution.NonBlocking => false
          | policy.BlockerContribution.Blocked => false
          | policy.BlockerContribution.Fail => true
          | policy.BlockerContribution.MeasurementError => false) = true :=
        List.any_eq_true.mpr ⟨policy.BlockerContribution.Fail, hc, rfl⟩
      by_cases hme : xs.any (fun x => match x with
          | policy.BlockerContribution.NonBlocking => false
          | policy.BlockerContribution.Blocked => false
          | policy.BlockerContribution.Fail => false
          | policy.BlockerContribution.MeasurementError => true) = true
      · simp [hme, ok] at h
      · simp [hme, hf, ok] at h
    | MeasurementError =>
      have hme : xs.any (fun x => match x with
          | policy.BlockerContribution.NonBlocking => false
          | policy.BlockerContribution.Blocked => false
          | policy.BlockerContribution.Fail => false
          | policy.BlockerContribution.MeasurementError => true) = true :=
        List.any_eq_true.mpr ⟨policy.BlockerContribution.MeasurementError, hc, rfl⟩
      simp [hme, ok] at h
  · intro hall
    have hme : xs.any (fun x => match x with
        | policy.BlockerContribution.NonBlocking => false
        | policy.BlockerContribution.Blocked => false
        | policy.BlockerContribution.Fail => false
        | policy.BlockerContribution.MeasurementError => true) = false := by
      rw [Bool.eq_false_iff, ne_eq, List.any_eq_true]
      rintro ⟨c, hc, hmatch⟩
      rw [hall c hc] at hmatch
      cases hmatch
    have hf : xs.any (fun x => match x with
        | policy.BlockerContribution.NonBlocking => false
        | policy.BlockerContribution.Blocked => false
        | policy.BlockerContribution.Fail => true
        | policy.BlockerContribution.MeasurementError => false) = false := by
      rw [Bool.eq_false_iff, ne_eq, List.any_eq_true]
      rintro ⟨c, hc, hmatch⟩
      rw [hall c hc] at hmatch
      cases hmatch
    have hb : xs.any (fun x => match x with
        | policy.BlockerContribution.NonBlocking => false
        | policy.BlockerContribution.Blocked => true
        | policy.BlockerContribution.Fail => false
        | policy.BlockerContribution.MeasurementError => false) = false := by
      rw [Bool.eq_false_iff, ne_eq, List.any_eq_true]
      rintro ⟨c, hc, hmatch⟩
      rw [hall c hc] at hmatch
      cases hmatch
    simp [hme, hf, hb]

#print axioms policy_combination_valid_exact
#print axioms contribution_exact
#print axioms join_blockers_exact
#print axioms join_assoc
#print axioms join_comm
#print axioms join_idem
#print axioms join_identity
#print axioms join_top
#print axioms join_monotone_left
#print axioms join_monotone_right
#print axioms fold_max_exact
#print axioms fold_nonblocking_iff

end PolicyProofs
