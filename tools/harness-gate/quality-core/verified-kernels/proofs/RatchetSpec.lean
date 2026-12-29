-- Formal specification and proofs for `gatehouse_verified_kernels::ratchet`.
-- Proves exact trend classification, operator/order duality, eq/ne compliance-flip
-- semantics, full bidirectional decision fields (`debt`, `remaining_debt`,
-- `regression`, `legacy_debt_allowed`, `action`), single-step no-rebound, and
-- whole-chain monotonicity for accepted sequences with `deny_regression = true`.
-- All theorems depend ONLY on pure Lean 4 kernel axioms
-- `{propext, Classical.choice, Quot.sound}`.

section RatchetProofs

open gatehouse_verified_kernels

theorem trend_exact
    (op : comparison.CmpOp) (head_pass : Bool) (prior : ratchet.Prior) :
    ratchet.ratchet_trend op head_pass prior =
      ok (match prior with
          | ratchet.Prior.New => ratchet.RatchetTrend.New
          | ratchet.Prior.Existing base_pass order =>
            match order with
            | comparison.CmpOrder.Equal => ratchet.RatchetTrend.Unchanged
            | comparison.CmpOrder.Less =>
              match op with
              | comparison.CmpOp.Lt => ratchet.RatchetTrend.Improved
              | comparison.CmpOp.Le => ratchet.RatchetTrend.Improved
              | comparison.CmpOp.Gt => ratchet.RatchetTrend.Regressed
              | comparison.CmpOp.Ge => ratchet.RatchetTrend.Regressed
              | comparison.CmpOp.Eq =>
                if base_pass = false ∧ head_pass = true then ratchet.RatchetTrend.Improved
                else if base_pass = true ∧ head_pass = false then ratchet.RatchetTrend.Regressed
                else ratchet.RatchetTrend.Unchanged
              | comparison.CmpOp.Ne =>
                if base_pass = false ∧ head_pass = true then ratchet.RatchetTrend.Improved
                else if base_pass = true ∧ head_pass = false then ratchet.RatchetTrend.Regressed
                else ratchet.RatchetTrend.Unchanged
            | comparison.CmpOrder.Greater =>
              match op with
              | comparison.CmpOp.Lt => ratchet.RatchetTrend.Regressed
              | comparison.CmpOp.Le => ratchet.RatchetTrend.Regressed
              | comparison.CmpOp.Gt => ratchet.RatchetTrend.Improved
              | comparison.CmpOp.Ge => ratchet.RatchetTrend.Improved
              | comparison.CmpOp.Eq =>
                if base_pass = false ∧ head_pass = true then ratchet.RatchetTrend.Improved
                else if base_pass = true ∧ head_pass = false then ratchet.RatchetTrend.Regressed
                else ratchet.RatchetTrend.Unchanged
              | comparison.CmpOp.Ne =>
                if base_pass = false ∧ head_pass = true then ratchet.RatchetTrend.Improved
                else if base_pass = true ∧ head_pass = false then ratchet.RatchetTrend.Regressed
                else ratchet.RatchetTrend.Unchanged) := by
  cases prior with
  | New => simp [ratchet.ratchet_trend, ok]
  | Existing base_pass order =>
    cases order <;> cases op <;> cases head_pass <;> cases base_pass <;>
      simp [ratchet.ratchet_trend, ok]

theorem trend_order_dual
    (head_pass base_pass : Bool) (order : comparison.CmpOrder) :
    ratchet.ratchet_trend comparison.CmpOp.Lt head_pass
      (ratchet.Prior.Existing base_pass order) =
      ratchet.ratchet_trend comparison.CmpOp.Gt head_pass
        (ratchet.Prior.Existing base_pass (flipCmpOrder order)) ∧
    ratchet.ratchet_trend comparison.CmpOp.Le head_pass
      (ratchet.Prior.Existing base_pass order) =
      ratchet.ratchet_trend comparison.CmpOp.Ge head_pass
        (ratchet.Prior.Existing base_pass (flipCmpOrder order)) := by
  cases order <;> simp [ratchet.ratchet_trend, flipCmpOrder, ok]

theorem trend_eq_ne_exact
    (op : comparison.CmpOp) (head_pass base_pass : Bool) (order : comparison.CmpOrder)
    (hop : op = comparison.CmpOp.Eq ∨ op = comparison.CmpOp.Ne) :
    ratchet.ratchet_trend op head_pass (ratchet.Prior.Existing base_pass order) =
      ok (match order with
          | comparison.CmpOrder.Equal => ratchet.RatchetTrend.Unchanged
          | comparison.CmpOrder.Less =>
            if base_pass = false ∧ head_pass = true then
              ratchet.RatchetTrend.Improved
            else if base_pass = true ∧ head_pass = false then
              ratchet.RatchetTrend.Regressed
            else
              ratchet.RatchetTrend.Unchanged
          | comparison.CmpOrder.Greater =>
            if base_pass = false ∧ head_pass = true then
              ratchet.RatchetTrend.Improved
            else if base_pass = true ∧ head_pass = false then
              ratchet.RatchetTrend.Regressed
            else
              ratchet.RatchetTrend.Unchanged) := by
  rcases hop with rfl | rfl <;> cases order <;> cases head_pass <;> cases base_pass <;>
    simp [ratchet.ratchet_trend, ok]

theorem debt_exact
    (op : comparison.CmpOp) (head_pass : Bool) (prior : ratchet.Prior)
    (allow_legacy deny_regression : Bool) :
    ∃ d,
      ratchet.ratchet_decision op head_pass prior allow_legacy deny_regression = ok d ∧
      d.debt =
        (if head_pass = true then
           match prior with
           | ratchet.Prior.New => ratchet.RatchetDebt.None
           | ratchet.Prior.Existing base_pass _ =>
             if base_pass = false then ratchet.RatchetDebt.Resolved else ratchet.RatchetDebt.None
         else
           match prior with
           | ratchet.Prior.New => ratchet.RatchetDebt.New
           | ratchet.Prior.Existing base_pass _ =>
             if base_pass = false then
               match d.trend with
               | ratchet.RatchetTrend.New => ratchet.RatchetDebt.New
               | ratchet.RatchetTrend.Unchanged => ratchet.RatchetDebt.Unchanged
               | ratchet.RatchetTrend.Improved => ratchet.RatchetDebt.Improved
               | ratchet.RatchetTrend.Regressed => ratchet.RatchetDebt.Regressed
             else
               ratchet.RatchetDebt.New) := by
  cases prior with
  | New =>
    cases op <;> cases head_pass <;> cases allow_legacy <;> cases deny_regression <;>
      simp [ratchet.ratchet_decision, ratchet.ratchet_trend, bind, Except.bind, ok]
  | Existing base_pass order =>
    cases op <;> cases head_pass <;> cases base_pass <;> cases order <;>
      cases allow_legacy <;> cases deny_regression <;>
      simp [ratchet.ratchet_decision, ratchet.ratchet_trend, bind, Except.bind, ok]

theorem remaining_iff
    (op : comparison.CmpOp) (head_pass : Bool) (prior : ratchet.Prior)
    (allow_legacy deny_regression : Bool) :
    ∃ d,
      ratchet.ratchet_decision op head_pass prior allow_legacy deny_regression = ok d ∧
      (d.remaining_debt = true ↔ head_pass = false) := by
  cases prior with
  | New =>
    cases op <;> cases head_pass <;> cases allow_legacy <;> cases deny_regression <;>
      simp [ratchet.ratchet_decision, ratchet.ratchet_trend, bind, Except.bind, ok]
  | Existing base_pass order =>
    cases op <;> cases head_pass <;> cases base_pass <;> cases order <;>
      cases allow_legacy <;> cases deny_regression <;>
      simp [ratchet.ratchet_decision, ratchet.ratchet_trend, bind, Except.bind, ok]

theorem regression_iff
    (op : comparison.CmpOp) (head_pass : Bool) (prior : ratchet.Prior)
    (allow_legacy deny_regression : Bool) :
    ∃ d,
      ratchet.ratchet_decision op head_pass prior allow_legacy deny_regression = ok d ∧
      (d.regression = true ↔ d.trend = ratchet.RatchetTrend.Regressed) := by
  cases prior with
  | New =>
    cases op <;> cases head_pass <;> cases allow_legacy <;> cases deny_regression <;>
      simp [ratchet.ratchet_decision, ratchet.ratchet_trend, bind, Except.bind, ok]
  | Existing base_pass order =>
    cases op <;> cases head_pass <;> cases base_pass <;> cases order <;>
      cases allow_legacy <;> cases deny_regression <;>
      simp [ratchet.ratchet_decision, ratchet.ratchet_trend, bind, Except.bind, ok]

theorem legacy_iff
    (op : comparison.CmpOp) (head_pass : Bool) (prior : ratchet.Prior)
    (allow_legacy deny_regression : Bool) :
    ∃ d,
      ratchet.ratchet_decision op head_pass prior allow_legacy deny_regression = ok d ∧
      (d.legacy_debt_allowed = true ↔
        (head_pass = false ∧
         (∃ ord, prior = ratchet.Prior.Existing false ord) ∧
         d.trend ≠ ratchet.RatchetTrend.Regressed ∧
         allow_legacy = true)) := by
  cases prior with
  | New =>
    cases op <;> cases head_pass <;> cases allow_legacy <;> cases deny_regression <;>
      simp [ratchet.ratchet_decision, ratchet.ratchet_trend, bind, Except.bind, ok]
  | Existing base_pass order =>
    cases op <;> cases head_pass <;> cases base_pass <;> cases order <;>
      cases allow_legacy <;> cases deny_regression <;>
      simp [ratchet.ratchet_decision, ratchet.ratchet_trend, bind, Except.bind, ok]

theorem violation_iff
    (op : comparison.CmpOp) (head_pass : Bool) (prior : ratchet.Prior)
    (allow_legacy deny_regression : Bool) :
    ∃ d,
      ratchet.ratchet_decision op head_pass prior allow_legacy deny_regression = ok d ∧
      (d.action = ratchet.RatchetAction.Violation ↔
        ((head_pass = false ∧ d.legacy_debt_allowed = false) ∨
         (d.regression = true ∧ deny_regression = true))) ∧
      (d.action = ratchet.RatchetAction.LegacyInfo ↔
        (d.action ≠ ratchet.RatchetAction.Violation ∧ d.legacy_debt_allowed = true)) ∧
      (d.action = ratchet.RatchetAction.Pass ↔
        (d.action ≠ ratchet.RatchetAction.Violation ∧ d.legacy_debt_allowed = false)) := by
  cases prior with
  | New =>
    cases op <;> cases head_pass <;> cases allow_legacy <;> cases deny_regression <;>
      simp [ratchet.ratchet_decision, ratchet.ratchet_trend, bind, Except.bind, ok]
  | Existing base_pass order =>
    cases op <;> cases head_pass <;> cases base_pass <;> cases order <;>
      cases allow_legacy <;> cases deny_regression <;>
      simp [ratchet.ratchet_decision, ratchet.ratchet_trend, bind, Except.bind, ok]

theorem ratchet_decision_exact
    (op : comparison.CmpOp) (head_pass : Bool) (prior : ratchet.Prior)
    (allow_legacy deny_regression : Bool) :
    ∃ d tr,
      ratchet.ratchet_trend op head_pass prior = ok tr ∧
      ratchet.ratchet_decision op head_pass prior allow_legacy deny_regression = ok d ∧
      d.trend = tr ∧
      d.debt =
        (if head_pass = true then
           match prior with
           | ratchet.Prior.New => ratchet.RatchetDebt.None
           | ratchet.Prior.Existing base_pass _ =>
             if base_pass = false then ratchet.RatchetDebt.Resolved else ratchet.RatchetDebt.None
         else
           match prior with
           | ratchet.Prior.New => ratchet.RatchetDebt.New
           | ratchet.Prior.Existing base_pass _ =>
             if base_pass = false then
               match tr with
               | ratchet.RatchetTrend.New => ratchet.RatchetDebt.New
               | ratchet.RatchetTrend.Unchanged => ratchet.RatchetDebt.Unchanged
               | ratchet.RatchetTrend.Improved => ratchet.RatchetDebt.Improved
               | ratchet.RatchetTrend.Regressed => ratchet.RatchetDebt.Regressed
             else
               ratchet.RatchetDebt.New) ∧
      d.remaining_debt = !head_pass ∧
      d.regression =
        (match tr with
         | ratchet.RatchetTrend.New => false
         | ratchet.RatchetTrend.Unchanged => false
         | ratchet.RatchetTrend.Improved => false
         | ratchet.RatchetTrend.Regressed => true) ∧
      d.legacy_debt_allowed =
        decide (head_pass = false ∧
          (match prior with
           | ratchet.Prior.New => false
           | ratchet.Prior.Existing base_pass _ => !base_pass) = true ∧
          d.regression = false ∧
          allow_legacy = true) ∧
      d.action =
        (if (head_pass = false ∧ d.legacy_debt_allowed = false) ∨
            (d.regression = true ∧ deny_regression = true) then
           ratchet.RatchetAction.Violation
         else if d.legacy_debt_allowed = true then
           ratchet.RatchetAction.LegacyInfo
         else
           ratchet.RatchetAction.Pass) := by
  have htr_ex : ∃ tr, ratchet.ratchet_trend op head_pass prior = ok tr := by
    rw [trend_exact]
    exact ⟨_, rfl⟩
  obtain ⟨tr, htr⟩ := htr_ex
  cases prior with
  | New =>
    cases tr <;> cases head_pass <;> cases allow_legacy <;> cases deny_regression <;>
      simp [ratchet.ratchet_decision, htr, bind, Except.bind, ok]
  | Existing base_pass order =>
    cases tr <;> cases head_pass <;> cases base_pass <;> cases allow_legacy <;> cases deny_regression <;>
      simp [ratchet.ratchet_decision, htr, bind, Except.bind, ok]

theorem no_rebound_step
    (op : comparison.CmpOp) (head base : Nat)
    (head_pass base_pass allow_legacy : Bool)
    (d : ratchet.RatchetDecision)
    (hdec : ratchet.ratchet_decision op head_pass
      (ratchet.Prior.Existing base_pass (natCmpOrder head base)) allow_legacy true = ok d)
    (hacc : d.action ≠ ratchet.RatchetAction.Violation) :
    ((op = comparison.CmpOp.Lt ∨ op = comparison.CmpOp.Le) → head ≤ base) ∧
    ((op = comparison.CmpOp.Gt ∨ op = comparison.CmpOp.Ge) → base ≤ head) := by
  unfold natCmpOrder at hdec
  constructor
  · intro hop
    by_cases hle : head ≤ base
    · exact hle
    · have h1 : ¬(head < base) := by omega
      have h2 : head > base := by omega
      simp only [h1, h2, ↓reduceIte] at hdec
      rcases hop with rfl | rfl <;>
        cases head_pass <;> cases base_pass <;> cases allow_legacy <;>
        simp [ratchet.ratchet_decision, ratchet.ratchet_trend, bind, Except.bind, ok] at hdec <;>
        subst hdec <;> exact False.elim (hacc rfl)
  · intro hop
    by_cases hle : base ≤ head
    · exact hle
    · have h1 : head < base := by omega
      simp only [h1, ↓reduceIte] at hdec
      rcases hop with rfl | rfl <;>
        cases head_pass <;> cases base_pass <;> cases allow_legacy <;>
        simp [ratchet.ratchet_decision, ratchet.ratchet_trend, bind, Except.bind, ok] at hdec <;>
        subst hdec <;> exact False.elim (hacc rfl)

theorem accepted_chain_monotone
    (op : comparison.CmpOp)
    (chain : List Nat) (passes : List Bool) (allow_legacy : Bool)
    (hlen : chain.length = passes.length)
    (hsteps : ∀ (i : Nat) (h : i + 1 < chain.length),
      ∃ d,
        ratchet.ratchet_decision op
          (passes[i + 1]'(by omega))
          (ratchet.Prior.Existing
            (passes[i]'(by omega))
            (natCmpOrder (chain[i + 1]'h) (chain[i]'(by omega))))
          allow_legacy true = ok d ∧
        d.action ≠ ratchet.RatchetAction.Violation) :
    ∀ (i j : Nat) (hi : i < chain.length) (hj : j < chain.length), i ≤ j →
      ((op = comparison.CmpOp.Lt ∨ op = comparison.CmpOp.Le) → chain[j]'hj ≤ chain[i]'hi) ∧
      ((op = comparison.CmpOp.Gt ∨ op = comparison.CmpOp.Ge) → chain[i]'hi ≤ chain[j]'hj) := by
  intro i j hi hj hij
  obtain ⟨k, rfl⟩ := Nat.exists_eq_add_of_le hij
  induction k with
  | zero =>
    constructor <;> intro _ <;> exact Nat.le_refl _
  | succ k ih =>
    have hmid : i + k < chain.length := by omega
    have hprev := ih hmid (Nat.le_add_right i k)
    obtain ⟨d, hdec, hacc⟩ := hsteps (i + k) hj
    have hstep := no_rebound_step op (chain[i + k + 1]'hj) (chain[i + k]'hmid)
      (passes[i + k + 1]'(by omega)) (passes[i + k]'(by omega)) allow_legacy d hdec hacc
    constructor
    · intro hop
      exact Nat.le_trans (hstep.1 hop) (hprev.1 hop)
    · intro hop
      exact Nat.le_trans (hprev.2 hop) (hstep.2 hop)

#print axioms trend_exact
#print axioms trend_order_dual
#print axioms trend_eq_ne_exact
#print axioms debt_exact
#print axioms remaining_iff
#print axioms regression_iff
#print axioms legacy_iff
#print axioms violation_iff
#print axioms ratchet_decision_exact
#print axioms no_rebound_step
#print axioms accepted_chain_monotone

end RatchetProofs
