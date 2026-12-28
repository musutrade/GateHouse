-- Formal specification and proofs for `gatehouse_verified_kernels::comparison`.
-- All theorems depend ONLY on pure Lean 4 kernel axioms
-- `{propext, Classical.choice, Quot.sound}`.

section ComparisonProofs

open gatehouse_verified_kernels

private theorem u64_mul_lt_pow128 (a b : Std.U64) :
    (BitVec.ofNat 128 a.toNat).toNat * (BitVec.ofNat 128 b.toNat).toNat < 2 ^ 128 := by
  have ha : a.toNat < 2 ^ 64 := a.toNat_lt
  have hb : b.toNat < 2 ^ 64 := b.toNat_lt
  have h1 : (BitVec.ofNat 128 a.toNat).toNat = a.toNat := by
    simp only [BitVec.toNat_ofNat]
    exact Nat.mod_eq_of_lt (by omega)
  have h2 : (BitVec.ofNat 128 b.toNat).toNat = b.toNat := by
    simp only [BitVec.toNat_ofNat]
    exact Nat.mod_eq_of_lt (by omega)
  rw [h1, h2]
  have hbound : a.toNat * b.toNat < 2 ^ 64 * 2 ^ 64 :=
    Nat.mul_lt_mul_of_lt_of_lt ha hb
  exact Nat.lt_of_lt_of_le hbound (by decide)

private theorem checked_u128_mul_u64 (a b : Std.U64) :
    (UScalar.cast .U128 a) * (UScalar.cast .U128 b) =
      ok (BitVec.ofNat 128 (a.toNat * b.toNat)) := by
  have ha : a.toNat < 2 ^ 64 := a.toNat_lt
  have hb : b.toNat < 2 ^ 64 := b.toNat_lt
  have h1 : (BitVec.ofNat 128 a.toNat).toNat = a.toNat := by
    simp only [BitVec.toNat_ofNat]
    exact Nat.mod_eq_of_lt (by omega)
  have h2 : (BitVec.ofNat 128 b.toNat).toNat = b.toNat := by
    simp only [BitVec.toNat_ofNat]
    exact Nat.mod_eq_of_lt (by omega)
  have hlt := u64_mul_lt_pow128 a b
  show (if (BitVec.ofNat 128 a.toNat).toNat * (BitVec.ofNat 128 b.toNat).toNat < 2 ^ 128 then
      Except.ok (BitVec.ofNat 128 ((BitVec.ofNat 128 a.toNat).toNat * (BitVec.ofNat 128 b.toNat).toNat))
    else
      Except.error ()) = Except.ok (BitVec.ofNat 128 (a.toNat * b.toNat))
  rw [h1, h2] at hlt
  simp only [h1, h2, hlt, ↓reduceIte]

private theorem u64_mul_bitvec_toNat (a b : Std.U64) :
    (BitVec.ofNat 128 (a.toNat * b.toNat)).toNat = a.toNat * b.toNat := by
  have ha : a.toNat < 2 ^ 64 := a.toNat_lt
  have hb : b.toNat < 2 ^ 64 := b.toNat_lt
  have hbound : a.toNat * b.toNat < 2 ^ 64 * 2 ^ 64 :=
    Nat.mul_lt_mul_of_lt_of_lt ha hb
  have hlt : a.toNat * b.toNat < 2 ^ 128 := Nat.lt_of_lt_of_le hbound (by decide)
  rw [BitVec.toNat_ofNat, Nat.mod_eq_of_lt hlt]

private theorem eval_cmp_op_le_iff (x y : Nat) :
    comparison.eval_cmp_op (natCmpOrder x y) comparison.CmpOp.Le = ok (decide (x ≤ y)) := by
  unfold natCmpOrder comparison.eval_cmp_op
  by_cases hlt : x < y
  · have hle : x ≤ y := by omega
    simp [hlt, hle, ok]
  · by_cases hgt : x > y
    · have hnotle : ¬(x ≤ y) := by omega
      simp [hlt, hgt, hnotle, ok]
    · have hle : x ≤ y := by omega
      simp [hlt, hgt, hle, ok]

private theorem eval_cmp_op_ge_iff (x y : Nat) :
    comparison.eval_cmp_op (natCmpOrder x y) comparison.CmpOp.Ge = ok (decide (y ≤ x)) := by
  unfold natCmpOrder comparison.eval_cmp_op
  by_cases hlt : x < y
  · have hnotge : ¬(y ≤ x) := by omega
    simp [hlt, hnotge, ok]
  · by_cases hgt : x > y
    · have hge : y ≤ x := by omega
      simp [hlt, hgt, hge, ok]
    · have hge : y ≤ x := by omega
      simp [hlt, hgt, hge, ok]

private theorem u64_toNat_pos_of_ne_zero (d : Std.U64) (hd : d ≠ 0#u64) : 0 < d.toNat := by
  apply Nat.pos_of_ne_zero
  intro h
  apply hd
  apply UInt64.toBitVec_inj.mp
  apply BitVec.eq_of_toNat_eq
  exact h

theorem compare_fraction_u64_rejects_zero_den
    (a b c d : Std.U64) (hzero : b = 0#u64 ∨ d = 0#u64) :
    comparison.compare_fraction_u64 a b c d = ok core.option.Option.None := by
  rcases hzero with rfl | rfl
  · simp [comparison.compare_fraction_u64, ok]
  · unfold comparison.compare_fraction_u64
    split <;> simp [ok]

theorem compare_fraction_u64_exact
    (a b c d : Std.U64) (hb : b ≠ 0#u64) (hd : d ≠ 0#u64) :
    comparison.compare_fraction_u64 a b c d =
      ok (core.option.Option.Some (natCmpOrder (a.toNat * d.toNat) (c.toNat * b.toNat))) := by
  unfold comparison.compare_fraction_u64
  simp only [hb, hd, ↓reduceIte, lift, bind, Except.bind, checked_u128_mul_u64, ok,
    BitVec.lt_def, gt_iff_lt, u64_mul_bitvec_toNat, natCmpOrder]
  split
  · rfl
  · split <;> rfl

theorem compare_fraction_u64_reflexive
    (a b : Std.U64) (hb : b ≠ 0#u64) :
    comparison.compare_fraction_u64 a b a b =
      ok (core.option.Option.Some comparison.CmpOrder.Equal) := by
  rw [compare_fraction_u64_exact a b a b hb hb]
  simp [natCmpOrder]

theorem compare_fraction_u64_antisymmetric
    (a b c d : Std.U64) (hb : b ≠ 0#u64) (hd : d ≠ 0#u64) :
    comparison.compare_fraction_u64 c d a b =
      ok (core.option.Option.Some
        (flipCmpOrder (natCmpOrder (a.toNat * d.toNat) (c.toNat * b.toNat)))) := by
  rw [compare_fraction_u64_exact c d a b hd hb]
  unfold natCmpOrder flipCmpOrder
  by_cases h1 : a.toNat * d.toNat < c.toNat * b.toNat
  · have h2 : ¬(c.toNat * b.toNat < a.toNat * d.toNat) := by omega
    simp [h1, h2]
  · by_cases h2 : a.toNat * d.toNat > c.toNat * b.toNat
    · simp [h1, h2]
    · simp [h1, h2]

theorem compare_fraction_u64_transitive_le
    (a b c d e f : Std.U64)
    (hb : b ≠ 0#u64) (hd : d ≠ 0#u64) (hf : f ≠ 0#u64)
    (h1 : comparison.check_fraction_threshold a b comparison.CmpOp.Le c d =
      ok (core.option.Option.Some true))
    (h2 : comparison.check_fraction_threshold c d comparison.CmpOp.Le e f =
      ok (core.option.Option.Some true)) :
    comparison.check_fraction_threshold a b comparison.CmpOp.Le e f =
      ok (core.option.Option.Some true) := by
  unfold comparison.check_fraction_threshold at h1 h2 ⊢
  rw [compare_fraction_u64_exact a b c d hb hd] at h1
  rw [compare_fraction_u64_exact c d e f hd hf] at h2
  rw [compare_fraction_u64_exact a b e f hb hf]
  simp only [bind, Except.bind, ok, eval_cmp_op_le_iff] at h1 h2 ⊢
  have hd_pos : 0 < d.toNat := u64_toNat_pos_of_ne_zero d hd
  have hle1 : a.toNat * d.toNat ≤ c.toNat * b.toNat := by
    have : decide (a.toNat * d.toNat ≤ c.toNat * b.toNat) = true := by
      injection h1 with h1'
      injection h1'
    exact of_decide_eq_true this
  have hle2 : c.toNat * f.toNat ≤ e.toNat * d.toNat := by
    have : decide (c.toNat * f.toNat ≤ e.toNat * d.toNat) = true := by
      injection h2 with h2'
      injection h2'
    exact of_decide_eq_true this
  have hstep1 : a.toNat * d.toNat * f.toNat ≤ c.toNat * b.toNat * f.toNat :=
    Nat.mul_le_mul_right f.toNat hle1
  have hstep2 : c.toNat * f.toNat * b.toNat ≤ e.toNat * d.toNat * b.toNat :=
    Nat.mul_le_mul_right b.toNat hle2
  have hcomb : a.toNat * f.toNat * d.toNat ≤ e.toNat * b.toNat * d.toNat := by
    have eq1 : a.toNat * f.toNat * d.toNat = a.toNat * d.toNat * f.toNat := by
      rw [Nat.mul_assoc, Nat.mul_comm f.toNat d.toNat, ← Nat.mul_assoc]
    have eq2 : c.toNat * b.toNat * f.toNat = c.toNat * f.toNat * b.toNat := by
      rw [Nat.mul_assoc, Nat.mul_comm b.toNat f.toNat, ← Nat.mul_assoc]
    have eq3 : e.toNat * d.toNat * b.toNat = e.toNat * b.toNat * d.toNat := by
      rw [Nat.mul_assoc, Nat.mul_comm d.toNat b.toNat, ← Nat.mul_assoc]
    omega
  have hle3 : a.toNat * f.toNat ≤ e.toNat * b.toNat :=
    Nat.le_of_mul_le_mul_right hcomb hd_pos
  simp [hle3]

theorem check_fraction_threshold_monotone_ge
    (a a' b c d : Std.U64)
    (hb : b ≠ 0#u64) (hd : d ≠ 0#u64)
    (ha : a ≤ a')
    (hge : comparison.check_fraction_threshold a b comparison.CmpOp.Ge c d =
      ok (core.option.Option.Some true)) :
    comparison.check_fraction_threshold a' b comparison.CmpOp.Ge c d =
      ok (core.option.Option.Some true) := by
  unfold comparison.check_fraction_threshold at hge ⊢
  rw [compare_fraction_u64_exact a b c d hb hd] at hge
  rw [compare_fraction_u64_exact a' b c d hb hd]
  simp only [bind, Except.bind, ok, eval_cmp_op_ge_iff] at hge ⊢
  have ha_nat : a.toNat ≤ a'.toNat := UInt64.le_iff_toNat_le.mp ha
  have hge_nat : c.toNat * b.toNat ≤ a.toNat * d.toNat := by
    have : decide (c.toNat * b.toNat ≤ a.toNat * d.toNat) = true := by
      injection hge with hge'
      injection hge'
    exact of_decide_eq_true this
  have hmul : a.toNat * d.toNat ≤ a'.toNat * d.toNat :=
    Nat.mul_le_mul_right d.toNat ha_nat
  have hge' : c.toNat * b.toNat ≤ a'.toNat * d.toNat := Nat.le_trans hge_nat hmul
  simp [hge']

theorem eval_cmp_op_complements (ord : comparison.CmpOrder) :
    (comparison.eval_cmp_op ord comparison.CmpOp.Lt =
      (do let b ← comparison.eval_cmp_op ord comparison.CmpOp.Ge; ok (!b))) ∧
    (comparison.eval_cmp_op ord comparison.CmpOp.Le =
      (do let b ← comparison.eval_cmp_op ord comparison.CmpOp.Gt; ok (!b))) ∧
    (comparison.eval_cmp_op ord comparison.CmpOp.Eq =
      (do let b ← comparison.eval_cmp_op ord comparison.CmpOp.Ne; ok (!b))) := by
  cases ord <;> simp [comparison.eval_cmp_op, bind, Except.bind, ok]

theorem order_from_len_and_lex_exact
    (lhs_len rhs_len : Std.U64) (lex : comparison.CmpOrder) :
    comparison.order_from_len_and_lex lhs_len rhs_len lex =
      ok (if lhs_len < rhs_len then comparison.CmpOrder.Less
          else if lhs_len > rhs_len then comparison.CmpOrder.Greater
          else lex) := by
  unfold comparison.order_from_len_and_lex
  split
  · simp [ok]
  · split <;> simp

theorem ratio_within_total_exact (covered total : Std.U64) :
    comparison.ratio_within_total covered total =
      ok (decide (total ≠ 0#u64 ∧ covered ≤ total)) := by
  unfold comparison.ratio_within_total
  by_cases h0 : total = 0#u64
  · simp [h0, ok]
  · have h0' : total ≠ 0 := h0
    by_cases hgt : covered > total
    · have hnotle : ¬(covered ≤ total) := by
        rw [UInt64.le_iff_toNat_le]
        have : covered.toNat > total.toNat := UInt64.lt_iff_toNat_lt.mp hgt
        omega
      simp [h0', hgt, hnotle, ok]
    · have hle : covered ≤ total := by
        rw [UInt64.le_iff_toNat_le]
        have : ¬(total.toNat < covered.toNat) := fun h => hgt (UInt64.lt_iff_toNat_lt.mpr h)
        omega
      simp [h0', hgt, hle, ok]

theorem eval_cmp_op_exact (ord : comparison.CmpOrder) (op : comparison.CmpOp) :
    comparison.eval_cmp_op ord op = ok (
      match ord, op with
      | comparison.CmpOrder.Less, comparison.CmpOp.Lt => true
      | comparison.CmpOrder.Less, comparison.CmpOp.Le => true
      | comparison.CmpOrder.Less, comparison.CmpOp.Eq => false
      | comparison.CmpOrder.Less, comparison.CmpOp.Ne => true
      | comparison.CmpOrder.Less, comparison.CmpOp.Ge => false
      | comparison.CmpOrder.Less, comparison.CmpOp.Gt => false
      | comparison.CmpOrder.Equal, comparison.CmpOp.Lt => false
      | comparison.CmpOrder.Equal, comparison.CmpOp.Le => true
      | comparison.CmpOrder.Equal, comparison.CmpOp.Eq => true
      | comparison.CmpOrder.Equal, comparison.CmpOp.Ne => false
      | comparison.CmpOrder.Equal, comparison.CmpOp.Ge => true
      | comparison.CmpOrder.Equal, comparison.CmpOp.Gt => false
      | comparison.CmpOrder.Greater, comparison.CmpOp.Lt => false
      | comparison.CmpOrder.Greater, comparison.CmpOp.Le => false
      | comparison.CmpOrder.Greater, comparison.CmpOp.Eq => false
      | comparison.CmpOrder.Greater, comparison.CmpOp.Ne => true
      | comparison.CmpOrder.Greater, comparison.CmpOp.Ge => true
      | comparison.CmpOrder.Greater, comparison.CmpOp.Gt => true) := by
  cases ord <;> cases op <;> simp [comparison.eval_cmp_op, ok]

theorem check_fraction_threshold_exact
    (a b c d : Std.U64) (op : comparison.CmpOp) :
    comparison.check_fraction_threshold a b op c d =
      ok (if b = 0#u64 ∨ d = 0#u64 then
            core.option.Option.None
          else
            core.option.Option.Some (
              match op with
              | comparison.CmpOp.Lt => decide (a.toNat * d.toNat < c.toNat * b.toNat)
              | comparison.CmpOp.Le => decide (a.toNat * d.toNat ≤ c.toNat * b.toNat)
              | comparison.CmpOp.Eq => decide (a.toNat * d.toNat = c.toNat * b.toNat)
              | comparison.CmpOp.Ne => decide (a.toNat * d.toNat ≠ c.toNat * b.toNat)
              | comparison.CmpOp.Ge => decide (c.toNat * b.toNat ≤ a.toNat * d.toNat)
              | comparison.CmpOp.Gt => decide (c.toNat * b.toNat < a.toNat * d.toNat))) := by
  unfold comparison.check_fraction_threshold
  by_cases hzero : b = 0#u64 ∨ d = 0#u64
  · rw [compare_fraction_u64_rejects_zero_den a b c d hzero]
    simp only [hzero, ↓reduceIte, bind, Except.bind, ok]
  · have hb : b ≠ 0#u64 := fun h => hzero (Or.inl h)
    have hd : d ≠ 0#u64 := fun h => hzero (Or.inr h)
    rw [compare_fraction_u64_exact a b c d hb hd]
    simp only [hzero, ↓reduceIte, bind, Except.bind, ok]
    unfold natCmpOrder
    by_cases hlt : a.toNat * d.toNat < c.toNat * b.toNat
    · have hle : a.toNat * d.toNat ≤ c.toNat * b.toNat := by omega
      have hne : a.toNat * d.toNat ≠ c.toNat * b.toNat := by omega
      have hnge : ¬(c.toNat * b.toNat ≤ a.toNat * d.toNat) := by omega
      have hngt : ¬(c.toNat * b.toNat < a.toNat * d.toNat) := by omega
      simp only [hlt, ↓reduceIte]
      cases op <;> simp [comparison.eval_cmp_op, ok, hlt, hle, hne, hnge, hngt]
    · by_cases hgt : a.toNat * d.toNat > c.toNat * b.toNat
      · have hnle : ¬(a.toNat * d.toNat ≤ c.toNat * b.toNat) := by omega
        have hne : a.toNat * d.toNat ≠ c.toNat * b.toNat := by omega
        have hge : c.toNat * b.toNat ≤ a.toNat * d.toNat := by omega
        have hgt' : c.toNat * b.toNat < a.toNat * d.toNat := by omega
        simp only [hlt, hgt, ↓reduceIte]
        cases op <;> simp [comparison.eval_cmp_op, ok, hlt, hnle, hne, hge, hgt']
      · have heq : a.toNat * d.toNat = c.toNat * b.toNat := by omega
        simp only [hlt, hgt, ↓reduceIte]
        cases op <;> simp [comparison.eval_cmp_op, ok, heq]

#print axioms compare_fraction_u64_rejects_zero_den
#print axioms compare_fraction_u64_exact
#print axioms compare_fraction_u64_reflexive
#print axioms compare_fraction_u64_antisymmetric
#print axioms compare_fraction_u64_transitive_le
#print axioms check_fraction_threshold_monotone_ge
#print axioms eval_cmp_op_complements
#print axioms order_from_len_and_lex_exact
#print axioms ratio_within_total_exact
#print axioms eval_cmp_op_exact
#print axioms check_fraction_threshold_exact

end ComparisonProofs
