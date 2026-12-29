-- Formal specification and proofs for `gatehouse_verified_kernels::adapter`.
-- Proves exact overflow-free `u64` addition in `u128`, exact saturating
-- `accepted_until` retention bound (`min (expires + skew) (2^64 - 1)`),
-- exact bidirectional adapter time-window validation with saturating bounds
-- and inclusive `==` boundary acceptance (distinct from waiver's strict `<`),
-- inclusive nonce retention (`accepted_until >= now`), fixed-scope duplicate
-- nonce rejection, and end-to-end retention coverage across the full accepted
-- window including saturation at `u64::MAX`.
-- All theorems depend ONLY on pure Lean 4 kernel axioms
-- `{propext, Classical.choice, Quot.sound}`.

section AdapterProofs

open gatehouse_verified_kernels

private theorem bv128_cast_toNat (a : Std.U64) :
    (BitVec.ofNat 128 a.toNat).toNat = a.toNat := by
  have ha : a.toNat < 2 ^ 64 := a.toNat_lt
  rw [BitVec.toNat_ofNat]
  exact Nat.mod_eq_of_lt (by omega)

private theorem bv128_mul_pow2_ok (v : Std.U128) (k : Nat) (hk : k ≤ 32)
    (hv : v.toNat < 2 ^ 64) :
    v * (BitVec.ofNat 128 (2 ^ k)) = ok (BitVec.ofNat 128 (v.toNat * 2 ^ k)) := by
  have hpow : (2 ^ k : Nat) ≤ 2 ^ 32 := Nat.pow_le_pow_right (by omega) hk
  have hmod : (BitVec.ofNat 128 (2 ^ k)).toNat = 2 ^ k := by
    rw [BitVec.toNat_ofNat]
    exact Nat.mod_eq_of_lt (by omega)
  have hmul_lt : v.toNat * 2 ^ k < 2 ^ 128 := by
    have h1 : v.toNat * 2 ^ k < 2 ^ 64 * 2 ^ 32 := by
      calc v.toNat * 2 ^ k ≤ v.toNat * 2 ^ 32 := Nat.mul_le_mul_left _ hpow
      _ < 2 ^ 64 * 2 ^ 32 := Nat.mul_lt_mul_of_pos_right hv (by omega)
    have h2 : (2 ^ 64 * 2 ^ 32 : Nat) ≤ 2 ^ 128 := by omega
    exact Nat.lt_of_lt_of_le h1 h2
  show (if v.toNat * (BitVec.ofNat 128 (2 ^ k)).toNat < 2 ^ 128 then
      Except.ok (BitVec.ofNat 128 (v.toNat * (BitVec.ofNat 128 (2 ^ k)).toNat))
    else Except.error ()) = Except.ok (BitVec.ofNat 128 (v.toNat * 2 ^ k))
  rw [hmod]
  simp only [hmul_lt, ↓reduceIte]

private theorem bv128_toNat_lt_of_and (a b : Std.U128) (ha : a.toNat < 2 ^ 64) :
    (a &&& b).toNat < 2 ^ 64 := by
  have hle : (a &&& b).toNat ≤ a.toNat := by
    rw [BitVec.toNat_and]
    exact Nat.and_le_left
  omega

private theorem bv128_toNat_lt_of_or (a b : Std.U128)
    (ha : a.toNat < 2 ^ 64) (hb : b.toNat < 2 ^ 64) :
    (a ||| b).toNat < 2 ^ 64 := by
  rw [BitVec.toNat_or]
  exact Nat.or_lt_two_pow ha hb

private theorem bv128_toNat_lt_of_xor (a b : Std.U128)
    (ha : a.toNat < 2 ^ 64) (hb : b.toNat < 2 ^ 64) :
    (a ^^^ b).toNat < 2 ^ 64 := by
  rw [BitVec.toNat_xor]
  exact Nat.xor_lt_two_pow ha hb

private theorem getLsbD_mul_pow2 (v : Std.U128) (k i : Nat) (hi : i < 128) :
    (BitVec.ofNat 128 (v.toNat * 2 ^ k)).getLsbD i =
      (decide (k ≤ i) && v.getLsbD (i - k)) := by
  rw [BitVec.getLsbD_ofNat]
  simp only [hi, decide_true, Bool.true_and, Nat.testBit, BitVec.getLsbD]
  rw [Nat.shiftRight_eq_div_pow, Nat.shiftRight_eq_div_pow]
  by_cases hki : k ≤ i
  · simp only [hki, decide_true, Bool.true_and]
    have hpow_eq : (2 ^ i : Nat) = 2 ^ k * 2 ^ (i - k) := by
      rw [← Nat.pow_add, Nat.add_sub_cancel' hki]
    rw [hpow_eq, ← Nat.div_div_eq_div_mul, Nat.mul_div_cancel _ (Nat.two_pow_pos k)]
  · simp only [hki, decide_false, Bool.false_and]
    have hlt : i < k := by omega
    have hpow_eq : (2 ^ k : Nat) = 2 ^ i * 2 ^ (k - i) := by
      rw [← Nat.pow_add, Nat.add_sub_cancel' (Nat.le_of_lt hlt)]
    have h2 : (2 ^ (k - i) : Nat) = 2 * 2 ^ (k - i - 1) := by
      conv => lhs; rw [show k - i = (k - i - 1) + 1 by omega, Nat.pow_succ, Nat.mul_comm]
    rw [hpow_eq, ← Nat.mul_assoc, Nat.mul_comm (v.toNat) (2 ^ i), Nat.mul_assoc,
        Nat.mul_div_cancel_left _ (Nat.two_pow_pos i), h2, ← Nat.mul_assoc,
        Nat.mul_comm v.toNat 2, Nat.mul_assoc]
    simp

private def blkG (g0 p0 : Std.U128) (i : Nat) : Nat → Bool
  | 0 => false
  | w + 1 => g0.getLsbD i || (p0.getLsbD i && (decide (1 ≤ i) && blkG g0 p0 (i - 1) w))

private def blkP (p0 : Std.U128) (i : Nat) : Nat → Bool
  | 0 => true
  | 1 => p0.getLsbD i
  | w + 2 => p0.getLsbD i && (decide (1 ≤ i) && blkP p0 (i - 1) (w + 1))

private theorem blkP_add (p0 : Std.U128) (i a b : Nat) (ha_pos : 1 ≤ a) (hb_pos : 1 ≤ b) :
    blkP p0 i (a + b) = (blkP p0 i a && (decide (a ≤ i) && blkP p0 (i - a) b)) := by
  induction a generalizing i with
  | zero => omega
  | succ a ih =>
    cases a with
    | zero =>
      cases b with
      | zero => omega
      | succ b' =>
        rw [show 0 + 1 + (b' + 1) = b' + 2 by omega]
        simp [blkP]
    | succ a' =>
      have hpos : 1 ≤ a' + 1 := by omega
      have hsum : a' + 1 + 1 + b = (a' + b) + 2 := by omega
      rw [hsum]
      simp only [blkP]
      by_cases h1 : 1 ≤ i
      · simp only [h1, decide_true, Bool.true_and]
        have heq : a' + b + 1 = (a' + 1) + b := by omega
        rw [heq, ih (i - 1) hpos]
        by_cases ha : a' + 2 ≤ i
        · have ha' : a' + 1 ≤ i - 1 := by omega
          have hsub : i - 1 - (a' + 1) = i - (a' + 2) := by omega
          simp only [ha, ha', hsub, decide_true, Bool.true_and, Bool.and_assoc]
        · have ha' : ¬(a' + 1 ≤ i - 1) := by omega
          simp only [ha, ha', decide_false, Bool.false_and, Bool.and_false]
      · have ha : ¬(a' + 2 ≤ i) := by omega
        simp only [h1, ha, decide_false, Bool.false_and, Bool.and_false]

private theorem blkG_add (g0 p0 : Std.U128) (i a b : Nat) (ha_pos : 1 ≤ a) :
    blkG g0 p0 i (a + b) =
      (blkG g0 p0 i a || (blkP p0 i a && (decide (a ≤ i) && blkG g0 p0 (i - a) b))) := by
  induction a generalizing i with
  | zero => omega
  | succ a ih =>
    cases a with
    | zero =>
      rw [Nat.succ_add, Nat.zero_add]
      simp only [blkG, blkP, Bool.and_false, Bool.or_false]
    | succ a' =>
      have hpos : 1 ≤ a' + 1 := by omega
      have hsum : a' + 1 + 1 + b = (a' + 1 + b) + 1 := by omega
      rw [hsum]
      conv => lhs; unfold blkG
      conv => rhs; arg 1; unfold blkG
      conv => rhs; arg 2; arg 1; unfold blkP
      by_cases h1 : 1 ≤ i
      · simp only [h1, decide_true, Bool.true_and]
        rw [ih (i - 1) hpos]
        by_cases ha : a' + 2 ≤ i
        · have ha' : a' + 1 ≤ i - 1 := by omega
          have hsub : i - 1 - (a' + 1) = i - (a' + 2) := by omega
          simp only [ha, ha', hsub, decide_true, Bool.true_and]
          cases g0.getLsbD i <;> cases p0.getLsbD i <;> cases blkG g0 p0 (i - 1) (a' + 1) <;>
            cases blkP p0 (i - 1) (a' + 1) <;> cases blkG g0 p0 (i - (a' + 2)) b <;> rfl
        · have ha' : ¬(a' + 1 ≤ i - 1) := by omega
          simp only [ha, ha', decide_false, Bool.false_and, Bool.and_false, Bool.or_false]
      · have ha : ¬(a' + 2 ≤ i) := by omega
        simp only [h1, ha, decide_false, Bool.false_and, Bool.and_false, Bool.or_false]

private theorem blkG_eq_carry (x y : Std.U128) (i w : Nat) (hw : i < w) :
    blkG (x &&& y) (x ^^^ y) i w = BitVec.carry (i + 1) x y false := by
  induction i generalizing w with
  | zero =>
    cases w with
    | zero => omega
    | succ w' =>
      simp [blkG, BitVec.carry_succ, BitVec.carry_zero]
  | succ i ih =>
    cases w with
    | zero => omega
    | succ w' =>
      have h1 : 1 ≤ i + 1 := by omega
      simp only [blkG, h1, decide_true, Bool.true_and, Nat.add_sub_cancel]
      rw [ih w' (by omega)]
      rw [BitVec.carry_succ (i + 1) x y false]
      simp only [BitVec.getLsbD_and, BitVec.getLsbD_xor, Bool.atLeastTwo]
      cases x.getLsbD (i + 1) <;> cases y.getLsbD (i + 1) <;>
        cases BitVec.carry (i + 1) x y false <;> rfl

private theorem getLsbD_zero_of_lt_pow64 (v : Std.U128) (hv : v.toNat < 2 ^ 64)
    (i : Nat) (hi : 64 ≤ i) : v.getLsbD i = false := by
  simp only [BitVec.getLsbD, Nat.testBit, Nat.shiftRight_eq_div_pow]
  have hpow : 2 ^ 64 ≤ 2 ^ i := Nat.pow_le_pow_right (by omega) hi
  have hdiv : v.toNat / 2 ^ i = 0 := Nat.div_eq_of_lt (Nat.lt_of_lt_of_le hv hpow)
  simp [hdiv]

private theorem carry_eq_false_of_gt64 (x y : Std.U128)
    (hx : x.toNat < 2 ^ 64) (hy : y.toNat < 2 ^ 64)
    (k : Nat) (hk : 65 ≤ k) : BitVec.carry k x y false = false := by
  induction k with
  | zero => omega
  | succ k ih =>
    by_cases h65 : 65 ≤ k
    · rw [BitVec.carry_succ, ih h65]
      have hx0 := getLsbD_zero_of_lt_pow64 x hx k (by omega)
      have hy0 := getLsbD_zero_of_lt_pow64 y hy k (by omega)
      simp only [hx0, hy0, Bool.atLeastTwo, Bool.false_and, Bool.or_false]
    · have hk64 : k = 64 := by omega
      subst hk64
      rw [BitVec.carry_succ]
      have hx0 := getLsbD_zero_of_lt_pow64 x hx 64 (by omega)
      have hy0 := getLsbD_zero_of_lt_pow64 y hy 64 (by omega)
      simp only [hx0, hy0, Bool.atLeastTwo, Bool.false_and, Bool.or_false]

private theorem ks_step (g0 p0 g p : Std.U128) (k : Nat) (hk_pos : 1 ≤ k)
    (hg_lt : g.toNat < 2 ^ 64) (hp_lt : p.toNat < 2 ^ 64)
    (hg_spec : ∀ i < 128, g.getLsbD i = blkG g0 p0 i k)
    (hp_spec : ∀ i < 128, p.getLsbD i = blkP p0 i k) :
    ∃ g' p',
      g ||| (p &&& BitVec.ofNat 128 (g.toNat * 2 ^ k)) = g' ∧
      p &&& BitVec.ofNat 128 (p.toNat * 2 ^ k) = p' ∧
      g'.toNat < 2 ^ 64 ∧ p'.toNat < 2 ^ 64 ∧
      (∀ i < 128, g'.getLsbD i = blkG g0 p0 i (k + k)) ∧
      (∀ i < 128, p'.getLsbD i = blkP p0 i (k + k)) := by
  refine ⟨g ||| (p &&& BitVec.ofNat 128 (g.toNat * 2 ^ k)),
          p &&& BitVec.ofNat 128 (p.toNat * 2 ^ k), rfl, rfl, ?_, ?_, ?_, ?_⟩
  · exact bv128_toNat_lt_of_or _ _ hg_lt (bv128_toNat_lt_of_and _ _ hp_lt)
  · exact bv128_toNat_lt_of_and _ _ hp_lt
  · intro i hi
    rw [blkG_add g0 p0 i k k hk_pos, BitVec.getLsbD_or, BitVec.getLsbD_and,
        getLsbD_mul_pow2 g k i hi, hg_spec i hi, hp_spec i hi]
    by_cases hki : k ≤ i
    · rw [hg_spec (i - k) (by omega)]
    · simp [hki]
  · intro i hi
    rw [blkP_add p0 i k k hk_pos hk_pos, BitVec.getLsbD_and,
        getLsbD_mul_pow2 p k i hi, hp_spec i hi]
    by_cases hki : k ≤ i
    · rw [hp_spec (i - k) (by omega)]
    · simp [hki]

private theorem pow2_1 : (2#u128 : Std.U128) = BitVec.ofNat 128 (2 ^ 1) := by congr 1
private theorem pow2_2 : (4#u128 : Std.U128) = BitVec.ofNat 128 (2 ^ 2) := by congr 1
private theorem pow2_4 : (16#u128 : Std.U128) = BitVec.ofNat 128 (2 ^ 4) := by congr 1
private theorem pow2_8 : (256#u128 : Std.U128) = BitVec.ofNat 128 (2 ^ 8) := by congr 1
private theorem pow2_16 : (65536#u128 : Std.U128) = BitVec.ofNat 128 (2 ^ 16) := by congr 1
private theorem pow2_32 : (4294967296#u128 : Std.U128) = BitVec.ofNat 128 (2 ^ 32) := by congr 1

private theorem bind_lift {α β : Type} (x : α) (f : α → RustM β) :
    (lift x >>= f) = f x := rfl

private theorem bind_ok {α β : Type} (x : α) (f : α → RustM β) :
    (ok x >>= f) = f x := rfl

private theorem bv128_u64_sum_toNat (a b : Std.U64) :
    (BitVec.ofNat 128 (a.toNat + b.toNat)).toNat = a.toNat + b.toNat := by
  have ha : a.toNat < 2 ^ 64 := a.toNat_lt
  have hb : b.toNat < 2 ^ 64 := b.toNat_lt
  rw [BitVec.toNat_ofNat]
  exact Nat.mod_eq_of_lt (by omega)

private theorem bv128_u64_max_toNat :
    (18446744073709551615#u128 : Std.U128).toNat = 2 ^ 64 - 1 := by
  rw [BitVec.toNat_ofNat]

theorem u64_add_u128_exact
    (a b : Std.U64) :
    adapter.u64_add_u128 a b = ok (BitVec.ofNat 128 (a.toNat + b.toNat)) := by
  unfold adapter.u64_add_u128
  dsimp only [UScalar.cast]
  rw [bind_lift, bind_lift]
  generalize hx_def : BitVec.ofNat 128 a.toNat = x
  generalize hy_def : BitVec.ofNat 128 b.toNat = y
  have hx : x.toNat < 2 ^ 64 := by rw [← hx_def, bv128_cast_toNat]; exact a.toNat_lt
  have hy : y.toNat < 2 ^ 64 := by rw [← hy_def, bv128_cast_toNat]; exact b.toNat_lt
  rw [bind_lift, bind_lift]
  generalize hp0_def : x ^^^ y = p0
  generalize hg0_def : x &&& y = g0
  have hp0 : p0.toNat < 2 ^ 64 := by rw [← hp0_def]; exact bv128_toNat_lt_of_xor x y hx hy
  have hg0 : g0.toNat < 2 ^ 64 := by rw [← hg0_def]; exact bv128_toNat_lt_of_and x y hx
  have hbit0_g : ∀ i < 128, g0.getLsbD i = blkG g0 p0 i 1 := by intro i _; simp [blkG]
  have hbit0_p : ∀ i < 128, p0.getLsbD i = blkP p0 i 1 := by intro i _; simp [blkP]
  obtain ⟨g1, p1, hg1_val, hp1_val, hg1, hp1, hbit1_g, hbit1_p⟩ :=
    ks_step g0 p0 g0 p0 1 (by omega) hg0 hp0 hbit0_g hbit0_p
  obtain ⟨g2, p2, hg2_val, hp2_val, hg2, hp2, hbit2_g, hbit2_p⟩ :=
    ks_step g0 p0 g1 p1 2 (by omega) hg1 hp1 hbit1_g hbit1_p
  obtain ⟨g3, p3, hg3_val, hp3_val, hg3, hp3, hbit3_g, hbit3_p⟩ :=
    ks_step g0 p0 g2 p2 4 (by omega) hg2 hp2 hbit2_g hbit2_p
  obtain ⟨g4, p4, hg4_val, hp4_val, hg4, hp4, hbit4_g, hbit4_p⟩ :=
    ks_step g0 p0 g3 p3 8 (by omega) hg3 hp3 hbit3_g hbit3_p
  obtain ⟨g5, p5, hg5_val, hp5_val, hg5, hp5, hbit5_g, hbit5_p⟩ :=
    ks_step g0 p0 g4 p4 16 (by omega) hg4 hp4 hbit4_g hbit4_p
  obtain ⟨g6, _, hg6_val, _, hg6, _, hbit6_g, _⟩ :=
    ks_step g0 p0 g5 p5 32 (by omega) hg5 hp5 hbit5_g hbit5_p
  rw [pow2_1, bv128_mul_pow2_ok g0 1 (by omega) hg0, bind_ok, bind_lift, bind_lift, hg1_val]
  rw [bv128_mul_pow2_ok p0 1 (by omega) hp0, bind_ok, bind_lift, hp1_val]
  rw [pow2_2, bv128_mul_pow2_ok g1 2 (by omega) hg1, bind_ok, bind_lift, bind_lift, hg2_val]
  rw [bv128_mul_pow2_ok p1 2 (by omega) hp1, bind_ok, bind_lift, hp2_val]
  rw [pow2_4, bv128_mul_pow2_ok g2 4 (by omega) hg2, bind_ok, bind_lift, bind_lift, hg3_val]
  rw [bv128_mul_pow2_ok p2 4 (by omega) hp2, bind_ok, bind_lift, hp3_val]
  rw [pow2_8, bv128_mul_pow2_ok g3 8 (by omega) hg3, bind_ok, bind_lift, bind_lift, hg4_val]
  rw [bv128_mul_pow2_ok p3 8 (by omega) hp3, bind_ok, bind_lift, hp4_val]
  rw [pow2_16, bv128_mul_pow2_ok g4 16 (by omega) hg4, bind_ok, bind_lift, bind_lift, hg5_val]
  rw [bv128_mul_pow2_ok p4 16 (by omega) hp4, bind_ok, bind_lift, hp5_val]
  rw [pow2_32, bv128_mul_pow2_ok g5 32 (by omega) hg5, bind_ok, bind_lift, bind_lift, hg6_val]
  rw [bv128_mul_pow2_ok g6 1 (by omega) hg6, bind_ok]
  congr 1
  have hsum_eq : x + y = BitVec.ofNat 128 (a.toNat + b.toNat) := by
    have ha : a.toNat < 2 ^ 64 := a.toNat_lt
    have hb : b.toNat < 2 ^ 64 := b.toNat_lt
    rw [← hx_def, ← hy_def]
    apply BitVec.eq_of_toNat_eq
    simp only [BitVec.toNat_add, BitVec.toNat_ofNat]
    omega
  rw [← hsum_eq]
  apply BitVec.eq_of_getLsbD_eq
  intro i hi
  rw [BitVec.getLsbD_xor, getLsbD_mul_pow2 g6 1 i hi, BitVec.getLsbD_add hi]
  by_cases h0 : i = 0
  · subst h0; simp [← hp0_def, BitVec.carry_zero]
  · have h1 : 1 ≤ i := by omega
    simp only [h1, decide_true, Bool.true_and]
    by_cases h64 : i - 1 < 64
    · rw [hbit6_g (i - 1) (by omega), ← hg0_def, ← hp0_def, blkG_eq_carry x y (i - 1) 64 h64]
      have heq : i - 1 + 1 = i := by omega
      rw [heq, BitVec.getLsbD_xor, Bool.xor_assoc]
    · have hge64 : 64 ≤ i - 1 := by omega
      rw [getLsbD_zero_of_lt_pow64 g6 hg6 (i - 1) hge64,
          carry_eq_false_of_gt64 x y hx hy i (by omega), ← hp0_def,
          BitVec.getLsbD_xor, Bool.xor_assoc]

theorem accepted_until_u128_exact
    (expires_at_ms skew_ms : Std.U64) :
    adapter.accepted_until_u128 expires_at_ms skew_ms =
      ok (BitVec.ofNat 128 (min (expires_at_ms.toNat + skew_ms.toNat) (2 ^ 64 - 1))) := by
  unfold adapter.accepted_until_u128
  rw [u64_add_u128_exact, bind_ok]
  simp only [gt_iff_lt, BitVec.lt_def, bv128_u64_sum_toNat, bv128_u64_max_toNat]
  by_cases hgt : 2 ^ 64 - 1 < expires_at_ms.toNat + skew_ms.toNat
  · have hmin : min (expires_at_ms.toNat + skew_ms.toNat) (2 ^ 64 - 1) = 2 ^ 64 - 1 := by omega
    simp only [hgt, ↓reduceIte, hmin]
  · have hmin : min (expires_at_ms.toNat + skew_ms.toNat) (2 ^ 64 - 1) =
        expires_at_ms.toNat + skew_ms.toNat := by omega
    simp only [hgt, ↓reduceIte, hmin]

theorem evaluate_time_window_exact
    (issued_at_ms expires_at_ms now_ms skew_ms : Std.U64)
    (max_age_ms : core.option.Option Std.U64) :
    adapter.evaluate_time_window issued_at_ms expires_at_ms now_ms skew_ms max_age_ms =
      ok (if expires_at_ms.toNat ≤ issued_at_ms.toNat then
            adapter.TimeWindowDecision.InvalidWindow
          else if issued_at_ms.toNat > min (now_ms.toNat + skew_ms.toNat) (2 ^ 64 - 1) then
            adapter.TimeWindowDecision.IssuedInFuture
          else if expires_at_ms.toNat < now_ms.toNat - skew_ms.toNat then
            adapter.TimeWindowDecision.Expired
          else
            match max_age_ms with
            | core.option.Option.Some limit_ms =>
              if expires_at_ms.toNat - issued_at_ms.toNat > limit_ms.toNat then
                adapter.TimeWindowDecision.ExceedsMaxAge
              else
                adapter.TimeWindowDecision.Valid
            | core.option.Option.None =>
              adapter.TimeWindowDecision.Valid) := by
  have hi_lt : issued_at_ms.toNat < 2 ^ 64 := issued_at_ms.toNat_lt
  have he_lt : expires_at_ms.toNat < 2 ^ 64 := expires_at_ms.toNat_lt
  unfold adapter.evaluate_time_window
  simp only [UScalar.cast, lift, bind, Except.bind, ok, u64_add_u128_exact,
    UInt64.le_iff_toNat_le, gt_iff_lt, BitVec.lt_def, bv128_cast_toNat, bv128_u64_sum_toNat]
  by_cases hinv : expires_at_ms.toNat ≤ issued_at_ms.toNat
  · simp [hinv]
  · simp only [hinv, ↓reduceIte]
    have hfut_iff : (now_ms.toNat + skew_ms.toNat < issued_at_ms.toNat) ↔
        (min (now_ms.toNat + skew_ms.toNat) (2 ^ 64 - 1) < issued_at_ms.toNat) := by omega
    by_cases hfut : now_ms.toNat + skew_ms.toNat < issued_at_ms.toNat
    · have hfut' : min (now_ms.toNat + skew_ms.toNat) (2 ^ 64 - 1) < issued_at_ms.toNat :=
        hfut_iff.mp hfut
      simp [hfut, hfut']
    · have hfut' : ¬(min (now_ms.toNat + skew_ms.toNat) (2 ^ 64 - 1) < issued_at_ms.toNat) :=
        fun h => hfut (hfut_iff.mpr h)
      simp only [hfut, hfut', ↓reduceIte]
      have hexp_iff : (expires_at_ms.toNat + skew_ms.toNat < now_ms.toNat) ↔
          (expires_at_ms.toNat < now_ms.toNat - skew_ms.toNat) := by omega
      by_cases hexp : expires_at_ms.toNat + skew_ms.toNat < now_ms.toNat
      · have hexp' : expires_at_ms.toNat < now_ms.toNat - skew_ms.toNat := hexp_iff.mp hexp
        simp [hexp, hexp']
      · have hexp' : ¬(expires_at_ms.toNat < now_ms.toNat - skew_ms.toNat) :=
          fun h => hexp (hexp_iff.mpr h)
        simp only [hexp, hexp', ↓reduceIte]
        cases max_age_ms with
        | None => rfl
        | Some limit_ms =>
          have hage_iff : (issued_at_ms.toNat + limit_ms.toNat < expires_at_ms.toNat) ↔
              (limit_ms.toNat < expires_at_ms.toNat - issued_at_ms.toNat) := by omega
          by_cases hage : issued_at_ms.toNat + limit_ms.toNat < expires_at_ms.toNat
          · have hage' : limit_ms.toNat < expires_at_ms.toNat - issued_at_ms.toNat := hage_iff.mp hage
            simp [hage, hage']
          · have hage' : ¬(limit_ms.toNat < expires_at_ms.toNat - issued_at_ms.toNat) :=
              fun h => hage (hage_iff.mpr h)
            simp [hage, hage']

theorem time_window_valid_iff
    (issued_at_ms expires_at_ms now_ms skew_ms : Std.U64)
    (max_age_ms : core.option.Option Std.U64) :
    adapter.evaluate_time_window issued_at_ms expires_at_ms now_ms skew_ms max_age_ms =
      ok adapter.TimeWindowDecision.Valid ↔
    (issued_at_ms.toNat < expires_at_ms.toNat ∧
     issued_at_ms.toNat ≤ min (now_ms.toNat + skew_ms.toNat) (2 ^ 64 - 1) ∧
     now_ms.toNat - skew_ms.toNat ≤ expires_at_ms.toNat ∧
     match max_age_ms with
     | core.option.Option.Some limit_ms =>
         expires_at_ms.toNat - issued_at_ms.toNat ≤ limit_ms.toNat
     | core.option.Option.None => True) := by
  rw [evaluate_time_window_exact]
  by_cases hinv : expires_at_ms.toNat ≤ issued_at_ms.toNat
  · simp only [hinv, ↓reduceIte, ok]
    constructor
    · intro h; cases h
    · intro h; omega
  · simp only [hinv, ↓reduceIte]
    by_cases hfut : issued_at_ms.toNat > min (now_ms.toNat + skew_ms.toNat) (2 ^ 64 - 1)
    · simp only [hfut, ↓reduceIte, ok]
      constructor
      · intro h; cases h
      · intro h; omega
    · simp only [hfut, ↓reduceIte]
      by_cases hexp : expires_at_ms.toNat < now_ms.toNat - skew_ms.toNat
      · simp only [hexp, ↓reduceIte, ok]
        constructor
        · intro h; cases h
        · intro h; omega
      · simp only [hexp, ↓reduceIte]
        cases max_age_ms with
        | None =>
          simp only [ok, true_iff]
          exact ⟨by omega, by omega, by omega, trivial⟩
        | Some limit_ms =>
          by_cases hage : expires_at_ms.toNat - issued_at_ms.toNat > limit_ms.toNat
          · simp only [hage, ↓reduceIte, ok]
            constructor
            · intro h; cases h
            · intro h; omega
          · simp only [hage, ↓reduceIte, ok, true_iff]
            omega

theorem time_window_accepts_inclusive_boundaries
    (issued_at_ms expires_at_ms now_ms skew_ms limit_ms : Std.U64)
    (hwin : issued_at_ms.toNat < expires_at_ms.toNat)
    (hiss : issued_at_ms.toNat ≤ now_ms.toNat + skew_ms.toNat)
    (hexp : expires_at_ms.toNat = now_ms.toNat - skew_ms.toNat)
    (hage : expires_at_ms.toNat - issued_at_ms.toNat = limit_ms.toNat) :
    adapter.evaluate_time_window issued_at_ms expires_at_ms now_ms skew_ms
      (core.option.Option.Some limit_ms) = ok adapter.TimeWindowDecision.Valid := by
  unfold adapter.evaluate_time_window
  simp only [UScalar.cast, lift, bind, Except.bind, ok, u64_add_u128_exact,
    UInt64.le_iff_toNat_le, gt_iff_lt, BitVec.lt_def, bv128_cast_toNat, bv128_u64_sum_toNat]
  have h1 : ¬(expires_at_ms.toNat ≤ issued_at_ms.toNat) := by omega
  have h2 : ¬(now_ms.toNat + skew_ms.toNat < issued_at_ms.toNat) := by omega
  have h3 : ¬(expires_at_ms.toNat + skew_ms.toNat < now_ms.toNat) := by omega
  have h4 : ¬(issued_at_ms.toNat + limit_ms.toNat < expires_at_ms.toNat) := by omega
  simp [h1, h2, h3, h4]

theorem nonce_is_retained_exact
    (accepted_until_ms now_ms : Std.U64) :
    adapter.nonce_is_retained accepted_until_ms now_ms =
      ok (decide (now_ms ≤ accepted_until_ms)) := by
  unfold adapter.nonce_is_retained
  simp [ge_iff_le, ok]

theorem evaluate_nonce_claim_exact
    (scope_matches : Bool) (existing_accepted_until_ms : core.option.Option Std.U64)
    (now_ms : Std.U64) (ledger_duplicate : Bool) :
    adapter.evaluate_nonce_claim scope_matches existing_accepted_until_ms now_ms ledger_duplicate =
      ok (if scope_matches = false then
            adapter.NonceClaimDecision.ScopeMismatch
          else
            match existing_accepted_until_ms with
            | core.option.Option.Some exp =>
              if now_ms ≤ exp then
                adapter.NonceClaimDecision.AlreadyUsed
              else if ledger_duplicate = true then
                adapter.NonceClaimDecision.AlreadyUsed
              else
                adapter.NonceClaimDecision.Accept
            | core.option.Option.None =>
              if ledger_duplicate = true then
                adapter.NonceClaimDecision.AlreadyUsed
              else
                adapter.NonceClaimDecision.Accept) := by
  cases scope_matches with
  | false => simp [adapter.evaluate_nonce_claim, ok]
  | true =>
    unfold adapter.evaluate_nonce_claim
    simp only [Bool.true_eq_false, ↓reduceIte]
    cases existing_accepted_until_ms with
    | None =>
      cases ledger_duplicate <;> simp [ok]
    | Some exp =>
      dsimp only
      rw [nonce_is_retained_exact]
      by_cases hle : now_ms ≤ exp
      · simp [hle, bind, Except.bind, ok]
      · cases ledger_duplicate <;> simp [hle, bind, Except.bind, ok]

theorem nonce_claim_accept_iff
    (scope_matches : Bool) (existing_accepted_until_ms : core.option.Option Std.U64)
    (now_ms : Std.U64) (ledger_duplicate : Bool) :
    adapter.evaluate_nonce_claim scope_matches existing_accepted_until_ms now_ms ledger_duplicate =
      ok adapter.NonceClaimDecision.Accept ↔
    (scope_matches = true ∧
     ledger_duplicate = false ∧
     match existing_accepted_until_ms with
     | core.option.Option.Some exp => exp < now_ms
     | core.option.Option.None => True) := by
  cases scope_matches with
  | false => simp [adapter.evaluate_nonce_claim, ok]
  | true =>
    unfold adapter.evaluate_nonce_claim
    simp only [Bool.true_eq_false, ↓reduceIte]
    cases existing_accepted_until_ms with
    | None =>
      cases ledger_duplicate <;> simp [ok]
    | Some exp =>
      dsimp only
      rw [nonce_is_retained_exact]
      by_cases hle : now_ms ≤ exp
      · have hnotlt : ¬(exp < now_ms) := by
          rw [UInt64.lt_iff_toNat_lt]
          have : now_ms.toNat ≤ exp.toNat := UInt64.le_iff_toNat_le.mp hle
          omega
        simp [hle, hnotlt, bind, Except.bind, ok]
      · have hlt : exp < now_ms := by
          rw [UInt64.lt_iff_toNat_lt]
          have : ¬(now_ms.toNat ≤ exp.toNat) := fun h => hle (UInt64.le_iff_toNat_le.mpr h)
          omega
        cases ledger_duplicate <;> simp [hle, hlt, bind, Except.bind, ok]

theorem retention_covers_entire_accepted_window
    (issued_at_ms expires_at_ms now_ms skew_ms : Std.U64)
    (max_age_ms : core.option.Option Std.U64)
    (hvalid : adapter.evaluate_time_window issued_at_ms expires_at_ms now_ms skew_ms max_age_ms =
      ok adapter.TimeWindowDecision.Valid) :
    adapter.nonce_is_retained
      (UInt64.ofNat (min (expires_at_ms.toNat + skew_ms.toNat) (2 ^ 64 - 1))) now_ms = ok true ∧
    adapter.evaluate_nonce_claim true
      (core.option.Option.Some
        (UInt64.ofNat (min (expires_at_ms.toNat + skew_ms.toNat) (2 ^ 64 - 1))))
      now_ms false = ok adapter.NonceClaimDecision.AlreadyUsed := by
  have hnow_lt : now_ms.toNat < 2 ^ 64 := now_ms.toNat_lt
  have hcond := (time_window_valid_iff issued_at_ms expires_at_ms now_ms skew_ms max_age_ms).mp hvalid
  have hacc_toNat :
      (UInt64.ofNat (min (expires_at_ms.toNat + skew_ms.toNat) (2 ^ 64 - 1))).toNat =
        min (expires_at_ms.toNat + skew_ms.toNat) (2 ^ 64 - 1) := by
    simp only [UInt64.toNat_ofNat']
    exact Nat.mod_eq_of_lt (by omega)
  have hle : now_ms ≤ UInt64.ofNat (min (expires_at_ms.toNat + skew_ms.toNat) (2 ^ 64 - 1)) := by
    rw [UInt64.le_iff_toNat_le, hacc_toNat]
    omega
  constructor
  · rw [nonce_is_retained_exact]
    simp [hle]
  · rw [evaluate_nonce_claim_exact]
    simp [hle]

#print axioms u64_add_u128_exact
#print axioms accepted_until_u128_exact
#print axioms evaluate_time_window_exact
#print axioms time_window_valid_iff
#print axioms time_window_accepts_inclusive_boundaries
#print axioms nonce_is_retained_exact
#print axioms evaluate_nonce_claim_exact
#print axioms nonce_claim_accept_iff
#print axioms retention_covers_entire_accepted_window

end AdapterProofs
