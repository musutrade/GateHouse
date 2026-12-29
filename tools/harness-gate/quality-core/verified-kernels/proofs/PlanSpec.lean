-- Formal specification and soundness proofs for `gatehouse_verified_kernels::plan`.
-- Proves exact bidirectional (`↔`) specifications and DAG soundness:
-- - Node position & mandatory built-in gate dominance (`secret-scan -> architecture-audit -> external`)
-- - Edge dependency closure & strict topological precedence (`dep_pos < node_pos < plan_len`)
-- - Multi-step path strict monotonicity & acyclicity (no cycle of any length `≥ 1`)
-- - No duplicate node IDs (`unique_id_count = plan_len`)
-- - Fail-closed certificate check fold (`combine_plan_check`) over finite lists.
-- All theorems depend ONLY on pure Lean 4 kernel axioms
-- `{propext, Classical.choice, Quot.sound}`.

section PlanProofs

open gatehouse_verified_kernels

private theorem u64_zero_toNat : (0#u64).toNat = 0 := rfl
private theorem u64_one_toNat : (1#u64).toNat = 1 := rfl
private theorem u64_two_toNat : (2#u64).toNat = 2 := rfl

theorem check_plan_node_valid_iff
    (pos plan_len : Std.U64) (kind : plan.PlanNodeClass)
    (dep_count : Std.U64) (has_secret_dep has_audit_dep : Bool) :
    plan.check_plan_node pos plan_len kind dep_count has_secret_dep has_audit_dep =
      ok plan.PlanCertVerdict.Valid ↔
      (pos.toNat < plan_len.toNat ∧
       match kind with
       | plan.PlanNodeClass.SecretScan =>
           pos = 0#u64 ∧ dep_count = 0#u64
       | plan.PlanNodeClass.ArchitectureAudit =>
           pos = 1#u64 ∧ dep_count = 1#u64 ∧ has_secret_dep = true
       | plan.PlanNodeClass.External =>
           2 ≤ pos.toNat ∧ has_audit_dep = true ∧ dep_count ≠ 0#u64) := by
  unfold plan.check_plan_node
  by_cases hbound : pos >= plan_len
  · have hge : plan_len.toNat ≤ pos.toNat := UInt64.le_iff_toNat_le.mp hbound
    simp only [hbound, ↓reduceIte, ok]
    constructor
    · intro h; cases h
    · rintro ⟨hlt, _⟩; omega
  · have hlt : pos.toNat < plan_len.toNat := by
      have : ¬ plan_len.toNat ≤ pos.toNat := fun h => hbound (UInt64.le_iff_toNat_le.mpr h)
      omega
    simp only [hbound, ↓reduceIte, hlt, true_and]
    cases kind with
    | SecretScan =>
      by_cases hp : pos = 0
      · by_cases hd : dep_count = 0
        · simp [hp, hd, ok]
        · simp [hp, hd, ok]
      · simp [hp, ok]
    | ArchitectureAudit =>
      by_cases hp : pos = 1
      · by_cases hd : dep_count = 1
        · cases has_secret_dep <;> simp [hp, hd, ok]
        · cases has_secret_dep <;> simp [hp, hd, ok]
      · simp [hp, ok]
    | External =>
      by_cases hp2 : pos < 2#u64
      · have hlt2 : pos.toNat < 2 := by
          have := UInt64.lt_iff_toNat_lt.mp hp2
          rw [u64_two_toNat] at this
          exact this
        simp only [hp2, ↓reduceIte, ok]
        constructor
        · intro h; cases h
        · rintro ⟨hge2, _⟩; omega
      · have hge2 : 2 ≤ pos.toNat := by
          have : ¬ pos.toNat < (2#u64).toNat := fun h => hp2 (UInt64.lt_iff_toNat_lt.mpr h)
          rw [u64_two_toNat] at this
          omega
        simp only [hp2, ↓reduceIte, hge2, true_and]
        cases has_audit_dep
        · simp [ok]
        · by_cases hd : dep_count = 0 <;> simp [hd, ok]

theorem check_plan_edge_valid_iff
    (node_pos : Std.U64) (dep_pos : core.option.Option Std.U64) (plan_len : Std.U64) :
    plan.check_plan_edge node_pos dep_pos plan_len = ok plan.PlanCertVerdict.Valid ↔
      (∃ dep, dep_pos = core.option.Option.Some dep ∧
        dep.toNat < node_pos.toNat ∧ node_pos.toNat < plan_len.toNat) := by
  unfold plan.check_plan_edge
  by_cases hnb : node_pos >= plan_len
  · have hge : plan_len.toNat ≤ node_pos.toNat := UInt64.le_iff_toNat_le.mp hnb
    simp only [hnb, ↓reduceIte, ok]
    constructor
    · intro h; cases h
    · rintro ⟨_, _, _, hlt⟩; omega
  · have hnlt : node_pos.toNat < plan_len.toNat := by
      have : ¬ plan_len.toNat ≤ node_pos.toNat := fun h => hnb (UInt64.le_iff_toNat_le.mpr h)
      omega
    simp only [hnb, ↓reduceIte]
    cases dep_pos with
    | None =>
      simp [ok]
    | Some dep =>
      by_cases hdb : dep >= plan_len
      · have hdge : plan_len.toNat ≤ dep.toNat := UInt64.le_iff_toNat_le.mp hdb
        simp only [hdb, ↓reduceIte, ok]
        constructor
        · intro h; cases h
        · rintro ⟨d, hEq, hdn, _⟩
          injection hEq with hdeq
          subst hdeq
          omega
      · simp only [hdb, ↓reduceIte]
        by_cases hdn : dep >= node_pos
        · have hge : node_pos.toNat ≤ dep.toNat := UInt64.le_iff_toNat_le.mp hdn
          simp only [hdn, ↓reduceIte, ok]
          constructor
          · intro h; cases h
          · rintro ⟨d, hEq, hlt, _⟩
            injection hEq with hdeq
            subst hdeq
            omega
        · have hlt : dep.toNat < node_pos.toNat := by
            have : ¬ node_pos.toNat ≤ dep.toNat := fun h => hdn (UInt64.le_iff_toNat_le.mpr h)
            omega
          simp only [hdn, ↓reduceIte, ok, true_iff]
          exact ⟨dep, rfl, hlt, hnlt⟩

theorem combine_plan_check_valid_iff
    (a b : plan.PlanCertVerdict) :
    plan.combine_plan_check a b = ok plan.PlanCertVerdict.Valid ↔
      (a = plan.PlanCertVerdict.Valid ∧ b = plan.PlanCertVerdict.Valid) := by
  cases a <;> cases b <;> simp [plan.combine_plan_check, ok]

theorem combine_plan_check_assoc
    (a b c : plan.PlanCertVerdict) :
    (do let ab ← plan.combine_plan_check a b; plan.combine_plan_check ab c) =
      (do let bc ← plan.combine_plan_check b c; plan.combine_plan_check a bc) := by
  cases a <;> cases b <;> cases c <;>
    simp [plan.combine_plan_check, bind, Except.bind, ok]

theorem check_plan_certificate_valid_iff
    (plan_len secret_count audit_count unique_id_count : Std.U64)
    (nodes_verdict edges_verdict : plan.PlanCertVerdict) :
    plan.check_plan_certificate
      plan_len secret_count audit_count unique_id_count nodes_verdict edges_verdict =
      ok plan.PlanCertVerdict.Valid ↔
      (2 ≤ plan_len.toNat ∧
       secret_count = 1#u64 ∧
       audit_count = 1#u64 ∧
       unique_id_count = plan_len ∧
       nodes_verdict = plan.PlanCertVerdict.Valid ∧
       edges_verdict = plan.PlanCertVerdict.Valid) := by
  unfold plan.check_plan_certificate
  by_cases hlen : plan_len < 2#u64
  · have hlt : plan_len.toNat < 2 := by
      have := UInt64.lt_iff_toNat_lt.mp hlen
      rw [u64_two_toNat] at this
      exact this
    simp only [hlen, ↓reduceIte, ok]
    constructor
    · intro h; cases h
    · rintro ⟨hge, _⟩; omega
  · have hge : 2 ≤ plan_len.toNat := by
      have : ¬ plan_len.toNat < (2#u64).toNat := fun h => hlen (UInt64.lt_iff_toNat_lt.mpr h)
      rw [u64_two_toNat] at this
      omega
    simp only [hlen, ↓reduceIte, hge, true_and]
    by_cases hs : secret_count = 1
    · by_cases ha : audit_count = 1
      · by_cases hu : unique_id_count = plan_len
        · cases nodes_verdict <;> cases edges_verdict <;>
            simp [hs, ha, hu, bind, Except.bind, ok]
        · simp [hs, ha, hu, ok]
      · simp [hs, ha, ok]
    · simp [hs, ok]

theorem plan_cert_is_valid_iff
    (v : plan.PlanCertVerdict) :
    plan.plan_cert_is_valid v = ok true ↔ v = plan.PlanCertVerdict.Valid := by
  cases v <;> simp [plan.plan_cert_is_valid, ok]

private theorem plan_chain_strict_increasing
    (plan_len : Std.U64) (chain : List Std.U64)
    (hsteps : ∀ (i : Nat) (hi : i < chain.length) (hi1 : i + 1 < chain.length),
      plan.check_plan_edge (chain[i + 1]'hi1)
        (core.option.Option.Some (chain[i]'hi)) plan_len =
        ok plan.PlanCertVerdict.Valid) :
    ∀ (i j : Nat) (hi : i < chain.length) (hj : j < chain.length), i < j →
      (chain[i]'hi).toNat < (chain[j]'hj).toNat := by
  intro i j hi hj hlt
  induction j with
  | zero => omega
  | succ k ih =>
    have hstep := (check_plan_edge_valid_iff
      (chain[k + 1]'hj) (core.option.Option.Some (chain[k]'(by omega))) plan_len).mp
      (hsteps k (by omega) hj)
    rcases hstep with ⟨d, hEq, hdn, _⟩
    injection hEq with hdeq
    subst hdeq
    by_cases hik : i = k
    · subst hik; exact hdn
    · have hik_lt : i < k := by omega
      have hprev := ih (by omega) hik_lt
      omega

theorem plan_edges_acyclic
    (plan_len : Std.U64) (chain : List Std.U64)
    (hsteps : ∀ (i : Nat) (hi : i < chain.length) (hi1 : i + 1 < chain.length),
      plan.check_plan_edge (chain[i + 1]'hi1)
        (core.option.Option.Some (chain[i]'hi)) plan_len =
        ok plan.PlanCertVerdict.Valid) :
    ∀ (i j : Nat) (hi : i < chain.length) (hj : j < chain.length), i < j →
      (chain[i]'hi).toNat < (chain[j]'hj).toNat ∧
      chain[i]'hi ≠ chain[j]'hj := by
  intro i j hi hj hlt_idx
  have hlt := plan_chain_strict_increasing plan_len chain hsteps i j hi hj hlt_idx
  refine ⟨hlt, ?_⟩
  intro heq
  rw [heq] at hlt
  omega

theorem plan_builtin_dominance
    (plan_len secret_pos audit_pos ext_pos secret_deps audit_deps ext_deps : Std.U64)
    (secret_hs secret_ha audit_hs audit_ha ext_hs ext_ha : Bool)
    (hsecret : plan.check_plan_node secret_pos plan_len
      plan.PlanNodeClass.SecretScan secret_deps secret_hs secret_ha = ok plan.PlanCertVerdict.Valid)
    (haudit : plan.check_plan_node audit_pos plan_len
      plan.PlanNodeClass.ArchitectureAudit audit_deps audit_hs audit_ha = ok plan.PlanCertVerdict.Valid)
    (hext : plan.check_plan_node ext_pos plan_len
      plan.PlanNodeClass.External ext_deps ext_hs ext_ha = ok plan.PlanCertVerdict.Valid) :
    secret_pos = 0#u64 ∧
    audit_pos = 1#u64 ∧
    secret_pos.toNat < audit_pos.toNat ∧
    audit_pos.toNat < ext_pos.toNat ∧
    secret_deps = 0#u64 ∧
    audit_deps = 1#u64 ∧
    audit_hs = true ∧
    ext_ha = true ∧
    plan.check_plan_edge audit_pos (core.option.Option.Some secret_pos) plan_len =
      ok plan.PlanCertVerdict.Valid ∧
    plan.check_plan_edge ext_pos (core.option.Option.Some audit_pos) plan_len =
      ok plan.PlanCertVerdict.Valid := by
  have hs := (check_plan_node_valid_iff secret_pos plan_len
    plan.PlanNodeClass.SecretScan secret_deps secret_hs secret_ha).mp hsecret
  have ha := (check_plan_node_valid_iff audit_pos plan_len
    plan.PlanNodeClass.ArchitectureAudit audit_deps audit_hs audit_ha).mp haudit
  have he := (check_plan_node_valid_iff ext_pos plan_len
    plan.PlanNodeClass.External ext_deps ext_hs ext_ha).mp hext
  rcases hs with ⟨_, hs_pos, hs_deps⟩
  rcases ha with ⟨ha_lt, ha_pos, ha_deps, ha_hs⟩
  rcases he with ⟨he_lt, he_ge2, he_ha, _⟩
  have hs_nat : secret_pos.toNat = 0 := by rw [hs_pos]; exact u64_zero_toNat
  have ha_nat : audit_pos.toNat = 1 := by rw [ha_pos]; exact u64_one_toNat
  have he_edge1 : plan.check_plan_edge audit_pos (core.option.Option.Some secret_pos) plan_len =
      ok plan.PlanCertVerdict.Valid := by
    rw [check_plan_edge_valid_iff]
    exact ⟨secret_pos, rfl, by omega, ha_lt⟩
  have he_edge2 : plan.check_plan_edge ext_pos (core.option.Option.Some audit_pos) plan_len =
      ok plan.PlanCertVerdict.Valid := by
    rw [check_plan_edge_valid_iff]
    exact ⟨audit_pos, rfl, by omega, he_lt⟩
  exact ⟨hs_pos, ha_pos, by omega, by omega, hs_deps, ha_deps, ha_hs, he_ha, he_edge1, he_edge2⟩

private theorem fold_plan_from_invalid
    (acc : plan.PlanCertVerdict) (hne : acc ≠ plan.PlanCertVerdict.Valid)
    (xs : List plan.PlanCertVerdict) :
    xs.foldlM plan.combine_plan_check acc = ok acc := by
  induction xs with
  | nil => simp [ok, pure, Except.pure]
  | cons hd tl ih =>
    cases acc with
    | Valid => exact absurd rfl hne
    | EmptyOrMissingBuiltins
    | InvalidBuiltinPosition
    | InvalidBuiltinDependencies
    | MissingMandatoryAuditDependency
    | MissingDependency
    | OutOfBoundsNode
    | NonAcyclicEdge
    | DuplicateNodeId
    | InvalidNodeCheck
    | InvalidEdgeCheck =>
      simp [List.foldlM_cons, plan.combine_plan_check, bind, Except.bind, ok, ih]

theorem plan_fold_valid_iff
    (xs : List plan.PlanCertVerdict) :
    xs.foldlM plan.combine_plan_check plan.PlanCertVerdict.Valid = ok plan.PlanCertVerdict.Valid ↔
      (∀ v ∈ xs, v = plan.PlanCertVerdict.Valid) := by
  induction xs with
  | nil => simp [ok, pure, Except.pure]
  | cons hd tl ih =>
    cases hd with
    | Valid =>
      rw [List.foldlM_cons]
      have hstep : plan.combine_plan_check plan.PlanCertVerdict.Valid plan.PlanCertVerdict.Valid =
          ok plan.PlanCertVerdict.Valid := rfl
      rw [hstep]
      change tl.foldlM plan.combine_plan_check plan.PlanCertVerdict.Valid =
        ok plan.PlanCertVerdict.Valid ↔ _
      rw [ih]
      simp
    | EmptyOrMissingBuiltins
    | InvalidBuiltinPosition
    | InvalidBuiltinDependencies
    | MissingMandatoryAuditDependency
    | MissingDependency
    | OutOfBoundsNode
    | NonAcyclicEdge
    | DuplicateNodeId
    | InvalidNodeCheck
    | InvalidEdgeCheck =>
      rw [List.foldlM_cons]
      simp only [plan.combine_plan_check, bind, Except.bind, ok]
      rw [fold_plan_from_invalid _ (by intro h; cases h)]
      constructor
      · intro h; cases h
      · intro hall
        have hhd := hall _ List.mem_cons_self
        cases hhd

#print axioms check_plan_node_valid_iff
#print axioms check_plan_edge_valid_iff
#print axioms combine_plan_check_valid_iff
#print axioms combine_plan_check_assoc
#print axioms check_plan_certificate_valid_iff
#print axioms plan_cert_is_valid_iff
#print axioms plan_edges_acyclic
#print axioms plan_builtin_dominance
#print axioms plan_fold_valid_iff

end PlanProofs
