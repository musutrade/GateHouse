-- Formal specification and proofs for `gatehouse_verified_kernels::evidence`.
-- Proves exact bidirectional (`↔`) specifications for:
-- - Pointwise & finite-universe closed-set evidence completeness (`R ⊆ F ⊆ D`)
-- - Declaration merge conflict detection (kind and step-binding conflicts)
-- - Per-artifact binding validation (identity, bounds, symlink, file type, size/digest)
-- - Whole-invocation completeness & manifest/registry/disk consistency
-- - Fail-closed composition with `verdict.decide_gate_verdict` (any incomplete
--   evidence forces top-level `GateVerdict.Fail`).
-- All theorems depend ONLY on pure Lean 4 kernel axioms
-- `{propext, Classical.choice, Quot.sound}`.

section EvidenceProofs

open gatehouse_verified_kernels

theorem classify_path_membership_exact
    (in_required in_allowed in_actual : Bool) :
    evidence.classify_path_membership in_required in_allowed in_actual =
      ok (if in_required = true then
            if in_allowed = false then evidence.PathMembership.InvalidDeclaration
            else if in_actual = false then evidence.PathMembership.MissingRequired
            else evidence.PathMembership.CompleteRequired
          else if in_allowed = true then
            if in_actual = true then evidence.PathMembership.CompleteOptional
            else evidence.PathMembership.AbsentOptional
          else if in_actual = true then
            evidence.PathMembership.UndeclaredActual
          else
            evidence.PathMembership.NotInUniverse) := by
  cases in_required <;> cases in_allowed <;> cases in_actual <;>
    simp [evidence.classify_path_membership, ok]

theorem path_membership_ok_iff
    (in_required in_allowed in_actual : Bool) :
    evidence.path_membership_ok in_required in_allowed in_actual = ok true ↔
      ((in_required = true → in_actual = true) ∧
       (in_actual = true → in_allowed = true) ∧
       (in_required = true → in_allowed = true)) := by
  cases in_required <;> cases in_allowed <;> cases in_actual <;>
    simp [evidence.path_membership_ok, evidence.classify_path_membership,
          bind, Except.bind, ok]

theorem classify_declaration_merge_exact
    (same_kind old_is_step_log new_is_step_log old_has_step new_has_step same_step : Bool) :
    evidence.classify_declaration_merge
      same_kind old_is_step_log new_is_step_log old_has_step new_has_step same_step =
      ok (if same_kind = false ∧ old_is_step_log = false ∧ new_is_step_log = false then
            evidence.DeclarationMerge.ConflictKind
          else if old_has_step = true ∧ new_has_step = true ∧ same_step = false then
            evidence.DeclarationMerge.ConflictStepBinding
          else if new_is_step_log = true ∧ old_is_step_log = false then
            evidence.DeclarationMerge.PromoteToStepLog
          else if old_has_step = false ∧ new_has_step = true then
            evidence.DeclarationMerge.BindStep
          else
            evidence.DeclarationMerge.KeepExisting) := by
  cases same_kind <;> cases old_is_step_log <;> cases new_is_step_log <;>
    cases old_has_step <;> cases new_has_step <;> cases same_step <;>
    simp [evidence.classify_declaration_merge, ok]

theorem verify_artifact_binding_valid_iff
    (invocation_matches path_in_bounds no_symlink regular_file size_matches digest_matches : Bool) :
    evidence.verify_artifact_binding
      invocation_matches path_in_bounds no_symlink regular_file size_matches digest_matches =
      ok evidence.BindingVerdict.Valid ↔
      (invocation_matches = true ∧
       path_in_bounds = true ∧
       no_symlink = true ∧
       regular_file = true ∧
       size_matches = true ∧
       digest_matches = true) := by
  cases invocation_matches <;> cases path_in_bounds <;> cases no_symlink <;>
    cases regular_file <;> cases size_matches <;> cases digest_matches <;>
    simp [evidence.verify_artifact_binding, ok]

theorem decide_evidence_complete_iff
    (required_subset_actual actual_subset_declared no_binding_conflict
     identity_consistent paths_in_bounds digests_match no_storage_or_format_error : Bool) :
    evidence.decide_evidence_complete
      required_subset_actual actual_subset_declared no_binding_conflict
      identity_consistent paths_in_bounds digests_match no_storage_or_format_error =
      ok evidence.EvidenceVerdict.Complete ↔
      (required_subset_actual = true ∧
       actual_subset_declared = true ∧
       no_binding_conflict = true ∧
       identity_consistent = true ∧
       paths_in_bounds = true ∧
       digests_match = true ∧
       no_storage_or_format_error = true) := by
  cases required_subset_actual <;> cases actual_subset_declared <;>
    cases no_binding_conflict <;> cases identity_consistent <;>
    cases paths_in_bounds <;> cases digests_match <;>
    cases no_storage_or_format_error <;>
    simp [evidence.decide_evidence_complete, ok]

theorem evidence_is_complete_iff
    (v : evidence.EvidenceVerdict) :
    evidence.evidence_is_complete v = ok true ↔ v = evidence.EvidenceVerdict.Complete := by
  cases v <;> simp [evidence.evidence_is_complete, ok]

theorem combine_evidence_verdict_algebra
    (a b c : evidence.EvidenceVerdict) :
    (evidence.combine_evidence_verdict a b = ok evidence.EvidenceVerdict.Complete ↔
      a = evidence.EvidenceVerdict.Complete ∧ b = evidence.EvidenceVerdict.Complete) ∧
    (evidence.combine_evidence_verdict a b = evidence.combine_evidence_verdict b a) ∧
    ((do let ab ← evidence.combine_evidence_verdict a b; evidence.combine_evidence_verdict ab c) =
     (do let bc ← evidence.combine_evidence_verdict b c; evidence.combine_evidence_verdict a bc)) ∧
    (evidence.combine_evidence_verdict a a = ok a) := by
  cases a <;> cases b <;> cases c <;>
    simp [evidence.combine_evidence_verdict, bind, Except.bind, ok]

theorem verify_manifest_consistency_iff
    (schema_valid invocation_matches non_empty registry_matches_manifest
     no_duplicate_paths manifest_equals_disk all_bindings_valid : Bool) :
    evidence.verify_manifest_consistency
      schema_valid invocation_matches non_empty registry_matches_manifest
      no_duplicate_paths manifest_equals_disk all_bindings_valid =
      ok evidence.EvidenceVerdict.Complete ↔
      (schema_valid = true ∧
       invocation_matches = true ∧
       non_empty = true ∧
       registry_matches_manifest = true ∧
       no_duplicate_paths = true ∧
       manifest_equals_disk = true ∧
       all_bindings_valid = true) := by
  cases schema_valid <;> cases invocation_matches <;> cases non_empty <;>
    cases registry_matches_manifest <;> cases no_duplicate_paths <;>
    cases manifest_equals_disk <;> cases all_bindings_valid <;>
    simp [evidence.verify_manifest_consistency, ok]

theorem incomplete_evidence_forces_gate_fail
    (required_subset_actual actual_subset_declared no_binding_conflict
     identity_consistent paths_in_bounds digests_match no_storage_or_format_error
     all_required_satisfied any_waived any_cancelled : Bool)
    (hfail :
      required_subset_actual = false ∨
      actual_subset_declared = false ∨
      no_binding_conflict = false ∨
      identity_consistent = false ∨
      paths_in_bounds = false ∨
      digests_match = false ∨
      no_storage_or_format_error = false) :
    (do
      let ev ← evidence.decide_evidence_complete
        required_subset_actual actual_subset_declared no_binding_conflict
        identity_consistent paths_in_bounds digests_match no_storage_or_format_error
      let ec ← evidence.evidence_is_complete ev
      verdict.decide_gate_verdict ec all_required_satisfied any_waived any_cancelled) =
      ok verdict.GateVerdict.Fail := by
  have hev :
      evidence.decide_evidence_complete
        required_subset_actual actual_subset_declared no_binding_conflict
        identity_consistent paths_in_bounds digests_match no_storage_or_format_error =
        ok evidence.EvidenceVerdict.Incomplete := by
    cases required_subset_actual <;> cases actual_subset_declared <;>
      cases no_binding_conflict <;> cases identity_consistent <;>
      cases paths_in_bounds <;> cases digests_match <;>
      cases no_storage_or_format_error <;>
      simp [evidence.decide_evidence_complete, ok] at hfail ⊢
  rw [hev]
  cases all_required_satisfied <;> cases any_waived <;> cases any_cancelled <;>
    simp [evidence.evidence_is_complete, verdict.decide_gate_verdict,
          verdict.finalize_gate_verdict, bind, Except.bind, ok]

private def evalPathStep (acc : evidence.EvidenceVerdict) (entry : Bool × Bool × Bool) :
    RustM evidence.EvidenceVerdict := do
  let okPath ← evidence.path_membership_ok entry.1 entry.2.1 entry.2.2
  evidence.combine_evidence_verdict acc
    (if okPath then evidence.EvidenceVerdict.Complete else evidence.EvidenceVerdict.Incomplete)

private theorem evalPathStep_from_incomplete (entry : Bool × Bool × Bool) :
    evalPathStep evidence.EvidenceVerdict.Incomplete entry = ok evidence.EvidenceVerdict.Incomplete := by
  rcases entry with ⟨r, d, f⟩
  cases r <;> cases d <;> cases f <;>
    simp [evalPathStep, evidence.path_membership_ok, evidence.classify_path_membership,
          evidence.combine_evidence_verdict, bind, Except.bind, ok]

private theorem fold_evidence_from_incomplete
    (entries : List (Bool × Bool × Bool)) :
    entries.foldlM evalPathStep evidence.EvidenceVerdict.Incomplete =
      ok evidence.EvidenceVerdict.Incomplete := by
  induction entries with
  | nil => simp [ok, pure, Except.pure]
  | cons hd tl ih =>
    rw [List.foldlM_cons, evalPathStep_from_incomplete]
    exact ih

theorem evidence_universe_fold_complete_iff
    (entries : List (Bool × Bool × Bool)) :
    (entries.foldlM
      (fun acc entry => do
        let okPath ← evidence.path_membership_ok entry.1 entry.2.1 entry.2.2
        evidence.combine_evidence_verdict acc
          (if okPath then evidence.EvidenceVerdict.Complete else evidence.EvidenceVerdict.Incomplete))
      evidence.EvidenceVerdict.Complete = ok evidence.EvidenceVerdict.Complete) ↔
    (∀ e ∈ entries,
      (e.1 = true → e.2.2 = true) ∧
      (e.2.2 = true → e.2.1 = true) ∧
      (e.1 = true → e.2.1 = true)) := by
  change entries.foldlM evalPathStep evidence.EvidenceVerdict.Complete =
    ok evidence.EvidenceVerdict.Complete ↔ _
  induction entries with
  | nil =>
    simp [ok, pure, Except.pure]
  | cons hd tl ih =>
    rw [List.foldlM_cons]
    rcases hd with ⟨r, d, f⟩
    cases r <;> cases d <;> cases f
    · have hstep : evalPathStep evidence.EvidenceVerdict.Complete (false, false, false) =
          ok evidence.EvidenceVerdict.Complete := rfl
      rw [hstep]
      change tl.foldlM evalPathStep evidence.EvidenceVerdict.Complete =
        ok evidence.EvidenceVerdict.Complete ↔ _
      rw [ih]
      simp
    · have hstep : evalPathStep evidence.EvidenceVerdict.Complete (false, false, true) =
          ok evidence.EvidenceVerdict.Incomplete := rfl
      rw [hstep]
      change tl.foldlM evalPathStep evidence.EvidenceVerdict.Incomplete =
        ok evidence.EvidenceVerdict.Complete ↔ _
      rw [fold_evidence_from_incomplete]
      simp [ok]
    · have hstep : evalPathStep evidence.EvidenceVerdict.Complete (false, true, false) =
          ok evidence.EvidenceVerdict.Complete := rfl
      rw [hstep]
      change tl.foldlM evalPathStep evidence.EvidenceVerdict.Complete =
        ok evidence.EvidenceVerdict.Complete ↔ _
      rw [ih]
      simp
    · have hstep : evalPathStep evidence.EvidenceVerdict.Complete (false, true, true) =
          ok evidence.EvidenceVerdict.Complete := rfl
      rw [hstep]
      change tl.foldlM evalPathStep evidence.EvidenceVerdict.Complete =
        ok evidence.EvidenceVerdict.Complete ↔ _
      rw [ih]
      simp
    · have hstep : evalPathStep evidence.EvidenceVerdict.Complete (true, false, false) =
          ok evidence.EvidenceVerdict.Incomplete := rfl
      rw [hstep]
      change tl.foldlM evalPathStep evidence.EvidenceVerdict.Incomplete =
        ok evidence.EvidenceVerdict.Complete ↔ _
      rw [fold_evidence_from_incomplete]
      simp [ok]
    · have hstep : evalPathStep evidence.EvidenceVerdict.Complete (true, false, true) =
          ok evidence.EvidenceVerdict.Incomplete := rfl
      rw [hstep]
      change tl.foldlM evalPathStep evidence.EvidenceVerdict.Incomplete =
        ok evidence.EvidenceVerdict.Complete ↔ _
      rw [fold_evidence_from_incomplete]
      simp [ok]
    · have hstep : evalPathStep evidence.EvidenceVerdict.Complete (true, true, false) =
          ok evidence.EvidenceVerdict.Incomplete := rfl
      rw [hstep]
      change tl.foldlM evalPathStep evidence.EvidenceVerdict.Incomplete =
        ok evidence.EvidenceVerdict.Complete ↔ _
      rw [fold_evidence_from_incomplete]
      simp [ok]
    · have hstep : evalPathStep evidence.EvidenceVerdict.Complete (true, true, true) =
          ok evidence.EvidenceVerdict.Complete := rfl
      rw [hstep]
      change tl.foldlM evalPathStep evidence.EvidenceVerdict.Complete =
        ok evidence.EvidenceVerdict.Complete ↔ _
      rw [ih]
      simp

#print axioms classify_path_membership_exact
#print axioms path_membership_ok_iff
#print axioms classify_declaration_merge_exact
#print axioms verify_artifact_binding_valid_iff
#print axioms decide_evidence_complete_iff
#print axioms evidence_is_complete_iff
#print axioms combine_evidence_verdict_algebra
#print axioms verify_manifest_consistency_iff
#print axioms incomplete_evidence_forces_gate_fail
#print axioms evidence_universe_fold_complete_iff

end EvidenceProofs
