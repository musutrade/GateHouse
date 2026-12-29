//! Fail-closed evidence completeness and artifact binding kernel.
//!
//! Encodes GateHouse's invocation evidence completeness invariants:
//! - Required declared set `R`, allowed declared set `D`, and actual file set
//!   `F` must satisfy `R ⊆ F ⊆ D` pointwise for every path in the universe.
//! - Repeated declarations for the same path cannot conflict in artifact kind
//!   or step binding.
//! - Every artifact binding requires matching invocation identity, an in-bounds
//!   relative path, no symbolic links, a regular file target, and exact size
//!   and SHA-256 digest agreement.
//! - `evidence_complete = true` holds if and only if all completeness,
//!   declaration, binding, identity, boundary, digest, and storage checks pass;
//!   any failure forces `Incomplete` (and hence top-level `GateVerdict::Fail`).

/// Classification of a single path against required (`R`), allowed declared (`D`),
/// and actual (`F`) artifact sets.
pub enum PathMembership {
    CompleteRequired,
    CompleteOptional,
    AbsentOptional,
    NotInUniverse,
    MissingRequired,
    UndeclaredActual,
    InvalidDeclaration,
}

/// Decision for merging a repeated artifact declaration targeting the same path.
pub enum DeclarationMerge {
    KeepExisting,
    PromoteToStepLog,
    BindStep,
    ConflictKind,
    ConflictStepBinding,
}

/// Verification outcome for a single artifact binding.
pub enum BindingVerdict {
    Valid,
    IdentityMismatch,
    PathOutOfBounds,
    SymlinkRejected,
    InvalidFileType,
    DigestOrSizeMismatch,
}

/// Authoritative evidence-completeness verdict.
pub enum EvidenceVerdict {
    Complete,
    Incomplete,
}

/// Classifies a path's membership across required (`in_required`), allowed
/// declared (`in_allowed`), and actual (`in_actual`) sets.
pub fn classify_path_membership(
    in_required: bool,
    in_allowed: bool,
    in_actual: bool,
) -> PathMembership {
    if in_required {
        if !in_allowed {
            PathMembership::InvalidDeclaration
        } else if !in_actual {
            PathMembership::MissingRequired
        } else {
            PathMembership::CompleteRequired
        }
    } else if in_allowed {
        if in_actual {
            PathMembership::CompleteOptional
        } else {
            PathMembership::AbsentOptional
        }
    } else if in_actual {
        PathMembership::UndeclaredActual
    } else {
        PathMembership::NotInUniverse
    }
}

/// Returns `true` iff the path satisfies the closed-set invariant `R ⊆ F ⊆ D`.
pub fn path_membership_ok(in_required: bool, in_allowed: bool, in_actual: bool) -> bool {
    matches!(
        classify_path_membership(in_required, in_allowed, in_actual),
        PathMembership::CompleteRequired
            | PathMembership::CompleteOptional
            | PathMembership::AbsentOptional
            | PathMembership::NotInUniverse
    )
}

/// Classifies how a repeated artifact declaration merges with an existing one.
///
/// Any conflicting non-step-log kind or conflicting step binding fails closed.
pub fn classify_declaration_merge(
    same_kind: bool,
    old_is_step_log: bool,
    new_is_step_log: bool,
    old_has_step: bool,
    new_has_step: bool,
    same_step: bool,
) -> DeclarationMerge {
    if !same_kind && !old_is_step_log && !new_is_step_log {
        DeclarationMerge::ConflictKind
    } else if old_has_step && new_has_step && !same_step {
        DeclarationMerge::ConflictStepBinding
    } else if new_is_step_log && !old_is_step_log {
        DeclarationMerge::PromoteToStepLog
    } else if !old_has_step && new_has_step {
        DeclarationMerge::BindStep
    } else {
        DeclarationMerge::KeepExisting
    }
}

/// Evaluates whether a single artifact binding is valid across identity,
/// containment, filesystem safety, size, and digest checks.
pub fn verify_artifact_binding(
    invocation_matches: bool,
    path_in_bounds: bool,
    no_symlink: bool,
    regular_file: bool,
    size_matches: bool,
    digest_matches: bool,
) -> BindingVerdict {
    if !invocation_matches {
        BindingVerdict::IdentityMismatch
    } else if !path_in_bounds {
        BindingVerdict::PathOutOfBounds
    } else if !no_symlink {
        BindingVerdict::SymlinkRejected
    } else if !regular_file {
        BindingVerdict::InvalidFileType
    } else if !size_matches || !digest_matches {
        BindingVerdict::DigestOrSizeMismatch
    } else {
        BindingVerdict::Valid
    }
}

/// Decides authoritative invocation evidence completeness.
///
/// Returns [`EvidenceVerdict::Complete`] if and only if every required check
/// succeeded. Any missing required file, undeclared file, binding conflict,
/// identity mismatch, path escape, digest mismatch, or I/O/format error forces
/// [`EvidenceVerdict::Incomplete`].
#[allow(clippy::too_many_arguments)]
pub fn decide_evidence_complete(
    required_subset_actual: bool,
    actual_subset_declared: bool,
    no_binding_conflict: bool,
    identity_consistent: bool,
    paths_in_bounds: bool,
    digests_match: bool,
    no_storage_or_format_error: bool,
) -> EvidenceVerdict {
    if required_subset_actual
        && actual_subset_declared
        && no_binding_conflict
        && identity_consistent
        && paths_in_bounds
        && digests_match
        && no_storage_or_format_error
    {
        EvidenceVerdict::Complete
    } else {
        EvidenceVerdict::Incomplete
    }
}

/// Converts an [`EvidenceVerdict`] into the boolean `evidence_complete` flag.
pub fn evidence_is_complete(verdict: EvidenceVerdict) -> bool {
    matches!(verdict, EvidenceVerdict::Complete)
}

/// Fail-closed associative, commutative, idempotent join for evidence verdicts.
pub fn combine_evidence_verdict(left: EvidenceVerdict, right: EvidenceVerdict) -> EvidenceVerdict {
    match left {
        EvidenceVerdict::Complete => right,
        EvidenceVerdict::Incomplete => EvidenceVerdict::Incomplete,
    }
}

/// Verifies closed-set manifest, registry, and disk consistency.
#[allow(clippy::too_many_arguments)]
pub fn verify_manifest_consistency(
    schema_valid: bool,
    invocation_matches: bool,
    non_empty: bool,
    registry_matches_manifest: bool,
    no_duplicate_paths: bool,
    manifest_equals_disk: bool,
    all_bindings_valid: bool,
) -> EvidenceVerdict {
    if schema_valid
        && invocation_matches
        && non_empty
        && registry_matches_manifest
        && no_duplicate_paths
        && manifest_equals_disk
        && all_bindings_valid
    {
        EvidenceVerdict::Complete
    } else {
        EvidenceVerdict::Incomplete
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn path_membership_covers_all_eight_set_combinations() {
        for r in [false, true] {
            for d in [false, true] {
                for f in [false, true] {
                    let expected_ok = (!r || f) && (!f || d) && (!r || d);
                    assert_eq!(path_membership_ok(r, d, f), expected_ok);
                }
            }
        }
        assert!(matches!(
            classify_path_membership(true, true, true),
            PathMembership::CompleteRequired
        ));
        assert!(matches!(
            classify_path_membership(false, true, true),
            PathMembership::CompleteOptional
        ));
        assert!(matches!(
            classify_path_membership(false, true, false),
            PathMembership::AbsentOptional
        ));
        assert!(matches!(
            classify_path_membership(false, false, false),
            PathMembership::NotInUniverse
        ));
        assert!(matches!(
            classify_path_membership(true, true, false),
            PathMembership::MissingRequired
        ));
        assert!(matches!(
            classify_path_membership(false, false, true),
            PathMembership::UndeclaredActual
        ));
        assert!(matches!(
            classify_path_membership(true, false, false),
            PathMembership::InvalidDeclaration
        ));
        assert!(matches!(
            classify_path_membership(true, false, true),
            PathMembership::InvalidDeclaration
        ));
    }

    #[test]
    fn declaration_merge_detects_kind_and_step_conflicts() {
        assert!(matches!(
            classify_declaration_merge(false, false, false, false, false, false),
            DeclarationMerge::ConflictKind
        ));
        assert!(matches!(
            classify_declaration_merge(true, true, true, true, true, false),
            DeclarationMerge::ConflictStepBinding
        ));
        assert!(matches!(
            classify_declaration_merge(false, false, true, true, true, false),
            DeclarationMerge::ConflictStepBinding
        ));
        assert!(matches!(
            classify_declaration_merge(false, false, true, false, true, false),
            DeclarationMerge::PromoteToStepLog
        ));
        assert!(matches!(
            classify_declaration_merge(true, true, true, false, true, false),
            DeclarationMerge::BindStep
        ));
        assert!(matches!(
            classify_declaration_merge(true, true, true, true, true, true),
            DeclarationMerge::KeepExisting
        ));
    }

    #[test]
    fn artifact_binding_and_completeness_fail_closed() {
        assert!(matches!(
            verify_artifact_binding(true, true, true, true, true, true),
            BindingVerdict::Valid
        ));
        assert!(matches!(
            verify_artifact_binding(false, true, true, true, true, true),
            BindingVerdict::IdentityMismatch
        ));
        assert!(matches!(
            verify_artifact_binding(true, false, true, true, true, true),
            BindingVerdict::PathOutOfBounds
        ));
        assert!(matches!(
            verify_artifact_binding(true, true, false, true, true, true),
            BindingVerdict::SymlinkRejected
        ));
        assert!(matches!(
            verify_artifact_binding(true, true, true, false, true, true),
            BindingVerdict::InvalidFileType
        ));
        assert!(matches!(
            verify_artifact_binding(true, true, true, true, false, true),
            BindingVerdict::DigestOrSizeMismatch
        ));
        assert!(matches!(
            verify_artifact_binding(true, true, true, true, true, false),
            BindingVerdict::DigestOrSizeMismatch
        ));

        assert!(evidence_is_complete(decide_evidence_complete(
            true, true, true, true, true, true, true
        )));
        for idx in 0..7 {
            let mut flags = [true; 7];
            flags[idx] = false;
            let v = decide_evidence_complete(
                flags[0], flags[1], flags[2], flags[3], flags[4], flags[5], flags[6],
            );
            assert!(!evidence_is_complete(v));
        }

        assert!(matches!(
            combine_evidence_verdict(EvidenceVerdict::Complete, EvidenceVerdict::Complete),
            EvidenceVerdict::Complete
        ));
        assert!(matches!(
            combine_evidence_verdict(EvidenceVerdict::Complete, EvidenceVerdict::Incomplete),
            EvidenceVerdict::Incomplete
        ));
        assert!(matches!(
            combine_evidence_verdict(EvidenceVerdict::Incomplete, EvidenceVerdict::Complete),
            EvidenceVerdict::Incomplete
        ));

        assert!(evidence_is_complete(verify_manifest_consistency(
            true, true, true, true, true, true, true
        )));
        for idx in 0..7 {
            let mut flags = [true; 7];
            flags[idx] = false;
            assert!(!evidence_is_complete(verify_manifest_consistency(
                flags[0], flags[1], flags[2], flags[3], flags[4], flags[5], flags[6],
            )));
        }
    }
}
