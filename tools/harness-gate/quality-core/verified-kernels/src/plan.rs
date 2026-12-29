//! Pure DAG and mandatory built-in gate dominance certificate checker.
//!
//! Instead of formalizing recursive DFS or hash maps, production Rust constructs
//! a finite topologically ordered plan and validates it through this pure
//! certificate checker:
//! - Position `0` is `SecretScan` with `0` dependencies.
//! - Position `1` is `ArchitectureAudit` with exactly `1` dependency (`SecretScan`).
//! - Every `External` node has position `>= 2` and explicitly depends on
//!   `ArchitectureAudit` (yielding mandatory dominance `secret-scan -> architecture-audit -> external`).
//! - Every dependency edge `(dep_pos -> node_pos)` resolves to an in-bounds node
//!   with strictly smaller topological position (`dep_pos < node_pos`), which
//!   certifies both dependency closure and acyclicity.
//! - Unique node IDs match `plan_len` (no duplicate IDs).

/// Classification of a verification plan node.
pub enum PlanNodeClass {
    SecretScan,
    ArchitectureAudit,
    External,
}

/// Verdict produced by checking a plan node, dependency edge, or full plan certificate.
pub enum PlanCertVerdict {
    Valid,
    EmptyOrMissingBuiltins,
    InvalidBuiltinPosition,
    InvalidBuiltinDependencies,
    MissingMandatoryAuditDependency,
    MissingDependency,
    OutOfBoundsNode,
    NonAcyclicEdge,
    DuplicateNodeId,
    InvalidNodeCheck,
    InvalidEdgeCheck,
}

/// Checks a single node's topological position and mandatory built-in gate dominance.
pub fn check_plan_node(
    pos: u64,
    plan_len: u64,
    kind: PlanNodeClass,
    dep_count: u64,
    has_secret_dep: bool,
    has_audit_dep: bool,
) -> PlanCertVerdict {
    if pos >= plan_len {
        return PlanCertVerdict::OutOfBoundsNode;
    }
    match kind {
        PlanNodeClass::SecretScan => {
            if pos != 0 {
                PlanCertVerdict::InvalidBuiltinPosition
            } else if dep_count != 0 {
                PlanCertVerdict::InvalidBuiltinDependencies
            } else {
                PlanCertVerdict::Valid
            }
        }
        PlanNodeClass::ArchitectureAudit => {
            if pos != 1 {
                PlanCertVerdict::InvalidBuiltinPosition
            } else if dep_count != 1 || !has_secret_dep {
                PlanCertVerdict::InvalidBuiltinDependencies
            } else {
                PlanCertVerdict::Valid
            }
        }
        PlanNodeClass::External => {
            if pos < 2 {
                PlanCertVerdict::InvalidBuiltinPosition
            } else if !has_audit_dep || dep_count == 0 {
                PlanCertVerdict::MissingMandatoryAuditDependency
            } else {
                PlanCertVerdict::Valid
            }
        }
    }
}

/// Checks a single dependency edge `(dep_pos -> node_pos)` for dependency closure
/// and strict topological precedence (`dep_pos < node_pos < plan_len`).
pub fn check_plan_edge(node_pos: u64, dep_pos: Option<u64>, plan_len: u64) -> PlanCertVerdict {
    if node_pos >= plan_len {
        return PlanCertVerdict::OutOfBoundsNode;
    }
    match dep_pos {
        None => PlanCertVerdict::MissingDependency,
        Some(dep) => {
            if dep >= plan_len {
                PlanCertVerdict::OutOfBoundsNode
            } else if dep >= node_pos {
                PlanCertVerdict::NonAcyclicEdge
            } else {
                PlanCertVerdict::Valid
            }
        }
    }
}

/// Fail-closed associative combination of certificate checks preserving the first failure.
pub fn combine_plan_check(acc: PlanCertVerdict, next: PlanCertVerdict) -> PlanCertVerdict {
    match acc {
        PlanCertVerdict::Valid => next,
        other => other,
    }
}

/// Checks the whole-plan certificate invariants (mandatory built-ins, unique IDs,
/// all node checks valid, and all edge checks valid).
pub fn check_plan_certificate(
    plan_len: u64,
    secret_count: u64,
    audit_count: u64,
    unique_id_count: u64,
    nodes_verdict: PlanCertVerdict,
    edges_verdict: PlanCertVerdict,
) -> PlanCertVerdict {
    if plan_len < 2 || secret_count != 1 || audit_count != 1 {
        PlanCertVerdict::EmptyOrMissingBuiltins
    } else if unique_id_count != plan_len {
        PlanCertVerdict::DuplicateNodeId
    } else if !matches!(nodes_verdict, PlanCertVerdict::Valid) {
        PlanCertVerdict::InvalidNodeCheck
    } else if !matches!(edges_verdict, PlanCertVerdict::Valid) {
        PlanCertVerdict::InvalidEdgeCheck
    } else {
        PlanCertVerdict::Valid
    }
}

/// Returns `true` iff the certificate check verdict is [`PlanCertVerdict::Valid`].
pub fn plan_cert_is_valid(verdict: PlanCertVerdict) -> bool {
    matches!(verdict, PlanCertVerdict::Valid)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn valid_builtin_and_external_nodes_pass_certificate_checks() {
        assert!(matches!(
            check_plan_node(0, 3, PlanNodeClass::SecretScan, 0, false, false),
            PlanCertVerdict::Valid
        ));
        assert!(matches!(
            check_plan_node(1, 3, PlanNodeClass::ArchitectureAudit, 1, true, false),
            PlanCertVerdict::Valid
        ));
        assert!(matches!(
            check_plan_node(2, 3, PlanNodeClass::External, 1, false, true),
            PlanCertVerdict::Valid
        ));
        assert!(matches!(
            check_plan_edge(1, Some(0), 3),
            PlanCertVerdict::Valid
        ));
        assert!(matches!(
            check_plan_edge(2, Some(1), 3),
            PlanCertVerdict::Valid
        ));
        let cert =
            check_plan_certificate(3, 1, 1, 3, PlanCertVerdict::Valid, PlanCertVerdict::Valid);
        assert!(plan_cert_is_valid(cert));
    }

    #[test]
    fn invalid_positions_dependencies_cycles_and_duplicates_fail_closed() {
        assert!(matches!(
            check_plan_node(3, 3, PlanNodeClass::External, 1, false, true),
            PlanCertVerdict::OutOfBoundsNode
        ));
        assert!(matches!(
            check_plan_node(1, 3, PlanNodeClass::SecretScan, 0, false, false),
            PlanCertVerdict::InvalidBuiltinPosition
        ));
        assert!(matches!(
            check_plan_node(0, 3, PlanNodeClass::SecretScan, 1, false, false),
            PlanCertVerdict::InvalidBuiltinDependencies
        ));
        assert!(matches!(
            check_plan_node(0, 3, PlanNodeClass::ArchitectureAudit, 1, true, false),
            PlanCertVerdict::InvalidBuiltinPosition
        ));
        assert!(matches!(
            check_plan_node(1, 3, PlanNodeClass::ArchitectureAudit, 0, false, false),
            PlanCertVerdict::InvalidBuiltinDependencies
        ));
        assert!(matches!(
            check_plan_node(1, 3, PlanNodeClass::ArchitectureAudit, 1, false, false),
            PlanCertVerdict::InvalidBuiltinDependencies
        ));
        assert!(matches!(
            check_plan_node(1, 3, PlanNodeClass::External, 1, false, true),
            PlanCertVerdict::InvalidBuiltinPosition
        ));
        assert!(matches!(
            check_plan_node(2, 3, PlanNodeClass::External, 1, false, false),
            PlanCertVerdict::MissingMandatoryAuditDependency
        ));
        assert!(matches!(
            check_plan_node(2, 3, PlanNodeClass::External, 0, false, true),
            PlanCertVerdict::MissingMandatoryAuditDependency
        ));

        assert!(matches!(
            check_plan_edge(3, Some(0), 3),
            PlanCertVerdict::OutOfBoundsNode
        ));
        assert!(matches!(
            check_plan_edge(2, None, 3),
            PlanCertVerdict::MissingDependency
        ));
        assert!(matches!(
            check_plan_edge(2, Some(3), 3),
            PlanCertVerdict::OutOfBoundsNode
        ));
        assert!(matches!(
            check_plan_edge(2, Some(2), 3),
            PlanCertVerdict::NonAcyclicEdge
        ));
        assert!(matches!(
            check_plan_edge(1, Some(2), 3),
            PlanCertVerdict::NonAcyclicEdge
        ));

        assert!(matches!(
            combine_plan_check(PlanCertVerdict::Valid, PlanCertVerdict::NonAcyclicEdge),
            PlanCertVerdict::NonAcyclicEdge
        ));
        assert!(matches!(
            combine_plan_check(
                PlanCertVerdict::MissingDependency,
                PlanCertVerdict::NonAcyclicEdge
            ),
            PlanCertVerdict::MissingDependency
        ));

        assert!(matches!(
            check_plan_certificate(1, 1, 1, 1, PlanCertVerdict::Valid, PlanCertVerdict::Valid),
            PlanCertVerdict::EmptyOrMissingBuiltins
        ));
        assert!(matches!(
            check_plan_certificate(3, 0, 1, 3, PlanCertVerdict::Valid, PlanCertVerdict::Valid),
            PlanCertVerdict::EmptyOrMissingBuiltins
        ));
        assert!(matches!(
            check_plan_certificate(3, 1, 2, 3, PlanCertVerdict::Valid, PlanCertVerdict::Valid),
            PlanCertVerdict::EmptyOrMissingBuiltins
        ));
        assert!(matches!(
            check_plan_certificate(3, 1, 1, 2, PlanCertVerdict::Valid, PlanCertVerdict::Valid),
            PlanCertVerdict::DuplicateNodeId
        ));
        assert!(matches!(
            check_plan_certificate(
                3,
                1,
                1,
                3,
                PlanCertVerdict::InvalidBuiltinPosition,
                PlanCertVerdict::Valid
            ),
            PlanCertVerdict::InvalidNodeCheck
        ));
        assert!(matches!(
            check_plan_certificate(
                3,
                1,
                1,
                3,
                PlanCertVerdict::Valid,
                PlanCertVerdict::NonAcyclicEdge
            ),
            PlanCertVerdict::InvalidEdgeCheck
        ));
        assert!(!plan_cert_is_valid(PlanCertVerdict::DuplicateNodeId));
    }
}
