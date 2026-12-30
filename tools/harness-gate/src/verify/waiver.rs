use super::plan::{PlanNode, PlanNodeKind, VerificationPlan};
use crate::config::WaiverConfig;
use crate::process::{TaskResult, WaiverEvidence};
use crate::project::Project;
use crate::scope::ScopeResult;
use anyhow::{bail, Result};
use chrono::Utc;
use gatehouse_verified_kernels::scheduler::{waiver_policy_allows_apply, NodeWaiverPolicy};
use gatehouse_verified_kernels::verdict::{
    can_apply_waiver, evaluate_required_step, StepOutcome, WaiverDecision,
};
use harness_gate::quality::authority_runtime;

fn is_builtin_id(step_id: &str) -> bool {
    matches!(
        step_id,
        "builtin.secret-scan" | "builtin.architecture-audit"
    )
}

fn evaluate_single_waiver(
    waiver: &WaiverConfig,
    scope: &ScopeResult,
    now: chrono::DateTime<Utc>,
) -> Result<WaiverDecision> {
    let expiry = chrono::DateTime::parse_from_rfc3339(&waiver.expires_at)?.with_timezone(&Utc);
    authority_runtime::evaluate_waiver(
        waiver.revoked,
        scope_matches(waiver, scope),
        waiver.owner == waiver.approved_by,
        now.timestamp(),
        now.timestamp_subsec_nanos(),
        expiry.timestamp(),
        expiry.timestamp_subsec_nanos(),
    )
    .map_err(anyhow::Error::new)
}

fn fail_for_waiver_decision(
    step_id: &str,
    waiver: &WaiverConfig,
    decision: WaiverDecision,
) -> Result<()> {
    match decision {
        WaiverDecision::Valid => Ok(()),
        WaiverDecision::Revoked => {
            bail!("waiver {:?} for step {:?} is revoked", waiver.id, step_id)
        }
        WaiverDecision::ScopeMismatch => bail!(
            "waiver {:?} for step {:?} is outside the selected scope",
            waiver.id,
            step_id
        ),
        WaiverDecision::SelfApproved => bail!(
            "waiver {:?} for step {:?} may not be self-approved",
            waiver.id,
            step_id
        ),
        WaiverDecision::Expired => {
            bail!("waiver {:?} for step {:?} has expired", waiver.id, step_id)
        }
    }
}

fn enforce_node_waiver_policy(
    node_id: &str,
    policy: NodeWaiverPolicy,
    matching: &[&WaiverConfig],
    first_decision: Option<WaiverDecision>,
) -> Result<()> {
    match policy {
        NodeWaiverPolicy::NoWaiver | NodeWaiverPolicy::ApplyUniqueWaiver => Ok(()),
        NodeWaiverPolicy::BuiltinWaiverForbidden => bail!(
            "built-in gate {:?} may not be waived (waiver {:?})",
            node_id,
            matching[0].id
        ),
        NodeWaiverPolicy::AmbiguousMultipleWaivers => bail!(
            "step {:?} has {} policy waivers; at most one waiver per step is allowed",
            node_id,
            matching.len()
        ),
        NodeWaiverPolicy::InvalidWaiver => {
            if let Some(decision) = first_decision {
                fail_for_waiver_decision(node_id, matching[0], decision)?;
            }
            bail!(
                "waiver {:?} for step {:?} is invalid",
                matching[0].id,
                node_id
            )
        }
    }
}

fn validate_node_waivers(
    project: &Project,
    node: &PlanNode<'_>,
    scope: &ScopeResult,
    now: chrono::DateTime<Utc>,
) -> Result<()> {
    let is_builtin = !matches!(node.kind, PlanNodeKind::External) || is_builtin_id(&node.id);
    let matching = project
        .config
        .policy
        .waivers
        .iter()
        .filter(|waiver| waiver.step == node.id)
        .collect::<Vec<_>>();
    let total = matching.len() as u64;
    let mut valid_count = 0_u64;
    let mut first_decision = None;
    if !is_builtin && total == 1 {
        let decision = evaluate_single_waiver(matching[0], scope, now)?;
        if matches!(decision, WaiverDecision::Valid) {
            valid_count = 1;
        }
        first_decision = Some(decision);
    }
    let policy = authority_runtime::evaluate_node_waiver_policy(is_builtin, total, valid_count)?;
    enforce_node_waiver_policy(&node.id, policy, &matching, first_decision)
}

pub(super) fn validate_plan_waivers(
    project: &Project,
    plan: &VerificationPlan<'_>,
    scope: &ScopeResult,
) -> Result<()> {
    let now = Utc::now();
    for node in &plan.nodes {
        validate_node_waivers(project, node, scope, now)?;
    }
    Ok(())
}

pub(super) fn apply_for_node(
    project: &Project,
    node: &PlanNode<'_>,
    scope: &ScopeResult,
    result: &mut TaskResult,
) {
    let is_builtin = !matches!(node.kind, PlanNodeKind::External) || is_builtin_id(&node.id);
    apply_with_boundary(project, &node.id, is_builtin, scope, result);
}

#[cfg(test)]
pub(super) fn apply(
    project: &Project,
    step_id: &str,
    scope: &ScopeResult,
    result: &mut TaskResult,
) {
    apply_with_boundary(project, step_id, is_builtin_id(step_id), scope, result);
}

fn apply_with_boundary(
    project: &Project,
    step_id: &str,
    is_builtin: bool,
    scope: &ScopeResult,
    result: &mut TaskResult,
) {
    let matching = project
        .config
        .policy
        .waivers
        .iter()
        .filter(|waiver| waiver.step == step_id)
        .collect::<Vec<_>>();
    let total = matching.len() as u64;
    let now = Utc::now();
    let mut valid_count = 0_u64;
    let mut candidate: Option<&WaiverConfig> = None;
    for waiver in &matching {
        let Ok(expiry) = chrono::DateTime::parse_from_rfc3339(&waiver.expires_at) else {
            continue;
        };
        let expiry_utc = expiry.with_timezone(&Utc);
        if can_apply_waiver(
            result.passed,
            result.cancelled,
            waiver.revoked,
            scope_matches(waiver, scope),
            waiver.owner == waiver.approved_by,
            now.timestamp(),
            now.timestamp_subsec_nanos(),
            expiry_utc.timestamp(),
            expiry_utc.timestamp_subsec_nanos(),
        ) {
            valid_count += 1;
            candidate = Some(*waiver);
        }
    }
    let waiver_valid = waiver_policy_allows_apply(
        is_builtin,
        result.passed,
        result.cancelled,
        total,
        valid_count,
    );
    if !waiver_valid {
        return;
    }
    let Some(waiver) = candidate else {
        return;
    };
    if !matches!(
        evaluate_required_step(
            false,
            result.timed_out,
            result.cancelled,
            false,
            false,
            0,
            0,
            waiver_valid,
        ),
        StepOutcome::Waived
    ) {
        return;
    }
    result.passed = true;
    result.waived = true;
    result.waiver = Some(WaiverEvidence {
        id: waiver.id.clone(),
        risk: waiver.risk.clone(),
        owner: waiver.owner.clone(),
        approved_by: waiver.approved_by.clone(),
        created_at: waiver.created_at.clone(),
        expires_at: waiver.expires_at.clone(),
        compensating_control: waiver.compensating_control.clone(),
    });
    result.detail = Some(format!(
        "waived by {} until {}",
        waiver.id, waiver.expires_at
    ));
}

fn scope_matches(waiver: &WaiverConfig, scope: &ScopeResult) -> bool {
    waiver.scope.as_deref().is_none_or(|expected| {
        expected == "all"
            || expected == scope.mode
            || scope.components.contains(expected)
            || scope.changed_files.iter().any(|path| path == expected)
    })
}
