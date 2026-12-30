pub(crate) mod cache;
pub(crate) mod inspection;
pub(crate) mod parser;
mod plan;
mod quality;
mod report;
mod runtime;
pub(crate) use report::{dashboard_document, verify_manifest_at};
pub(crate) use terminal::{
    build_execution_summary, pre_invocation_summary, CommandErrorSummary, SummaryCommand,
};
mod scheduler;
mod steps;
mod terminal;
mod waiver;

#[cfg(test)]
mod tests;

use crate::error::CodedError;
use crate::failure::FailureCode;
use crate::process::TaskResult;
use crate::project::Project;
use crate::scope::ScopeResult;
use crate::service::ServiceManager;
use crate::ui::{self, Progress};
use crate::utils::redaction::redact_text;
use gatehouse_verified_kernels::verdict::{
    combine_step_verdict, decide_gate_verdict, GateVerdict, StepOutcome,
};
use plan::VerificationPlan;
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::Mutex;
use steps::{print_external_result, print_result};

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct ExecutionOptions {
    pub json: bool,
    pub failure_tail_lines: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum InvocationState {
    PreInvocationFailed,
    PendingFinalization,
    Completed,
    CompletedWithPostFinalizationError,
}

impl InvocationState {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::PreInvocationFailed => "pre_invocation_failed",
            Self::PendingFinalization => "pending_finalization",
            Self::Completed => "completed",
            Self::CompletedWithPostFinalizationError => "completed_with_post_finalization_error",
        }
    }
}

#[derive(Debug)]
pub(crate) struct ExecutionOutcome {
    pub report: Option<VerificationReport>,
    pub invocation_id: Option<String>,
    pub invocation_state: InvocationState,
    pub error: Option<VerifyError>,
}

#[derive(Debug, Default)]
struct CapturedInvocation {
    report: Option<VerificationReport>,
    invocation_id: Option<String>,
    invocation_state: Option<InvocationState>,
}

/// Shared scope selection for execution and read-only plan inspection.
pub(crate) fn select_scope(
    project: &Project,
    mode: &crate::scope::ScopeMode,
    components: &[String],
    readonly: bool,
) -> Result<ScopeResult, crate::error::CliError> {
    if components.is_empty() {
        return Ok(crate::scope::detect_with_access(project, mode, readonly)?);
    }
    project
        .config
        .validate_impact_inputs(&project.execution_root)?;
    let known = project.config.components();
    for component in components {
        if !known.contains(component) {
            return Err(anyhow::anyhow!("unknown component {component:?}").into());
        }
    }
    Ok(explicit_scope(components))
}

#[derive(Debug, thiserror::Error)]
pub enum VerifyError {
    #[error("unknown or empty verification profile {profile:?}")]
    UnknownProfile { profile: String },
    #[error("unknown verification step {id:?}")]
    UnknownStep { id: String },
    #[error("verification step {id:?} is not part of profile {profile:?}")]
    StepNotInProfile { id: String, profile: String },
    #[error("verification was cancelled")]
    Cancelled,
    #[error("verification execution failed: {message}")]
    Execution { message: String },
    #[error("verification report failed: {message}")]
    Report { message: String },
    #[error(transparent)]
    Scope(#[from] crate::scope::ScopeError),
    #[error(transparent)]
    Secrets(#[from] crate::secrets::SecretsError),
    #[error(transparent)]
    Audit(#[from] crate::audit::AuditError),
}

impl VerifyError {
    fn execution(error: anyhow::Error) -> Self {
        Self::Execution {
            message: redact_text(&format!("{error:#}")),
        }
    }

    fn report(error: anyhow::Error) -> Self {
        Self::Report {
            message: redact_text(&format!("{error:#}")),
        }
    }
}

impl CodedError for VerifyError {
    fn code(&self) -> &'static str {
        match self {
            Self::UnknownProfile { .. }
            | Self::UnknownStep { .. }
            | Self::StepNotInProfile { .. } => "E1401",
            Self::Cancelled => "E1402",
            Self::Execution { .. } => "E1403",
            Self::Report { .. } => "E1404",
            Self::Scope(error) => error.code(),
            Self::Secrets(error) => error.code(),
            Self::Audit(error) => error.code(),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct VerdictFacts {
    pub all_required_satisfied: bool,
    pub any_waived: bool,
    pub any_cancelled: bool,
}

#[derive(Debug)]
pub struct VerificationReport {
    pub invocation_id: String,
    pub executor_version: String,
    pub report_directory: String,
    pub timestamp: String,
    pub profile: String,
    pub input_mode: String,
    pub project_identity: String,
    pub source_identity: String,
    pub execution_root: String,
    pub configuration_digest: String,
    pub identities: serde_json::Value,
    pub scope: ScopeResult,
    pub services: Vec<ServiceResult>,
    pub steps: Vec<TaskResult>,
    /// Steps that were not dispatched because a prerequisite failed.
    pub skipped_steps: Vec<SkippedStep>,
    pub passed: bool,
    pub quality: Option<quality::QualityResult>,
    /// Execution facts frozen once at the final decision boundary.
    pub(crate) verdict: Option<VerdictFacts>,
    /// Finalized redacted machine result captured at report publication so
    /// compatibility serialization reflects on-disk evidence completion state.
    pub(crate) published_machine_result: Option<serde_json::Value>,
    /// Verified artifact bindings captured at Phase 2 finalization for safe,
    /// invocation-bound excerpt and audit-violation projection.
    pub(crate) verified_artifacts: BTreeMap<String, report::VerifiedArtifact>,
}

impl VerificationReport {
    pub(crate) fn verdict_facts(&self) -> VerdictFacts {
        if let Some(facts) = self.verdict {
            return facts;
        }
        let any_cancelled = self.steps.iter().any(|step| step.cancelled)
            || self.skipped_steps.iter().any(|step| step.cancelled);
        let any_waived = self.steps.iter().any(|step| step.waived);
        let all_required_satisfied = self.passed && !any_cancelled;
        VerdictFacts {
            all_required_satisfied,
            any_waived,
            any_cancelled,
        }
    }

    pub(crate) fn gate_verdict(&self, evidence_complete: bool) -> GateVerdict {
        let facts = self.verdict_facts();
        decide_gate_verdict(
            evidence_complete,
            facts.all_required_satisfied,
            facts.any_waived,
            facts.any_cancelled,
        )
    }
}

pub(crate) fn step_outcome(step: &TaskResult) -> StepOutcome {
    if step.cancelled {
        StepOutcome::Cancelled
    } else if step.waived {
        StepOutcome::Waived
    } else if step.passed {
        StepOutcome::Pass
    } else {
        StepOutcome::Fail
    }
}

pub(crate) fn step_outcome_label(outcome: &StepOutcome) -> &'static str {
    match outcome {
        StepOutcome::Pass => "PASS",
        StepOutcome::Waived => "WAIVED",
        StepOutcome::Cancelled => "CANCELLED",
        StepOutcome::Fail => "FAIL",
    }
}

pub(crate) fn gate_verdict_label(verdict: &GateVerdict) -> &'static str {
    match verdict {
        GateVerdict::Pass => "PASS",
        GateVerdict::Waived => "WAIVED",
        GateVerdict::Cancelled => "CANCELLED",
        GateVerdict::Fail => "FAIL",
    }
}

pub(crate) fn gate_verdict_passed(verdict: &GateVerdict) -> bool {
    matches!(verdict, GateVerdict::Pass | GateVerdict::Waived)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn freeze_verdict_facts(
    plan_len: usize,
    steps: &[TaskResult],
    skipped_steps: &[SkippedStep],
    scheduler_cancelled: bool,
    global_cancelled: bool,
    has_scheduler_failures: bool,
    has_cleanup_error: bool,
    quality: Option<&quality::QualityResult>,
) -> VerdictFacts {
    let any_cancelled = scheduler_cancelled
        || global_cancelled
        || steps.iter().any(|step| step.cancelled)
        || skipped_steps.iter().any(|step| step.cancelled);
    let any_waived = steps.iter().any(|step| step.waived);
    let folded_steps = steps.iter().fold(GateVerdict::Pass, |acc, step| {
        combine_step_verdict(acc, step_outcome(step))
    });
    let steps_satisfied = matches!(folded_steps, GateVerdict::Pass | GateVerdict::Waived);
    let quality_passed = quality.is_none_or(|result| result.passed());
    let all_required_satisfied = steps_satisfied
        && steps.len() == plan_len
        && skipped_steps.is_empty()
        && !has_scheduler_failures
        && !has_cleanup_error
        && quality_passed
        && !any_cancelled;
    VerdictFacts {
        all_required_satisfied,
        any_waived,
        any_cancelled,
    }
}

#[allow(clippy::too_many_arguments)]
fn finalize_execution_verdict(
    invocation_project: &Project,
    collected_output: Option<&Path>,
    plan_len: usize,
    steps: &[TaskResult],
    skipped_steps: &[SkippedStep],
    scheduler_cancelled: bool,
    global_cancelled: bool,
    has_scheduler_failures: bool,
    has_cleanup_error: bool,
    quality: Option<&quality::QualityResult>,
) -> Result<(VerdictFacts, GateVerdict), VerifyError> {
    invocation_project
        .input()
        .verify_content(collected_output)
        .map_err(VerifyError::execution)?;
    let step_outcomes: Vec<StepOutcome> = steps.iter().map(step_outcome).collect();
    let authority_steps =
        harness_gate::quality::authority_runtime::evaluate_gate_steps(&step_outcomes, true)
            .map_err(|err| VerifyError::execution(anyhow::anyhow!(err)))?;
    let mut facts = freeze_verdict_facts(
        plan_len,
        steps,
        skipped_steps,
        scheduler_cancelled,
        global_cancelled,
        has_scheduler_failures,
        has_cleanup_error,
        quality,
    );
    if !gate_verdict_passed(&authority_steps) {
        facts.all_required_satisfied = false;
    }
    let execution_verdict = decide_gate_verdict(
        true,
        facts.all_required_satisfied,
        facts.any_waived,
        facts.any_cancelled,
    );
    Ok((facts, execution_verdict))
}

#[derive(Debug, Clone)]
pub struct ServiceResult {
    pub id: String,
    pub status: String,
}

#[derive(Debug, Serialize)]
pub struct SkippedStep {
    pub id: String,
    pub label: String,
    pub reason: String,
    /// Whether dispatch was stopped by cancellation rather than a failed
    /// prerequisite. This remains an internal field so schema version 1 keeps
    /// its existing skipped-step shape.
    #[serde(skip)]
    pub cancelled: bool,
}

pub fn run(
    project: &Project,
    scope: ScopeResult,
    profile: &str,
    staged: bool,
) -> std::result::Result<VerificationReport, VerifyError> {
    validate_profile(project, profile)?;
    run_selected(
        project,
        scope,
        profile,
        staged,
        None,
        None,
        ExecutionOptions::default(),
        None,
    )
}

pub(crate) fn run_with_options(
    project: &Project,
    scope: ScopeResult,
    profile: &str,
    staged: bool,
    options: ExecutionOptions,
) -> ExecutionOutcome {
    if let Err(error) = validate_profile(project, profile) {
        return ExecutionOutcome {
            report: None,
            invocation_id: None,
            invocation_state: InvocationState::PreInvocationFailed,
            error: Some(error),
        };
    }
    capture_execution(project, scope, profile, staged, None, None, options)
}

pub(crate) fn run_with_request_id(
    project: &Project,
    scope: ScopeResult,
    profile: &str,
    staged: bool,
    request_id: Option<&str>,
) -> std::result::Result<VerificationReport, VerifyError> {
    validate_profile(project, profile)?;
    run_selected(
        project,
        scope,
        profile,
        staged,
        None,
        request_id,
        ExecutionOptions::default(),
        None,
    )
}

pub fn run_step(
    project: &Project,
    id: &str,
) -> std::result::Result<VerificationReport, VerifyError> {
    let (scope, profile) = validate_step_selection(project, id)?;
    run_selected(
        project,
        scope,
        &profile,
        false,
        Some(id),
        None,
        ExecutionOptions::default(),
        None,
    )
}

pub(crate) fn run_step_with_options(
    project: &Project,
    id: &str,
    options: ExecutionOptions,
) -> ExecutionOutcome {
    let (scope, profile) = match validate_step_selection(project, id) {
        Ok(selection) => selection,
        Err(error) => {
            return ExecutionOutcome {
                report: None,
                invocation_id: None,
                invocation_state: InvocationState::PreInvocationFailed,
                error: Some(error),
            };
        }
    };
    capture_execution(project, scope, &profile, false, Some(id), None, options)
}

fn validate_profile(project: &Project, profile: &str) -> std::result::Result<(), VerifyError> {
    if !project
        .config
        .steps
        .iter()
        .any(|step| step.profiles.contains(profile))
    {
        return Err(VerifyError::UnknownProfile {
            profile: profile.to_string(),
        });
    }
    Ok(())
}

fn validate_step_selection(
    project: &Project,
    id: &str,
) -> std::result::Result<(ScopeResult, String), VerifyError> {
    let step = project
        .config
        .step(id)
        .ok_or_else(|| VerifyError::UnknownStep { id: id.to_string() })?;
    let profile = project.config.project.default_profile.clone();
    if !step.profiles.contains(&profile) {
        return Err(VerifyError::StepNotInProfile {
            id: id.to_string(),
            profile,
        });
    }
    Ok((
        explicit_scope(std::slice::from_ref(&step.component)),
        profile,
    ))
}

fn capture_execution(
    project: &Project,
    scope: ScopeResult,
    profile: &str,
    staged: bool,
    only_step: Option<&str>,
    request_id: Option<&str>,
    options: ExecutionOptions,
) -> ExecutionOutcome {
    let mut captured = CapturedInvocation::default();
    match run_selected(
        project,
        scope,
        profile,
        staged,
        only_step,
        request_id,
        options,
        Some(&mut captured),
    ) {
        Ok(report) => {
            let invocation_id = Some(report.invocation_id.clone());
            let invocation_state = captured
                .invocation_state
                .unwrap_or(InvocationState::Completed);
            ExecutionOutcome {
                report: Some(report),
                invocation_id,
                invocation_state,
                error: None,
            }
        }
        Err(error) => {
            let invocation_state = captured.invocation_state.unwrap_or_else(|| {
                if captured.invocation_id.is_some() {
                    InvocationState::PendingFinalization
                } else {
                    InvocationState::PreInvocationFailed
                }
            });
            ExecutionOutcome {
                report: captured.report,
                invocation_id: captured.invocation_id,
                invocation_state,
                error: Some(error),
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn run_selected(
    project: &Project,
    scope: ScopeResult,
    profile: &str,
    staged: bool,
    only_step: Option<&str>,
    request_id: Option<&str>,
    options: ExecutionOptions,
    mut captured: Option<&mut CapturedInvocation>,
) -> std::result::Result<VerificationReport, VerifyError> {
    crate::plugins::check(&project.execution_root, &project.plugins)
        .map_err(VerifyError::execution)?;
    validate_execution_limits(project)?;
    if !options.json {
        print_verify_header(&scope);
    }

    let plan = VerificationPlan::build(project, &scope, profile, only_step)
        .map_err(VerifyError::execution)?;
    waiver::validate_plan_waivers(project, &plan, &scope).map_err(VerifyError::execution)?;
    let (invocation, invocation_project) =
        prepare_invocation(project, profile, staged, only_step, request_id)?;
    if let Some(slot) = captured.as_deref_mut() {
        slot.invocation_id = Some(invocation.id.clone());
        slot.invocation_state = Some(InvocationState::PendingFinalization);
    }
    let mut progress = (!options.json).then(|| Progress::new(plan.nodes.len()));
    scope.write_reports(&invocation_project)?;
    let quality_inputs = if only_step.is_none() {
        quality::prepare(project, &scope, profile)
    } else {
        Ok(None)
    };
    let local_runtime = runtime::local_facts(project).map_err(VerifyError::execution)?;
    let policy_inputs =
        runtime::policy_inputs(project, profile, only_step).map_err(VerifyError::execution)?;
    let services = Mutex::new(ServiceManager::new(&invocation_project));
    let (outcome, cleanup_error) = run_plan_with_cleanup(
        project,
        &invocation_project,
        &plan,
        staged,
        &services,
        &scope,
    )?;
    let services = service_results(&plan, cleanup_error.is_some());
    let scheduler::SchedulerOutcome {
        results,
        cancelled,
        failures,
    } = outcome;
    let (steps, skipped_steps) = merge_results(
        &plan,
        results,
        &invocation,
        &invocation_project,
        progress.as_mut(),
        cleanup_error.as_ref(),
        !options.json,
    );
    let quality = quality::run(&invocation_project, profile, quality_inputs);
    if !options.json {
        if let Some(result) = &quality {
            println!("{}", quality::diagnostics(result));
        }
    }
    let collected_output = quality
        .as_ref()
        .and_then(|result| result.inputs["artifact_root"].as_str())
        .map(Path::new);
    let identities =
        runtime::result_identities(project, policy_inputs, local_runtime, quality.as_ref())
            .map_err(VerifyError::execution)?;
    // The scheduler's snapshot predates quality collection and evaluation.
    // Freeze execution facts once at the final decision boundary so every
    // report representation and exit decision consumes the same verdict.
    let (facts, execution_verdict) = finalize_execution_verdict(
        &invocation_project,
        collected_output,
        plan.nodes.len(),
        &steps,
        &skipped_steps,
        cancelled,
        crate::process::cancelled(),
        !failures.is_empty(),
        cleanup_error.is_some(),
        quality.as_ref(),
    )?;
    let passed = gate_verdict_passed(&execution_verdict);
    let mut report = VerificationReport {
        invocation_id: invocation.id.clone(),
        executor_version: env!("CARGO_PKG_VERSION").into(),
        report_directory: invocation.root.to_string_lossy().into_owned(),
        timestamp: chrono::Utc::now().to_rfc3339(),
        profile: only_step
            .map(|id| format!("step:{id}"))
            .unwrap_or_else(|| profile.to_string()),
        input_mode: invocation_project.input().mode.as_str().into(),
        project_identity: invocation_project.input().project_identity.clone(),
        source_identity: invocation_project.input().source_identity.clone(),
        execution_root: invocation_project
            .input()
            .execution_root
            .to_string_lossy()
            .into_owned(),
        configuration_digest: invocation_project.input().configuration_digest.clone(),
        identities,
        scope,
        services,
        steps,
        skipped_steps,
        passed,
        quality,
        verdict: Some(facts),
        published_machine_result: None,
        verified_artifacts: BTreeMap::new(),
    };
    let publish_result = if captured.is_none() && options == ExecutionOptions::default() {
        let bar = progress
            .as_mut()
            .expect("human verification creates progress bar");
        publish_report(&mut report, &invocation_project, project, bar)
    } else {
        publish_report_with_options(
            &mut report,
            &invocation_project,
            project,
            progress.as_mut(),
            options,
            captured.as_deref_mut(),
        )
    };
    if let Err(error) = publish_result {
        if let Some(slot) = captured {
            slot.report = Some(report);
        }
        return Err(error);
    }

    // Publication happens before returning cancellation or adapter failures so
    // callers retain the same report and log evidence as a normal run.
    if facts.any_cancelled {
        if let Some(slot) = captured {
            slot.report = Some(report);
        }
        return Err(VerifyError::Cancelled);
    }
    if let Some(failure) = scheduler::primary_failure(&plan, failures) {
        if let Some(slot) = captured {
            slot.report = Some(report);
        }
        return Err(match failure.error {
            scheduler::SchedulerError::Secrets(error) => VerifyError::Secrets(error),
            scheduler::SchedulerError::Audit(error) => VerifyError::Audit(error),
            scheduler::SchedulerError::Execution(error) => VerifyError::execution(error),
        });
    }
    if let Some(error) = cleanup_error {
        if let Some(slot) = captured {
            slot.report = Some(report);
        }
        return Err(VerifyError::execution(error));
    }
    Ok(report)
}

fn print_verify_header(scope: &ScopeResult) {
    println!("{}", ui::heading("harness-gate verify"));
    println!("Scope: {}", scope.mode);
    println!(
        "Components: {}\n",
        if scope.components.is_empty() {
            "none".to_string()
        } else {
            scope
                .components
                .iter()
                .cloned()
                .collect::<Vec<_>>()
                .join(", ")
        }
    );
}

fn validate_execution_limits(project: &Project) -> Result<(), VerifyError> {
    if project
        .config
        .execution
        .max_parallel
        .is_some_and(|limit| limit == 0 || limit > 64)
    {
        return Err(VerifyError::execution(anyhow::anyhow!(
            "execution.max_parallel must be between 1 and 64"
        )));
    }
    Ok(())
}

fn prepare_invocation(
    project: &Project,
    profile: &str,
    staged: bool,
    only_step: Option<&str>,
    request_id: Option<&str>,
) -> Result<(report::Invocation, Project), VerifyError> {
    let invocation = report::allocate_invocation(project).map_err(VerifyError::report)?;
    if let Some(request_id) = request_id {
        report::write_invocation_metadata_with_request(
            &invocation,
            project,
            profile,
            staged,
            Some(request_id),
        )
        .map_err(VerifyError::report)?;
    } else {
        report::write_invocation_metadata(&invocation, project, profile, staged)
            .map_err(VerifyError::report)?;
    }
    let mut invocation_project = project.clone();
    invocation_project.reports = invocation.root.clone();
    invocation_project.cache_profile =
        Some(only_step.map_or_else(|| profile.to_string(), |id| format!("step:{id}:{profile}")));
    Ok((invocation, invocation_project))
}

fn run_plan_with_cleanup<'a>(
    project: &Project,
    invocation_project: &'a Project,
    plan: &'a VerificationPlan<'a>,
    staged: bool,
    services: &'a Mutex<ServiceManager<'a>>,
    scope: &ScopeResult,
) -> Result<(scheduler::SchedulerOutcome, Option<anyhow::Error>), VerifyError> {
    let scheduler_result = scheduler::run_plan(
        invocation_project,
        plan,
        staged,
        services,
        scope,
        if project.config.execution.parallel {
            project.config.execution.effective_max_parallel()
        } else {
            1
        },
    );
    let cleanup_result = services
        .lock()
        .map_err(|_| anyhow::anyhow!("service manager lock was poisoned"))
        .and_then(|mut manager| manager.cleanup());
    let outcome = match scheduler_result {
        Ok(outcome) => outcome,
        Err(error) => {
            let cleanup = cleanup_result.err().map(|cleanup| format!("; {cleanup:#}"));
            let detail = match error {
                scheduler::SchedulerError::Secrets(error) => VerifyError::Secrets(error),
                scheduler::SchedulerError::Audit(error) => VerifyError::Audit(error),
                scheduler::SchedulerError::Execution(error) => VerifyError::execution(
                    anyhow::anyhow!("{error:#}{}", cleanup.unwrap_or_default()),
                ),
            };
            return Err(detail);
        }
    };
    let cleanup_error = cleanup_result.err();
    Ok((outcome, cleanup_error))
}

fn service_results(plan: &VerificationPlan<'_>, cleanup_failed: bool) -> Vec<ServiceResult> {
    let service_ids = plan
        .nodes
        .iter()
        .filter_map(|node| node.step)
        .flat_map(|step| step.services.iter().cloned())
        .collect::<BTreeSet<_>>();
    service_ids
        .into_iter()
        .map(|id| ServiceResult {
            id,
            status: if cleanup_failed {
                "LEAKED".into()
            } else {
                "CLEANED".into()
            },
        })
        .collect()
}

fn merge_results(
    plan: &VerificationPlan<'_>,
    results: Vec<scheduler::ScheduledResult>,
    invocation: &report::Invocation,
    invocation_project: &Project,
    mut progress: Option<&mut Progress>,
    cleanup_error: Option<&anyhow::Error>,
    emit_human: bool,
) -> (Vec<TaskResult>, Vec<SkippedStep>) {
    let mut ordered = results;
    ordered.sort_by_key(|result| {
        plan.nodes
            .iter()
            .position(|node| node.id == result.node_id)
            .unwrap_or(usize::MAX)
    });
    let mut steps = Vec::new();
    let mut skipped_steps = Vec::new();
    for result in ordered {
        if let Some(bar) = progress.as_deref_mut() {
            bar.clear();
        }
        if result.node_result.status == plan::NodeStatus::Skipped {
            skipped_steps.push(SkippedStep {
                id: result.node_result.id,
                label: result.node_result.label,
                reason: result
                    .node_result
                    .reason
                    .unwrap_or_else(|| "blocked by a failed prerequisite".into()),
                cancelled: result.node_result.cancelled,
            });
        } else {
            let mut task_result = result.task_result;
            task_result.step_id = Some(result.node_id.clone());
            task_result.invocation_id = Some(invocation.id.clone());
            // The scheduler preserves the terminal attempt selected by the
            // retry policy. Legacy/builtin results have no attempt yet and
            // are normalized to one at the report boundary.
            if task_result.attempt.is_none() {
                task_result.attempt = Some(1);
            }
            if !task_result.log.is_empty() && !Path::new(&task_result.log).is_absolute() {
                task_result.log = invocation_project
                    .reports
                    .join("logs")
                    .join(&task_result.log)
                    .to_string_lossy()
                    .into_owned();
            }
            if emit_human {
                match result.node_result.kind {
                    plan::PlanNodeKind::Builtin(_) => print_result(&task_result),
                    plan::PlanNodeKind::External => {
                        if progress.as_deref().is_some_and(Progress::enabled) {
                            print_result(&task_result);
                        } else {
                            print_external_result(&task_result);
                        }
                    }
                }
            }
            steps.push(task_result);
        }
        if let Some(bar) = progress.as_deref_mut() {
            bar.complete();
        }
    }
    if let Some(error) = cleanup_error {
        steps.push(TaskResult {
            step_id: Some("service.cleanup".into()),
            invocation_id: Some(invocation.id.clone()),
            attempt: Some(1),
            started_at: None,
            finished_at: None,
            label: "service cleanup".into(),
            passed: false,
            timed_out: false,
            cancelled: false,
            duration_ms: 0,
            log: String::new(),
            detail: Some(format!("{error:#}")),
            failure_code: Some(FailureCode::SchedulerFailure),
            attempts: Vec::new(),
            flaky: false,
            retry_class: None,
            parser: None,
            waived: false,
            waiver: None,
            runner: None,
            cache: None,
        });
    }
    (steps, skipped_steps)
}

pub(super) fn publish_report(
    report: &mut VerificationReport,
    invocation_project: &Project,
    project: &Project,
    progress: &mut Progress,
) -> Result<(), VerifyError> {
    publish_report_with_options(
        report,
        invocation_project,
        project,
        Some(progress),
        ExecutionOptions::default(),
        None,
    )
}

fn publish_report_with_options(
    report: &mut VerificationReport,
    invocation_project: &Project,
    project: &Project,
    progress: Option<&mut Progress>,
    options: ExecutionOptions,
    mut captured: Option<&mut CapturedInvocation>,
) -> Result<(), VerifyError> {
    let outcome = match report::write_with_outcome(report, invocation_project) {
        report::WriteOutcome::Finalized(outcome) => outcome,
        report::WriteOutcome::FinalizedWithPostError { outcome, error } => {
            apply_publication_outcome(report, outcome);
            record_state(
                captured.as_deref_mut(),
                InvocationState::CompletedWithPostFinalizationError,
            );
            return Err(VerifyError::report(error));
        }
        report::WriteOutcome::Failed {
            machine_result,
            error,
        } => {
            if let Some(machine) = machine_result {
                report.published_machine_result = Some(machine);
                report.verified_artifacts.clear();
                report.passed = false;
            }
            record_state(
                captured.as_deref_mut(),
                InvocationState::PendingFinalization,
            );
            return Err(VerifyError::report(error));
        }
    };
    let status = outcome.status;
    let evidence_complete = outcome.evidence_complete;
    apply_publication_outcome(report, outcome);
    if let Err(error) = run_post_finalization_copies(
        report,
        invocation_project,
        project,
        status,
        evidence_complete,
    ) {
        record_state(
            captured.as_deref_mut(),
            if evidence_complete {
                InvocationState::CompletedWithPostFinalizationError
            } else {
                InvocationState::PendingFinalization
            },
        );
        return Err(error);
    }
    record_state(
        captured,
        if evidence_complete {
            InvocationState::Completed
        } else {
            InvocationState::PendingFinalization
        },
    );
    if !options.json {
        emit_human_publication(
            report,
            project,
            progress,
            status,
            options.failure_tail_lines,
        );
    }
    Ok(())
}

fn record_state(captured: Option<&mut CapturedInvocation>, state: InvocationState) {
    if let Some(slot) = captured {
        slot.invocation_state = Some(state);
    }
}

fn run_post_finalization_copies(
    report: &VerificationReport,
    invocation_project: &Project,
    project: &Project,
    status: &str,
    evidence_complete: bool,
) -> Result<(), VerifyError> {
    let state = if evidence_complete {
        "completed invocation"
    } else {
        "incomplete invocation"
    };
    quality::publish(report, project).map_err(|error| {
        VerifyError::report(error.context(format!(
            "{state} {} (status={status}) preserved; quality report copy failed",
            report.invocation_id
        )))
    })?;
    report::mirror_legacy_outputs(invocation_project, project).map_err(|error| {
        VerifyError::report(error.context(format!(
            "{state} {} (status={status}) preserved; legacy report mirror failed",
            report.invocation_id
        )))
    })
}

fn apply_publication_outcome(report: &mut VerificationReport, outcome: report::PublicationOutcome) {
    report.published_machine_result = Some(outcome.machine_result);
    report.verified_artifacts = outcome.verified_artifacts;
    if !outcome.evidence_complete {
        report.passed = false;
    }
}

fn emit_human_publication(
    report: &VerificationReport,
    project: &Project,
    progress: Option<&mut Progress>,
    status: &str,
    failure_tail_lines: usize,
) {
    if project.config.report_templates.source_repository.is_some() {
        eprintln!("report_templates.source_repository is deprecated: Core renders local evidence locations; platform navigation belongs to external report consumers");
    }
    if !project.config.notifications.webhooks.is_empty() {
        eprintln!("notifications.webhooks is deprecated: verification only writes results; deliver saved results through an external consumer");
    }
    if let Some(bar) = progress {
        bar.finish();
    }
    terminal::print(report);
    terminal::print_failure_excerpts(report, failure_tail_lines);
    println!(
        "\nVerification report: {}",
        project.reports.join("test_result.md").display()
    );
    println!("TEST_SUMMARY: {status}");
}

pub fn explicit_scope(components: &[String]) -> ScopeResult {
    ScopeResult {
        mode: "components".to_string(),
        changed_files: Vec::new(),
        components: components.iter().cloned().collect::<BTreeSet<_>>(),
        unmatched_files: Vec::new(),
    }
}
