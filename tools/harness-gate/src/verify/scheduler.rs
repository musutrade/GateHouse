use super::plan::{BuiltinGate, NodeResult, NodeStatus, PlanNode, PlanNodeKind, VerificationPlan};
use super::steps::run_configured_step;
use crate::audit;
use crate::failure::FailureCode;
use crate::process::TaskResult;
use crate::project::Project;
use crate::scope::ScopeResult;
use crate::secrets::{self, SecretMode};
use crate::service::ServiceManager;
use gatehouse_verified_kernels::scheduler::{
    can_dispatch_node, should_block_descendant, transition_descendant_on_ancestor,
    transition_on_cancel, transition_on_dispatch, CompletionInput, DispatchVerdict,
    SchedulerNodeState,
};
use harness_gate::quality::authority_runtime;
use std::collections::{BTreeSet, HashMap, HashSet};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::{atomic::AtomicBool, mpsc, Arc, Mutex};
use std::time::Instant;

#[derive(Debug, thiserror::Error)]
pub(super) enum SchedulerError {
    #[error(transparent)]
    Secrets(#[from] crate::secrets::SecretsError),
    #[error(transparent)]
    Audit(#[from] crate::audit::AuditError),
    #[error("verification scheduler failed: {0:#}")]
    Execution(#[from] anyhow::Error),
}

pub(super) struct ScheduledResult {
    pub(super) node_id: String,
    pub(super) node_result: NodeResult,
    pub(super) task_result: TaskResult,
}

pub(super) struct SchedulerOutcome {
    pub(super) results: Vec<ScheduledResult>,
    pub(super) cancelled: bool,
    /// Adapter failures are retained until the ordered publisher has written
    /// the report. This keeps failure evidence available even when a gate
    /// cannot produce its normal artifact.
    pub(super) failures: Vec<SchedulerFailure>,
}

pub(super) struct SchedulerFailure {
    pub(super) node_id: String,
    pub(super) error: SchedulerError,
}

/// Select the public adapter failure by stable plan position, independent of
/// worker completion order. All failures remain in the outcome for report
/// publication before this selector is applied.
pub(super) fn primary_failure<'a>(
    plan: &VerificationPlan<'a>,
    failures: Vec<SchedulerFailure>,
) -> Option<SchedulerFailure> {
    failures.into_iter().min_by_key(|failure| {
        plan.nodes
            .iter()
            .position(|node| node.id == failure.node_id)
            .unwrap_or(usize::MAX)
    })
}

enum WorkerResult {
    Completed(Box<TaskResult>),
    Failed(SchedulerError),
}

fn clone_node_state(state: &SchedulerNodeState) -> SchedulerNodeState {
    match state {
        SchedulerNodeState::Pending => SchedulerNodeState::Pending,
        SchedulerNodeState::Running => SchedulerNodeState::Running,
        SchedulerNodeState::Passed => SchedulerNodeState::Passed,
        SchedulerNodeState::Failed => SchedulerNodeState::Failed,
        SchedulerNodeState::Cancelled => SchedulerNodeState::Cancelled,
        SchedulerNodeState::Skipped => SchedulerNodeState::Skipped,
    }
}

fn node_status_from_state(state: &SchedulerNodeState) -> Option<NodeStatus> {
    match state {
        SchedulerNodeState::Passed => Some(NodeStatus::Passed),
        SchedulerNodeState::Failed => Some(NodeStatus::Failed),
        SchedulerNodeState::Cancelled => Some(NodeStatus::Cancelled),
        SchedulerNodeState::Skipped => Some(NodeStatus::Skipped),
        SchedulerNodeState::Pending | SchedulerNodeState::Running => None,
    }
}

fn state_from_node_status(status: NodeStatus) -> SchedulerNodeState {
    match status {
        NodeStatus::Passed => SchedulerNodeState::Passed,
        NodeStatus::Failed => SchedulerNodeState::Failed,
        NodeStatus::Cancelled => SchedulerNodeState::Cancelled,
        NodeStatus::Skipped => SchedulerNodeState::Skipped,
    }
}

fn completion_input_from_task(task_result: &TaskResult) -> CompletionInput {
    if task_result.cancelled {
        CompletionInput::Cancelled
    } else if task_result.passed && !task_result.waived {
        CompletionInput::Passed
    } else {
        CompletionInput::Failed
    }
}

fn try_kernel_dispatch(
    node_states: &mut HashMap<String, SchedulerNodeState>,
    node_id: &str,
    unmet_deps: u64,
    cancelled: bool,
    running_count: usize,
    limit: usize,
) -> std::result::Result<bool, SchedulerError> {
    let current = node_states
        .get(node_id)
        .map(clone_node_state)
        .unwrap_or(SchedulerNodeState::Skipped);
    let verdict = authority_runtime::evaluate_dispatch(
        clone_node_state(&current),
        unmet_deps,
        cancelled,
        running_count as u64,
        limit as u64,
    )
    .map_err(|err| SchedulerError::Execution(anyhow::anyhow!(err)))?;
    let next = transition_on_dispatch(
        current,
        unmet_deps,
        cancelled,
        running_count as u64,
        limit as u64,
    );
    node_states.insert(node_id.to_string(), next);
    Ok(matches!(verdict, DispatchVerdict::AllowDispatch))
}

fn complete_node_state(
    node_states: &mut HashMap<String, SchedulerNodeState>,
    node_id: &str,
    task_result: &TaskResult,
) -> std::result::Result<(SchedulerNodeState, NodeStatus), SchedulerError> {
    let current_state = node_states
        .get(node_id)
        .map(clone_node_state)
        .unwrap_or(SchedulerNodeState::Running);
    let next_state = authority_runtime::transition_on_completion(
        current_state,
        completion_input_from_task(task_result),
        task_result.waived,
    )
    .map_err(|err| SchedulerError::Execution(anyhow::anyhow!(err)))?;
    let status = node_status_from_state(&next_state).unwrap_or(NodeStatus::Failed);
    node_states.insert(node_id.to_string(), clone_node_state(&next_state));
    Ok((next_state, status))
}

fn collect_dispatchable_nodes(
    readiness: &mut ReadinessIndex,
    node_states: &mut HashMap<String, SchedulerNodeState>,
    pending: &HashSet<String>,
    running_len: usize,
    limit: usize,
) -> std::result::Result<Vec<String>, SchedulerError> {
    let ready = readiness.take_ready(running_len, limit, pending);
    let mut selected = Vec::with_capacity(ready.len());
    for node_id in ready {
        let cancelled_now = crate::process::cancelled();
        let unmet_deps = readiness.unmet_count(&node_id);
        if !try_kernel_dispatch(
            node_states,
            &node_id,
            unmet_deps,
            cancelled_now,
            running_len + selected.len(),
            limit,
        )? {
            if cancelled_now {
                break;
            }
            continue;
        }
        selected.push(node_id);
    }
    Ok(selected)
}

pub(super) fn run_plan<'a>(
    project: &'a Project,
    plan: &'a VerificationPlan<'a>,
    staged: bool,
    services: &'a Mutex<ServiceManager<'a>>,
    selected_scope: &ScopeResult,
    max_parallel: usize,
) -> std::result::Result<SchedulerOutcome, SchedulerError> {
    let limit = max_parallel.max(1);
    let nodes = &plan.nodes;
    let mut statuses = HashMap::<String, NodeStatus>::new();
    let mut node_states = nodes
        .iter()
        .map(|node| (node.id.clone(), SchedulerNodeState::Pending))
        .collect::<HashMap<_, _>>();
    let mut pending = nodes
        .iter()
        .map(|node| node.id.clone())
        .collect::<HashSet<_>>();
    let mut running = HashSet::<String>::new();
    let mut readiness = ReadinessIndex::new(nodes);
    let node_positions = nodes
        .iter()
        .enumerate()
        .map(|(index, node)| (node.id.clone(), index))
        .collect::<HashMap<_, _>>();
    let mut results = Vec::with_capacity(nodes.len());
    let mut failures = Vec::new();
    let (sender, receiver) = mpsc::channel::<(String, WorkerResult)>();
    let mut cancellation_observed = false;

    let service_ids = nodes
        .iter()
        .filter(|node| node.kind == PlanNodeKind::External)
        .filter_map(|node| node.step)
        .flat_map(|step| step.services.iter().cloned())
        .collect::<Vec<_>>();
    let warmups = {
        let mut manager = services.lock().map_err(|_| {
            SchedulerError::Execution(anyhow::anyhow!("service manager lock was poisoned"))
        })?;
        manager
            .warmup_jobs(service_ids)
            .map_err(SchedulerError::Execution)?
    };
    let warmup_cancelled = Arc::new(AtomicBool::new(false));

    std::thread::scope(|scope| {
        let mut warmup_handles = Vec::with_capacity(warmups.len());
        for warmup in warmups {
            let cancelled = Arc::clone(&warmup_cancelled);
            warmup_handles.push(scope.spawn(move || warmup.run(&cancelled)));
        }
        loop {
            if !cancellation_observed && crate::process::cancelled() {
                cancellation_observed = true;
                warmup_cancelled.store(true, std::sync::atomic::Ordering::Release);
                mark_pending(
                    nodes,
                    &mut pending,
                    &mut node_states,
                    &mut statuses,
                    &mut results,
                    NodeStatus::Cancelled,
                    "verification cancelled before dispatch",
                );
            }
            if !cancellation_observed {
                for node_id in collect_dispatchable_nodes(
                    &mut readiness,
                    &mut node_states,
                    &pending,
                    running.len(),
                    limit,
                )? {
                    let node = &nodes[node_positions[&node_id]];
                    pending.remove(&node.id);
                    running.insert(node.id.clone());
                    let sender = sender.clone();
                    let node_id = node.id.clone();
                    scope.spawn(move || {
                        let result = worker_boundary(&node_id, || {
                            execute_node(project, node, staged, services)
                        });
                        let _ = sender.send((node_id, result));
                    });
                }
            }

            if pending.is_empty() && running.is_empty() {
                break;
            }
            if running.is_empty() {
                if cancellation_observed {
                    continue;
                }
                return Err(SchedulerError::Execution(anyhow::anyhow!("verification scheduler could not make progress; plan dependencies are inconsistent")));
            }

            let (node_id, worker_result) = receiver.recv().map_err(|_| {
                SchedulerError::Execution(anyhow::anyhow!(
                    "verification worker exited without returning a result"
                ))
            })?;
            running.remove(&node_id);
            let node = &nodes[node_positions[&node_id]];
            let mut task_result = match worker_result {
                WorkerResult::Completed(result) => *result,
                WorkerResult::Failed(error) => {
                    warmup_cancelled.store(true, std::sync::atomic::Ordering::Release);
                    let task_result = failed_task_result(node, &error, project);
                    failures.push(SchedulerFailure {
                        node_id: node_id.clone(),
                        error,
                    });
                    task_result
                }
            };
            crate::verify::waiver::apply_for_node(project, node, selected_scope, &mut task_result);
            let (next_state, status) =
                complete_node_state(&mut node_states, &node_id, &task_result)?;
            if !task_result.passed {
                warmup_cancelled.store(true, std::sync::atomic::Ordering::Release);
            }
            statuses.insert(node_id.clone(), status);
            let blocked = readiness.complete(&node_id, status, &pending);
            for blocked_id in blocked {
                let desc_state = node_states
                    .get(&blocked_id)
                    .map(clone_node_state)
                    .unwrap_or(SchedulerNodeState::Skipped);
                let next_desc =
                    transition_descendant_on_ancestor(clone_node_state(&next_state), desc_state);
                if matches!(next_desc, SchedulerNodeState::Skipped) && pending.remove(&blocked_id) {
                    node_states.insert(blocked_id.clone(), next_desc);
                    let blocked_node = &nodes[node_positions[&blocked_id]];
                    statuses.insert(blocked_id, NodeStatus::Skipped);
                    results.push(skipped(blocked_node, "blocked by a failed prerequisite"));
                }
            }
            let node_cancelled = status == NodeStatus::Cancelled;
            results.push(ScheduledResult {
                node_id,
                node_result: node_result(node, &task_result, status),
                task_result,
            });
            if node_cancelled || crate::process::cancelled() {
                cancellation_observed = true;
                warmup_cancelled.store(true, std::sync::atomic::Ordering::Release);
                mark_pending(
                    nodes,
                    &mut pending,
                    &mut node_states,
                    &mut statuses,
                    &mut results,
                    NodeStatus::Cancelled,
                    "verification cancelled before dispatch",
                );
            }
        }
        for handle in warmup_handles {
            let _ = handle.join();
        }
        Ok(SchedulerOutcome {
            results,
            cancelled: cancellation_observed,
            failures,
        })
    })
}

fn worker_boundary<F>(node_id: &str, operation: F) -> WorkerResult
where
    F: FnOnce() -> WorkerResult,
{
    catch_unwind(AssertUnwindSafe(operation)).unwrap_or_else(|_| {
        WorkerResult::Failed(SchedulerError::Execution(anyhow::anyhow!(
            "verification worker panicked while executing node {node_id:?}"
        )))
    })
}

/// Return the earliest ready nodes that fit in the remaining worker slots.
/// `nodes` is already in stable plan order, so retaining that iteration order
/// makes dispatch deterministic regardless of worker completion timing.
#[cfg(test)]
fn ready_nodes<'a>(
    nodes: &'a [PlanNode<'a>],
    pending: &HashSet<String>,
    statuses: &HashMap<String, NodeStatus>,
    running: usize,
    limit: usize,
) -> Vec<&'a PlanNode<'a>> {
    let slots = limit.saturating_sub(running);
    if slots == 0 {
        return Vec::new();
    }
    nodes
        .iter()
        .filter(|node| pending.contains(&node.id))
        .filter(|node| {
            node.depends_on
                .iter()
                .all(|dependency| statuses.get(dependency) == Some(&NodeStatus::Passed))
        })
        .take(slots)
        .collect()
}

struct ReadinessIndex {
    remaining: HashMap<String, usize>,
    dependents: HashMap<String, Vec<String>>,
    ready: BTreeSet<(usize, String)>,
    order: HashMap<String, usize>,
}

impl ReadinessIndex {
    fn new(nodes: &[PlanNode<'_>]) -> Self {
        let mut remaining = HashMap::with_capacity(nodes.len());
        let mut dependents: HashMap<String, Vec<String>> = HashMap::with_capacity(nodes.len());
        let mut ready = BTreeSet::new();
        let mut order = HashMap::with_capacity(nodes.len());
        for (index, node) in nodes.iter().enumerate() {
            order.insert(node.id.clone(), index);
            remaining.insert(node.id.clone(), node.depends_on.len());
            if node.depends_on.is_empty() {
                ready.insert((index, node.id.clone()));
            }
            for dependency in &node.depends_on {
                dependents
                    .entry(dependency.clone())
                    .or_default()
                    .push(node.id.clone());
            }
        }
        for children in dependents.values_mut() {
            children.sort_by_key(|id| order[id]);
        }
        Self {
            remaining,
            dependents,
            ready,
            order,
        }
    }

    fn unmet_count(&self, node_id: &str) -> u64 {
        self.remaining.get(node_id).copied().unwrap_or(0) as u64
    }

    fn take_ready(
        &mut self,
        running: usize,
        limit: usize,
        pending: &HashSet<String>,
    ) -> Vec<String> {
        let count = limit.saturating_sub(running);
        let ids = self
            .ready
            .iter()
            .filter(|(_, id)| {
                let state = if pending.contains(id) {
                    SchedulerNodeState::Pending
                } else {
                    SchedulerNodeState::Skipped
                };
                can_dispatch_node(
                    state,
                    self.unmet_count(id),
                    false,
                    running as u64,
                    limit as u64,
                )
            })
            .take(count)
            .map(|(_, id)| id.clone())
            .collect::<Vec<_>>();
        for id in &ids {
            if let Some(index) = self.order.get(id) {
                self.ready.remove(&(*index, id.clone()));
            }
        }
        ids
    }

    fn complete(
        &mut self,
        node_id: &str,
        status: NodeStatus,
        pending: &HashSet<String>,
    ) -> Vec<String> {
        let Some(children) = self.dependents.get(node_id).cloned() else {
            return Vec::new();
        };
        let ancestor_state = state_from_node_status(status);
        if matches!(ancestor_state, SchedulerNodeState::Passed) {
            for child in &children {
                if let Some(remaining) = self.remaining.get_mut(child) {
                    *remaining = remaining.saturating_sub(1);
                    if *remaining == 0 && pending.contains(child) {
                        self.ready.insert((self.order[child], child.clone()));
                    }
                }
            }
            return Vec::new();
        }

        let mut blocked = Vec::new();
        let mut queue = children;
        while let Some(id) = queue.pop() {
            let desc_state = if pending.contains(&id) {
                SchedulerNodeState::Pending
            } else {
                SchedulerNodeState::Skipped
            };
            if should_block_descendant(clone_node_state(&ancestor_state), desc_state) {
                blocked.push(id.clone());
                if let Some(grandchildren) = self.dependents.get(&id) {
                    queue.extend(grandchildren.iter().cloned());
                }
            }
            if let Some(index) = self.order.get(&id) {
                self.ready.remove(&(*index, id.clone()));
            }
        }
        blocked.sort_by_key(|id| self.order[id]);
        blocked.dedup();
        blocked
    }
}

fn execute_node<'a>(
    project: &'a Project,
    node: &PlanNode<'_>,
    staged: bool,
    services: &'a Mutex<ServiceManager<'a>>,
) -> WorkerResult {
    let result = match node.kind {
        PlanNodeKind::Builtin(BuiltinGate::SecretScan) => {
            run_secret_scan(project, staged, &node.label)
        }
        PlanNodeKind::Builtin(BuiltinGate::ArchitectureAudit) => {
            run_architecture_audit(project, &node.label)
        }
        PlanNodeKind::External => run_external_step(project, node, services),
    };
    match result {
        Ok(task_result) => WorkerResult::Completed(Box::new(task_result)),
        Err(error) => WorkerResult::Failed(error),
    }
}

fn failed_task_result(
    node: &PlanNode<'_>,
    error: &SchedulerError,
    project: &Project,
) -> TaskResult {
    let log = match node.kind {
        PlanNodeKind::Builtin(BuiltinGate::SecretScan) => project
            .reports
            .join("secret_scan.json")
            .to_string_lossy()
            .into_owned(),
        PlanNodeKind::Builtin(BuiltinGate::ArchitectureAudit) => project
            .reports
            .join("review_context.json")
            .to_string_lossy()
            .into_owned(),
        PlanNodeKind::External => node.step.map(|step| step.log.clone()).unwrap_or_default(),
    };
    TaskResult {
        step_id: None,
        invocation_id: None,
        attempt: None,
        started_at: None,
        finished_at: None,
        label: node.label.clone(),
        passed: false,
        timed_out: false,
        cancelled: crate::process::cancelled(),
        duration_ms: 0,
        log,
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
    }
}

fn run_secret_scan(
    project: &Project,
    staged: bool,
    label: &str,
) -> std::result::Result<TaskResult, SchedulerError> {
    let started = Instant::now();
    let findings = secrets::scan(
        project,
        if staged {
            SecretMode::Staged
        } else {
            SecretMode::WorkingTree
        },
    )?;
    let passed = findings.is_empty();
    Ok(TaskResult {
        step_id: None,
        invocation_id: None,
        attempt: None,
        started_at: None,
        finished_at: None,
        label: label.to_string(),
        passed,
        timed_out: false,
        cancelled: false,
        duration_ms: started.elapsed().as_millis(),
        log: project
            .reports
            .join("secret_scan.json")
            .to_string_lossy()
            .into(),
        detail: (!passed).then(|| format!("{} file(s) require review", findings.len())),
        failure_code: (!passed).then_some(FailureCode::SecretScanFailure),
        attempts: Vec::new(),
        flaky: false,
        retry_class: None,
        parser: None,
        waived: false,
        waiver: None,
        runner: None,
        cache: None,
    })
}

fn run_architecture_audit(
    project: &Project,
    label: &str,
) -> std::result::Result<TaskResult, SchedulerError> {
    let started = Instant::now();
    let outcome = audit::run(
        &project.execution_root,
        &project.audit_config,
        &project.reports,
        false,
    )?;
    let passed = outcome.total_violations == 0;
    Ok(TaskResult {
        step_id: None,
        invocation_id: None,
        attempt: None,
        started_at: None,
        finished_at: None,
        label: label.to_string(),
        passed,
        timed_out: false,
        cancelled: false,
        duration_ms: started.elapsed().as_millis(),
        log: outcome.report_file.to_string_lossy().into(),
        detail: Some(format!(
            "{} violation(s), {} blocker(s), {} error(s), {} warning(s)",
            outcome.total_violations,
            outcome.blocker_count,
            outcome.error_count,
            outcome.warning_count
        )),
        failure_code: (!passed).then_some(FailureCode::ArchitectureAuditFailure),
        attempts: Vec::new(),
        flaky: false,
        retry_class: None,
        parser: None,
        waived: false,
        waiver: None,
        runner: None,
        cache: None,
    })
}

fn run_external_step<'a>(
    project: &'a Project,
    node: &PlanNode<'_>,
    services: &'a Mutex<ServiceManager<'a>>,
) -> std::result::Result<TaskResult, SchedulerError> {
    let step = node.step.ok_or_else(|| {
        SchedulerError::Execution(anyhow::anyhow!("external node {:?} has no step", node.id))
    })?;
    Ok(
        run_configured_step(project, step, services).unwrap_or_else(|error| TaskResult {
            step_id: None,
            invocation_id: None,
            attempt: None,
            started_at: None,
            finished_at: None,
            label: node.label.clone(),
            passed: false,
            timed_out: false,
            cancelled: crate::process::cancelled(),
            duration_ms: 0,
            log: step.log.clone(),
            detail: Some(format!("{error:#}")),
            failure_code: Some(FailureCode::StepExecutionFailure),
            attempts: Vec::new(),
            flaky: false,
            retry_class: None,
            parser: None,
            waived: false,
            waiver: None,
            runner: None,
            cache: None,
        }),
    )
}

#[cfg(test)]
fn mark_blocked<'a>(
    nodes: &[PlanNode<'a>],
    pending: &mut HashSet<String>,
    statuses: &mut HashMap<String, NodeStatus>,
    results: &mut Vec<ScheduledResult>,
) {
    for node in nodes {
        if pending.contains(&node.id)
            && node.depends_on.iter().any(|dependency| {
                statuses
                    .get(dependency)
                    .is_some_and(|status| *status != NodeStatus::Passed)
            })
        {
            pending.remove(&node.id);
            statuses.insert(node.id.clone(), NodeStatus::Skipped);
            results.push(skipped(node, "blocked by a failed prerequisite"));
        }
    }
}

fn node_result(node: &PlanNode<'_>, result: &TaskResult, status: NodeStatus) -> NodeResult {
    NodeResult {
        id: node.id.clone(),
        label: node.label.clone(),
        kind: node.kind,
        status,
        reason: result.detail.clone(),
        cancelled: result.cancelled,
    }
}

fn skipped<'a>(node: &PlanNode<'a>, reason: &str) -> ScheduledResult {
    ScheduledResult {
        node_id: node.id.clone(),
        node_result: NodeResult {
            id: node.id.clone(),
            label: node.label.clone(),
            kind: node.kind,
            status: NodeStatus::Skipped,
            reason: Some(reason.into()),
            cancelled: false,
        },
        task_result: TaskResult {
            step_id: None,
            invocation_id: None,
            attempt: None,
            started_at: None,
            finished_at: None,
            label: node.label.clone(),
            passed: false,
            timed_out: false,
            cancelled: false,
            duration_ms: 0,
            log: node.step.map(|step| step.log.clone()).unwrap_or_default(),
            detail: Some(reason.into()),
            failure_code: Some(FailureCode::StepSkipped),
            attempts: Vec::new(),
            flaky: false,
            retry_class: None,
            parser: None,
            waived: false,
            waiver: None,
            runner: None,
            cache: None,
        },
    }
}

fn mark_pending<'a>(
    nodes: &[PlanNode<'a>],
    pending: &mut HashSet<String>,
    node_states: &mut HashMap<String, SchedulerNodeState>,
    statuses: &mut HashMap<String, NodeStatus>,
    results: &mut Vec<ScheduledResult>,
    status: NodeStatus,
    reason: &str,
) {
    for node in nodes {
        let current = node_states
            .get(&node.id)
            .map(clone_node_state)
            .unwrap_or(SchedulerNodeState::Skipped);
        let was_pending = matches!(current, SchedulerNodeState::Pending);
        let next = if status == NodeStatus::Cancelled {
            transition_on_cancel(current)
        } else {
            state_from_node_status(status)
        };
        if was_pending && pending.remove(&node.id) {
            let final_status = node_status_from_state(&next).unwrap_or(status);
            node_states.insert(node.id.clone(), next);
            statuses.insert(node.id.clone(), final_status);
            let mut result = skipped(node, reason);
            result.node_result.status = final_status;
            result.task_result.cancelled = final_status == NodeStatus::Cancelled;
            result.node_result.cancelled = final_status == NodeStatus::Cancelled;
            results.push(result);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn node(id: &str, depends_on: &[&str]) -> PlanNode<'static> {
        PlanNode {
            id: id.into(),
            label: id.into(),
            kind: PlanNodeKind::External,
            depends_on: depends_on
                .iter()
                .map(|dependency| (*dependency).into())
                .collect(),
            step: None,
        }
    }

    #[test]
    fn ready_queue_respects_stable_order_and_limit() {
        let nodes = vec![node("a", &[]), node("b", &[]), node("c", &[])];
        let pending = nodes.iter().map(|node| node.id.clone()).collect();
        let statuses = HashMap::new();

        let selected = ready_nodes(&nodes, &pending, &statuses, 0, 2);
        assert_eq!(
            selected
                .iter()
                .map(|node| node.id.as_str())
                .collect::<Vec<_>>(),
            ["a", "b"]
        );
        assert!(ready_nodes(&nodes, &pending, &statuses, 2, 2).is_empty());
    }

    #[test]
    fn ready_queue_requires_all_dependencies_to_pass() {
        let nodes = vec![
            node("a", &[]),
            node("b", &["a"]),
            node("c", &["a", "b"]),
            node("d", &[]),
        ];
        let pending = ["b", "c", "d"].into_iter().map(str::to_string).collect();
        let mut statuses = HashMap::new();
        statuses.insert("a".into(), NodeStatus::Passed);

        let selected = ready_nodes(&nodes, &pending, &statuses, 0, 4);
        assert_eq!(
            selected
                .iter()
                .map(|node| node.id.as_str())
                .collect::<Vec<_>>(),
            ["b", "d"]
        );
    }

    #[test]
    fn cancellation_marks_queued_nodes_without_satisfying_dependencies() {
        let nodes = vec![node("a", &[]), node("b", &["a"]), node("c", &[])];
        let mut pending = nodes.iter().map(|node| node.id.clone()).collect();
        let mut node_states = nodes
            .iter()
            .map(|node| (node.id.clone(), SchedulerNodeState::Pending))
            .collect();
        let mut statuses = HashMap::new();
        let mut results = Vec::new();
        mark_pending(
            &nodes,
            &mut pending,
            &mut node_states,
            &mut statuses,
            &mut results,
            NodeStatus::Cancelled,
            "cancelled before dispatch",
        );
        assert!(pending.is_empty());
        assert!(statuses
            .values()
            .all(|status| *status == NodeStatus::Cancelled));
        assert!(ready_nodes(&nodes, &pending, &statuses, 0, 2).is_empty());
        assert!(results.iter().all(|result| result.node_result.cancelled));
    }

    #[test]
    fn failed_ancestor_marks_descendant_skipped() {
        let nodes = vec![node("a", &[]), node("b", &["a"]), node("c", &[])];
        let mut pending = nodes.iter().map(|node| node.id.clone()).collect();
        let mut statuses = HashMap::from([("a".into(), NodeStatus::Failed)]);
        let mut results = Vec::new();
        mark_blocked(&nodes, &mut pending, &mut statuses, &mut results);
        assert_eq!(statuses.get("b"), Some(&NodeStatus::Skipped));
        assert!(pending.contains("c"));
        assert_eq!(results.len(), 1);
    }

    #[test]
    fn indexed_readiness_preserves_plan_order_and_unblocks_once() {
        let nodes = vec![
            node("slow", &[]),
            node("first-child", &["slow"]),
            node("independent", &[]),
            node("second-child", &["slow"]),
        ];
        let mut index = ReadinessIndex::new(&nodes);
        let pending = nodes.iter().map(|node| node.id.clone()).collect();

        assert_eq!(
            index.take_ready(0, 2, &pending),
            vec!["slow".to_string(), "independent".to_string()]
        );

        let pending = HashSet::from(["first-child".into(), "second-child".into()]);
        assert!(index
            .complete("slow", NodeStatus::Passed, &pending)
            .is_empty());
        assert_eq!(
            index.take_ready(0, 2, &pending),
            vec!["first-child".to_string(), "second-child".to_string()]
        );
    }

    #[test]
    fn indexed_readiness_skips_all_pending_descendants_after_failure() {
        let nodes = vec![
            node("root", &[]),
            node("child", &["root"]),
            node("grandchild", &["child"]),
            node("other", &[]),
        ];
        let mut index = ReadinessIndex::new(&nodes);
        let pending = HashSet::from([
            "child".to_string(),
            "grandchild".to_string(),
            "other".to_string(),
        ]);

        assert_eq!(
            index.complete("root", NodeStatus::Failed, &pending),
            vec!["child".to_string(), "grandchild".to_string()]
        );
        assert_eq!(index.take_ready(0, 4, &pending), vec!["other".to_string()]);
    }

    #[test]
    fn worker_panics_become_scheduler_failures_in_unwind_profiles() {
        let result = super::worker_boundary("panic-fixture", || {
            panic!("worker panic fixture");
        });
        let super::WorkerResult::Failed(super::SchedulerError::Execution(error)) = result else {
            panic!("worker panic must become an execution failure");
        };
        assert!(error.to_string().contains("panic-fixture"));
    }
}
