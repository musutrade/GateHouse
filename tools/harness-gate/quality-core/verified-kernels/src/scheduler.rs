//! Pure verification scheduler state-transition and waiver-boundary kernel.
//!
//! Encodes GateHouse's core scheduling invariants:
//! - At-most-once dispatch per node: only [`SchedulerNodeState::Pending`] nodes
//!   may be dispatched, and no transition ever re-enters `Pending`.
//! - Prerequisites satisfied before dispatch (`unmet_deps == 0`).
//! - Failure/cancellation/skip blocks pending descendants (`Skipped`).
//! - Cancellation stops all further dispatch and marks pending nodes `Cancelled`.
//! - Strict concurrency upper bound (`max_parallel > 0 && running_count < max_parallel`).
//! - Built-in gates (`secret-scan`, `architecture-audit`) can never be waived,
//!   and at most one waiver per step is permitted (multi-waiver ambiguity fails
//!   closed).

/// Lifecycle state of a scheduled verification node.
pub enum SchedulerNodeState {
    Pending,
    Running,
    Passed,
    Failed,
    Cancelled,
    Skipped,
}

/// Dispatch eligibility decision for a candidate node.
pub enum DispatchVerdict {
    AllowDispatch,
    RejectAlreadyDispatchedOrTerminal,
    RejectPrerequisitesUnmet,
    RejectCancelled,
    RejectConcurrencyLimit,
}

/// Worker completion outcome input for a running node.
pub enum CompletionInput {
    Passed,
    Failed,
    Cancelled,
}

/// Policy evaluation result for waivers targeting a single verification node.
pub enum NodeWaiverPolicy {
    NoWaiver,
    ApplyUniqueWaiver,
    InvalidWaiver,
    BuiltinWaiverForbidden,
    AmbiguousMultipleWaivers,
}

/// Evaluates whether a node may be dispatched right now.
pub fn evaluate_dispatch(
    state: SchedulerNodeState,
    unmet_deps: u64,
    cancelled: bool,
    running_count: u64,
    max_parallel: u64,
) -> DispatchVerdict {
    if cancelled {
        DispatchVerdict::RejectCancelled
    } else if !matches!(state, SchedulerNodeState::Pending) {
        DispatchVerdict::RejectAlreadyDispatchedOrTerminal
    } else if unmet_deps != 0 {
        DispatchVerdict::RejectPrerequisitesUnmet
    } else if max_parallel == 0 || running_count >= max_parallel {
        DispatchVerdict::RejectConcurrencyLimit
    } else {
        DispatchVerdict::AllowDispatch
    }
}

/// Returns `true` iff [`evaluate_dispatch`] allows dispatching the node.
pub fn can_dispatch_node(
    state: SchedulerNodeState,
    unmet_deps: u64,
    cancelled: bool,
    running_count: u64,
    max_parallel: u64,
) -> bool {
    matches!(
        evaluate_dispatch(state, unmet_deps, cancelled, running_count, max_parallel),
        DispatchVerdict::AllowDispatch
    )
}

/// Computes a node's next lifecycle state on a dispatch attempt.
pub fn transition_on_dispatch(
    state: SchedulerNodeState,
    unmet_deps: u64,
    cancelled: bool,
    running_count: u64,
    max_parallel: u64,
) -> SchedulerNodeState {
    match state {
        SchedulerNodeState::Pending => {
            if can_dispatch_node(
                SchedulerNodeState::Pending,
                unmet_deps,
                cancelled,
                running_count,
                max_parallel,
            ) {
                SchedulerNodeState::Running
            } else {
                SchedulerNodeState::Pending
            }
        }
        other => other,
    }
}

/// Computes a node's next lifecycle state when a worker reports completion.
///
/// Only [`SchedulerNodeState::Running`] nodes transition; all other states are
/// preserved unchanged, and [`CompletionInput::Cancelled`] can never be waived.
pub fn transition_on_completion(
    state: SchedulerNodeState,
    outcome: CompletionInput,
    waiver_applied: bool,
) -> SchedulerNodeState {
    match state {
        SchedulerNodeState::Running => match outcome {
            CompletionInput::Cancelled => SchedulerNodeState::Cancelled,
            CompletionInput::Passed => SchedulerNodeState::Passed,
            CompletionInput::Failed => {
                if waiver_applied {
                    SchedulerNodeState::Passed
                } else {
                    SchedulerNodeState::Failed
                }
            }
        },
        other => other,
    }
}

/// Returns `true` iff a non-passing ancestor state blocks a pending descendant.
pub fn should_block_descendant(
    ancestor_state: SchedulerNodeState,
    descendant_state: SchedulerNodeState,
) -> bool {
    matches!(descendant_state, SchedulerNodeState::Pending)
        && matches!(
            ancestor_state,
            SchedulerNodeState::Failed
                | SchedulerNodeState::Cancelled
                | SchedulerNodeState::Skipped
        )
}

/// Transitions a descendant node when an ancestor finishes or is blocked.
pub fn transition_descendant_on_ancestor(
    ancestor_state: SchedulerNodeState,
    descendant_state: SchedulerNodeState,
) -> SchedulerNodeState {
    match descendant_state {
        SchedulerNodeState::Pending => {
            if should_block_descendant(ancestor_state, SchedulerNodeState::Pending) {
                SchedulerNodeState::Skipped
            } else {
                SchedulerNodeState::Pending
            }
        }
        other => other,
    }
}

/// Transitions a node when scheduler cancellation is observed.
///
/// Pending nodes become [`SchedulerNodeState::Cancelled`]; running and terminal
/// nodes keep their existing state.
pub fn transition_on_cancel(state: SchedulerNodeState) -> SchedulerNodeState {
    match state {
        SchedulerNodeState::Pending => SchedulerNodeState::Cancelled,
        other => other,
    }
}

/// Evaluates the built-in waiver boundary and single-waiver-per-step policy.
///
/// - Built-in gates (`is_builtin = true`) forbid any waiver declaration.
/// - External steps allow at most one waiver (`total_step_waivers <= 1`);
///   multiple waivers targeting the same step fail closed as
///   [`NodeWaiverPolicy::AmbiguousMultipleWaivers`].
/// - A single valid waiver (`total == 1 && valid == 1`) yields
///   [`NodeWaiverPolicy::ApplyUniqueWaiver`].
pub fn evaluate_node_waiver_policy(
    is_builtin: bool,
    total_step_waivers: u64,
    valid_step_waivers: u64,
) -> NodeWaiverPolicy {
    if is_builtin {
        if total_step_waivers != 0 {
            NodeWaiverPolicy::BuiltinWaiverForbidden
        } else {
            NodeWaiverPolicy::NoWaiver
        }
    } else if total_step_waivers == 0 {
        NodeWaiverPolicy::NoWaiver
    } else if total_step_waivers > 1 {
        NodeWaiverPolicy::AmbiguousMultipleWaivers
    } else if valid_step_waivers == 1 {
        NodeWaiverPolicy::ApplyUniqueWaiver
    } else {
        NodeWaiverPolicy::InvalidWaiver
    }
}

/// Returns `true` iff a waiver may be applied at runtime to a completed node.
pub fn waiver_policy_allows_apply(
    is_builtin: bool,
    step_passed: bool,
    step_cancelled: bool,
    total_step_waivers: u64,
    valid_step_waivers: u64,
) -> bool {
    if is_builtin || step_passed || step_cancelled {
        false
    } else {
        matches!(
            evaluate_node_waiver_policy(false, total_step_waivers, valid_step_waivers),
            NodeWaiverPolicy::ApplyUniqueWaiver
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dispatch_guards_at_most_once_prereqs_cancel_and_concurrency() {
        assert!(matches!(
            evaluate_dispatch(SchedulerNodeState::Pending, 0, false, 0, 2),
            DispatchVerdict::AllowDispatch
        ));
        assert!(can_dispatch_node(
            SchedulerNodeState::Pending,
            0,
            false,
            1,
            2
        ));
        assert!(matches!(
            evaluate_dispatch(SchedulerNodeState::Pending, 0, true, 0, 2),
            DispatchVerdict::RejectCancelled
        ));
        assert!(matches!(
            evaluate_dispatch(SchedulerNodeState::Running, 0, false, 0, 2),
            DispatchVerdict::RejectAlreadyDispatchedOrTerminal
        ));
        assert!(matches!(
            evaluate_dispatch(SchedulerNodeState::Passed, 0, false, 0, 2),
            DispatchVerdict::RejectAlreadyDispatchedOrTerminal
        ));
        assert!(matches!(
            evaluate_dispatch(SchedulerNodeState::Pending, 1, false, 0, 2),
            DispatchVerdict::RejectPrerequisitesUnmet
        ));
        assert!(matches!(
            evaluate_dispatch(SchedulerNodeState::Pending, 0, false, 2, 2),
            DispatchVerdict::RejectConcurrencyLimit
        ));
        assert!(matches!(
            evaluate_dispatch(SchedulerNodeState::Pending, 0, false, 0, 0),
            DispatchVerdict::RejectConcurrencyLimit
        ));

        let running = transition_on_dispatch(SchedulerNodeState::Pending, 0, false, 0, 2);
        assert!(matches!(running, SchedulerNodeState::Running));
        assert!(!can_dispatch_node(running, 0, false, 0, 2));
        assert!(matches!(
            transition_on_dispatch(SchedulerNodeState::Pending, 1, false, 0, 2),
            SchedulerNodeState::Pending
        ));
        assert!(matches!(
            transition_on_dispatch(SchedulerNodeState::Running, 0, false, 0, 2),
            SchedulerNodeState::Running
        ));
    }

    #[test]
    fn completion_descendant_blocking_and_cancel_transitions_are_sound() {
        assert!(matches!(
            transition_on_completion(SchedulerNodeState::Running, CompletionInput::Passed, false),
            SchedulerNodeState::Passed
        ));
        assert!(matches!(
            transition_on_completion(SchedulerNodeState::Running, CompletionInput::Failed, false),
            SchedulerNodeState::Failed
        ));
        assert!(matches!(
            transition_on_completion(SchedulerNodeState::Running, CompletionInput::Failed, true),
            SchedulerNodeState::Passed
        ));
        assert!(matches!(
            transition_on_completion(
                SchedulerNodeState::Running,
                CompletionInput::Cancelled,
                true
            ),
            SchedulerNodeState::Cancelled
        ));
        assert!(matches!(
            transition_on_completion(SchedulerNodeState::Pending, CompletionInput::Passed, false),
            SchedulerNodeState::Pending
        ));

        assert!(should_block_descendant(
            SchedulerNodeState::Failed,
            SchedulerNodeState::Pending
        ));
        assert!(should_block_descendant(
            SchedulerNodeState::Skipped,
            SchedulerNodeState::Pending
        ));
        assert!(should_block_descendant(
            SchedulerNodeState::Cancelled,
            SchedulerNodeState::Pending
        ));
        assert!(!should_block_descendant(
            SchedulerNodeState::Passed,
            SchedulerNodeState::Pending
        ));
        assert!(!should_block_descendant(
            SchedulerNodeState::Failed,
            SchedulerNodeState::Running
        ));
        assert!(matches!(
            transition_descendant_on_ancestor(
                SchedulerNodeState::Failed,
                SchedulerNodeState::Pending
            ),
            SchedulerNodeState::Skipped
        ));
        assert!(matches!(
            transition_descendant_on_ancestor(
                SchedulerNodeState::Passed,
                SchedulerNodeState::Pending
            ),
            SchedulerNodeState::Pending
        ));
        assert!(matches!(
            transition_descendant_on_ancestor(
                SchedulerNodeState::Failed,
                SchedulerNodeState::Running
            ),
            SchedulerNodeState::Running
        ));

        assert!(matches!(
            transition_on_cancel(SchedulerNodeState::Pending),
            SchedulerNodeState::Cancelled
        ));
        assert!(matches!(
            transition_on_cancel(SchedulerNodeState::Running),
            SchedulerNodeState::Running
        ));
        assert!(matches!(
            transition_on_cancel(SchedulerNodeState::Passed),
            SchedulerNodeState::Passed
        ));
    }

    #[test]
    fn builtin_waiver_boundary_and_multi_waiver_policy_fail_closed() {
        assert!(matches!(
            evaluate_node_waiver_policy(true, 0, 0),
            NodeWaiverPolicy::NoWaiver
        ));
        assert!(matches!(
            evaluate_node_waiver_policy(true, 1, 1),
            NodeWaiverPolicy::BuiltinWaiverForbidden
        ));
        assert!(matches!(
            evaluate_node_waiver_policy(false, 0, 0),
            NodeWaiverPolicy::NoWaiver
        ));
        assert!(matches!(
            evaluate_node_waiver_policy(false, 1, 1),
            NodeWaiverPolicy::ApplyUniqueWaiver
        ));
        assert!(matches!(
            evaluate_node_waiver_policy(false, 1, 0),
            NodeWaiverPolicy::InvalidWaiver
        ));
        assert!(matches!(
            evaluate_node_waiver_policy(false, 2, 1),
            NodeWaiverPolicy::AmbiguousMultipleWaivers
        ));
        assert!(matches!(
            evaluate_node_waiver_policy(false, 2, 2),
            NodeWaiverPolicy::AmbiguousMultipleWaivers
        ));

        assert!(!waiver_policy_allows_apply(true, false, false, 1, 1));
        assert!(!waiver_policy_allows_apply(false, true, false, 1, 1));
        assert!(!waiver_policy_allows_apply(false, false, true, 1, 1));
        assert!(!waiver_policy_allows_apply(false, false, false, 2, 1));
        assert!(!waiver_policy_allows_apply(false, false, false, 1, 0));
        assert!(waiver_policy_allows_apply(false, false, false, 1, 1));
    }
}
