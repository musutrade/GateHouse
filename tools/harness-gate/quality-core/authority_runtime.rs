//! Runtime authority dispatcher routing GateHouse's 9 verified decision kernels
//! and 5 verified loops through either local Lean-verified Rust kernels
//! (`AuthorityMode::Rust`, zero-overhead default) or the end-to-end Rattle
//! verified `GHRA` v2 authority subprocess (`AuthorityMode::Enforce` /
//! `AuthorityMode::Shadow`).
//!
//! All misconfigurations and runtime errors fail closed — never silently
//! falling back to local Rust evaluation when Rattle authority is requested.

use super::rattle_authority::{
    self, reference_compare_canonical_digits, reference_evaluate_gate_steps,
    reference_fold_evidence_verdicts, reference_fold_policy_contributions,
    reference_verify_plan_certificate_batch,
};
pub use super::rattle_authority::{
    PlanEdgeCheckInput, PlanNodeCheckInput, RattleAuthorityClient, RattleAuthorityError,
    ENV_AUTHORITY_BIN, ENV_AUTHORITY_SHA256,
};
use gatehouse_verified_kernels::adapter::{self, NonceClaimDecision, TimeWindowDecision};
use gatehouse_verified_kernels::comparison::{self, CmpOp, CmpOrder};
use gatehouse_verified_kernels::evidence::{
    self, BindingVerdict, DeclarationMerge, EvidenceVerdict, PathMembership,
};
use gatehouse_verified_kernels::lease::{
    self, AcquireExistingDecision, CleanupDecision, ProcessObservation, ReportGuardState,
};
use gatehouse_verified_kernels::plan::PlanCertVerdict;
use gatehouse_verified_kernels::policy::{self, BlockerContribution, PolicyGate, Violation};
use gatehouse_verified_kernels::ratchet::{self, Prior, RatchetDecision};
use gatehouse_verified_kernels::scheduler::{
    self, CompletionInput, DispatchVerdict, NodeWaiverPolicy, SchedulerNodeState,
};
use gatehouse_verified_kernels::verdict::{self, GateVerdict, StepOutcome, WaiverDecision};
use std::env;
use std::ffi::OsString;
use std::path::PathBuf;
use std::sync::{Mutex, OnceLock};

/// Environment variable selecting the runtime authority mode when
/// [`ENV_AUTHORITY_BIN`] is configured: `"enforce"` (default) or `"shadow"`.
///
/// Setting this variable without [`ENV_AUTHORITY_BIN`], or setting it to any
/// other value, fails closed.
pub const ENV_AUTHORITY_MODE: &str = "GATEHOUSE_RATTLE_AUTHORITY_MODE";

/// Execution mode for GateHouse's verified decision kernels.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthorityMode {
    /// Local Lean 4 formally verified Rust kernels (`gatehouse_verified_kernels`).
    Rust,
    /// Delegate decisions to the Rattle verified authority subprocess (`GHRA` v2).
    Enforce,
    /// Execute both `gatehouse_verified_kernels` and Rattle `GHRA` v2, failing
    /// closed with [`RattleAuthorityError::ProtocolViolation`] on any divergence.
    Shadow,
}

enum AuthorityTarget<'a> {
    Rust,
    Enforce(&'a mut RattleAuthorityClient),
    Shadow(&'a mut RattleAuthorityClient),
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct SessionKey {
    path: PathBuf,
    expected_sha256: Option<String>,
    mode: AuthorityMode,
}

struct CachedSession {
    key: SessionKey,
    client: RattleAuthorityClient,
}

static GLOBAL_SESSION: OnceLock<Mutex<Option<CachedSession>>> = OnceLock::new();

/// Resolves the currently configured [`AuthorityMode`] from environment
/// variables, failing closed on any invalid or inconsistent configuration.
pub fn configured_mode() -> Result<AuthorityMode, RattleAuthorityError> {
    let config = resolve_env_config(
        env::var_os(ENV_AUTHORITY_BIN),
        env::var_os(ENV_AUTHORITY_SHA256),
        env::var_os(ENV_AUTHORITY_MODE),
    )?;
    Ok(config.map_or(AuthorityMode::Rust, |k| k.mode))
}

/// Drops any cached global Rattle authority session cleanly.
pub fn reset_cached_session() {
    if let Some(lock) = GLOBAL_SESSION.get() {
        if let Ok(mut guard) = lock.lock() {
            *guard = None;
        }
    }
}

fn resolve_env_config(
    bin: Option<OsString>,
    sha256: Option<OsString>,
    mode: Option<OsString>,
) -> Result<Option<SessionKey>, RattleAuthorityError> {
    let bin_path = match bin {
        Some(v) if !v.is_empty() => v,
        _ => return reject_orphan_env_vars(sha256, mode),
    };
    let expected_sha256 = parse_optional_sha256(sha256)?;
    let parsed_mode = parse_authority_mode(mode)?;
    Ok(Some(SessionKey {
        path: PathBuf::from(bin_path),
        expected_sha256,
        mode: parsed_mode,
    }))
}

fn reject_orphan_env_vars(
    sha256: Option<OsString>,
    mode: Option<OsString>,
) -> Result<Option<SessionKey>, RattleAuthorityError> {
    if sha256.is_some() {
        return Err(RattleAuthorityError::InvalidExpectedSha256 {
            detail: format!(
                "{ENV_AUTHORITY_SHA256} is set while {ENV_AUTHORITY_BIN} is unset or empty"
            ),
        });
    }
    if mode.is_some() {
        return Err(RattleAuthorityError::ProtocolViolation(format!(
            "{ENV_AUTHORITY_MODE} is set while {ENV_AUTHORITY_BIN} is unset or empty"
        )));
    }
    Ok(None)
}

fn parse_optional_sha256(sha256: Option<OsString>) -> Result<Option<String>, RattleAuthorityError> {
    let Some(raw) = sha256 else {
        return Ok(None);
    };
    let s = raw
        .into_string()
        .map_err(|_| RattleAuthorityError::InvalidExpectedSha256 {
            detail: format!("{ENV_AUTHORITY_SHA256} is not valid UTF-8"),
        })?;
    if s.is_empty() {
        return Err(RattleAuthorityError::InvalidExpectedSha256 {
            detail: format!("{ENV_AUTHORITY_SHA256} is set but empty"),
        });
    }
    Ok(Some(s))
}

fn parse_authority_mode(mode: Option<OsString>) -> Result<AuthorityMode, RattleAuthorityError> {
    let Some(raw) = mode else {
        return Ok(AuthorityMode::Enforce);
    };
    let s = raw.into_string().map_err(|_| {
        RattleAuthorityError::ProtocolViolation(format!("{ENV_AUTHORITY_MODE} is not valid UTF-8"))
    })?;
    match s.as_str() {
        "enforce" => Ok(AuthorityMode::Enforce),
        "shadow" => Ok(AuthorityMode::Shadow),
        other => Err(RattleAuthorityError::ProtocolViolation(format!(
            "invalid {ENV_AUTHORITY_MODE} value {other:?} (expected \"enforce\" or \"shadow\")"
        ))),
    }
}

fn make_client_target(
    client: &mut RattleAuthorityClient,
    mode: AuthorityMode,
) -> Result<AuthorityTarget<'_>, RattleAuthorityError> {
    match mode {
        AuthorityMode::Enforce => Ok(AuthorityTarget::Enforce(client)),
        AuthorityMode::Shadow => Ok(AuthorityTarget::Shadow(client)),
        AuthorityMode::Rust => Err(RattleAuthorityError::ProtocolViolation(
            "cannot dispatch client operation in Rust mode".into(),
        )),
    }
}

fn with_global_target<T>(
    op: impl FnOnce(AuthorityTarget<'_>) -> Result<T, RattleAuthorityError>,
) -> Result<T, RattleAuthorityError> {
    let Some(key) = resolve_env_config(
        env::var_os(ENV_AUTHORITY_BIN),
        env::var_os(ENV_AUTHORITY_SHA256),
        env::var_os(ENV_AUTHORITY_MODE),
    )?
    else {
        return op(AuthorityTarget::Rust);
    };

    let lock = GLOBAL_SESSION.get_or_init(|| Mutex::new(None));
    let mut guard = lock.lock().map_err(|_| {
        RattleAuthorityError::ProtocolViolation("rattle authority session lock poisoned".into())
    })?;

    if guard.as_ref().is_none_or(|s| s.key != key) {
        let client = RattleAuthorityClient::spawn(&key.path, key.expected_sha256.as_deref())?;
        *guard = Some(CachedSession {
            key: key.clone(),
            client,
        });
    }

    let session = guard.as_mut().expect("session initialized above");
    let target = make_client_target(&mut session.client, key.mode)?;
    let result = op(target);
    if result.is_err() {
        *guard = None;
    }
    result
}

/// Explicit, self-contained authority dispatcher for deterministic testing and
/// isolated execution without process-wide environment variables.
pub struct AuthorityDispatcher {
    mode: AuthorityMode,
    client: Option<RattleAuthorityClient>,
}

impl AuthorityDispatcher {
    /// Creates a local Rust-only dispatcher with zero subprocess overhead.
    pub fn rust() -> Self {
        Self {
            mode: AuthorityMode::Rust,
            client: None,
        }
    }

    /// Creates an [`AuthorityMode::Enforce`] or [`AuthorityMode::Shadow`]
    /// dispatcher backed by an already-connected [`RattleAuthorityClient`].
    pub fn with_client(
        mode: AuthorityMode,
        client: RattleAuthorityClient,
    ) -> Result<Self, RattleAuthorityError> {
        if mode == AuthorityMode::Rust {
            return Err(RattleAuthorityError::ProtocolViolation(
                "AuthorityDispatcher::with_client requires Enforce or Shadow mode".into(),
            ));
        }
        Ok(Self {
            mode,
            client: Some(client),
        })
    }

    /// Returns the configured [`AuthorityMode`].
    pub fn mode(&self) -> AuthorityMode {
        self.mode
    }

    /// Consumes the dispatcher and returns its underlying client, if active.
    pub fn into_client(self) -> Option<RattleAuthorityClient> {
        self.client
    }

    fn with_target<T>(
        &mut self,
        op: impl FnOnce(AuthorityTarget<'_>) -> Result<T, RattleAuthorityError>,
    ) -> Result<T, RattleAuthorityError> {
        if self.mode == AuthorityMode::Rust {
            return op(AuthorityTarget::Rust);
        }
        let Some(client) = self.client.as_mut() else {
            return Err(RattleAuthorityError::ProtocolViolation(
                "authority session closed after prior failure".into(),
            ));
        };
        let target = make_client_target(client, self.mode)?;
        let result = op(target);
        if result.is_err() {
            self.client = None;
        }
        result
    }

    /// Evaluates `(obs_num / obs_den) <op> (lim_num / lim_den)`.
    pub fn check_fraction_threshold(
        &mut self,
        obs_num: u64,
        obs_den: u64,
        op: CmpOp,
        lim_num: u64,
        lim_den: u64,
    ) -> Result<Option<bool>, RattleAuthorityError> {
        self.with_target(|t| {
            exec_check_fraction_threshold(t, obs_num, obs_den, op, lim_num, lim_den)
        })
    }

    /// Evaluates `total > 0 && covered <= total`.
    pub fn ratio_within_total(
        &mut self,
        covered: u64,
        total: u64,
    ) -> Result<bool, RattleAuthorityError> {
        self.with_target(|t| exec_ratio_within_total(t, covered, total))
    }

    /// Compares two canonical big-endian unsigned digit slices.
    pub fn compare_canonical_digits(
        &mut self,
        lhs: &[u8],
        rhs: &[u8],
    ) -> Result<CmpOrder, RattleAuthorityError> {
        self.with_target(|t| exec_compare_canonical_digits(t, lhs, rhs))
    }

    /// Evaluates the pure debt ratchet decision.
    pub fn ratchet_decision(
        &mut self,
        op: CmpOp,
        head_pass: bool,
        prior: Prior,
        allow_legacy: bool,
        deny_regression: bool,
    ) -> Result<RatchetDecision, RattleAuthorityError> {
        self.with_target(|t| {
            exec_ratchet_decision(t, op, head_pass, prior, allow_legacy, deny_regression)
        })
    }

    /// Evaluates waiver eligibility.
    #[allow(clippy::too_many_arguments)]
    pub fn evaluate_waiver(
        &mut self,
        revoked: bool,
        scope_matches: bool,
        self_approved: bool,
        now_secs: i64,
        now_nanos: u32,
        expires_secs: i64,
        expires_nanos: u32,
    ) -> Result<WaiverDecision, RattleAuthorityError> {
        self.with_target(|t| {
            exec_evaluate_waiver(
                t,
                revoked,
                scope_matches,
                self_approved,
                now_secs,
                now_nanos,
                expires_secs,
                expires_nanos,
            )
        })
    }

    /// Folds step outcomes with evidence completeness.
    pub fn evaluate_gate_steps(
        &mut self,
        steps: &[StepOutcome],
        evidence_complete: bool,
    ) -> Result<GateVerdict, RattleAuthorityError> {
        self.with_target(|t| exec_evaluate_gate_steps(t, steps, evidence_complete))
    }

    /// Validates a `(required, violation)` policy rule combination.
    pub fn policy_combination_valid(
        &mut self,
        required: bool,
        violation: Violation,
    ) -> Result<bool, RattleAuthorityError> {
        self.with_target(|t| exec_policy_combination_valid(t, required, violation))
    }

    /// Folds `(required, PolicyGate)` entries into the blocker severity lattice.
    pub fn fold_policy_contributions(
        &mut self,
        entries: &[(bool, PolicyGate)],
    ) -> Result<BlockerContribution, RattleAuthorityError> {
        self.with_target(|t| exec_fold_policy_contributions(t, entries))
    }

    /// Evaluates single artifact binding safety.
    pub fn verify_artifact_binding(
        &mut self,
        invocation_matches: bool,
        path_in_bounds: bool,
        no_symlink: bool,
        regular_file: bool,
        size_matches: bool,
        digest_matches: bool,
    ) -> Result<BindingVerdict, RattleAuthorityError> {
        self.with_target(|t| {
            exec_verify_artifact_binding(
                t,
                invocation_matches,
                path_in_bounds,
                no_symlink,
                regular_file,
                size_matches,
                digest_matches,
            )
        })
    }

    /// Classifies a path's membership across required, allowed, and actual sets.
    pub fn classify_path_membership(
        &mut self,
        in_required: bool,
        in_allowed: bool,
        in_actual: bool,
    ) -> Result<PathMembership, RattleAuthorityError> {
        self.with_target(|t| exec_classify_path_membership(t, in_required, in_allowed, in_actual))
    }

    /// Classifies repeated artifact declaration merges.
    pub fn classify_declaration_merge(
        &mut self,
        same_kind: bool,
        old_is_step_log: bool,
        new_is_step_log: bool,
        old_has_step: bool,
        new_has_step: bool,
        same_step: bool,
    ) -> Result<DeclarationMerge, RattleAuthorityError> {
        self.with_target(|t| {
            exec_classify_declaration_merge(
                t,
                same_kind,
                old_is_step_log,
                new_is_step_log,
                old_has_step,
                new_has_step,
                same_step,
            )
        })
    }

    /// Folds evidence verdicts via fail-closed conjunction.
    pub fn fold_evidence_verdicts(
        &mut self,
        verdicts: &[EvidenceVerdict],
    ) -> Result<EvidenceVerdict, RattleAuthorityError> {
        self.with_target(|t| exec_fold_evidence_verdicts(t, verdicts))
    }

    /// Verifies a full plan certificate batch.
    pub fn verify_plan_certificate_batch(
        &mut self,
        plan_len: u64,
        secret_count: u64,
        audit_count: u64,
        unique_id_count: u64,
        nodes: &[PlanNodeCheckInput],
        edges: &[PlanEdgeCheckInput],
    ) -> Result<PlanCertVerdict, RattleAuthorityError> {
        self.with_target(|t| {
            exec_verify_plan_certificate_batch(
                t,
                plan_len,
                secret_count,
                audit_count,
                unique_id_count,
                nodes,
                edges,
            )
        })
    }

    /// Evaluates scheduler dispatch eligibility.
    pub fn evaluate_dispatch(
        &mut self,
        state: SchedulerNodeState,
        unmet_deps: u64,
        cancelled: bool,
        running_count: u64,
        max_parallel: u64,
    ) -> Result<DispatchVerdict, RattleAuthorityError> {
        self.with_target(|t| {
            exec_evaluate_dispatch(t, state, unmet_deps, cancelled, running_count, max_parallel)
        })
    }

    /// Computes a scheduler node's post-completion state.
    pub fn transition_on_completion(
        &mut self,
        state: SchedulerNodeState,
        outcome: CompletionInput,
        waiver_applied: bool,
    ) -> Result<SchedulerNodeState, RattleAuthorityError> {
        self.with_target(|t| exec_transition_on_completion(t, state, outcome, waiver_applied))
    }

    /// Evaluates built-in/single-waiver node policy.
    pub fn evaluate_node_waiver_policy(
        &mut self,
        is_builtin: bool,
        total_step_waivers: u64,
        valid_step_waivers: u64,
    ) -> Result<NodeWaiverPolicy, RattleAuthorityError> {
        self.with_target(|t| {
            exec_evaluate_node_waiver_policy(t, is_builtin, total_step_waivers, valid_step_waivers)
        })
    }

    /// Evaluates existing-lease acquisition disposition.
    pub fn decide_acquire_existing(
        &mut self,
        is_report_directory: bool,
        now: u64,
        expires_at: u64,
        observation: ProcessObservation,
        identity_proven: bool,
    ) -> Result<AcquireExistingDecision, RattleAuthorityError> {
        self.with_target(|t| {
            exec_decide_acquire_existing(
                t,
                is_report_directory,
                now,
                expires_at,
                observation,
                identity_proven,
            )
        })
    }

    /// Evaluates operator lease cleanup disposition.
    pub fn decide_cleanup(
        &mut self,
        guard: ReportGuardState,
        now: u64,
        expires_at: u64,
        observation: ProcessObservation,
        identity_proven: bool,
    ) -> Result<CleanupDecision, RattleAuthorityError> {
        self.with_target(|t| {
            exec_decide_cleanup(t, guard, now, expires_at, observation, identity_proven)
        })
    }

    /// Evaluates signed adapter request time-window bounds.
    pub fn evaluate_time_window(
        &mut self,
        issued_at_ms: u64,
        expires_at_ms: u64,
        now_ms: u64,
        skew_ms: u64,
        max_age_ms: Option<u64>,
    ) -> Result<TimeWindowDecision, RattleAuthorityError> {
        self.with_target(|t| {
            exec_evaluate_time_window(t, issued_at_ms, expires_at_ms, now_ms, skew_ms, max_age_ms)
        })
    }

    /// Evaluates one-time adapter nonce claim admission.
    pub fn evaluate_nonce_claim(
        &mut self,
        scope_matches: bool,
        existing_accepted_until_ms: Option<u64>,
        now_ms: u64,
        ledger_duplicate: bool,
    ) -> Result<NonceClaimDecision, RattleAuthorityError> {
        self.with_target(|t| {
            exec_evaluate_nonce_claim(
                t,
                scope_matches,
                existing_accepted_until_ms,
                now_ms,
                ledger_duplicate,
            )
        })
    }
}

/// Process-wide dispatch for `(obs_num / obs_den) <op> (lim_num / lim_den)`.
pub fn check_fraction_threshold(
    obs_num: u64,
    obs_den: u64,
    op: CmpOp,
    lim_num: u64,
    lim_den: u64,
) -> Result<Option<bool>, RattleAuthorityError> {
    with_global_target(|t| exec_check_fraction_threshold(t, obs_num, obs_den, op, lim_num, lim_den))
}

/// Process-wide dispatch for `total > 0 && covered <= total`.
pub fn ratio_within_total(covered: u64, total: u64) -> Result<bool, RattleAuthorityError> {
    with_global_target(|t| exec_ratio_within_total(t, covered, total))
}

/// Process-wide dispatch for canonical big-endian digit comparison.
pub fn compare_canonical_digits(lhs: &[u8], rhs: &[u8]) -> Result<CmpOrder, RattleAuthorityError> {
    with_global_target(|t| exec_compare_canonical_digits(t, lhs, rhs))
}

/// Process-wide dispatch for debt ratchet decision evaluation.
pub fn ratchet_decision(
    op: CmpOp,
    head_pass: bool,
    prior: Prior,
    allow_legacy: bool,
    deny_regression: bool,
) -> Result<RatchetDecision, RattleAuthorityError> {
    with_global_target(|t| {
        exec_ratchet_decision(t, op, head_pass, prior, allow_legacy, deny_regression)
    })
}

/// Process-wide dispatch for waiver eligibility evaluation.
#[allow(clippy::too_many_arguments)]
pub fn evaluate_waiver(
    revoked: bool,
    scope_matches: bool,
    self_approved: bool,
    now_secs: i64,
    now_nanos: u32,
    expires_secs: i64,
    expires_nanos: u32,
) -> Result<WaiverDecision, RattleAuthorityError> {
    with_global_target(|t| {
        exec_evaluate_waiver(
            t,
            revoked,
            scope_matches,
            self_approved,
            now_secs,
            now_nanos,
            expires_secs,
            expires_nanos,
        )
    })
}

/// Process-wide dispatch for gate-step verdict folding.
pub fn evaluate_gate_steps(
    steps: &[StepOutcome],
    evidence_complete: bool,
) -> Result<GateVerdict, RattleAuthorityError> {
    with_global_target(|t| exec_evaluate_gate_steps(t, steps, evidence_complete))
}

/// Process-wide dispatch for `(required, violation)` policy combination checks.
pub fn policy_combination_valid(
    required: bool,
    violation: Violation,
) -> Result<bool, RattleAuthorityError> {
    with_global_target(|t| exec_policy_combination_valid(t, required, violation))
}

/// Process-wide dispatch for policy blocker contribution folding.
pub fn fold_policy_contributions(
    entries: &[(bool, PolicyGate)],
) -> Result<BlockerContribution, RattleAuthorityError> {
    with_global_target(|t| exec_fold_policy_contributions(t, entries))
}

/// Process-wide dispatch for single artifact binding verification.
pub fn verify_artifact_binding(
    invocation_matches: bool,
    path_in_bounds: bool,
    no_symlink: bool,
    regular_file: bool,
    size_matches: bool,
    digest_matches: bool,
) -> Result<BindingVerdict, RattleAuthorityError> {
    with_global_target(|t| {
        exec_verify_artifact_binding(
            t,
            invocation_matches,
            path_in_bounds,
            no_symlink,
            regular_file,
            size_matches,
            digest_matches,
        )
    })
}

/// Process-wide dispatch for path membership classification.
pub fn classify_path_membership(
    in_required: bool,
    in_allowed: bool,
    in_actual: bool,
) -> Result<PathMembership, RattleAuthorityError> {
    with_global_target(|t| exec_classify_path_membership(t, in_required, in_allowed, in_actual))
}

/// Process-wide dispatch for repeated declaration merge classification.
pub fn classify_declaration_merge(
    same_kind: bool,
    old_is_step_log: bool,
    new_is_step_log: bool,
    old_has_step: bool,
    new_has_step: bool,
    same_step: bool,
) -> Result<DeclarationMerge, RattleAuthorityError> {
    with_global_target(|t| {
        exec_classify_declaration_merge(
            t,
            same_kind,
            old_is_step_log,
            new_is_step_log,
            old_has_step,
            new_has_step,
            same_step,
        )
    })
}

/// Process-wide dispatch for evidence verdict folding.
pub fn fold_evidence_verdicts(
    verdicts: &[EvidenceVerdict],
) -> Result<EvidenceVerdict, RattleAuthorityError> {
    with_global_target(|t| exec_fold_evidence_verdicts(t, verdicts))
}

/// Process-wide dispatch for batch plan certificate verification.
pub fn verify_plan_certificate_batch(
    plan_len: u64,
    secret_count: u64,
    audit_count: u64,
    unique_id_count: u64,
    nodes: &[PlanNodeCheckInput],
    edges: &[PlanEdgeCheckInput],
) -> Result<PlanCertVerdict, RattleAuthorityError> {
    with_global_target(|t| {
        exec_verify_plan_certificate_batch(
            t,
            plan_len,
            secret_count,
            audit_count,
            unique_id_count,
            nodes,
            edges,
        )
    })
}

/// Process-wide dispatch for scheduler dispatch evaluation.
pub fn evaluate_dispatch(
    state: SchedulerNodeState,
    unmet_deps: u64,
    cancelled: bool,
    running_count: u64,
    max_parallel: u64,
) -> Result<DispatchVerdict, RattleAuthorityError> {
    with_global_target(|t| {
        exec_evaluate_dispatch(t, state, unmet_deps, cancelled, running_count, max_parallel)
    })
}

/// Process-wide dispatch for scheduler node completion transition.
pub fn transition_on_completion(
    state: SchedulerNodeState,
    outcome: CompletionInput,
    waiver_applied: bool,
) -> Result<SchedulerNodeState, RattleAuthorityError> {
    with_global_target(|t| exec_transition_on_completion(t, state, outcome, waiver_applied))
}

/// Process-wide dispatch for node waiver policy evaluation.
pub fn evaluate_node_waiver_policy(
    is_builtin: bool,
    total_step_waivers: u64,
    valid_step_waivers: u64,
) -> Result<NodeWaiverPolicy, RattleAuthorityError> {
    with_global_target(|t| {
        exec_evaluate_node_waiver_policy(t, is_builtin, total_step_waivers, valid_step_waivers)
    })
}

/// Process-wide dispatch for existing-lease acquisition disposition.
pub fn decide_acquire_existing(
    is_report_directory: bool,
    now: u64,
    expires_at: u64,
    observation: ProcessObservation,
    identity_proven: bool,
) -> Result<AcquireExistingDecision, RattleAuthorityError> {
    with_global_target(|t| {
        exec_decide_acquire_existing(
            t,
            is_report_directory,
            now,
            expires_at,
            observation,
            identity_proven,
        )
    })
}

/// Process-wide dispatch for operator lease cleanup disposition.
pub fn decide_cleanup(
    guard: ReportGuardState,
    now: u64,
    expires_at: u64,
    observation: ProcessObservation,
    identity_proven: bool,
) -> Result<CleanupDecision, RattleAuthorityError> {
    with_global_target(|t| {
        exec_decide_cleanup(t, guard, now, expires_at, observation, identity_proven)
    })
}

/// Process-wide dispatch for signed adapter request time-window evaluation.
pub fn evaluate_time_window(
    issued_at_ms: u64,
    expires_at_ms: u64,
    now_ms: u64,
    skew_ms: u64,
    max_age_ms: Option<u64>,
) -> Result<TimeWindowDecision, RattleAuthorityError> {
    with_global_target(|t| {
        exec_evaluate_time_window(t, issued_at_ms, expires_at_ms, now_ms, skew_ms, max_age_ms)
    })
}

/// Process-wide dispatch for one-time adapter nonce claim evaluation.
pub fn evaluate_nonce_claim(
    scope_matches: bool,
    existing_accepted_until_ms: Option<u64>,
    now_ms: u64,
    ledger_duplicate: bool,
) -> Result<NonceClaimDecision, RattleAuthorityError> {
    with_global_target(|t| {
        exec_evaluate_nonce_claim(
            t,
            scope_matches,
            existing_accepted_until_ms,
            now_ms,
            ledger_duplicate,
        )
    })
}

/// Computes the lowercase hex SHA-256 digest of a candidate authority binary.
pub fn hash_authority_binary(path: &std::path::Path) -> Result<String, RattleAuthorityError> {
    rattle_authority::hash_file_sha256(path)
}

fn exec_check_fraction_threshold(
    target: AuthorityTarget<'_>,
    obs_num: u64,
    obs_den: u64,
    op: CmpOp,
    lim_num: u64,
    lim_den: u64,
) -> Result<Option<bool>, RattleAuthorityError> {
    match target {
        AuthorityTarget::Rust => Ok(comparison::check_fraction_threshold(
            obs_num, obs_den, op, lim_num, lim_den,
        )),
        AuthorityTarget::Enforce(c) => {
            c.check_fraction_threshold(obs_num, obs_den, op, lim_num, lim_den)
        }
        AuthorityTarget::Shadow(c) => {
            c.check_fraction_threshold_parity(obs_num, obs_den, op, lim_num, lim_den)
        }
    }
}

fn exec_ratio_within_total(
    target: AuthorityTarget<'_>,
    covered: u64,
    total: u64,
) -> Result<bool, RattleAuthorityError> {
    match target {
        AuthorityTarget::Rust => Ok(comparison::ratio_within_total(covered, total)),
        AuthorityTarget::Enforce(c) => c.ratio_within_total(covered, total),
        AuthorityTarget::Shadow(c) => c.ratio_within_total_parity(covered, total),
    }
}

fn exec_compare_canonical_digits(
    target: AuthorityTarget<'_>,
    lhs: &[u8],
    rhs: &[u8],
) -> Result<CmpOrder, RattleAuthorityError> {
    match target {
        AuthorityTarget::Rust => Ok(reference_compare_canonical_digits(lhs, rhs)),
        AuthorityTarget::Enforce(c) => c.compare_canonical_digits(lhs, rhs),
        AuthorityTarget::Shadow(c) => c.compare_canonical_digits_parity(lhs, rhs),
    }
}

fn exec_ratchet_decision(
    target: AuthorityTarget<'_>,
    op: CmpOp,
    head_pass: bool,
    prior: Prior,
    allow_legacy: bool,
    deny_regression: bool,
) -> Result<RatchetDecision, RattleAuthorityError> {
    match target {
        AuthorityTarget::Rust => Ok(ratchet::ratchet_decision(
            op,
            head_pass,
            prior,
            allow_legacy,
            deny_regression,
        )),
        AuthorityTarget::Enforce(c) => {
            c.ratchet_decision(op, head_pass, prior, allow_legacy, deny_regression)
        }
        AuthorityTarget::Shadow(c) => {
            c.ratchet_decision_parity(op, head_pass, prior, allow_legacy, deny_regression)
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn exec_evaluate_waiver(
    target: AuthorityTarget<'_>,
    revoked: bool,
    scope_matches: bool,
    self_approved: bool,
    now_secs: i64,
    now_nanos: u32,
    expires_secs: i64,
    expires_nanos: u32,
) -> Result<WaiverDecision, RattleAuthorityError> {
    match target {
        AuthorityTarget::Rust => Ok(verdict::evaluate_waiver(
            revoked,
            scope_matches,
            self_approved,
            now_secs,
            now_nanos,
            expires_secs,
            expires_nanos,
        )),
        AuthorityTarget::Enforce(c) => c.evaluate_waiver(
            revoked,
            scope_matches,
            self_approved,
            now_secs,
            now_nanos,
            expires_secs,
            expires_nanos,
        ),
        AuthorityTarget::Shadow(c) => c.evaluate_waiver_parity(
            revoked,
            scope_matches,
            self_approved,
            now_secs,
            now_nanos,
            expires_secs,
            expires_nanos,
        ),
    }
}

fn exec_evaluate_gate_steps(
    target: AuthorityTarget<'_>,
    steps: &[StepOutcome],
    evidence_complete: bool,
) -> Result<GateVerdict, RattleAuthorityError> {
    match target {
        AuthorityTarget::Rust => Ok(reference_evaluate_gate_steps(steps, evidence_complete)),
        AuthorityTarget::Enforce(c) => c.evaluate_gate_steps(steps, evidence_complete),
        AuthorityTarget::Shadow(c) => c.evaluate_gate_steps_parity(steps, evidence_complete),
    }
}

fn exec_policy_combination_valid(
    target: AuthorityTarget<'_>,
    required: bool,
    violation: Violation,
) -> Result<bool, RattleAuthorityError> {
    match target {
        AuthorityTarget::Rust => Ok(policy::policy_combination_valid(required, violation)),
        AuthorityTarget::Enforce(c) => c.policy_combination_valid(required, violation),
        AuthorityTarget::Shadow(c) => c.policy_combination_valid_parity(required, violation),
    }
}

fn exec_fold_policy_contributions(
    target: AuthorityTarget<'_>,
    entries: &[(bool, PolicyGate)],
) -> Result<BlockerContribution, RattleAuthorityError> {
    match target {
        AuthorityTarget::Rust => Ok(reference_fold_policy_contributions(entries)),
        AuthorityTarget::Enforce(c) => c.fold_policy_contributions(entries),
        AuthorityTarget::Shadow(c) => c.fold_policy_contributions_parity(entries),
    }
}

fn exec_verify_artifact_binding(
    target: AuthorityTarget<'_>,
    invocation_matches: bool,
    path_in_bounds: bool,
    no_symlink: bool,
    regular_file: bool,
    size_matches: bool,
    digest_matches: bool,
) -> Result<BindingVerdict, RattleAuthorityError> {
    match target {
        AuthorityTarget::Rust => Ok(evidence::verify_artifact_binding(
            invocation_matches,
            path_in_bounds,
            no_symlink,
            regular_file,
            size_matches,
            digest_matches,
        )),
        AuthorityTarget::Enforce(c) => c.verify_artifact_binding(
            invocation_matches,
            path_in_bounds,
            no_symlink,
            regular_file,
            size_matches,
            digest_matches,
        ),
        AuthorityTarget::Shadow(c) => c.verify_artifact_binding_parity(
            invocation_matches,
            path_in_bounds,
            no_symlink,
            regular_file,
            size_matches,
            digest_matches,
        ),
    }
}

fn exec_classify_path_membership(
    target: AuthorityTarget<'_>,
    in_required: bool,
    in_allowed: bool,
    in_actual: bool,
) -> Result<PathMembership, RattleAuthorityError> {
    match target {
        AuthorityTarget::Rust => Ok(evidence::classify_path_membership(
            in_required,
            in_allowed,
            in_actual,
        )),
        AuthorityTarget::Enforce(c) => {
            c.classify_path_membership(in_required, in_allowed, in_actual)
        }
        AuthorityTarget::Shadow(c) => {
            c.classify_path_membership_parity(in_required, in_allowed, in_actual)
        }
    }
}

fn exec_classify_declaration_merge(
    target: AuthorityTarget<'_>,
    same_kind: bool,
    old_is_step_log: bool,
    new_is_step_log: bool,
    old_has_step: bool,
    new_has_step: bool,
    same_step: bool,
) -> Result<DeclarationMerge, RattleAuthorityError> {
    match target {
        AuthorityTarget::Rust => Ok(evidence::classify_declaration_merge(
            same_kind,
            old_is_step_log,
            new_is_step_log,
            old_has_step,
            new_has_step,
            same_step,
        )),
        AuthorityTarget::Enforce(c) => c.classify_declaration_merge(
            same_kind,
            old_is_step_log,
            new_is_step_log,
            old_has_step,
            new_has_step,
            same_step,
        ),
        AuthorityTarget::Shadow(c) => c.classify_declaration_merge_parity(
            same_kind,
            old_is_step_log,
            new_is_step_log,
            old_has_step,
            new_has_step,
            same_step,
        ),
    }
}

fn exec_fold_evidence_verdicts(
    target: AuthorityTarget<'_>,
    verdicts: &[EvidenceVerdict],
) -> Result<EvidenceVerdict, RattleAuthorityError> {
    match target {
        AuthorityTarget::Rust => Ok(reference_fold_evidence_verdicts(verdicts)),
        AuthorityTarget::Enforce(c) => c.fold_evidence_verdicts(verdicts),
        AuthorityTarget::Shadow(c) => c.fold_evidence_verdicts_parity(verdicts),
    }
}

fn exec_verify_plan_certificate_batch(
    target: AuthorityTarget<'_>,
    plan_len: u64,
    secret_count: u64,
    audit_count: u64,
    unique_id_count: u64,
    nodes: &[PlanNodeCheckInput],
    edges: &[PlanEdgeCheckInput],
) -> Result<PlanCertVerdict, RattleAuthorityError> {
    match target {
        AuthorityTarget::Rust => Ok(reference_verify_plan_certificate_batch(
            plan_len,
            secret_count,
            audit_count,
            unique_id_count,
            nodes,
            edges,
        )),
        AuthorityTarget::Enforce(c) => c.verify_plan_certificate_batch(
            plan_len,
            secret_count,
            audit_count,
            unique_id_count,
            nodes,
            edges,
        ),
        AuthorityTarget::Shadow(c) => c.verify_plan_certificate_batch_parity(
            plan_len,
            secret_count,
            audit_count,
            unique_id_count,
            nodes,
            edges,
        ),
    }
}

fn exec_evaluate_dispatch(
    target: AuthorityTarget<'_>,
    state: SchedulerNodeState,
    unmet_deps: u64,
    cancelled: bool,
    running_count: u64,
    max_parallel: u64,
) -> Result<DispatchVerdict, RattleAuthorityError> {
    match target {
        AuthorityTarget::Rust => Ok(scheduler::evaluate_dispatch(
            state,
            unmet_deps,
            cancelled,
            running_count,
            max_parallel,
        )),
        AuthorityTarget::Enforce(c) => {
            c.evaluate_dispatch(state, unmet_deps, cancelled, running_count, max_parallel)
        }
        AuthorityTarget::Shadow(c) => {
            c.evaluate_dispatch_parity(state, unmet_deps, cancelled, running_count, max_parallel)
        }
    }
}

fn exec_transition_on_completion(
    target: AuthorityTarget<'_>,
    state: SchedulerNodeState,
    outcome: CompletionInput,
    waiver_applied: bool,
) -> Result<SchedulerNodeState, RattleAuthorityError> {
    match target {
        AuthorityTarget::Rust => Ok(scheduler::transition_on_completion(
            state,
            outcome,
            waiver_applied,
        )),
        AuthorityTarget::Enforce(c) => c.transition_on_completion(state, outcome, waiver_applied),
        AuthorityTarget::Shadow(c) => {
            c.transition_on_completion_parity(state, outcome, waiver_applied)
        }
    }
}

fn exec_evaluate_node_waiver_policy(
    target: AuthorityTarget<'_>,
    is_builtin: bool,
    total_step_waivers: u64,
    valid_step_waivers: u64,
) -> Result<NodeWaiverPolicy, RattleAuthorityError> {
    match target {
        AuthorityTarget::Rust => Ok(scheduler::evaluate_node_waiver_policy(
            is_builtin,
            total_step_waivers,
            valid_step_waivers,
        )),
        AuthorityTarget::Enforce(c) => {
            c.evaluate_node_waiver_policy(is_builtin, total_step_waivers, valid_step_waivers)
        }
        AuthorityTarget::Shadow(c) => {
            c.evaluate_node_waiver_policy_parity(is_builtin, total_step_waivers, valid_step_waivers)
        }
    }
}

fn exec_decide_acquire_existing(
    target: AuthorityTarget<'_>,
    is_report_directory: bool,
    now: u64,
    expires_at: u64,
    observation: ProcessObservation,
    identity_proven: bool,
) -> Result<AcquireExistingDecision, RattleAuthorityError> {
    match target {
        AuthorityTarget::Rust => Ok(lease::decide_acquire_existing(
            is_report_directory,
            now,
            expires_at,
            observation,
            identity_proven,
        )),
        AuthorityTarget::Enforce(c) => c.decide_acquire_existing(
            is_report_directory,
            now,
            expires_at,
            observation,
            identity_proven,
        ),
        AuthorityTarget::Shadow(c) => c.decide_acquire_existing_parity(
            is_report_directory,
            now,
            expires_at,
            observation,
            identity_proven,
        ),
    }
}

fn exec_decide_cleanup(
    target: AuthorityTarget<'_>,
    guard: ReportGuardState,
    now: u64,
    expires_at: u64,
    observation: ProcessObservation,
    identity_proven: bool,
) -> Result<CleanupDecision, RattleAuthorityError> {
    match target {
        AuthorityTarget::Rust => Ok(lease::decide_cleanup(
            guard,
            now,
            expires_at,
            observation,
            identity_proven,
        )),
        AuthorityTarget::Enforce(c) => {
            c.decide_cleanup(guard, now, expires_at, observation, identity_proven)
        }
        AuthorityTarget::Shadow(c) => {
            c.decide_cleanup_parity(guard, now, expires_at, observation, identity_proven)
        }
    }
}

fn exec_evaluate_time_window(
    target: AuthorityTarget<'_>,
    issued_at_ms: u64,
    expires_at_ms: u64,
    now_ms: u64,
    skew_ms: u64,
    max_age_ms: Option<u64>,
) -> Result<TimeWindowDecision, RattleAuthorityError> {
    match target {
        AuthorityTarget::Rust => Ok(adapter::evaluate_time_window(
            issued_at_ms,
            expires_at_ms,
            now_ms,
            skew_ms,
            max_age_ms,
        )),
        AuthorityTarget::Enforce(c) => {
            c.evaluate_time_window(issued_at_ms, expires_at_ms, now_ms, skew_ms, max_age_ms)
        }
        AuthorityTarget::Shadow(c) => {
            c.evaluate_time_window_parity(issued_at_ms, expires_at_ms, now_ms, skew_ms, max_age_ms)
        }
    }
}

fn exec_evaluate_nonce_claim(
    target: AuthorityTarget<'_>,
    scope_matches: bool,
    existing_accepted_until_ms: Option<u64>,
    now_ms: u64,
    ledger_duplicate: bool,
) -> Result<NonceClaimDecision, RattleAuthorityError> {
    match target {
        AuthorityTarget::Rust => Ok(adapter::evaluate_nonce_claim(
            scope_matches,
            existing_accepted_until_ms,
            now_ms,
            ledger_duplicate,
        )),
        AuthorityTarget::Enforce(c) => c.evaluate_nonce_claim(
            scope_matches,
            existing_accepted_until_ms,
            now_ms,
            ledger_duplicate,
        ),
        AuthorityTarget::Shadow(c) => c.evaluate_nonce_claim_parity(
            scope_matches,
            existing_accepted_until_ms,
            now_ms,
            ledger_duplicate,
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use gatehouse_verified_kernels::plan::PlanNodeClass;

    #[test]
    fn env_config_defaults_to_rust_and_fails_closed_on_misconfiguration() {
        assert_eq!(resolve_env_config(None, None, None).unwrap(), None);
        assert_eq!(
            resolve_env_config(Some(OsString::new()), None, None).unwrap(),
            None
        );

        assert!(matches!(
            resolve_env_config(None, Some(OsString::from("a".repeat(64))), None),
            Err(RattleAuthorityError::InvalidExpectedSha256 { .. })
        ));

        for orphan_mode in ["enforce", "shadow", ""] {
            assert!(matches!(
                resolve_env_config(None, None, Some(OsString::from(orphan_mode))),
                Err(RattleAuthorityError::ProtocolViolation(_))
            ));
        }

        let key = resolve_env_config(Some(OsString::from("/tmp/bin")), None, None)
            .unwrap()
            .expect("some key");
        assert_eq!(key.mode, AuthorityMode::Enforce);
        assert_eq!(key.expected_sha256, None);

        let shadow_key = resolve_env_config(
            Some(OsString::from("/tmp/bin")),
            Some(OsString::from("a".repeat(64))),
            Some(OsString::from("shadow")),
        )
        .unwrap()
        .expect("shadow key");
        assert_eq!(shadow_key.mode, AuthorityMode::Shadow);
        assert_eq!(
            shadow_key.expected_sha256.as_deref(),
            Some("a".repeat(64).as_str())
        );

        let enforce_key = resolve_env_config(
            Some(OsString::from("/tmp/bin")),
            None,
            Some(OsString::from("enforce")),
        )
        .unwrap()
        .expect("enforce key");
        assert_eq!(enforce_key.mode, AuthorityMode::Enforce);

        assert!(matches!(
            resolve_env_config(
                Some(OsString::from("/tmp/bin")),
                Some(OsString::new()),
                None
            ),
            Err(RattleAuthorityError::InvalidExpectedSha256 { .. })
        ));

        for bad_mode in ["", "rust", "ENFORCE", "permissive"] {
            assert!(matches!(
                resolve_env_config(
                    Some(OsString::from("/tmp/bin")),
                    None,
                    Some(OsString::from(bad_mode)),
                ),
                Err(RattleAuthorityError::ProtocolViolation(_))
            ));
        }
    }

    fn exercise_all_20_ops(d: &mut AuthorityDispatcher) {
        assert_eq!(
            d.check_fraction_threshold(4, 5, CmpOp::Eq, 80, 100)
                .unwrap(),
            Some(true)
        );
        assert!(d.ratio_within_total(4, 5).unwrap());
        assert!(matches!(
            d.compare_canonical_digits(b"9", b"10").unwrap(),
            CmpOrder::Less
        ));
        let rat = d
            .ratchet_decision(CmpOp::Le, true, Prior::New, false, true)
            .unwrap();
        assert!(!rat.remaining_debt);
        assert!(matches!(
            d.evaluate_waiver(false, true, false, 10, 0, 20, 0).unwrap(),
            WaiverDecision::Valid
        ));
        assert!(matches!(
            d.evaluate_gate_steps(&[StepOutcome::Pass, StepOutcome::Waived], true)
                .unwrap(),
            GateVerdict::Waived
        ));
        assert!(d.policy_combination_valid(true, Violation::Fail).unwrap());
        assert!(matches!(
            d.fold_policy_contributions(&[(true, PolicyGate::Fail)])
                .unwrap(),
            BlockerContribution::Fail
        ));
        assert!(matches!(
            d.verify_artifact_binding(true, true, true, true, true, true)
                .unwrap(),
            BindingVerdict::Valid
        ));
        assert!(matches!(
            d.classify_path_membership(true, true, true).unwrap(),
            PathMembership::CompleteRequired
        ));
        assert!(matches!(
            d.classify_declaration_merge(true, true, true, true, true, true)
                .unwrap(),
            DeclarationMerge::KeepExisting
        ));
        assert!(matches!(
            d.fold_evidence_verdicts(&[EvidenceVerdict::Complete, EvidenceVerdict::Incomplete])
                .unwrap(),
            EvidenceVerdict::Incomplete
        ));
        let nodes = [
            PlanNodeCheckInput {
                pos: 0,
                kind: PlanNodeClass::SecretScan,
                dep_count: 0,
                has_secret_dep: false,
                has_audit_dep: false,
            },
            PlanNodeCheckInput {
                pos: 1,
                kind: PlanNodeClass::ArchitectureAudit,
                dep_count: 1,
                has_secret_dep: true,
                has_audit_dep: false,
            },
        ];
        let edges = [PlanEdgeCheckInput {
            node_pos: 1,
            dep_pos: Some(0),
        }];
        assert!(matches!(
            d.verify_plan_certificate_batch(2, 1, 1, 2, &nodes, &edges)
                .unwrap(),
            PlanCertVerdict::Valid
        ));
        assert!(matches!(
            d.evaluate_dispatch(SchedulerNodeState::Pending, 0, false, 0, 2)
                .unwrap(),
            DispatchVerdict::AllowDispatch
        ));
        assert!(matches!(
            d.transition_on_completion(SchedulerNodeState::Running, CompletionInput::Failed, true)
                .unwrap(),
            SchedulerNodeState::Passed
        ));
        assert!(matches!(
            d.evaluate_node_waiver_policy(true, 1, 1).unwrap(),
            NodeWaiverPolicy::BuiltinWaiverForbidden
        ));
        assert!(matches!(
            d.decide_acquire_existing(true, 100, 0, ProcessObservation::Dead, true)
                .unwrap(),
            AcquireExistingDecision::RejectRetainedReport
        ));
        assert!(matches!(
            d.decide_cleanup(
                ReportGuardState::GuardAcquired,
                0,
                999,
                ProcessObservation::Dead,
                true
            )
            .unwrap(),
            CleanupDecision::ReclaimStale
        ));
        assert!(matches!(
            d.evaluate_time_window(100, 200, 150, 30, Some(100))
                .unwrap(),
            TimeWindowDecision::Valid
        ));
        assert!(matches!(
            d.evaluate_nonce_claim(true, Some(100), 100, false).unwrap(),
            NonceClaimDecision::AlreadyUsed
        ));
    }

    #[test]
    fn rust_dispatcher_and_default_global_fast_path_cover_all_20_ops() {
        let mut d = AuthorityDispatcher::rust();
        assert_eq!(d.mode(), AuthorityMode::Rust);
        exercise_all_20_ops(&mut d);
        assert!(d.into_client().is_none());

        if env::var_os(ENV_AUTHORITY_BIN).is_none()
            && env::var_os(ENV_AUTHORITY_SHA256).is_none()
            && env::var_os(ENV_AUTHORITY_MODE).is_none()
        {
            assert_eq!(configured_mode().unwrap(), AuthorityMode::Rust);
            assert_eq!(
                check_fraction_threshold(4, 5, CmpOp::Eq, 80, 100).unwrap(),
                Some(true)
            );
            assert!(ratio_within_total(4, 5).unwrap());
            assert!(matches!(
                compare_canonical_digits(b"9", b"10").unwrap(),
                CmpOrder::Less
            ));
            assert!(
                !ratchet_decision(CmpOp::Le, true, Prior::New, false, true)
                    .unwrap()
                    .remaining_debt
            );
            assert!(matches!(
                evaluate_waiver(false, true, false, 10, 0, 20, 0).unwrap(),
                WaiverDecision::Valid
            ));
            assert!(matches!(
                evaluate_gate_steps(&[StepOutcome::Pass], true).unwrap(),
                GateVerdict::Pass
            ));
            assert!(policy_combination_valid(true, Violation::Fail).unwrap());
            assert!(matches!(
                fold_policy_contributions(&[(true, PolicyGate::Pass)]).unwrap(),
                BlockerContribution::NonBlocking
            ));
            assert!(matches!(
                verify_artifact_binding(true, true, true, true, true, true).unwrap(),
                BindingVerdict::Valid
            ));
            assert!(matches!(
                classify_path_membership(true, true, true).unwrap(),
                PathMembership::CompleteRequired
            ));
            assert!(matches!(
                classify_declaration_merge(true, true, true, true, true, true).unwrap(),
                DeclarationMerge::KeepExisting
            ));
            assert!(matches!(
                fold_evidence_verdicts(&[EvidenceVerdict::Complete]).unwrap(),
                EvidenceVerdict::Complete
            ));
            assert!(matches!(
                verify_plan_certificate_batch(2, 1, 1, 2, &[], &[]).unwrap(),
                PlanCertVerdict::Valid
            ));
            assert!(matches!(
                evaluate_dispatch(SchedulerNodeState::Pending, 0, false, 0, 2).unwrap(),
                DispatchVerdict::AllowDispatch
            ));
            assert!(matches!(
                transition_on_completion(
                    SchedulerNodeState::Running,
                    CompletionInput::Passed,
                    false
                )
                .unwrap(),
                SchedulerNodeState::Passed
            ));
            assert!(matches!(
                evaluate_node_waiver_policy(false, 0, 0).unwrap(),
                NodeWaiverPolicy::NoWaiver
            ));
            assert!(matches!(
                decide_acquire_existing(true, 100, 0, ProcessObservation::Dead, true).unwrap(),
                AcquireExistingDecision::RejectRetainedReport
            ));
            assert!(matches!(
                decide_cleanup(
                    ReportGuardState::GuardHeldByOther,
                    100,
                    0,
                    ProcessObservation::Dead,
                    true
                )
                .unwrap(),
                CleanupDecision::RetainActive
            ));
            assert!(matches!(
                evaluate_time_window(100, 200, 150, 30, Some(100)).unwrap(),
                TimeWindowDecision::Valid
            ));
            assert!(matches!(
                evaluate_nonce_claim(true, None, 100, false).unwrap(),
                NonceClaimDecision::Accept
            ));
            reset_cached_session();
        }
    }

    #[cfg(unix)]
    mod unix_dispatcher_tests {
        use super::*;
        use std::fs;
        use std::os::unix::fs::PermissionsExt;
        use std::path::Path;
        use tempfile::tempdir;

        fn python3_path() -> PathBuf {
            for candidate in ["/usr/bin/python3", "/usr/local/bin/python3", "/bin/python3"] {
                let p = PathBuf::from(candidate);
                if p.is_file() {
                    return p;
                }
            }
            panic!("python3 not found");
        }

        fn write_mock(dir: &Path, name: &str, body: &str) -> PathBuf {
            let path = dir.join(name);
            fs::write(&path, format!("#!{}\n{}", python3_path().display(), body)).unwrap();
            let mut perms = fs::metadata(&path).unwrap().permissions();
            perms.set_mode(0o755);
            fs::set_permissions(&path, perms).unwrap();
            path
        }

        const HONEST_MOCK: &str = r#"
import struct, sys
r = sys.stdin.buffer
w = sys.stdout.buffer
if r.read(8) != b"GHRA\x02\x00\x00\x00":
    sys.exit(2)
w.write(b"GHRK\x02\x00\xff\x01")
w.flush()
while True:
    t = r.read(1)
    if not t: sys.exit(0)
    op = t[0]
    if op == 1:
        r.read(33); w.write(b"\x01")
    elif op == 2:
        r.read(16); w.write(b"\x01")
    elif op == 3:
        r.read(7); w.write(bytes([1, 0, 0, 0, 0, 0, 0]))
    elif op == 4:
        r.read(27); w.write(b"\x00")
    elif op == 5:
        hdr = r.read(5); cnt = struct.unpack("<BI", hdr)[1]; r.read(cnt); w.write(b"\x01")
    elif op == 6:
        ll, rl = struct.unpack("<II", r.read(8)); r.read(ll + rl); w.write(b"\x00")
    elif op == 7:
        (cnt,) = struct.unpack("<I", r.read(4)); r.read(cnt * 2); w.write(b"\x02")
    elif op == 8:
        r.read(2); w.write(b"\x01")
    elif op == 9:
        r.read(6); w.write(b"\x00")
    elif op == 10:
        (cnt,) = struct.unpack("<I", r.read(4)); r.read(cnt); w.write(b"\x01")
    elif op == 11:
        r.read(3); w.write(b"\x00")
    elif op == 12:
        r.read(6); w.write(b"\x00")
    elif op == 13:
        _, _, _, _, nl, el = struct.unpack("<QQQQII", r.read(40)); r.read(nl * 19 + el * 17); w.write(b"\x00")
    elif op == 14:
        r.read(26); w.write(b"\x00")
    elif op == 15:
        r.read(3); w.write(b"\x02")
    elif op == 16:
        r.read(17); w.write(b"\x03")
    elif op == 17:
        r.read(19); w.write(b"\x00")
    elif op == 18:
        r.read(19); w.write(b"\x04\x00")
    elif op == 19:
        r.read(41); w.write(b"\x00")
    elif op == 20:
        r.read(19); w.write(b"\x02")
    else:
        sys.exit(2)
    w.flush()
"#;

        #[test]
        fn enforce_and_shadow_dispatchers_run_all_20_ops_and_reject_rust_with_client() {
            let dir = tempdir().unwrap();
            let mock = write_mock(dir.path(), "honest.py", HONEST_MOCK);
            let sha = hash_authority_binary(&mock).unwrap();

            let c0 = RattleAuthorityClient::spawn(&mock, Some(&sha)).unwrap();
            assert!(matches!(
                AuthorityDispatcher::with_client(AuthorityMode::Rust, c0),
                Err(RattleAuthorityError::ProtocolViolation(_))
            ));

            for mode in [AuthorityMode::Enforce, AuthorityMode::Shadow] {
                let client = RattleAuthorityClient::spawn(&mock, Some(&sha)).unwrap();
                let mut disp = AuthorityDispatcher::with_client(mode, client).unwrap();
                assert_eq!(disp.mode(), mode);
                exercise_all_20_ops(&mut disp);
                disp.into_client().unwrap().close().unwrap();
            }
        }

        #[test]
        fn shadow_mode_fails_closed_on_deliberate_mismatch_and_invalidates_session() {
            let dir = tempdir().unwrap();
            let lying = write_mock(
                dir.path(),
                "lying.py",
                r#"
import sys
r, w = sys.stdin.buffer, sys.stdout.buffer
r.read(8)
w.write(b"GHRK\x02\x00\xff\x01")
w.flush()
t = r.read(1)
if t == b"\x02":
    r.read(16)
    w.write(b"\x00")
    w.flush()
"#,
            );
            let client = RattleAuthorityClient::spawn(&lying, None).unwrap();
            let mut disp = AuthorityDispatcher::with_client(AuthorityMode::Shadow, client).unwrap();
            let err = disp
                .ratio_within_total(4, 5)
                .expect_err("shadow mismatch must fail closed");
            assert!(matches!(err, RattleAuthorityError::ProtocolViolation(_)));

            let err2 = disp
                .ratio_within_total(4, 5)
                .expect_err("closed session must stay fail-closed");
            assert!(matches!(err2, RattleAuthorityError::ProtocolViolation(_)));
        }

        #[test]
        fn enforce_mode_fails_closed_when_authority_crashes() {
            let dir = tempdir().unwrap();
            let crasher = write_mock(
                dir.path(),
                "crash.py",
                r#"
import sys
sys.stdin.buffer.read(8)
sys.stdout.buffer.write(b"GHRK\x02\x00\xff\x01")
sys.stdout.buffer.flush()
sys.stdin.buffer.read(1)
sys.exit(2)
"#,
            );
            let client = RattleAuthorityClient::spawn(&crasher, None).unwrap();
            let mut disp =
                AuthorityDispatcher::with_client(AuthorityMode::Enforce, client).unwrap();
            let err = disp
                .ratio_within_total(4, 5)
                .expect_err("crash must fail closed");
            assert!(matches!(err, RattleAuthorityError::Io(_)));
            assert!(disp.into_client().is_none());
        }
    }
}
