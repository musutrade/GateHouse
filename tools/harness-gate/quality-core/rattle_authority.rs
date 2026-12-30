//! Fail-closed Rust host client for the GateHouse Rattle verified authority
//! (`GHRA` v2 binary protocol over stdin/stdout).
//!
//! When configured via [`ENV_AUTHORITY_BIN`], all authority checks fail closed
//! on missing binaries, SHA-256 pinning mismatches, sealing failures, handshake
//! errors, unexpected EOF, malformed responses, or non-zero child exit codes.
//! The client never falls back silently to local Rust evaluation.
//!
//! On Linux, the authority binary is opened once, streamed into both SHA-256
//! and an anonymous `memfd`, verified against the optional SHA-256 pin, sealed
//! immutable (`F_SEAL_WRITE | F_SEAL_SHRINK | F_SEAL_GROW | F_SEAL_SEAL`),
//! reopened read-only, and executed via `/proc/self/fd/{fd}` so the kernel
//! executes the exact verified bytes without a filesystem TOCTOU window.

use gatehouse_verified_kernels::adapter::{self, NonceClaimDecision, TimeWindowDecision};
use gatehouse_verified_kernels::comparison::{self, CmpOp, CmpOrder};
use gatehouse_verified_kernels::evidence::{
    self, BindingVerdict, DeclarationMerge, EvidenceVerdict, PathMembership,
};
use gatehouse_verified_kernels::lease::{
    self, AcquireExistingDecision, CleanupDecision, ProcessObservation, ReportGuardState,
};
use gatehouse_verified_kernels::plan::{self, PlanCertVerdict, PlanNodeClass};
use gatehouse_verified_kernels::policy::{self, BlockerContribution, PolicyGate, Violation};
use gatehouse_verified_kernels::ratchet::{
    self, Prior, RatchetAction, RatchetDebt, RatchetDecision, RatchetTrend,
};
use gatehouse_verified_kernels::scheduler::{
    self, CompletionInput, DispatchVerdict, NodeWaiverPolicy, SchedulerNodeState,
};
use gatehouse_verified_kernels::verdict::{self, GateVerdict, StepOutcome, WaiverDecision};
use sha2::{Digest, Sha256};
use std::cmp::Ordering;
use std::env;
use std::ffi::OsString;
use std::fs::File;
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

#[cfg(not(target_os = "linux"))]
use std::fs;
#[cfg(target_os = "linux")]
use std::fs::OpenOptions;
#[cfg(target_os = "linux")]
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
#[cfg(target_os = "linux")]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
#[cfg(target_os = "linux")]
use std::os::unix::process::CommandExt;

/// Environment variable pointing to the Rattle verified authority binary.
pub const ENV_AUTHORITY_BIN: &str = "GATEHOUSE_RATTLE_AUTHORITY";

/// Optional environment variable pinning the expected SHA-256 hex digest of
/// [`ENV_AUTHORITY_BIN`]. Must never be set without [`ENV_AUTHORITY_BIN`].
pub const ENV_AUTHORITY_SHA256: &str = "GATEHOUSE_RATTLE_AUTHORITY_SHA256";

/// Supported `GHRA` wire protocol version.
pub const PROTOCOL_VERSION: u16 = 2;

/// Required `GHRA` v2 capability bitmask (bits 0..=8: all 9 verified kernels).
pub const REQUIRED_CAPABILITIES: u16 = 0x01FF;

/// Maximum number of elements accepted in a single slice/batch RPC.
pub const MAX_GATE_STEPS: usize = 65_536;

const REQ_MAGIC: &[u8; 4] = b"GHRA";
const ACK_MAGIC: &[u8; 4] = b"GHRK";

const OP_CHECK_FRACTION_THRESHOLD: u8 = 0x01;
const OP_RATIO_WITHIN_TOTAL: u8 = 0x02;
const OP_RATCHET_DECISION: u8 = 0x03;
const OP_EVALUATE_WAIVER: u8 = 0x04;
const OP_EVALUATE_GATE_STEPS: u8 = 0x05;
const OP_COMPARE_CANONICAL_DIGITS: u8 = 0x06;
const OP_FOLD_POLICY_CONTRIBUTIONS: u8 = 0x07;
const OP_POLICY_COMBINATION_VALID: u8 = 0x08;
const OP_VERIFY_ARTIFACT_BINDING: u8 = 0x09;
const OP_FOLD_EVIDENCE_VERDICTS: u8 = 0x0A;
const OP_CLASSIFY_PATH_MEMBERSHIP: u8 = 0x0B;
const OP_CLASSIFY_DECLARATION_MERGE: u8 = 0x0C;
const OP_VERIFY_PLAN_CERTIFICATE_BATCH: u8 = 0x0D;
const OP_EVALUATE_DISPATCH: u8 = 0x0E;
const OP_TRANSITION_ON_COMPLETION: u8 = 0x0F;
const OP_EVALUATE_NODE_WAIVER_POLICY: u8 = 0x10;
const OP_DECIDE_ACQUIRE_EXISTING: u8 = 0x11;
const OP_DECIDE_CLEANUP: u8 = 0x12;
const OP_EVALUATE_TIME_WINDOW: u8 = 0x13;
const OP_EVALUATE_NONCE_CLAIM: u8 = 0x14;

/// Node check input passed to [`RattleAuthorityClient::verify_plan_certificate_batch`].
pub struct PlanNodeCheckInput {
    pub pos: u64,
    pub kind: PlanNodeClass,
    pub dep_count: u64,
    pub has_secret_dep: bool,
    pub has_audit_dep: bool,
}

/// Edge check input passed to [`RattleAuthorityClient::verify_plan_certificate_batch`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PlanEdgeCheckInput {
    pub node_pos: u64,
    pub dep_pos: Option<u64>,
}

/// Fail-closed error taxonomy for the Rattle authority host client.
#[derive(Debug, thiserror::Error)]
pub enum RattleAuthorityError {
    #[error("rattle authority path is not a regular file: {path}")]
    NotRegularFile { path: PathBuf },

    #[error("invalid expected SHA-256 digest: {detail}")]
    InvalidExpectedSha256 { detail: String },

    #[error("rattle authority SHA-256 mismatch for {path}: expected {expected}, actual {actual}")]
    Sha256Mismatch {
        path: PathBuf,
        expected: String,
        actual: String,
    },

    #[error("failed to spawn rattle authority {path}: {source}")]
    SpawnFailed {
        path: PathBuf,
        #[source]
        source: io::Error,
    },

    #[error("rattle authority I/O error: {0}")]
    Io(#[from] io::Error),

    #[error("rattle authority protocol violation: {0}")]
    ProtocolViolation(String),

    #[error("rattle authority input out of bounds: {0}")]
    InputOutOfBounds(String),
}

/// Summary counts from a shadow differential parity check against
/// `gatehouse_verified_kernels` across all 9 kernels and 5 verified loops.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorityOracleReport {
    pub comparison_cases: usize,
    pub ratio_cases: usize,
    pub canonical_digit_cases: usize,
    pub ratchet_cases: usize,
    pub waiver_cases: usize,
    pub gate_step_cases: usize,
    pub policy_cases: usize,
    pub evidence_cases: usize,
    pub plan_cases: usize,
    pub scheduler_cases: usize,
    pub lease_cases: usize,
    pub adapter_cases: usize,
}

impl AuthorityOracleReport {
    /// Total number of differential test cases verified across all kernels.
    pub fn total_cases(&self) -> usize {
        self.comparison_cases
            + self.ratio_cases
            + self.canonical_digit_cases
            + self.ratchet_cases
            + self.waiver_cases
            + self.gate_step_cases
            + self.policy_cases
            + self.evidence_cases
            + self.plan_cases
            + self.scheduler_cases
            + self.lease_cases
            + self.adapter_cases
    }
}

/// Persistent IPC client speaking `GHRA` v2 to a verified Rattle authority
/// subprocess.
pub struct RattleAuthorityClient {
    child: Option<Child>,
    stdin: Option<ChildStdin>,
    stdout: Option<ChildStdout>,
}

impl RattleAuthorityClient {
    /// Validates the target binary (regular file + optional SHA-256 pin; on
    /// Linux, copied into an immutable sealed `memfd` before execution), spawns
    /// the child process with piped stdio and a clean environment, and performs
    /// the mandatory `GHRA` v2 handshake.
    pub fn spawn(path: &Path, expected_sha256: Option<&str>) -> Result<Self, RattleAuthorityError> {
        let mut child = spawn_authority_process(path, expected_sha256)?;
        let (Some(stdin), Some(stdout)) = (child.stdin.take(), child.stdout.take()) else {
            let _ = child.kill();
            let _ = child.wait();
            return Err(RattleAuthorityError::ProtocolViolation(
                "failed to capture child stdio pipes".into(),
            ));
        };

        let mut client = Self {
            child: Some(child),
            stdin: Some(stdin),
            stdout: Some(stdout),
        };
        if let Err(err) = client.perform_handshake() {
            client.kill_and_reap();
            return Err(err);
        }
        Ok(client)
    }

    /// Reads [`ENV_AUTHORITY_BIN`] and optional [`ENV_AUTHORITY_SHA256`].
    ///
    /// Returns `Ok(None)` only when [`ENV_AUTHORITY_BIN`] is unset or empty AND
    /// [`ENV_AUTHORITY_SHA256`] is unset. Setting [`ENV_AUTHORITY_SHA256`]
    /// without [`ENV_AUTHORITY_BIN`], or setting it to an empty/invalid digest,
    /// fails closed.
    pub fn from_env() -> Result<Option<Self>, RattleAuthorityError> {
        Self::from_env_values(
            env::var_os(ENV_AUTHORITY_BIN),
            env::var_os(ENV_AUTHORITY_SHA256),
        )
    }

    fn from_env_values(
        bin: Option<OsString>,
        sha256: Option<OsString>,
    ) -> Result<Option<Self>, RattleAuthorityError> {
        let bin_path = match bin {
            Some(v) if !v.is_empty() => v,
            _ => {
                if sha256.is_some() {
                    return Err(RattleAuthorityError::InvalidExpectedSha256 {
                        detail: format!(
                            "{ENV_AUTHORITY_SHA256} is set while {ENV_AUTHORITY_BIN} is unset or empty"
                        ),
                    });
                }
                return Ok(None);
            }
        };

        let expected = parse_env_sha256(sha256)?;
        Self::spawn(Path::new(&bin_path), expected.as_deref()).map(Some)
    }

    /// Evaluates `(obs_num / obs_den) <op> (lim_num / lim_den)` via opcode `0x01`.
    pub fn check_fraction_threshold(
        &mut self,
        obs_num: u64,
        obs_den: u64,
        op: CmpOp,
        lim_num: u64,
        lim_den: u64,
    ) -> Result<Option<bool>, RattleAuthorityError> {
        let mut req = [0u8; 34];
        req[0] = OP_CHECK_FRACTION_THRESHOLD;
        req[1..9].copy_from_slice(&obs_num.to_le_bytes());
        req[9..17].copy_from_slice(&obs_den.to_le_bytes());
        req[17] = encode_cmp_op(op);
        req[18..26].copy_from_slice(&lim_num.to_le_bytes());
        req[26..34].copy_from_slice(&lim_den.to_le_bytes());

        let byte = self.exchange_u8(&req)?;
        decode_opt_bool(byte)
    }

    /// Evaluates `total > 0 && covered <= total` via opcode `0x02`.
    pub fn ratio_within_total(
        &mut self,
        covered: u64,
        total: u64,
    ) -> Result<bool, RattleAuthorityError> {
        let mut req = [0u8; 17];
        req[0] = OP_RATIO_WITHIN_TOTAL;
        req[1..9].copy_from_slice(&covered.to_le_bytes());
        req[9..17].copy_from_slice(&total.to_le_bytes());

        let byte = self.exchange_u8(&req)?;
        decode_bool(byte, "ratio_within_total")
    }

    /// Evaluates the pure debt ratchet decision via opcode `0x03`.
    pub fn ratchet_decision(
        &mut self,
        op: CmpOp,
        head_pass: bool,
        prior: Prior,
        allow_legacy: bool,
        deny_regression: bool,
    ) -> Result<RatchetDecision, RattleAuthorityError> {
        let (has_prior, base_pass, order) = match prior {
            Prior::New => (0u8, 0u8, 0u8),
            Prior::Existing { base_pass, order } => {
                (1u8, u8::from(base_pass), encode_cmp_order(order))
            }
        };
        let req = [
            OP_RATCHET_DECISION,
            encode_cmp_op(op),
            u8::from(head_pass),
            has_prior,
            base_pass,
            order,
            u8::from(allow_legacy),
            u8::from(deny_regression),
        ];

        let mut resp = [0u8; 7];
        self.exchange(&req, &mut resp)?;
        decode_ratchet_response(&resp)
    }

    /// Evaluates waiver eligibility via opcode `0x04`.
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
        let mut req = [0u8; 28];
        req[0] = OP_EVALUATE_WAIVER;
        req[1] = u8::from(revoked);
        req[2] = u8::from(scope_matches);
        req[3] = u8::from(self_approved);
        req[4..12].copy_from_slice(&now_secs.to_le_bytes());
        req[12..16].copy_from_slice(&now_nanos.to_le_bytes());
        req[16..24].copy_from_slice(&expires_secs.to_le_bytes());
        req[24..28].copy_from_slice(&expires_nanos.to_le_bytes());

        let byte = self.exchange_u8(&req)?;
        decode_waiver_decision(byte)
    }

    /// Folds step outcomes with evidence completeness via opcode `0x05`.
    ///
    /// Rejects `steps.len() > MAX_GATE_STEPS` before writing to the wire.
    pub fn evaluate_gate_steps(
        &mut self,
        steps: &[StepOutcome],
        evidence_complete: bool,
    ) -> Result<GateVerdict, RattleAuthorityError> {
        let len_u32 = check_slice_bound(steps.len(), "gate step")?;
        let mut req = Vec::with_capacity(6 + steps.len());
        req.push(OP_EVALUATE_GATE_STEPS);
        req.push(u8::from(evidence_complete));
        req.extend_from_slice(&len_u32.to_le_bytes());
        for step in steps {
            req.push(encode_step_outcome(step));
        }

        let byte = self.exchange_u8(&req)?;
        decode_gate_verdict(byte)
    }

    /// Compares two canonical big-endian unsigned digit slices via opcode `0x06`.
    ///
    /// Rejects either slice exceeding [`MAX_GATE_STEPS`] before writing to the wire.
    pub fn compare_canonical_digits(
        &mut self,
        lhs: &[u8],
        rhs: &[u8],
    ) -> Result<CmpOrder, RattleAuthorityError> {
        let lhs_len = check_slice_bound(lhs.len(), "lhs digit")?;
        let rhs_len = check_slice_bound(rhs.len(), "rhs digit")?;
        let mut req = Vec::with_capacity(9 + lhs.len() + rhs.len());
        req.push(OP_COMPARE_CANONICAL_DIGITS);
        req.extend_from_slice(&lhs_len.to_le_bytes());
        req.extend_from_slice(&rhs_len.to_le_bytes());
        req.extend_from_slice(lhs);
        req.extend_from_slice(rhs);

        let byte = self.exchange_u8(&req)?;
        decode_cmp_order(byte)
    }

    /// Folds `(required, PolicyGate)` entries into the blocker severity lattice
    /// via opcode `0x07`.
    ///
    /// Rejects `entries.len() > MAX_GATE_STEPS` before writing to the wire.
    pub fn fold_policy_contributions(
        &mut self,
        entries: &[(bool, PolicyGate)],
    ) -> Result<BlockerContribution, RattleAuthorityError> {
        let len_u32 = check_slice_bound(entries.len(), "policy entry")?;
        let mut req = Vec::with_capacity(5 + entries.len() * 2);
        req.push(OP_FOLD_POLICY_CONTRIBUTIONS);
        req.extend_from_slice(&len_u32.to_le_bytes());
        for (required, gate) in entries {
            req.push(u8::from(*required));
            req.push(encode_policy_gate(gate));
        }

        let byte = self.exchange_u8(&req)?;
        decode_blocker_contribution(byte)
    }

    /// Evaluates whether a `(required, violation)` policy rule combination is
    /// valid via opcode `0x08`.
    pub fn policy_combination_valid(
        &mut self,
        required: bool,
        violation: Violation,
    ) -> Result<bool, RattleAuthorityError> {
        let req = [
            OP_POLICY_COMBINATION_VALID,
            u8::from(required),
            encode_violation(&violation),
        ];
        let byte = self.exchange_u8(&req)?;
        decode_bool(byte, "policy_combination_valid")
    }

    /// Evaluates single artifact binding safety via opcode `0x09`.
    pub fn verify_artifact_binding(
        &mut self,
        invocation_matches: bool,
        path_in_bounds: bool,
        no_symlink: bool,
        regular_file: bool,
        size_matches: bool,
        digest_matches: bool,
    ) -> Result<BindingVerdict, RattleAuthorityError> {
        let req = [
            OP_VERIFY_ARTIFACT_BINDING,
            u8::from(invocation_matches),
            u8::from(path_in_bounds),
            u8::from(no_symlink),
            u8::from(regular_file),
            u8::from(size_matches),
            u8::from(digest_matches),
        ];
        let byte = self.exchange_u8(&req)?;
        decode_binding_verdict(byte)
    }

    /// Folds evidence verdicts via fail-closed conjunction using opcode `0x0A`.
    ///
    /// Rejects `verdicts.len() > MAX_GATE_STEPS` before writing to the wire.
    pub fn fold_evidence_verdicts(
        &mut self,
        verdicts: &[EvidenceVerdict],
    ) -> Result<EvidenceVerdict, RattleAuthorityError> {
        let len_u32 = check_slice_bound(verdicts.len(), "evidence verdict")?;
        let mut req = Vec::with_capacity(5 + verdicts.len());
        req.push(OP_FOLD_EVIDENCE_VERDICTS);
        req.extend_from_slice(&len_u32.to_le_bytes());
        for v in verdicts {
            req.push(encode_evidence_verdict(v));
        }

        let byte = self.exchange_u8(&req)?;
        decode_evidence_verdict(byte)
    }

    /// Classifies a path's membership across required, allowed, and actual sets
    /// via opcode `0x0B`.
    pub fn classify_path_membership(
        &mut self,
        in_required: bool,
        in_allowed: bool,
        in_actual: bool,
    ) -> Result<PathMembership, RattleAuthorityError> {
        let req = [
            OP_CLASSIFY_PATH_MEMBERSHIP,
            u8::from(in_required),
            u8::from(in_allowed),
            u8::from(in_actual),
        ];
        let byte = self.exchange_u8(&req)?;
        decode_path_membership(byte)
    }

    /// Classifies repeated artifact declaration merges via opcode `0x0C`.
    pub fn classify_declaration_merge(
        &mut self,
        same_kind: bool,
        old_is_step_log: bool,
        new_is_step_log: bool,
        old_has_step: bool,
        new_has_step: bool,
        same_step: bool,
    ) -> Result<DeclarationMerge, RattleAuthorityError> {
        let req = [
            OP_CLASSIFY_DECLARATION_MERGE,
            u8::from(same_kind),
            u8::from(old_is_step_log),
            u8::from(new_is_step_log),
            u8::from(old_has_step),
            u8::from(new_has_step),
            u8::from(same_step),
        ];
        let byte = self.exchange_u8(&req)?;
        decode_declaration_merge(byte)
    }

    /// Verifies a full plan certificate batch (nodes + edges + certificate
    /// invariants) via opcode `0x0D`.
    ///
    /// Rejects either `nodes.len()` or `edges.len()` exceeding [`MAX_GATE_STEPS`].
    pub fn verify_plan_certificate_batch(
        &mut self,
        plan_len: u64,
        secret_count: u64,
        audit_count: u64,
        unique_id_count: u64,
        nodes: &[PlanNodeCheckInput],
        edges: &[PlanEdgeCheckInput],
    ) -> Result<PlanCertVerdict, RattleAuthorityError> {
        let nodes_len = check_slice_bound(nodes.len(), "plan node")?;
        let edges_len = check_slice_bound(edges.len(), "plan edge")?;
        let mut req = Vec::with_capacity(41 + nodes.len() * 19 + edges.len() * 17);
        req.push(OP_VERIFY_PLAN_CERTIFICATE_BATCH);
        req.extend_from_slice(&plan_len.to_le_bytes());
        req.extend_from_slice(&secret_count.to_le_bytes());
        req.extend_from_slice(&audit_count.to_le_bytes());
        req.extend_from_slice(&unique_id_count.to_le_bytes());
        req.extend_from_slice(&nodes_len.to_le_bytes());
        req.extend_from_slice(&edges_len.to_le_bytes());
        for node in nodes {
            req.extend_from_slice(&node.pos.to_le_bytes());
            req.push(encode_plan_node_class(&node.kind));
            req.extend_from_slice(&node.dep_count.to_le_bytes());
            req.push(u8::from(node.has_secret_dep));
            req.push(u8::from(node.has_audit_dep));
        }
        for edge in edges {
            let (has_dep, dep_pos) = encode_opt_u64(edge.dep_pos);
            req.extend_from_slice(&edge.node_pos.to_le_bytes());
            req.push(has_dep);
            req.extend_from_slice(&dep_pos.to_le_bytes());
        }

        let byte = self.exchange_u8(&req)?;
        decode_plan_cert_verdict(byte)
    }

    /// Evaluates scheduler dispatch eligibility via opcode `0x0E`.
    pub fn evaluate_dispatch(
        &mut self,
        state: SchedulerNodeState,
        unmet_deps: u64,
        cancelled: bool,
        running_count: u64,
        max_parallel: u64,
    ) -> Result<DispatchVerdict, RattleAuthorityError> {
        let mut req = [0u8; 27];
        req[0] = OP_EVALUATE_DISPATCH;
        req[1] = encode_scheduler_node_state(&state);
        req[2..10].copy_from_slice(&unmet_deps.to_le_bytes());
        req[10] = u8::from(cancelled);
        req[11..19].copy_from_slice(&running_count.to_le_bytes());
        req[19..27].copy_from_slice(&max_parallel.to_le_bytes());

        let byte = self.exchange_u8(&req)?;
        decode_dispatch_verdict(byte)
    }

    /// Computes a scheduler node's post-completion state via opcode `0x0F`.
    pub fn transition_on_completion(
        &mut self,
        state: SchedulerNodeState,
        outcome: CompletionInput,
        waiver_applied: bool,
    ) -> Result<SchedulerNodeState, RattleAuthorityError> {
        let req = [
            OP_TRANSITION_ON_COMPLETION,
            encode_scheduler_node_state(&state),
            encode_completion_input(&outcome),
            u8::from(waiver_applied),
        ];
        let byte = self.exchange_u8(&req)?;
        decode_scheduler_node_state(byte)
    }

    /// Evaluates built-in/single-waiver node policy via opcode `0x10`.
    pub fn evaluate_node_waiver_policy(
        &mut self,
        is_builtin: bool,
        total_step_waivers: u64,
        valid_step_waivers: u64,
    ) -> Result<NodeWaiverPolicy, RattleAuthorityError> {
        let mut req = [0u8; 18];
        req[0] = OP_EVALUATE_NODE_WAIVER_POLICY;
        req[1] = u8::from(is_builtin);
        req[2..10].copy_from_slice(&total_step_waivers.to_le_bytes());
        req[10..18].copy_from_slice(&valid_step_waivers.to_le_bytes());

        let byte = self.exchange_u8(&req)?;
        decode_node_waiver_policy(byte)
    }

    /// Evaluates existing-lease acquisition disposition via opcode `0x11`.
    pub fn decide_acquire_existing(
        &mut self,
        is_report_directory: bool,
        now: u64,
        expires_at: u64,
        observation: ProcessObservation,
        identity_proven: bool,
    ) -> Result<AcquireExistingDecision, RattleAuthorityError> {
        let mut req = [0u8; 20];
        req[0] = OP_DECIDE_ACQUIRE_EXISTING;
        req[1] = u8::from(is_report_directory);
        req[2..10].copy_from_slice(&now.to_le_bytes());
        req[10..18].copy_from_slice(&expires_at.to_le_bytes());
        req[18] = encode_process_observation(&observation);
        req[19] = u8::from(identity_proven);

        let byte = self.exchange_u8(&req)?;
        decode_acquire_existing_decision(byte)
    }

    /// Evaluates operator lease cleanup disposition via opcode `0x12`.
    pub fn decide_cleanup(
        &mut self,
        guard: ReportGuardState,
        now: u64,
        expires_at: u64,
        observation: ProcessObservation,
        identity_proven: bool,
    ) -> Result<CleanupDecision, RattleAuthorityError> {
        let mut req = [0u8; 20];
        req[0] = OP_DECIDE_CLEANUP;
        req[1] = encode_report_guard_state(&guard);
        req[2..10].copy_from_slice(&now.to_le_bytes());
        req[10..18].copy_from_slice(&expires_at.to_le_bytes());
        req[18] = encode_process_observation(&observation);
        req[19] = u8::from(identity_proven);

        let mut resp = [0u8; 2];
        self.exchange(&req, &mut resp)?;
        decode_cleanup_decision(&resp)
    }

    /// Evaluates signed adapter request time-window bounds via opcode `0x13`.
    pub fn evaluate_time_window(
        &mut self,
        issued_at_ms: u64,
        expires_at_ms: u64,
        now_ms: u64,
        skew_ms: u64,
        max_age_ms: Option<u64>,
    ) -> Result<TimeWindowDecision, RattleAuthorityError> {
        let (has_max_age, max_age) = encode_opt_u64(max_age_ms);
        let mut req = [0u8; 42];
        req[0] = OP_EVALUATE_TIME_WINDOW;
        req[1..9].copy_from_slice(&issued_at_ms.to_le_bytes());
        req[9..17].copy_from_slice(&expires_at_ms.to_le_bytes());
        req[17..25].copy_from_slice(&now_ms.to_le_bytes());
        req[25..33].copy_from_slice(&skew_ms.to_le_bytes());
        req[33] = has_max_age;
        req[34..42].copy_from_slice(&max_age.to_le_bytes());

        let byte = self.exchange_u8(&req)?;
        decode_time_window_decision(byte)
    }

    /// Evaluates one-time adapter nonce claim admission via opcode `0x14`.
    pub fn evaluate_nonce_claim(
        &mut self,
        scope_matches: bool,
        existing_accepted_until_ms: Option<u64>,
        now_ms: u64,
        ledger_duplicate: bool,
    ) -> Result<NonceClaimDecision, RattleAuthorityError> {
        let (has_existing, existing_until) = encode_opt_u64(existing_accepted_until_ms);
        let mut req = [0u8; 20];
        req[0] = OP_EVALUATE_NONCE_CLAIM;
        req[1] = u8::from(scope_matches);
        req[2] = has_existing;
        req[3..11].copy_from_slice(&existing_until.to_le_bytes());
        req[11..19].copy_from_slice(&now_ms.to_le_bytes());
        req[19] = u8::from(ledger_duplicate);

        let byte = self.exchange_u8(&req)?;
        decode_nonce_claim_decision(byte)
    }

    /// Closes stdin so the authority observes clean EOF, waits for exit, and
    /// fails closed if the child exits with a non-zero status.
    pub fn close(mut self) -> Result<(), RattleAuthorityError> {
        self.stdin.take();
        self.stdout.take();
        let Some(mut child) = self.child.take() else {
            return Ok(());
        };
        let status = child.wait()?;
        if !status.success() {
            return Err(RattleAuthorityError::ProtocolViolation(format!(
                "rattle authority exited with non-zero status: {status}"
            )));
        }
        Ok(())
    }

    /// Shadow-checks `check_fraction_threshold` against
    /// `gatehouse_verified_kernels::comparison::check_fraction_threshold`.
    pub fn check_fraction_threshold_parity(
        &mut self,
        obs_num: u64,
        obs_den: u64,
        op: CmpOp,
        lim_num: u64,
        lim_den: u64,
    ) -> Result<Option<bool>, RattleAuthorityError> {
        let op_byte = encode_cmp_op(op);
        let remote = self.check_fraction_threshold(
            obs_num,
            obs_den,
            cmp_op_from_byte(op_byte),
            lim_num,
            lim_den,
        )?;
        let local = comparison::check_fraction_threshold(
            obs_num,
            obs_den,
            cmp_op_from_byte(op_byte),
            lim_num,
            lim_den,
        );
        if remote != local {
            return Err(RattleAuthorityError::ProtocolViolation(format!(
                "comparison parity mismatch for ({obs_num}/{obs_den}, op={op_byte}, {lim_num}/{lim_den}): remote={remote:?}, local={local:?}"
            )));
        }
        Ok(remote)
    }

    /// Shadow-checks `ratio_within_total` against
    /// `gatehouse_verified_kernels::comparison::ratio_within_total`.
    pub fn ratio_within_total_parity(
        &mut self,
        covered: u64,
        total: u64,
    ) -> Result<bool, RattleAuthorityError> {
        let remote = self.ratio_within_total(covered, total)?;
        let local = comparison::ratio_within_total(covered, total);
        ensure_parity_eq(remote, local, "ratio_within_total")?;
        Ok(remote)
    }

    /// Shadow-checks `compare_canonical_digits` against
    /// [`reference_compare_canonical_digits`].
    pub fn compare_canonical_digits_parity(
        &mut self,
        lhs: &[u8],
        rhs: &[u8],
    ) -> Result<CmpOrder, RattleAuthorityError> {
        let remote = self.compare_canonical_digits(lhs, rhs)?;
        let local = reference_compare_canonical_digits(lhs, rhs);
        ensure_parity_eq(
            encode_cmp_order_ref(&remote),
            encode_cmp_order_ref(&local),
            "compare_canonical_digits",
        )?;
        Ok(remote)
    }

    /// Shadow-checks `ratchet_decision` against
    /// `gatehouse_verified_kernels::ratchet::ratchet_decision`.
    pub fn ratchet_decision_parity(
        &mut self,
        op: CmpOp,
        head_pass: bool,
        prior: Prior,
        allow_legacy: bool,
        deny_regression: bool,
    ) -> Result<RatchetDecision, RattleAuthorityError> {
        let op_byte = encode_cmp_op(op);
        let prior_copy = clone_prior(&prior);
        let remote = self.ratchet_decision(
            cmp_op_from_byte(op_byte),
            head_pass,
            prior,
            allow_legacy,
            deny_regression,
        )?;
        let local = ratchet::ratchet_decision(
            cmp_op_from_byte(op_byte),
            head_pass,
            prior_copy,
            allow_legacy,
            deny_regression,
        );
        if !ratchet_decisions_equal(&remote, &local) {
            return Err(RattleAuthorityError::ProtocolViolation(format!(
                "ratchet parity mismatch: remote={:?}, local={:?}",
                ratchet_decision_tuple(&remote),
                ratchet_decision_tuple(&local),
            )));
        }
        Ok(remote)
    }

    /// Shadow-checks `evaluate_waiver` against
    /// `gatehouse_verified_kernels::verdict::evaluate_waiver`.
    #[allow(clippy::too_many_arguments)]
    pub fn evaluate_waiver_parity(
        &mut self,
        revoked: bool,
        scope_matches: bool,
        self_approved: bool,
        now_secs: i64,
        now_nanos: u32,
        expires_secs: i64,
        expires_nanos: u32,
    ) -> Result<WaiverDecision, RattleAuthorityError> {
        let remote = self.evaluate_waiver(
            revoked,
            scope_matches,
            self_approved,
            now_secs,
            now_nanos,
            expires_secs,
            expires_nanos,
        )?;
        let local = verdict::evaluate_waiver(
            revoked,
            scope_matches,
            self_approved,
            now_secs,
            now_nanos,
            expires_secs,
            expires_nanos,
        );
        ensure_parity_eq(
            waiver_discriminant(&remote),
            waiver_discriminant(&local),
            "evaluate_waiver",
        )?;
        Ok(remote)
    }

    /// Shadow-checks `evaluate_gate_steps` against
    /// [`reference_evaluate_gate_steps`].
    pub fn evaluate_gate_steps_parity(
        &mut self,
        steps: &[StepOutcome],
        evidence_complete: bool,
    ) -> Result<GateVerdict, RattleAuthorityError> {
        let remote = self.evaluate_gate_steps(steps, evidence_complete)?;
        let local = reference_evaluate_gate_steps(steps, evidence_complete);
        ensure_parity_eq(
            verdict_discriminant(&remote),
            verdict_discriminant(&local),
            "evaluate_gate_steps",
        )?;
        Ok(remote)
    }

    /// Shadow-checks `fold_policy_contributions` against
    /// [`reference_fold_policy_contributions`].
    pub fn fold_policy_contributions_parity(
        &mut self,
        entries: &[(bool, PolicyGate)],
    ) -> Result<BlockerContribution, RattleAuthorityError> {
        let remote = self.fold_policy_contributions(entries)?;
        let local = reference_fold_policy_contributions(entries);
        ensure_parity_eq(
            blocker_discriminant(&remote),
            blocker_discriminant(&local),
            "fold_policy_contributions",
        )?;
        Ok(remote)
    }

    /// Shadow-checks `policy_combination_valid` against
    /// `gatehouse_verified_kernels::policy::policy_combination_valid`.
    pub fn policy_combination_valid_parity(
        &mut self,
        required: bool,
        violation: Violation,
    ) -> Result<bool, RattleAuthorityError> {
        let v_copy = clone_violation(&violation);
        let remote = self.policy_combination_valid(required, violation)?;
        let local = policy::policy_combination_valid(required, v_copy);
        ensure_parity_eq(remote, local, "policy_combination_valid")?;
        Ok(remote)
    }

    /// Shadow-checks `verify_artifact_binding` against
    /// `gatehouse_verified_kernels::evidence::verify_artifact_binding`.
    pub fn verify_artifact_binding_parity(
        &mut self,
        invocation_matches: bool,
        path_in_bounds: bool,
        no_symlink: bool,
        regular_file: bool,
        size_matches: bool,
        digest_matches: bool,
    ) -> Result<BindingVerdict, RattleAuthorityError> {
        let remote = self.verify_artifact_binding(
            invocation_matches,
            path_in_bounds,
            no_symlink,
            regular_file,
            size_matches,
            digest_matches,
        )?;
        let local = evidence::verify_artifact_binding(
            invocation_matches,
            path_in_bounds,
            no_symlink,
            regular_file,
            size_matches,
            digest_matches,
        );
        ensure_parity_eq(
            binding_verdict_discriminant(&remote),
            binding_verdict_discriminant(&local),
            "verify_artifact_binding",
        )?;
        Ok(remote)
    }

    /// Shadow-checks `fold_evidence_verdicts` against
    /// [`reference_fold_evidence_verdicts`].
    pub fn fold_evidence_verdicts_parity(
        &mut self,
        verdicts: &[EvidenceVerdict],
    ) -> Result<EvidenceVerdict, RattleAuthorityError> {
        let remote = self.fold_evidence_verdicts(verdicts)?;
        let local = reference_fold_evidence_verdicts(verdicts);
        ensure_parity_eq(
            encode_evidence_verdict(&remote),
            encode_evidence_verdict(&local),
            "fold_evidence_verdicts",
        )?;
        Ok(remote)
    }

    /// Shadow-checks `classify_path_membership` against
    /// `gatehouse_verified_kernels::evidence::classify_path_membership`.
    pub fn classify_path_membership_parity(
        &mut self,
        in_required: bool,
        in_allowed: bool,
        in_actual: bool,
    ) -> Result<PathMembership, RattleAuthorityError> {
        let remote = self.classify_path_membership(in_required, in_allowed, in_actual)?;
        let local = evidence::classify_path_membership(in_required, in_allowed, in_actual);
        ensure_parity_eq(
            path_membership_discriminant(&remote),
            path_membership_discriminant(&local),
            "classify_path_membership",
        )?;
        Ok(remote)
    }

    /// Shadow-checks `classify_declaration_merge` against
    /// `gatehouse_verified_kernels::evidence::classify_declaration_merge`.
    pub fn classify_declaration_merge_parity(
        &mut self,
        same_kind: bool,
        old_is_step_log: bool,
        new_is_step_log: bool,
        old_has_step: bool,
        new_has_step: bool,
        same_step: bool,
    ) -> Result<DeclarationMerge, RattleAuthorityError> {
        let remote = self.classify_declaration_merge(
            same_kind,
            old_is_step_log,
            new_is_step_log,
            old_has_step,
            new_has_step,
            same_step,
        )?;
        let local = evidence::classify_declaration_merge(
            same_kind,
            old_is_step_log,
            new_is_step_log,
            old_has_step,
            new_has_step,
            same_step,
        );
        ensure_parity_eq(
            declaration_merge_discriminant(&remote),
            declaration_merge_discriminant(&local),
            "classify_declaration_merge",
        )?;
        Ok(remote)
    }

    /// Shadow-checks `verify_plan_certificate_batch` against
    /// [`reference_verify_plan_certificate_batch`].
    pub fn verify_plan_certificate_batch_parity(
        &mut self,
        plan_len: u64,
        secret_count: u64,
        audit_count: u64,
        unique_id_count: u64,
        nodes: &[PlanNodeCheckInput],
        edges: &[PlanEdgeCheckInput],
    ) -> Result<PlanCertVerdict, RattleAuthorityError> {
        let remote = self.verify_plan_certificate_batch(
            plan_len,
            secret_count,
            audit_count,
            unique_id_count,
            nodes,
            edges,
        )?;
        let local = reference_verify_plan_certificate_batch(
            plan_len,
            secret_count,
            audit_count,
            unique_id_count,
            nodes,
            edges,
        );
        ensure_parity_eq(
            plan_cert_discriminant(&remote),
            plan_cert_discriminant(&local),
            "verify_plan_certificate_batch",
        )?;
        Ok(remote)
    }

    /// Shadow-checks `evaluate_dispatch` against
    /// `gatehouse_verified_kernels::scheduler::evaluate_dispatch`.
    pub fn evaluate_dispatch_parity(
        &mut self,
        state: SchedulerNodeState,
        unmet_deps: u64,
        cancelled: bool,
        running_count: u64,
        max_parallel: u64,
    ) -> Result<DispatchVerdict, RattleAuthorityError> {
        let s_copy = clone_scheduler_node_state(&state);
        let remote =
            self.evaluate_dispatch(state, unmet_deps, cancelled, running_count, max_parallel)?;
        let local = scheduler::evaluate_dispatch(
            s_copy,
            unmet_deps,
            cancelled,
            running_count,
            max_parallel,
        );
        ensure_parity_eq(
            dispatch_verdict_discriminant(&remote),
            dispatch_verdict_discriminant(&local),
            "evaluate_dispatch",
        )?;
        Ok(remote)
    }

    /// Shadow-checks `transition_on_completion` against
    /// `gatehouse_verified_kernels::scheduler::transition_on_completion`.
    pub fn transition_on_completion_parity(
        &mut self,
        state: SchedulerNodeState,
        outcome: CompletionInput,
        waiver_applied: bool,
    ) -> Result<SchedulerNodeState, RattleAuthorityError> {
        let s_copy = clone_scheduler_node_state(&state);
        let o_copy = clone_completion_input(&outcome);
        let remote = self.transition_on_completion(state, outcome, waiver_applied)?;
        let local = scheduler::transition_on_completion(s_copy, o_copy, waiver_applied);
        ensure_parity_eq(
            encode_scheduler_node_state(&remote),
            encode_scheduler_node_state(&local),
            "transition_on_completion",
        )?;
        Ok(remote)
    }

    /// Shadow-checks `evaluate_node_waiver_policy` against
    /// `gatehouse_verified_kernels::scheduler::evaluate_node_waiver_policy`.
    pub fn evaluate_node_waiver_policy_parity(
        &mut self,
        is_builtin: bool,
        total_step_waivers: u64,
        valid_step_waivers: u64,
    ) -> Result<NodeWaiverPolicy, RattleAuthorityError> {
        let remote =
            self.evaluate_node_waiver_policy(is_builtin, total_step_waivers, valid_step_waivers)?;
        let local = scheduler::evaluate_node_waiver_policy(
            is_builtin,
            total_step_waivers,
            valid_step_waivers,
        );
        ensure_parity_eq(
            node_waiver_policy_discriminant(&remote),
            node_waiver_policy_discriminant(&local),
            "evaluate_node_waiver_policy",
        )?;
        Ok(remote)
    }

    /// Shadow-checks `decide_acquire_existing` against
    /// `gatehouse_verified_kernels::lease::decide_acquire_existing`.
    pub fn decide_acquire_existing_parity(
        &mut self,
        is_report_directory: bool,
        now: u64,
        expires_at: u64,
        observation: ProcessObservation,
        identity_proven: bool,
    ) -> Result<AcquireExistingDecision, RattleAuthorityError> {
        let obs_copy = clone_process_observation(&observation);
        let remote = self.decide_acquire_existing(
            is_report_directory,
            now,
            expires_at,
            observation,
            identity_proven,
        )?;
        let local = lease::decide_acquire_existing(
            is_report_directory,
            now,
            expires_at,
            obs_copy,
            identity_proven,
        );
        ensure_parity_eq(
            acquire_existing_discriminant(&remote),
            acquire_existing_discriminant(&local),
            "decide_acquire_existing",
        )?;
        Ok(remote)
    }

    /// Shadow-checks `decide_cleanup` against
    /// `gatehouse_verified_kernels::lease::decide_cleanup`.
    pub fn decide_cleanup_parity(
        &mut self,
        guard: ReportGuardState,
        now: u64,
        expires_at: u64,
        observation: ProcessObservation,
        identity_proven: bool,
    ) -> Result<CleanupDecision, RattleAuthorityError> {
        let g_copy = clone_report_guard_state(&guard);
        let obs_copy = clone_process_observation(&observation);
        let remote = self.decide_cleanup(guard, now, expires_at, observation, identity_proven)?;
        let local = lease::decide_cleanup(g_copy, now, expires_at, obs_copy, identity_proven);
        ensure_parity_eq(
            cleanup_decision_pair(&remote),
            cleanup_decision_pair(&local),
            "decide_cleanup",
        )?;
        Ok(remote)
    }

    /// Shadow-checks `evaluate_time_window` against
    /// `gatehouse_verified_kernels::adapter::evaluate_time_window`.
    pub fn evaluate_time_window_parity(
        &mut self,
        issued_at_ms: u64,
        expires_at_ms: u64,
        now_ms: u64,
        skew_ms: u64,
        max_age_ms: Option<u64>,
    ) -> Result<TimeWindowDecision, RattleAuthorityError> {
        let remote =
            self.evaluate_time_window(issued_at_ms, expires_at_ms, now_ms, skew_ms, max_age_ms)?;
        let local =
            adapter::evaluate_time_window(issued_at_ms, expires_at_ms, now_ms, skew_ms, max_age_ms);
        ensure_parity_eq(
            time_window_discriminant(&remote),
            time_window_discriminant(&local),
            "evaluate_time_window",
        )?;
        Ok(remote)
    }

    /// Shadow-checks `evaluate_nonce_claim` against
    /// `gatehouse_verified_kernels::adapter::evaluate_nonce_claim`.
    pub fn evaluate_nonce_claim_parity(
        &mut self,
        scope_matches: bool,
        existing_accepted_until_ms: Option<u64>,
        now_ms: u64,
        ledger_duplicate: bool,
    ) -> Result<NonceClaimDecision, RattleAuthorityError> {
        let remote = self.evaluate_nonce_claim(
            scope_matches,
            existing_accepted_until_ms,
            now_ms,
            ledger_duplicate,
        )?;
        let local = adapter::evaluate_nonce_claim(
            scope_matches,
            existing_accepted_until_ms,
            now_ms,
            ledger_duplicate,
        );
        ensure_parity_eq(
            nonce_claim_discriminant(&remote),
            nonce_claim_discriminant(&local),
            "evaluate_nonce_claim",
        )?;
        Ok(remote)
    }

    /// Runs a built-in cross-kernel differential parity smoke check across all
    /// 20 `GHRA` v2 operations (all 9 kernels + all 5 verified loops).
    pub fn verify_differential_parity(
        &mut self,
    ) -> Result<AuthorityOracleReport, RattleAuthorityError> {
        let mut report = self.verify_v1_differential_parity()?;
        self.verify_v2_differential_parity(&mut report)?;
        Ok(report)
    }

    fn verify_v1_differential_parity(
        &mut self,
    ) -> Result<AuthorityOracleReport, RattleAuthorityError> {
        Ok(AuthorityOracleReport {
            comparison_cases: self.verify_comparison_smoke()?,
            ratio_cases: self.verify_ratio_smoke()?,
            canonical_digit_cases: self.verify_canonical_digits_smoke()?,
            ratchet_cases: self.verify_ratchet_smoke()?,
            waiver_cases: self.verify_waiver_smoke()?,
            gate_step_cases: self.verify_gate_steps_smoke()?,
            policy_cases: 0,
            evidence_cases: 0,
            plan_cases: 0,
            scheduler_cases: 0,
            lease_cases: 0,
            adapter_cases: 0,
        })
    }

    fn verify_v2_differential_parity(
        &mut self,
        report: &mut AuthorityOracleReport,
    ) -> Result<(), RattleAuthorityError> {
        report.policy_cases = self.verify_policy_smoke()?;
        report.evidence_cases = self.verify_evidence_smoke()?;
        report.plan_cases = self.verify_plan_smoke()?;
        report.scheduler_cases = self.verify_scheduler_smoke()?;
        report.lease_cases = self.verify_lease_smoke()?;
        report.adapter_cases = self.verify_adapter_smoke()?;
        Ok(())
    }

    fn verify_comparison_smoke(&mut self) -> Result<usize, RattleAuthorityError> {
        let mut count = 0;
        for (obs_n, obs_d, lim_n, lim_d) in [
            (1, 0, 1, 1),
            (1, 1, 1, 0),
            (4, 5, 80, 100),
            (79, 100, 4, 5),
            (u64::MAX, u64::MAX, 1, 1),
            (u64::MAX - 1, u64::MAX, 1, 1),
        ] {
            for op_code in 0..6u8 {
                self.check_fraction_threshold_parity(
                    obs_n,
                    obs_d,
                    cmp_op_from_byte(op_code),
                    lim_n,
                    lim_d,
                )?;
                count += 1;
            }
        }
        Ok(count)
    }

    fn verify_ratio_smoke(&mut self) -> Result<usize, RattleAuthorityError> {
        let cases = [(0, 0), (0, 1), (4, 5), (5, 5), (6, 5), (u64::MAX, u64::MAX)];
        for (covered, total) in cases {
            self.ratio_within_total_parity(covered, total)?;
        }
        Ok(cases.len())
    }

    fn verify_canonical_digits_smoke(&mut self) -> Result<usize, RattleAuthorityError> {
        let cases: [(&[u8], &[u8]); 6] = [
            (&[], &[]),
            (b"9", b"10"),
            (b"10", b"9"),
            (b"1234", b"1234"),
            (b"1234", b"1235"),
            (b"1235", b"1234"),
        ];
        for (lhs, rhs) in cases {
            self.compare_canonical_digits_parity(lhs, rhs)?;
        }
        Ok(cases.len())
    }

    fn verify_ratchet_smoke(&mut self) -> Result<usize, RattleAuthorityError> {
        let cases = [
            (1, false, Prior::New, true, true),
            (
                1,
                false,
                Prior::Existing {
                    base_pass: false,
                    order: CmpOrder::Less,
                },
                true,
                true,
            ),
            (
                1,
                false,
                Prior::Existing {
                    base_pass: false,
                    order: CmpOrder::Greater,
                },
                true,
                false,
            ),
            (
                4,
                true,
                Prior::Existing {
                    base_pass: false,
                    order: CmpOrder::Greater,
                },
                false,
                true,
            ),
            (
                2,
                true,
                Prior::Existing {
                    base_pass: true,
                    order: CmpOrder::Equal,
                },
                false,
                false,
            ),
            (
                1,
                false,
                Prior::Existing {
                    base_pass: false,
                    order: CmpOrder::Equal,
                },
                true,
                true,
            ),
        ];
        let count = cases.len();
        for (op_code, head_pass, prior, allow_legacy, deny_regression) in cases {
            self.ratchet_decision_parity(
                cmp_op_from_byte(op_code),
                head_pass,
                prior,
                allow_legacy,
                deny_regression,
            )?;
        }
        Ok(count)
    }

    fn verify_waiver_smoke(&mut self) -> Result<usize, RattleAuthorityError> {
        let cases = [
            (false, true, false, 100, 0, 100, 1),
            (false, true, false, 100, 1, 100, 1),
            (true, true, false, 0, 0, 100, 0),
            (false, false, false, 0, 0, 100, 0),
            (false, true, true, i64::MIN, 0, i64::MAX, 999_999_999),
        ];
        for (rev, scope, self_app, ns, nn, es, en) in cases {
            self.evaluate_waiver_parity(rev, scope, self_app, ns, nn, es, en)?;
        }
        Ok(cases.len())
    }

    fn verify_gate_steps_smoke(&mut self) -> Result<usize, RattleAuthorityError> {
        let step_cases: [&[StepOutcome]; 5] = [
            &[],
            &[StepOutcome::Pass],
            &[StepOutcome::Pass, StepOutcome::Waived],
            &[StepOutcome::Waived, StepOutcome::Cancelled],
            &[StepOutcome::Pass, StepOutcome::Cancelled, StepOutcome::Fail],
        ];
        let mut count = 0;
        for steps in step_cases {
            for complete in [false, true] {
                self.evaluate_gate_steps_parity(steps, complete)?;
                count += 1;
            }
        }
        Ok(count)
    }

    fn verify_policy_smoke(&mut self) -> Result<usize, RattleAuthorityError> {
        let mut count = 0;
        for required in [false, true] {
            for v_idx in 0..3u8 {
                self.policy_combination_valid_parity(required, violation_from_byte(v_idx))?;
                count += 1;
            }
        }
        let fold_cases: [&[(bool, PolicyGate)]; 4] = [
            &[],
            &[
                (false, PolicyGate::Fail),
                (true, PolicyGate::Pass),
                (true, PolicyGate::Informational),
            ],
            &[(true, PolicyGate::Warning), (true, PolicyGate::Cancelled)],
            &[
                (true, PolicyGate::Blocked),
                (true, PolicyGate::Fail),
                (true, PolicyGate::MeasurementError),
            ],
        ];
        for entries in fold_cases {
            self.fold_policy_contributions_parity(entries)?;
            count += 1;
        }
        Ok(count)
    }

    fn verify_evidence_smoke(&mut self) -> Result<usize, RattleAuthorityError> {
        let mut count = 0;
        for (inv, bnd, nosym, reg, sz, dig) in [
            (true, true, true, true, true, true),
            (false, true, true, true, true, true),
            (true, true, false, true, true, true),
            (true, true, true, true, true, false),
        ] {
            self.verify_artifact_binding_parity(inv, bnd, nosym, reg, sz, dig)?;
            count += 1;
        }

        let verdict_slices: [&[EvidenceVerdict]; 3] = [
            &[],
            &[EvidenceVerdict::Complete, EvidenceVerdict::Complete],
            &[EvidenceVerdict::Complete, EvidenceVerdict::Incomplete],
        ];
        for slice in verdict_slices {
            self.fold_evidence_verdicts_parity(slice)?;
            count += 1;
        }

        for (r, d, f) in [(true, true, true), (true, false, false)] {
            self.classify_path_membership_parity(r, d, f)?;
            count += 1;
        }
        for (sk, ol, nl, oh, nh, ss) in [
            (false, false, false, false, false, false),
            (true, false, true, false, true, false),
        ] {
            self.classify_declaration_merge_parity(sk, ol, nl, oh, nh, ss)?;
            count += 1;
        }
        Ok(count)
    }

    fn verify_plan_smoke(&mut self) -> Result<usize, RattleAuthorityError> {
        let valid_nodes = [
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
            PlanNodeCheckInput {
                pos: 2,
                kind: PlanNodeClass::External,
                dep_count: 1,
                has_secret_dep: false,
                has_audit_dep: true,
            },
        ];
        let valid_edges = [
            PlanEdgeCheckInput {
                node_pos: 1,
                dep_pos: Some(0),
            },
            PlanEdgeCheckInput {
                node_pos: 2,
                dep_pos: Some(1),
            },
        ];
        self.verify_plan_certificate_batch_parity(3, 1, 1, 3, &valid_nodes, &valid_edges)?;
        let cyclic_edges = [PlanEdgeCheckInput {
            node_pos: 1,
            dep_pos: Some(2),
        }];
        self.verify_plan_certificate_batch_parity(3, 1, 1, 3, &valid_nodes, &cyclic_edges)?;
        self.verify_plan_certificate_batch_parity(3, 1, 1, 2, &valid_nodes, &valid_edges)?;
        Ok(3)
    }

    fn verify_scheduler_smoke(&mut self) -> Result<usize, RattleAuthorityError> {
        self.evaluate_dispatch_parity(SchedulerNodeState::Pending, 0, false, 0, 2)?;
        self.evaluate_dispatch_parity(SchedulerNodeState::Pending, 1, false, 0, 2)?;
        self.evaluate_dispatch_parity(SchedulerNodeState::Pending, 0, true, 0, 2)?;
        self.transition_on_completion_parity(
            SchedulerNodeState::Running,
            CompletionInput::Failed,
            true,
        )?;
        self.transition_on_completion_parity(
            SchedulerNodeState::Running,
            CompletionInput::Cancelled,
            true,
        )?;
        self.evaluate_node_waiver_policy_parity(true, 1, 1)?;
        self.evaluate_node_waiver_policy_parity(false, 1, 1)?;
        Ok(7)
    }

    fn verify_lease_smoke(&mut self) -> Result<usize, RattleAuthorityError> {
        self.decide_acquire_existing_parity(true, 999, 0, ProcessObservation::Dead, true)?;
        self.decide_acquire_existing_parity(false, 101, 100, ProcessObservation::Unknown, true)?;
        self.decide_cleanup_parity(
            ReportGuardState::GuardAcquired,
            0,
            999,
            ProcessObservation::Dead,
            true,
        )?;
        self.decide_cleanup_parity(
            ReportGuardState::NotReport,
            101,
            100,
            ProcessObservation::Unknown,
            false,
        )?;
        self.decide_cleanup_parity(
            ReportGuardState::NotReport,
            100,
            100,
            ProcessObservation::Unknown,
            false,
        )?;
        Ok(5)
    }

    fn verify_adapter_smoke(&mut self) -> Result<usize, RattleAuthorityError> {
        self.evaluate_time_window_parity(100, 200, 150, 30, Some(100))?;
        self.evaluate_time_window_parity(100, 100, 100, 30, Some(100))?;
        self.evaluate_time_window_parity(u64::MAX - 1, u64::MAX, u64::MAX - 5, 30, None)?;
        self.evaluate_nonce_claim_parity(true, Some(100), 100, false)?;
        self.evaluate_nonce_claim_parity(true, Some(99), 100, false)?;
        self.evaluate_nonce_claim_parity(false, None, 100, false)?;
        Ok(6)
    }

    fn perform_handshake(&mut self) -> Result<(), RattleAuthorityError> {
        let mut req = [0u8; 8];
        req[0..4].copy_from_slice(REQ_MAGIC);
        req[4..6].copy_from_slice(&PROTOCOL_VERSION.to_le_bytes());
        req[6..8].copy_from_slice(&0u16.to_le_bytes());

        let mut ack = [0u8; 8];
        self.exchange(&req, &mut ack)?;

        if &ack[0..4] != ACK_MAGIC {
            return Err(RattleAuthorityError::ProtocolViolation(format!(
                "invalid handshake magic: {:02x?}",
                &ack[0..4]
            )));
        }
        let version = u16::from_le_bytes([ack[4], ack[5]]);
        if version != PROTOCOL_VERSION {
            return Err(RattleAuthorityError::ProtocolViolation(format!(
                "unsupported handshake version: {version}"
            )));
        }
        let caps = u16::from_le_bytes([ack[6], ack[7]]);
        if (caps & REQUIRED_CAPABILITIES) != REQUIRED_CAPABILITIES {
            return Err(RattleAuthorityError::ProtocolViolation(format!(
                "insufficient authority capabilities: 0x{caps:04x} (need 0x{REQUIRED_CAPABILITIES:04x})"
            )));
        }
        Ok(())
    }

    fn exchange_u8(&mut self, req: &[u8]) -> Result<u8, RattleAuthorityError> {
        let mut resp = [0u8; 1];
        self.exchange(req, &mut resp)?;
        Ok(resp[0])
    }

    fn exchange(&mut self, req: &[u8], resp: &mut [u8]) -> Result<(), RattleAuthorityError> {
        let stdin = self.stdin.as_mut().ok_or_else(|| {
            RattleAuthorityError::ProtocolViolation("authority stdin closed".into())
        })?;
        stdin.write_all(req)?;
        stdin.flush()?;

        let stdout = self.stdout.as_mut().ok_or_else(|| {
            RattleAuthorityError::ProtocolViolation("authority stdout closed".into())
        })?;
        stdout.read_exact(resp)?;
        Ok(())
    }

    fn kill_and_reap(&mut self) {
        self.stdin.take();
        self.stdout.take();
        if let Some(mut child) = self.child.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

impl Drop for RattleAuthorityClient {
    fn drop(&mut self) {
        self.kill_and_reap();
    }
}

/// Pure Rust reference fold matching `evaluate_gate_steps` semantics via
/// `gatehouse_verified_kernels::verdict`.
pub fn reference_evaluate_gate_steps(
    steps: &[StepOutcome],
    evidence_complete: bool,
) -> GateVerdict {
    let mut acc = GateVerdict::Pass;
    for step in steps {
        acc = verdict::combine_step_verdict(acc, clone_step_outcome(step));
    }
    verdict::finalize_gate_verdict(acc, evidence_complete)
}

/// Pure Rust reference matching `compare_canonical_digits` semantics via
/// `gatehouse_verified_kernels::comparison::order_from_len_and_lex`.
pub fn reference_compare_canonical_digits(lhs: &[u8], rhs: &[u8]) -> CmpOrder {
    let lex = match lhs.cmp(rhs) {
        Ordering::Less => CmpOrder::Less,
        Ordering::Equal => CmpOrder::Equal,
        Ordering::Greater => CmpOrder::Greater,
    };
    comparison::order_from_len_and_lex(lhs.len() as u64, rhs.len() as u64, lex)
}

/// Pure Rust reference fold matching `fold_policy_contributions` semantics via
/// `gatehouse_verified_kernels::policy`.
pub fn reference_fold_policy_contributions(entries: &[(bool, PolicyGate)]) -> BlockerContribution {
    let mut acc = BlockerContribution::NonBlocking;
    for (required, gate) in entries {
        acc = policy::join_blockers(
            acc,
            policy::contribution(*required, clone_policy_gate(gate)),
        );
    }
    acc
}

/// Pure Rust reference fold matching `fold_evidence_verdicts` semantics via
/// `gatehouse_verified_kernels::evidence`.
pub fn reference_fold_evidence_verdicts(verdicts: &[EvidenceVerdict]) -> EvidenceVerdict {
    let mut acc = EvidenceVerdict::Complete;
    for v in verdicts {
        acc = evidence::combine_evidence_verdict(acc, clone_evidence_verdict(v));
    }
    acc
}

/// Pure Rust reference batch check matching `verify_plan_certificate_batch`
/// semantics via `gatehouse_verified_kernels::plan`.
pub fn reference_verify_plan_certificate_batch(
    plan_len: u64,
    secret_count: u64,
    audit_count: u64,
    unique_id_count: u64,
    nodes: &[PlanNodeCheckInput],
    edges: &[PlanEdgeCheckInput],
) -> PlanCertVerdict {
    let mut nodes_verdict = PlanCertVerdict::Valid;
    for node in nodes {
        let single = plan::check_plan_node(
            node.pos,
            plan_len,
            clone_plan_node_class(&node.kind),
            node.dep_count,
            node.has_secret_dep,
            node.has_audit_dep,
        );
        nodes_verdict = plan::combine_plan_check(nodes_verdict, single);
    }

    let mut edges_verdict = PlanCertVerdict::Valid;
    for edge in edges {
        let single = plan::check_plan_edge(edge.node_pos, edge.dep_pos, plan_len);
        edges_verdict = plan::combine_plan_check(edges_verdict, single);
    }

    plan::check_plan_certificate(
        plan_len,
        secret_count,
        audit_count,
        unique_id_count,
        nodes_verdict,
        edges_verdict,
    )
}

/// Computes the lowercase hex SHA-256 digest of a file on disk.
pub fn hash_file_sha256(path: &Path) -> Result<String, RattleAuthorityError> {
    let mut file = File::open(path)?;
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 8192];
    loop {
        let n = file.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(format!("{:x}", hasher.finalize()))
}

#[cfg(target_os = "linux")]
struct SealedAuthority {
    ro_file: File,
    is_elf: bool,
}

#[cfg(target_os = "linux")]
fn create_sealable_memfd() -> io::Result<OwnedFd> {
    // SAFETY: `memfd_create` takes a valid NUL-terminated C string and returns
    // a new file descriptor (or -1 on error, with errno set). Ownership of a
    // non-negative descriptor is transferred immediately to `OwnedFd`.
    let fd = unsafe {
        libc::memfd_create(
            c"gatehouse-rattle-authority".as_ptr(),
            libc::MFD_CLOEXEC | libc::MFD_ALLOW_SEALING,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fd >= 0` is a freshly created, uniquely owned descriptor.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

#[cfg(target_os = "linux")]
fn write_all_raw_fd(fd: libc::c_int, mut bytes: &[u8]) -> io::Result<()> {
    while !bytes.is_empty() {
        // SAFETY: `fd` is a valid open writable memfd owned by the caller and
        // `bytes` points to valid readable memory of `bytes.len()` bytes.
        let written = unsafe { libc::write(fd, bytes.as_ptr().cast(), bytes.len()) };
        if written < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(err);
        }
        if written == 0 {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "memfd write returned 0 bytes",
            ));
        }
        bytes = &bytes[written as usize..];
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn read_chunk_retry_eintr(src: &mut File, buf: &mut [u8]) -> io::Result<usize> {
    loop {
        match src.read(buf) {
            Ok(n) => return Ok(n),
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(err),
        }
    }
}

#[cfg(target_os = "linux")]
fn copy_and_hash_to_memfd(src: &mut File, memfd: &OwnedFd) -> io::Result<(String, bool)> {
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 8192];
    let mut header = [0u8; 4];
    let mut header_len = 0usize;

    loop {
        let n = read_chunk_retry_eintr(src, &mut buf)?;
        if n == 0 {
            break;
        }
        let chunk = &buf[..n];
        if header_len < header.len() {
            let take = (header.len() - header_len).min(n);
            header[header_len..header_len + take].copy_from_slice(&chunk[..take]);
            header_len += take;
        }
        hasher.update(chunk);
        write_all_raw_fd(memfd.as_raw_fd(), chunk)?;
    }

    let is_elf = header_len == 4 && &header == b"\x7fELF";
    Ok((format!("{:x}", hasher.finalize()), is_elf))
}

#[cfg(target_os = "linux")]
fn seal_memfd_executable(memfd: &OwnedFd) -> io::Result<()> {
    let fd = memfd.as_raw_fd();
    // SAFETY: `fd` is a valid open memfd owned by the caller.
    if unsafe { libc::fchmod(fd, 0o500) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let seals = libc::F_SEAL_WRITE | libc::F_SEAL_SHRINK | libc::F_SEAL_GROW | libc::F_SEAL_SEAL;
    // SAFETY: `fd` is a valid open memfd created with `MFD_ALLOW_SEALING`.
    if unsafe { libc::fcntl(fd, libc::F_ADD_SEALS, seals) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn open_regular_authority_file(path: &Path) -> Result<(File, u32), RattleAuthorityError> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK)
        .open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() {
        return Err(RattleAuthorityError::NotRegularFile {
            path: path.to_path_buf(),
        });
    }
    Ok((file, meta.permissions().mode()))
}

#[cfg(target_os = "linux")]
fn verify_digest_and_exec_mode(
    path: &Path,
    expected: Option<String>,
    actual: String,
    mode: u32,
) -> Result<(), RattleAuthorityError> {
    if let Some(exp) = expected {
        if actual != exp {
            return Err(RattleAuthorityError::Sha256Mismatch {
                path: path.to_path_buf(),
                expected: exp,
                actual,
            });
        }
    }
    if (mode & 0o111) == 0 {
        return Err(RattleAuthorityError::SpawnFailed {
            path: path.to_path_buf(),
            source: io::Error::from_raw_os_error(libc::EACCES),
        });
    }
    Ok(())
}

#[cfg(target_os = "linux")]
fn seal_and_reopen_readonly(memfd: OwnedFd) -> io::Result<File> {
    seal_memfd_executable(&memfd)?;
    // Reopen read-only and close the writable memfd descriptor so `i_writecount == 0`
    // across all Linux kernel versions (avoids ETXTBSY on kernels < 6.11).
    let ro_file = File::open(format!("/proc/self/fd/{}", memfd.as_raw_fd()))?;
    drop(memfd);
    Ok(ro_file)
}

#[cfg(target_os = "linux")]
fn prepare_sealed_authority(
    path: &Path,
    expected_sha256: Option<&str>,
) -> Result<SealedAuthority, RattleAuthorityError> {
    let (mut file, mode) = open_regular_authority_file(path)?;
    let expected = expected_sha256.map(normalize_sha256).transpose()?;
    let memfd = create_sealable_memfd()?;
    let (actual, is_elf) = copy_and_hash_to_memfd(&mut file, &memfd)?;
    verify_digest_and_exec_mode(path, expected, actual, mode)?;
    let ro_file = seal_and_reopen_readonly(memfd)?;
    Ok(SealedAuthority { ro_file, is_elf })
}

#[cfg(target_os = "linux")]
fn spawn_sealed_authority(
    sealed: &SealedAuthority,
    display_path: &Path,
) -> Result<Child, RattleAuthorityError> {
    let raw_fd = sealed.ro_file.as_raw_fd();
    let mut cmd = Command::new(format!("/proc/self/fd/{raw_fd}"));
    cmd.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .env_clear();
    if !sealed.is_elf {
        // SAFETY: `pre_exec` runs only in the forked child before `execve` and
        // invokes only the async-signal-safe `fcntl(F_SETFD, 0)` on the sealed
        // read-only memfd so `#!` interpreters can open `/proc/self/fd/{raw_fd}`.
        unsafe {
            cmd.pre_exec(move || {
                if libc::fcntl(raw_fd, libc::F_SETFD, 0) != 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
    }
    cmd.spawn()
        .map_err(|source| RattleAuthorityError::SpawnFailed {
            path: display_path.to_path_buf(),
            source,
        })
}

#[cfg(target_os = "linux")]
fn spawn_authority_process(
    path: &Path,
    expected_sha256: Option<&str>,
) -> Result<Child, RattleAuthorityError> {
    let sealed = prepare_sealed_authority(path, expected_sha256)?;
    spawn_sealed_authority(&sealed, path)
}

#[cfg(not(target_os = "linux"))]
fn validate_authority_binary(
    path: &Path,
    expected_sha256: Option<&str>,
) -> Result<(), RattleAuthorityError> {
    let meta = fs::metadata(path)?;
    if !meta.is_file() {
        return Err(RattleAuthorityError::NotRegularFile {
            path: path.to_path_buf(),
        });
    }
    if let Some(hex) = expected_sha256 {
        let expected = normalize_sha256(hex)?;
        let actual = hash_file_sha256(path)?;
        if actual != expected {
            return Err(RattleAuthorityError::Sha256Mismatch {
                path: path.to_path_buf(),
                expected,
                actual,
            });
        }
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
fn spawn_authority_process(
    path: &Path,
    expected_sha256: Option<&str>,
) -> Result<Child, RattleAuthorityError> {
    validate_authority_binary(path, expected_sha256)?;
    let mut cmd = Command::new(path);
    cmd.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .env_clear();
    #[cfg(windows)]
    if let Some(sys_root) = env::var_os("SystemRoot") {
        cmd.env("SystemRoot", sys_root);
    }
    cmd.spawn()
        .map_err(|source| RattleAuthorityError::SpawnFailed {
            path: path.to_path_buf(),
            source,
        })
}

fn parse_env_sha256(sha256: Option<OsString>) -> Result<Option<String>, RattleAuthorityError> {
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

fn normalize_sha256(hex: &str) -> Result<String, RattleAuthorityError> {
    if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(RattleAuthorityError::InvalidExpectedSha256 {
            detail: format!("expected 64 ASCII hex chars, got length {}", hex.len()),
        });
    }
    Ok(hex.to_ascii_lowercase())
}

fn check_slice_bound(len: usize, label: &str) -> Result<u32, RattleAuthorityError> {
    if len > MAX_GATE_STEPS {
        return Err(RattleAuthorityError::InputOutOfBounds(format!(
            "{label} count {len} exceeds maximum {MAX_GATE_STEPS}"
        )));
    }
    u32::try_from(len)
        .map_err(|_| RattleAuthorityError::InputOutOfBounds(format!("{label} count overflows u32")))
}

fn ensure_parity_eq<T: PartialEq + std::fmt::Debug>(
    remote: T,
    local: T,
    op_name: &str,
) -> Result<(), RattleAuthorityError> {
    if remote != local {
        return Err(RattleAuthorityError::ProtocolViolation(format!(
            "{op_name} parity mismatch: remote={remote:?}, local={local:?}"
        )));
    }
    Ok(())
}

fn encode_opt_u64(opt: Option<u64>) -> (u8, u64) {
    match opt {
        Some(v) => (1, v),
        None => (0, 0),
    }
}

fn encode_cmp_op(op: CmpOp) -> u8 {
    match op {
        CmpOp::Lt => 0,
        CmpOp::Le => 1,
        CmpOp::Eq => 2,
        CmpOp::Ne => 3,
        CmpOp::Ge => 4,
        CmpOp::Gt => 5,
    }
}

fn cmp_op_from_byte(code: u8) -> CmpOp {
    match code {
        0 => CmpOp::Lt,
        1 => CmpOp::Le,
        2 => CmpOp::Eq,
        3 => CmpOp::Ne,
        4 => CmpOp::Ge,
        _ => CmpOp::Gt,
    }
}

fn encode_cmp_order(order: CmpOrder) -> u8 {
    encode_cmp_order_ref(&order)
}

fn encode_cmp_order_ref(order: &CmpOrder) -> u8 {
    match order {
        CmpOrder::Less => 0,
        CmpOrder::Equal => 1,
        CmpOrder::Greater => 2,
    }
}

fn decode_cmp_order(byte: u8) -> Result<CmpOrder, RattleAuthorityError> {
    match byte {
        0 => Ok(CmpOrder::Less),
        1 => Ok(CmpOrder::Equal),
        2 => Ok(CmpOrder::Greater),
        other => Err(RattleAuthorityError::ProtocolViolation(format!(
            "invalid comparison order byte 0x{other:02x}"
        ))),
    }
}

fn encode_step_outcome(step: &StepOutcome) -> u8 {
    match step {
        StepOutcome::Pass => 0,
        StepOutcome::Waived => 1,
        StepOutcome::Cancelled => 2,
        StepOutcome::Fail => 3,
    }
}

fn clone_step_outcome(step: &StepOutcome) -> StepOutcome {
    match step {
        StepOutcome::Pass => StepOutcome::Pass,
        StepOutcome::Waived => StepOutcome::Waived,
        StepOutcome::Cancelled => StepOutcome::Cancelled,
        StepOutcome::Fail => StepOutcome::Fail,
    }
}

fn clone_prior(prior: &Prior) -> Prior {
    match prior {
        Prior::New => Prior::New,
        Prior::Existing { base_pass, order } => Prior::Existing {
            base_pass: *base_pass,
            order: match order {
                CmpOrder::Less => CmpOrder::Less,
                CmpOrder::Equal => CmpOrder::Equal,
                CmpOrder::Greater => CmpOrder::Greater,
            },
        },
    }
}

fn encode_policy_gate(gate: &PolicyGate) -> u8 {
    match gate {
        PolicyGate::Pass => 0,
        PolicyGate::Fail => 1,
        PolicyGate::Warning => 2,
        PolicyGate::Informational => 3,
        PolicyGate::Skipped => 4,
        other => encode_policy_gate_extended(other),
    }
}

fn encode_policy_gate_extended(gate: &PolicyGate) -> u8 {
    match gate {
        PolicyGate::Unsupported => 5,
        PolicyGate::NotApplicable => 6,
        PolicyGate::MeasurementError => 7,
        PolicyGate::Blocked => 8,
        _ => 9,
    }
}

fn clone_policy_gate(gate: &PolicyGate) -> PolicyGate {
    match gate {
        PolicyGate::Pass => PolicyGate::Pass,
        PolicyGate::Fail => PolicyGate::Fail,
        PolicyGate::Warning => PolicyGate::Warning,
        PolicyGate::Informational => PolicyGate::Informational,
        PolicyGate::Skipped => PolicyGate::Skipped,
        other => clone_policy_gate_extended(other),
    }
}

fn clone_policy_gate_extended(gate: &PolicyGate) -> PolicyGate {
    match gate {
        PolicyGate::Unsupported => PolicyGate::Unsupported,
        PolicyGate::NotApplicable => PolicyGate::NotApplicable,
        PolicyGate::MeasurementError => PolicyGate::MeasurementError,
        PolicyGate::Blocked => PolicyGate::Blocked,
        _ => PolicyGate::Cancelled,
    }
}

fn encode_violation(v: &Violation) -> u8 {
    match v {
        Violation::Fail => 0,
        Violation::Warning => 1,
        Violation::Informational => 2,
    }
}

fn clone_violation(v: &Violation) -> Violation {
    match v {
        Violation::Fail => Violation::Fail,
        Violation::Warning => Violation::Warning,
        Violation::Informational => Violation::Informational,
    }
}

fn violation_from_byte(code: u8) -> Violation {
    match code {
        0 => Violation::Fail,
        1 => Violation::Warning,
        _ => Violation::Informational,
    }
}

fn decode_blocker_contribution(byte: u8) -> Result<BlockerContribution, RattleAuthorityError> {
    match byte {
        0 => Ok(BlockerContribution::NonBlocking),
        1 => Ok(BlockerContribution::Blocked),
        2 => Ok(BlockerContribution::Fail),
        3 => Ok(BlockerContribution::MeasurementError),
        other => Err(RattleAuthorityError::ProtocolViolation(format!(
            "invalid blocker contribution byte 0x{other:02x}"
        ))),
    }
}

fn blocker_discriminant(b: &BlockerContribution) -> u8 {
    match b {
        BlockerContribution::NonBlocking => 0,
        BlockerContribution::Blocked => 1,
        BlockerContribution::Fail => 2,
        BlockerContribution::MeasurementError => 3,
    }
}

fn encode_evidence_verdict(v: &EvidenceVerdict) -> u8 {
    match v {
        EvidenceVerdict::Complete => 0,
        EvidenceVerdict::Incomplete => 1,
    }
}

fn clone_evidence_verdict(v: &EvidenceVerdict) -> EvidenceVerdict {
    match v {
        EvidenceVerdict::Complete => EvidenceVerdict::Complete,
        EvidenceVerdict::Incomplete => EvidenceVerdict::Incomplete,
    }
}

fn decode_evidence_verdict(byte: u8) -> Result<EvidenceVerdict, RattleAuthorityError> {
    match byte {
        0 => Ok(EvidenceVerdict::Complete),
        1 => Ok(EvidenceVerdict::Incomplete),
        other => Err(RattleAuthorityError::ProtocolViolation(format!(
            "invalid evidence verdict byte 0x{other:02x}"
        ))),
    }
}

fn decode_binding_verdict(byte: u8) -> Result<BindingVerdict, RattleAuthorityError> {
    match byte {
        0 => Ok(BindingVerdict::Valid),
        1 => Ok(BindingVerdict::IdentityMismatch),
        2 => Ok(BindingVerdict::PathOutOfBounds),
        3 => Ok(BindingVerdict::SymlinkRejected),
        4 => Ok(BindingVerdict::InvalidFileType),
        5 => Ok(BindingVerdict::DigestOrSizeMismatch),
        other => Err(RattleAuthorityError::ProtocolViolation(format!(
            "invalid binding verdict byte 0x{other:02x}"
        ))),
    }
}

fn binding_verdict_discriminant(v: &BindingVerdict) -> u8 {
    match v {
        BindingVerdict::Valid => 0,
        BindingVerdict::IdentityMismatch => 1,
        BindingVerdict::PathOutOfBounds => 2,
        BindingVerdict::SymlinkRejected => 3,
        BindingVerdict::InvalidFileType => 4,
        BindingVerdict::DigestOrSizeMismatch => 5,
    }
}

fn decode_path_membership(byte: u8) -> Result<PathMembership, RattleAuthorityError> {
    match byte {
        0 => Ok(PathMembership::CompleteRequired),
        1 => Ok(PathMembership::CompleteOptional),
        2 => Ok(PathMembership::AbsentOptional),
        3 => Ok(PathMembership::NotInUniverse),
        4 => Ok(PathMembership::MissingRequired),
        5 => Ok(PathMembership::UndeclaredActual),
        6 => Ok(PathMembership::InvalidDeclaration),
        other => Err(RattleAuthorityError::ProtocolViolation(format!(
            "invalid path membership byte 0x{other:02x}"
        ))),
    }
}

fn path_membership_discriminant(m: &PathMembership) -> u8 {
    match m {
        PathMembership::CompleteRequired => 0,
        PathMembership::CompleteOptional => 1,
        PathMembership::AbsentOptional => 2,
        PathMembership::NotInUniverse => 3,
        PathMembership::MissingRequired => 4,
        PathMembership::UndeclaredActual => 5,
        PathMembership::InvalidDeclaration => 6,
    }
}

fn decode_declaration_merge(byte: u8) -> Result<DeclarationMerge, RattleAuthorityError> {
    match byte {
        0 => Ok(DeclarationMerge::KeepExisting),
        1 => Ok(DeclarationMerge::PromoteToStepLog),
        2 => Ok(DeclarationMerge::BindStep),
        3 => Ok(DeclarationMerge::ConflictKind),
        4 => Ok(DeclarationMerge::ConflictStepBinding),
        other => Err(RattleAuthorityError::ProtocolViolation(format!(
            "invalid declaration merge byte 0x{other:02x}"
        ))),
    }
}

fn declaration_merge_discriminant(m: &DeclarationMerge) -> u8 {
    match m {
        DeclarationMerge::KeepExisting => 0,
        DeclarationMerge::PromoteToStepLog => 1,
        DeclarationMerge::BindStep => 2,
        DeclarationMerge::ConflictKind => 3,
        DeclarationMerge::ConflictStepBinding => 4,
    }
}

fn encode_plan_node_class(kind: &PlanNodeClass) -> u8 {
    match kind {
        PlanNodeClass::SecretScan => 0,
        PlanNodeClass::ArchitectureAudit => 1,
        PlanNodeClass::External => 2,
    }
}

fn clone_plan_node_class(kind: &PlanNodeClass) -> PlanNodeClass {
    match kind {
        PlanNodeClass::SecretScan => PlanNodeClass::SecretScan,
        PlanNodeClass::ArchitectureAudit => PlanNodeClass::ArchitectureAudit,
        PlanNodeClass::External => PlanNodeClass::External,
    }
}

fn decode_plan_cert_verdict(byte: u8) -> Result<PlanCertVerdict, RattleAuthorityError> {
    if byte <= 5 {
        Ok(decode_plan_cert_verdict_low(byte))
    } else {
        decode_plan_cert_verdict_high(byte)
    }
}

fn decode_plan_cert_verdict_low(byte: u8) -> PlanCertVerdict {
    match byte {
        0 => PlanCertVerdict::Valid,
        1 => PlanCertVerdict::EmptyOrMissingBuiltins,
        2 => PlanCertVerdict::InvalidBuiltinPosition,
        3 => PlanCertVerdict::InvalidBuiltinDependencies,
        4 => PlanCertVerdict::MissingMandatoryAuditDependency,
        _ => PlanCertVerdict::MissingDependency,
    }
}

fn decode_plan_cert_verdict_high(byte: u8) -> Result<PlanCertVerdict, RattleAuthorityError> {
    match byte {
        6 => Ok(PlanCertVerdict::OutOfBoundsNode),
        7 => Ok(PlanCertVerdict::NonAcyclicEdge),
        8 => Ok(PlanCertVerdict::DuplicateNodeId),
        9 => Ok(PlanCertVerdict::InvalidNodeCheck),
        10 => Ok(PlanCertVerdict::InvalidEdgeCheck),
        other => Err(RattleAuthorityError::ProtocolViolation(format!(
            "invalid plan cert verdict byte 0x{other:02x}"
        ))),
    }
}

fn plan_cert_discriminant(v: &PlanCertVerdict) -> u8 {
    match v {
        PlanCertVerdict::Valid => 0,
        PlanCertVerdict::EmptyOrMissingBuiltins => 1,
        PlanCertVerdict::InvalidBuiltinPosition => 2,
        PlanCertVerdict::InvalidBuiltinDependencies => 3,
        PlanCertVerdict::MissingMandatoryAuditDependency => 4,
        other => plan_cert_discriminant_high(other),
    }
}

fn plan_cert_discriminant_high(v: &PlanCertVerdict) -> u8 {
    match v {
        PlanCertVerdict::MissingDependency => 5,
        PlanCertVerdict::OutOfBoundsNode => 6,
        PlanCertVerdict::NonAcyclicEdge => 7,
        PlanCertVerdict::DuplicateNodeId => 8,
        PlanCertVerdict::InvalidNodeCheck => 9,
        _ => 10,
    }
}

fn encode_scheduler_node_state(state: &SchedulerNodeState) -> u8 {
    match state {
        SchedulerNodeState::Pending => 0,
        SchedulerNodeState::Running => 1,
        SchedulerNodeState::Passed => 2,
        SchedulerNodeState::Failed => 3,
        SchedulerNodeState::Cancelled => 4,
        SchedulerNodeState::Skipped => 5,
    }
}

fn clone_scheduler_node_state(state: &SchedulerNodeState) -> SchedulerNodeState {
    match state {
        SchedulerNodeState::Pending => SchedulerNodeState::Pending,
        SchedulerNodeState::Running => SchedulerNodeState::Running,
        SchedulerNodeState::Passed => SchedulerNodeState::Passed,
        SchedulerNodeState::Failed => SchedulerNodeState::Failed,
        SchedulerNodeState::Cancelled => SchedulerNodeState::Cancelled,
        SchedulerNodeState::Skipped => SchedulerNodeState::Skipped,
    }
}

fn decode_scheduler_node_state(byte: u8) -> Result<SchedulerNodeState, RattleAuthorityError> {
    match byte {
        0 => Ok(SchedulerNodeState::Pending),
        1 => Ok(SchedulerNodeState::Running),
        2 => Ok(SchedulerNodeState::Passed),
        3 => Ok(SchedulerNodeState::Failed),
        4 => Ok(SchedulerNodeState::Cancelled),
        5 => Ok(SchedulerNodeState::Skipped),
        other => Err(RattleAuthorityError::ProtocolViolation(format!(
            "invalid scheduler node state byte 0x{other:02x}"
        ))),
    }
}

fn decode_dispatch_verdict(byte: u8) -> Result<DispatchVerdict, RattleAuthorityError> {
    match byte {
        0 => Ok(DispatchVerdict::AllowDispatch),
        1 => Ok(DispatchVerdict::RejectAlreadyDispatchedOrTerminal),
        2 => Ok(DispatchVerdict::RejectPrerequisitesUnmet),
        3 => Ok(DispatchVerdict::RejectCancelled),
        4 => Ok(DispatchVerdict::RejectConcurrencyLimit),
        other => Err(RattleAuthorityError::ProtocolViolation(format!(
            "invalid dispatch verdict byte 0x{other:02x}"
        ))),
    }
}

fn dispatch_verdict_discriminant(v: &DispatchVerdict) -> u8 {
    match v {
        DispatchVerdict::AllowDispatch => 0,
        DispatchVerdict::RejectAlreadyDispatchedOrTerminal => 1,
        DispatchVerdict::RejectPrerequisitesUnmet => 2,
        DispatchVerdict::RejectCancelled => 3,
        DispatchVerdict::RejectConcurrencyLimit => 4,
    }
}

fn encode_completion_input(outcome: &CompletionInput) -> u8 {
    match outcome {
        CompletionInput::Passed => 0,
        CompletionInput::Failed => 1,
        CompletionInput::Cancelled => 2,
    }
}

fn clone_completion_input(outcome: &CompletionInput) -> CompletionInput {
    match outcome {
        CompletionInput::Passed => CompletionInput::Passed,
        CompletionInput::Failed => CompletionInput::Failed,
        CompletionInput::Cancelled => CompletionInput::Cancelled,
    }
}

fn decode_node_waiver_policy(byte: u8) -> Result<NodeWaiverPolicy, RattleAuthorityError> {
    match byte {
        0 => Ok(NodeWaiverPolicy::NoWaiver),
        1 => Ok(NodeWaiverPolicy::ApplyUniqueWaiver),
        2 => Ok(NodeWaiverPolicy::InvalidWaiver),
        3 => Ok(NodeWaiverPolicy::BuiltinWaiverForbidden),
        4 => Ok(NodeWaiverPolicy::AmbiguousMultipleWaivers),
        other => Err(RattleAuthorityError::ProtocolViolation(format!(
            "invalid node waiver policy byte 0x{other:02x}"
        ))),
    }
}

fn node_waiver_policy_discriminant(p: &NodeWaiverPolicy) -> u8 {
    match p {
        NodeWaiverPolicy::NoWaiver => 0,
        NodeWaiverPolicy::ApplyUniqueWaiver => 1,
        NodeWaiverPolicy::InvalidWaiver => 2,
        NodeWaiverPolicy::BuiltinWaiverForbidden => 3,
        NodeWaiverPolicy::AmbiguousMultipleWaivers => 4,
    }
}

fn encode_process_observation(obs: &ProcessObservation) -> u8 {
    match obs {
        ProcessObservation::AliveSameIdentity => 0,
        ProcessObservation::AliveDifferentIdentity => 1,
        ProcessObservation::AliveIdentityUnknown => 2,
        ProcessObservation::Dead => 3,
        ProcessObservation::Unknown => 4,
    }
}

fn clone_process_observation(obs: &ProcessObservation) -> ProcessObservation {
    match obs {
        ProcessObservation::AliveSameIdentity => ProcessObservation::AliveSameIdentity,
        ProcessObservation::AliveDifferentIdentity => ProcessObservation::AliveDifferentIdentity,
        ProcessObservation::AliveIdentityUnknown => ProcessObservation::AliveIdentityUnknown,
        ProcessObservation::Dead => ProcessObservation::Dead,
        ProcessObservation::Unknown => ProcessObservation::Unknown,
    }
}

fn decode_acquire_existing_decision(
    byte: u8,
) -> Result<AcquireExistingDecision, RattleAuthorityError> {
    match byte {
        0 => Ok(AcquireExistingDecision::RejectRetainedReport),
        1 => Ok(AcquireExistingDecision::RejectConflict),
        2 => Ok(AcquireExistingDecision::RejectOwnershipUncertain),
        3 => Ok(AcquireExistingDecision::ReclaimStale),
        other => Err(RattleAuthorityError::ProtocolViolation(format!(
            "invalid acquire existing decision byte 0x{other:02x}"
        ))),
    }
}

fn acquire_existing_discriminant(d: &AcquireExistingDecision) -> u8 {
    match d {
        AcquireExistingDecision::RejectRetainedReport => 0,
        AcquireExistingDecision::RejectConflict => 1,
        AcquireExistingDecision::RejectOwnershipUncertain => 2,
        AcquireExistingDecision::ReclaimStale => 3,
    }
}

fn encode_report_guard_state(g: &ReportGuardState) -> u8 {
    match g {
        ReportGuardState::NotReport => 0,
        ReportGuardState::GuardHeldByOther => 1,
        ReportGuardState::GuardAcquired => 2,
    }
}

fn clone_report_guard_state(g: &ReportGuardState) -> ReportGuardState {
    match g {
        ReportGuardState::NotReport => ReportGuardState::NotReport,
        ReportGuardState::GuardHeldByOther => ReportGuardState::GuardHeldByOther,
        ReportGuardState::GuardAcquired => ReportGuardState::GuardAcquired,
    }
}

fn decode_cleanup_decision(resp: &[u8; 2]) -> Result<CleanupDecision, RattleAuthorityError> {
    match resp {
        [0, 0] => Ok(CleanupDecision::RetainActive),
        [1, 0] => Ok(CleanupDecision::RetainAliveIdentityUnknown),
        [2, 0] => Ok(CleanupDecision::RetainUnprovenIdentity { stale: false }),
        [2, 1] => Ok(CleanupDecision::RetainUnprovenIdentity { stale: true }),
        [3, 0] => Ok(CleanupDecision::RetainReportOwnerUncertain),
        [4, 0] => Ok(CleanupDecision::ReclaimStale),
        other => Err(RattleAuthorityError::ProtocolViolation(format!(
            "invalid cleanup decision bytes {other:02x?}"
        ))),
    }
}

fn cleanup_decision_pair(d: &CleanupDecision) -> (u8, u8) {
    match d {
        CleanupDecision::RetainActive => (0, 0),
        CleanupDecision::RetainAliveIdentityUnknown => (1, 0),
        CleanupDecision::RetainUnprovenIdentity { stale } => (2, u8::from(*stale)),
        CleanupDecision::RetainReportOwnerUncertain => (3, 0),
        CleanupDecision::ReclaimStale => (4, 0),
    }
}

fn decode_time_window_decision(byte: u8) -> Result<TimeWindowDecision, RattleAuthorityError> {
    match byte {
        0 => Ok(TimeWindowDecision::Valid),
        1 => Ok(TimeWindowDecision::InvalidWindow),
        2 => Ok(TimeWindowDecision::IssuedInFuture),
        3 => Ok(TimeWindowDecision::Expired),
        4 => Ok(TimeWindowDecision::ExceedsMaxAge),
        other => Err(RattleAuthorityError::ProtocolViolation(format!(
            "invalid time window decision byte 0x{other:02x}"
        ))),
    }
}

fn time_window_discriminant(d: &TimeWindowDecision) -> u8 {
    match d {
        TimeWindowDecision::Valid => 0,
        TimeWindowDecision::InvalidWindow => 1,
        TimeWindowDecision::IssuedInFuture => 2,
        TimeWindowDecision::Expired => 3,
        TimeWindowDecision::ExceedsMaxAge => 4,
    }
}

fn decode_nonce_claim_decision(byte: u8) -> Result<NonceClaimDecision, RattleAuthorityError> {
    match byte {
        0 => Ok(NonceClaimDecision::Accept),
        1 => Ok(NonceClaimDecision::ScopeMismatch),
        2 => Ok(NonceClaimDecision::AlreadyUsed),
        other => Err(RattleAuthorityError::ProtocolViolation(format!(
            "invalid nonce claim decision byte 0x{other:02x}"
        ))),
    }
}

fn nonce_claim_discriminant(d: &NonceClaimDecision) -> u8 {
    match d {
        NonceClaimDecision::Accept => 0,
        NonceClaimDecision::ScopeMismatch => 1,
        NonceClaimDecision::AlreadyUsed => 2,
    }
}

fn decode_bool(byte: u8, field: &str) -> Result<bool, RattleAuthorityError> {
    match byte {
        0 => Ok(false),
        1 => Ok(true),
        other => Err(RattleAuthorityError::ProtocolViolation(format!(
            "invalid boolean byte 0x{other:02x} for {field}"
        ))),
    }
}

fn decode_opt_bool(byte: u8) -> Result<Option<bool>, RattleAuthorityError> {
    match byte {
        0x00 => Ok(Some(false)),
        0x01 => Ok(Some(true)),
        0xFF => Ok(None),
        other => Err(RattleAuthorityError::ProtocolViolation(format!(
            "invalid optional boolean byte 0x{other:02x}"
        ))),
    }
}

fn decode_ratchet_trend(byte: u8) -> Result<RatchetTrend, RattleAuthorityError> {
    match byte {
        0 => Ok(RatchetTrend::New),
        1 => Ok(RatchetTrend::Unchanged),
        2 => Ok(RatchetTrend::Improved),
        3 => Ok(RatchetTrend::Regressed),
        other => Err(RattleAuthorityError::ProtocolViolation(format!(
            "invalid ratchet trend byte 0x{other:02x}"
        ))),
    }
}

fn decode_ratchet_debt(byte: u8) -> Result<RatchetDebt, RattleAuthorityError> {
    match byte {
        0 => Ok(RatchetDebt::None),
        1 => Ok(RatchetDebt::New),
        2 => Ok(RatchetDebt::Resolved),
        3 => Ok(RatchetDebt::Unchanged),
        4 => Ok(RatchetDebt::Improved),
        5 => Ok(RatchetDebt::Regressed),
        other => Err(RattleAuthorityError::ProtocolViolation(format!(
            "invalid ratchet debt byte 0x{other:02x}"
        ))),
    }
}

fn decode_ratchet_action(byte: u8) -> Result<RatchetAction, RattleAuthorityError> {
    match byte {
        0 => Ok(RatchetAction::Pass),
        1 => Ok(RatchetAction::LegacyInfo),
        2 => Ok(RatchetAction::Violation),
        other => Err(RattleAuthorityError::ProtocolViolation(format!(
            "invalid ratchet action byte 0x{other:02x}"
        ))),
    }
}

fn decode_ratchet_response(resp: &[u8; 7]) -> Result<RatchetDecision, RattleAuthorityError> {
    if resp[0] != 1 {
        return Err(RattleAuthorityError::ProtocolViolation(format!(
            "ratchet_decision returned non-ok status byte 0x{:02x}",
            resp[0]
        )));
    }
    Ok(RatchetDecision {
        trend: decode_ratchet_trend(resp[1])?,
        debt: decode_ratchet_debt(resp[2])?,
        remaining_debt: decode_bool(resp[3], "remaining_debt")?,
        regression: decode_bool(resp[4], "regression")?,
        legacy_debt_allowed: decode_bool(resp[5], "legacy_debt_allowed")?,
        action: decode_ratchet_action(resp[6])?,
    })
}

fn decode_waiver_decision(byte: u8) -> Result<WaiverDecision, RattleAuthorityError> {
    match byte {
        0 => Ok(WaiverDecision::Valid),
        1 => Ok(WaiverDecision::Revoked),
        2 => Ok(WaiverDecision::ScopeMismatch),
        3 => Ok(WaiverDecision::SelfApproved),
        4 => Ok(WaiverDecision::Expired),
        other => Err(RattleAuthorityError::ProtocolViolation(format!(
            "invalid waiver decision byte 0x{other:02x}"
        ))),
    }
}

fn decode_gate_verdict(byte: u8) -> Result<GateVerdict, RattleAuthorityError> {
    match byte {
        0 => Ok(GateVerdict::Pass),
        1 => Ok(GateVerdict::Waived),
        2 => Ok(GateVerdict::Cancelled),
        3 => Ok(GateVerdict::Fail),
        other => Err(RattleAuthorityError::ProtocolViolation(format!(
            "invalid gate verdict byte 0x{other:02x}"
        ))),
    }
}

fn trend_discriminant(trend: &RatchetTrend) -> u8 {
    match trend {
        RatchetTrend::New => 0,
        RatchetTrend::Unchanged => 1,
        RatchetTrend::Improved => 2,
        RatchetTrend::Regressed => 3,
    }
}

fn debt_discriminant(debt: &RatchetDebt) -> u8 {
    match debt {
        RatchetDebt::None => 0,
        RatchetDebt::New => 1,
        RatchetDebt::Resolved => 2,
        RatchetDebt::Unchanged => 3,
        RatchetDebt::Improved => 4,
        RatchetDebt::Regressed => 5,
    }
}

fn action_discriminant(action: &RatchetAction) -> u8 {
    match action {
        RatchetAction::Pass => 0,
        RatchetAction::LegacyInfo => 1,
        RatchetAction::Violation => 2,
    }
}

fn ratchet_decision_tuple(d: &RatchetDecision) -> (u8, u8, bool, bool, bool, u8) {
    (
        trend_discriminant(&d.trend),
        debt_discriminant(&d.debt),
        d.remaining_debt,
        d.regression,
        d.legacy_debt_allowed,
        action_discriminant(&d.action),
    )
}

fn ratchet_decisions_equal(a: &RatchetDecision, b: &RatchetDecision) -> bool {
    ratchet_decision_tuple(a) == ratchet_decision_tuple(b)
}

fn waiver_discriminant(w: &WaiverDecision) -> u8 {
    match w {
        WaiverDecision::Valid => 0,
        WaiverDecision::Revoked => 1,
        WaiverDecision::ScopeMismatch => 2,
        WaiverDecision::SelfApproved => 3,
        WaiverDecision::Expired => 4,
    }
}

fn verdict_discriminant(v: &GateVerdict) -> u8 {
    match v {
        GateVerdict::Pass => 0,
        GateVerdict::Waived => 1,
        GateVerdict::Cancelled => 2,
        GateVerdict::Fail => 3,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::tempdir;

    #[test]
    fn from_env_values_unset_or_empty_bin_without_sha_returns_none() {
        assert!(RattleAuthorityClient::from_env_values(None, None)
            .unwrap()
            .is_none());
        assert!(
            RattleAuthorityClient::from_env_values(Some(OsString::new()), None)
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn from_env_values_fails_closed_when_sha_set_without_bin() {
        let err =
            RattleAuthorityClient::from_env_values(None, Some(OsString::from("a".repeat(64))))
                .err()
                .expect("must fail closed");
        assert!(matches!(
            err,
            RattleAuthorityError::InvalidExpectedSha256 { .. }
        ));

        let err_empty =
            RattleAuthorityClient::from_env_values(Some(OsString::new()), Some(OsString::from("")))
                .err()
                .expect("must fail closed");
        assert!(matches!(
            err_empty,
            RattleAuthorityError::InvalidExpectedSha256 { .. }
        ));
    }

    #[test]
    fn from_env_values_fails_closed_when_sha_is_empty_with_bin() {
        let dir = tempdir().unwrap();
        let file = dir.path().join("bin");
        fs::write(&file, b"stub").unwrap();
        let err = RattleAuthorityClient::from_env_values(
            Some(file.into_os_string()),
            Some(OsString::new()),
        )
        .err()
        .expect("empty sha must fail closed");
        assert!(matches!(
            err,
            RattleAuthorityError::InvalidExpectedSha256 { .. }
        ));
    }

    #[test]
    fn spawn_rejects_missing_file_directory_bad_hex_and_sha_mismatch() {
        let dir = tempdir().unwrap();

        let missing = dir.path().join("does-not-exist");
        let err_missing = RattleAuthorityClient::spawn(&missing, None)
            .err()
            .expect("missing file must fail");
        assert!(matches!(err_missing, RattleAuthorityError::Io(_)));

        let err_dir = RattleAuthorityClient::spawn(dir.path(), None)
            .err()
            .expect("directory must fail");
        assert!(matches!(
            err_dir,
            RattleAuthorityError::NotRegularFile { .. }
        ));

        let file = dir.path().join("fake-authority");
        fs::write(&file, b"not-a-real-binary").unwrap();

        for bad in [
            "",
            "abcd",
            &"g".repeat(64),
            &"0".repeat(63),
            &"0".repeat(65),
        ] {
            let err_hex = RattleAuthorityClient::spawn(&file, Some(bad))
                .err()
                .expect("invalid hex must fail");
            assert!(matches!(
                err_hex,
                RattleAuthorityError::InvalidExpectedSha256 { .. }
            ));
        }

        let wrong_sha = "0".repeat(64);
        let err_mismatch = RattleAuthorityClient::spawn(&file, Some(&wrong_sha))
            .err()
            .expect("sha mismatch must fail before spawn");
        assert!(matches!(
            err_mismatch,
            RattleAuthorityError::Sha256Mismatch { .. }
        ));
    }

    #[test]
    fn decoders_reject_out_of_range_bytes_and_round_trip_all_v2_enums() {
        assert!(matches!(
            decode_opt_bool(0x42),
            Err(RattleAuthorityError::ProtocolViolation(_))
        ));
        assert!(matches!(
            decode_bool(2, "flag"),
            Err(RattleAuthorityError::ProtocolViolation(_))
        ));
        assert!(matches!(
            decode_cmp_order(3),
            Err(RattleAuthorityError::ProtocolViolation(_))
        ));
        assert!(matches!(
            decode_waiver_decision(0xFF),
            Err(RattleAuthorityError::ProtocolViolation(_))
        ));
        assert!(matches!(
            decode_gate_verdict(4),
            Err(RattleAuthorityError::ProtocolViolation(_))
        ));
        assert!(matches!(
            decode_blocker_contribution(4),
            Err(RattleAuthorityError::ProtocolViolation(_))
        ));
        assert!(matches!(
            decode_evidence_verdict(2),
            Err(RattleAuthorityError::ProtocolViolation(_))
        ));
        assert!(matches!(
            decode_binding_verdict(6),
            Err(RattleAuthorityError::ProtocolViolation(_))
        ));
        assert!(matches!(
            decode_path_membership(7),
            Err(RattleAuthorityError::ProtocolViolation(_))
        ));
        assert!(matches!(
            decode_declaration_merge(5),
            Err(RattleAuthorityError::ProtocolViolation(_))
        ));
        assert!(matches!(
            decode_plan_cert_verdict(11),
            Err(RattleAuthorityError::ProtocolViolation(_))
        ));
        assert!(matches!(
            decode_scheduler_node_state(6),
            Err(RattleAuthorityError::ProtocolViolation(_))
        ));
        assert!(matches!(
            decode_dispatch_verdict(5),
            Err(RattleAuthorityError::ProtocolViolation(_))
        ));
        assert!(matches!(
            decode_node_waiver_policy(5),
            Err(RattleAuthorityError::ProtocolViolation(_))
        ));
        assert!(matches!(
            decode_acquire_existing_decision(4),
            Err(RattleAuthorityError::ProtocolViolation(_))
        ));
        for bad_cleanup in [[0, 1], [1, 1], [2, 2], [3, 1], [4, 1], [5, 0]] {
            assert!(matches!(
                decode_cleanup_decision(&bad_cleanup),
                Err(RattleAuthorityError::ProtocolViolation(_))
            ));
        }
        assert!(matches!(
            decode_time_window_decision(5),
            Err(RattleAuthorityError::ProtocolViolation(_))
        ));
        assert!(matches!(
            decode_nonce_claim_decision(3),
            Err(RattleAuthorityError::ProtocolViolation(_))
        ));

        for bad_ratchet in [
            [0, 0, 0, 0, 0, 0, 0],
            [1, 9, 0, 0, 0, 0, 0],
            [1, 0, 9, 0, 0, 0, 0],
            [1, 0, 0, 2, 0, 0, 0],
            [1, 0, 0, 0, 0, 0, 9],
        ] {
            assert!(matches!(
                decode_ratchet_response(&bad_ratchet),
                Err(RattleAuthorityError::ProtocolViolation(_))
            ));
        }

        // Round-trip every valid discriminant across all new v2 decoders.
        for code in 0..=10u8 {
            let decoded = decode_plan_cert_verdict(code).unwrap();
            assert_eq!(plan_cert_discriminant(&decoded), code);
        }
        for code in 0..=6u8 {
            let decoded = decode_path_membership(code).unwrap();
            assert_eq!(path_membership_discriminant(&decoded), code);
        }
        for code in 0..=5u8 {
            let b = decode_binding_verdict(code).unwrap();
            assert_eq!(binding_verdict_discriminant(&b), code);
            let s = decode_scheduler_node_state(code).unwrap();
            assert_eq!(encode_scheduler_node_state(&s), code);
        }
        for code in 0..=4u8 {
            let dm = decode_declaration_merge(code).unwrap();
            assert_eq!(declaration_merge_discriminant(&dm), code);
            let dv = decode_dispatch_verdict(code).unwrap();
            assert_eq!(dispatch_verdict_discriminant(&dv), code);
            let wp = decode_node_waiver_policy(code).unwrap();
            assert_eq!(node_waiver_policy_discriminant(&wp), code);
            let tw = decode_time_window_decision(code).unwrap();
            assert_eq!(time_window_discriminant(&tw), code);
        }
        for code in 0..=3u8 {
            let bc = decode_blocker_contribution(code).unwrap();
            assert_eq!(blocker_discriminant(&bc), code);
            let ae = decode_acquire_existing_decision(code).unwrap();
            assert_eq!(acquire_existing_discriminant(&ae), code);
        }
        for pair in [[0, 0], [1, 0], [2, 0], [2, 1], [3, 0], [4, 0]] {
            let cd = decode_cleanup_decision(&pair).unwrap();
            assert_eq!(cleanup_decision_pair(&cd), (pair[0], pair[1]));
        }
        for code in 0..=2u8 {
            let nc = decode_nonce_claim_decision(code).unwrap();
            assert_eq!(nonce_claim_discriminant(&nc), code);
        }
        for (idx, gate) in [
            PolicyGate::Pass,
            PolicyGate::Fail,
            PolicyGate::Warning,
            PolicyGate::Informational,
            PolicyGate::Skipped,
            PolicyGate::Unsupported,
            PolicyGate::NotApplicable,
            PolicyGate::MeasurementError,
            PolicyGate::Blocked,
            PolicyGate::Cancelled,
        ]
        .iter()
        .enumerate()
        {
            assert_eq!(encode_policy_gate(gate) as usize, idx);
            assert_eq!(encode_policy_gate(&clone_policy_gate(gate)) as usize, idx);
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_sealed_memfd_executes_verified_elf_without_toctou() {
        let true_bin = [Path::new("/usr/bin/true"), Path::new("/bin/true")]
            .into_iter()
            .find(|p| p.is_file())
            .expect("Linux host must have /bin/true or /usr/bin/true");

        let dir = tempdir().unwrap();
        let copy_path = dir.path().join("true-elf-copy");
        fs::copy(true_bin, &copy_path).unwrap();
        let mut perms = fs::metadata(&copy_path).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&copy_path, perms).unwrap();

        let digest = hash_file_sha256(&copy_path).unwrap();
        let sealed = prepare_sealed_authority(&copy_path, Some(&digest))
            .expect("ELF must seal cleanly into memfd");
        assert!(sealed.is_elf, "ELF magic must be detected");

        // Delete/overwrite the on-disk path AFTER sealing to prove TOCTOU immunity:
        // spawning the sealed descriptor still executes the verified ELF bytes!
        fs::write(&copy_path, b"tampered-after-seal").unwrap();
        let mut child =
            spawn_sealed_authority(&sealed, &copy_path).expect("sealed ELF spawn must succeed");
        let status = child.wait().expect("wait must succeed");
        assert!(
            status.success(),
            "sealed /bin/true ELF must exit 0 even after disk tampering"
        );

        // Spawning /bin/true via full RattleAuthorityClient::spawn verifies SHA-256 +
        // sealed ELF execution and fails closed at handshake (unexpected EOF).
        let err = RattleAuthorityClient::spawn(true_bin, Some(&digest))
            .err()
            .expect("/bin/true does not speak GHRK");
        assert!(matches!(err, RattleAuthorityError::Io(_)));
    }

    #[cfg(unix)]
    mod unix_mock_tests {
        use super::*;
        use std::os::unix::fs::PermissionsExt;

        fn python3_path() -> PathBuf {
            for candidate in ["/usr/bin/python3", "/usr/local/bin/python3", "/bin/python3"] {
                let p = PathBuf::from(candidate);
                if p.is_file() {
                    return p;
                }
            }
            if let Some(paths) = env::var_os("PATH") {
                for dir in env::split_paths(&paths) {
                    let p = dir.join("python3");
                    if p.is_file() {
                        return p;
                    }
                }
            }
            panic!("python3 executable not found for unix mock authority tests");
        }

        fn write_mock_script(dir: &Path, name: &str, body: &str) -> PathBuf {
            let py = python3_path();
            let path = dir.join(name);
            let script = format!("#!{}\n{}", py.display(), body);
            fs::write(&path, script).unwrap();
            let mut perms = fs::metadata(&path).unwrap().permissions();
            perms.set_mode(0o755);
            fs::set_permissions(&path, perms).unwrap();
            path
        }

        const FULL_MOCK_V2_BODY: &str = r#"
import struct, sys

r = sys.stdin.buffer
w = sys.stdout.buffer

def read_exact(n):
    buf = b""
    while len(buf) < n:
        chunk = r.read(n - len(buf))
        if not chunk:
            return None
        buf += chunk
    return buf

hs = read_exact(8)
if hs != b"GHRA\x02\x00\x00\x00":
    sys.exit(2)
w.write(b"GHRK\x02\x00\xff\x01")
w.flush()

def check_plan_node(pos, plan_len, kind, dep_count, has_sec, has_aud):
    if pos >= plan_len: return 6
    if kind == 0:
        if pos != 0: return 2
        return 3 if dep_count != 0 else 0
    if kind == 1:
        if pos != 1: return 2
        return 3 if (dep_count != 1 or not has_sec) else 0
    if kind == 2:
        if pos < 2: return 2
        return 4 if (not has_aud or dep_count == 0) else 0
    sys.exit(2)

def check_plan_edge(node_pos, has_dep, dep_pos, plan_len):
    if node_pos >= plan_len: return 6
    if not has_dep: return 5
    if dep_pos >= plan_len: return 6
    if dep_pos >= node_pos: return 7
    return 0

def classify_lease(now, exp, obs):
    if obs == 0: return 0
    if obs in (1, 3): return 1
    if obs == 2: return 2
    if obs == 4: return 1 if now > exp else 0
    sys.exit(2)

while True:
    tag = r.read(1)
    if not tag:
        w.flush()
        sys.exit(0)
    op = tag[0]
    if op == 1:
        p = read_exact(33)
        if p is None: sys.exit(2)
        obs_n, obs_d, cmp_op, lim_n, lim_d = struct.unpack("<QQBQQ", p)
        if obs_d == 0 or lim_d == 0 or cmp_op > 5:
            w.write(b"\xff")
        else:
            lhs = obs_n * lim_d
            rhs = lim_n * obs_d
            res = [lhs < rhs, lhs <= rhs, lhs == rhs, lhs != rhs, lhs >= rhs, lhs > rhs][cmp_op]
            w.write(bytes([1 if res else 0]))
    elif op == 2:
        p = read_exact(16)
        if p is None: sys.exit(2)
        cov, tot = struct.unpack("<QQ", p)
        w.write(bytes([1 if (tot > 0 and cov <= tot) else 0]))
    elif op == 3:
        p = read_exact(7)
        if p is None: sys.exit(2)
        cmp_op, hp, has_p, bp, order, allow_leg, deny_reg = p
        if has_p == 0:
            trend = 0
            base_failed = False
        else:
            base_failed = (bp == 0)
            if order == 1: trend = 1
            elif cmp_op in (0, 1): trend = 2 if order == 0 else 3
            elif cmp_op in (4, 5): trend = 3 if order == 0 else 2
            else:
                if hp == bp: trend = 1
                elif hp == 1: trend = 2
                else: trend = 3
        if hp == 1: debt = 2 if base_failed else 0
        elif base_failed: debt = [1, 3, 4, 5][trend]
        else: debt = 1
        rem = 1 if hp == 0 else 0
        reg = 1 if trend == 3 else 0
        leg = 1 if (hp == 0 and base_failed and reg == 0 and allow_leg == 1) else 0
        violated = (hp == 0 and leg == 0) or (reg == 1 and deny_reg == 1)
        act = 2 if violated else (1 if leg == 1 else 0)
        w.write(bytes([1, trend, debt, rem, reg, leg, act]))
    elif op == 4:
        p = read_exact(27)
        if p is None: sys.exit(2)
        rev, scope, self_app, ns, nn, es, en = struct.unpack("<BBB qI qI", p)
        if rev: out = 1
        elif not scope: out = 2
        elif self_app: out = 3
        elif ns < es or (ns == es and nn < en): out = 0
        else: out = 4
        w.write(bytes([out]))
    elif op == 5:
        hdr = read_exact(5)
        if hdr is None: sys.exit(2)
        complete, count = struct.unpack("<BI", hdr)
        steps = read_exact(count)
        if steps is None: sys.exit(2)
        acc = 0
        for s in steps:
            if s > 3: s = 3
            if s > acc: acc = s
        if complete == 0: acc = 3
        w.write(bytes([acc]))
    elif op == 6:
        hdr = read_exact(8)
        if hdr is None: sys.exit(2)
        ll, rl = struct.unpack("<II", hdr)
        lhs = read_exact(ll)
        rhs = read_exact(rl)
        if lhs is None or rhs is None: sys.exit(2)
        if ll < rl: out = 0
        elif ll > rl: out = 2
        elif lhs < rhs: out = 0
        elif lhs > rhs: out = 2
        else: out = 1
        w.write(bytes([out]))
    elif op == 7:
        hdr = read_exact(4)
        if hdr is None: sys.exit(2)
        (cnt,) = struct.unpack("<I", hdr)
        raw = read_exact(cnt * 2)
        if raw is None: sys.exit(2)
        acc = 0
        for i in range(cnt):
            req_b, gate = raw[2 * i], raw[2 * i + 1]
            if req_b == 0: c = 0
            elif gate in (0, 3): c = 0
            elif gate == 7: c = 3
            elif gate == 1: c = 2
            elif gate <= 9: c = 1
            else: sys.exit(2)
            if c > acc: acc = c
        w.write(bytes([acc]))
    elif op == 8:
        p = read_exact(2)
        if p is None: sys.exit(2)
        req_b, viol = p
        ok = (viol != 2) if req_b else True
        w.write(bytes([1 if ok else 0]))
    elif op == 9:
        p = read_exact(6)
        if p is None: sys.exit(2)
        inv, bnd, nosym, reg, sz, dig = p
        if not inv: out = 1
        elif not bnd: out = 2
        elif not nosym: out = 3
        elif not reg: out = 4
        elif not sz or not dig: out = 5
        else: out = 0
        w.write(bytes([out]))
    elif op == 10:
        hdr = read_exact(4)
        if hdr is None: sys.exit(2)
        (cnt,) = struct.unpack("<I", hdr)
        raw = read_exact(cnt)
        if raw is None: sys.exit(2)
        acc = 0
        for b in raw:
            if b > 1: sys.exit(2)
            if b == 1: acc = 1
        w.write(bytes([acc]))
    elif op == 11:
        p = read_exact(3)
        if p is None: sys.exit(2)
        r_b, d_b, f_b = p
        if r_b:
            out = 6 if not d_b else (4 if not f_b else 0)
        elif d_b:
            out = 1 if f_b else 2
        else:
            out = 5 if f_b else 3
        w.write(bytes([out]))
    elif op == 12:
        p = read_exact(6)
        if p is None: sys.exit(2)
        sk, ol, nl, oh, nh, ss = p
        if (not sk) and (not ol) and (not nl): out = 3
        elif oh and nh and (not ss): out = 4
        elif nl and (not ol): out = 1
        elif (not oh) and nh: out = 2
        else: out = 0
        w.write(bytes([out]))
    elif op == 13:
        hdr = read_exact(40)
        if hdr is None: sys.exit(2)
        plen, sc, ac, uid, nlen, elen = struct.unpack("<QQQQII", hdr)
        nv = 0
        for _ in range(nlen):
            np = read_exact(19)
            if np is None: sys.exit(2)
            pos, kind, dc, hs, ha = struct.unpack("<QBQBB", np)
            v = check_plan_node(pos, plen, kind, dc, hs, ha)
            if nv == 0: nv = v
        ev = 0
        for _ in range(elen):
            ep = read_exact(17)
            if ep is None: sys.exit(2)
            npos, hd, dpos = struct.unpack("<QBQ", ep)
            v = check_plan_edge(npos, hd, dpos, plen)
            if ev == 0: ev = v
        if plen < 2 or sc != 1 or ac != 1: out = 1
        elif uid != plen: out = 8
        elif nv != 0: out = 9
        elif ev != 0: out = 10
        else: out = 0
        w.write(bytes([out]))
    elif op == 14:
        p = read_exact(26)
        if p is None: sys.exit(2)
        st, unmet, canc, run_c, max_p = struct.unpack("<BQBQQ", p)
        if canc: out = 3
        elif st != 0: out = 1
        elif unmet != 0: out = 2
        elif max_p == 0 or run_c >= max_p: out = 4
        else: out = 0
        w.write(bytes([out]))
    elif op == 15:
        p = read_exact(3)
        if p is None: sys.exit(2)
        st, oc, waiv = p
        if st != 1: out = st
        elif oc == 2: out = 4
        elif oc == 0: out = 2
        else: out = 2 if waiv else 3
        w.write(bytes([out]))
    elif op == 16:
        p = read_exact(17)
        if p is None: sys.exit(2)
        bi, tot, val = struct.unpack("<BQQ", p)
        if bi: out = 3 if tot != 0 else 0
        elif tot == 0: out = 0
        elif tot > 1: out = 4
        elif val == 1: out = 1
        else: out = 2
        w.write(bytes([out]))
    elif op == 17:
        p = read_exact(19)
        if p is None: sys.exit(2)
        rep, now, exp, obs, idp = struct.unpack("<BQQBB", p)
        if rep: out = 0
        else:
            ls = classify_lease(now, exp, obs)
            if ls == 2: out = 2
            elif ls == 0: out = 1
            else: out = 3 if idp else 2
        w.write(bytes([out]))
    elif op == 18:
        p = read_exact(19)
        if p is None: sys.exit(2)
        grd, now, exp, obs, idp = struct.unpack("<BQQBB", p)
        if grd == 1: out = bytes([0, 0])
        elif grd == 2:
            if not idp: out = bytes([3, 0])
            elif obs in (1, 3): out = bytes([4, 0])
            elif obs == 0: out = bytes([0, 0])
            else: out = bytes([3, 0])
        else:
            ls = classify_lease(now, exp, obs)
            if ls == 2: out = bytes([1, 0])
            elif ls == 1: out = bytes([4, 0]) if idp else bytes([2, 1])
            else: out = bytes([0, 0]) if idp else bytes([2, 0])
        w.write(out)
    elif op == 19:
        p = read_exact(41)
        if p is None: sys.exit(2)
        iss, exp, now, skew, hma, ma = struct.unpack("<QQQQBQ", p)
        if exp <= iss: out = 1
        elif iss > now + skew: out = 2
        elif exp + skew < now: out = 3
        elif hma and exp > iss + ma: out = 4
        else: out = 0
        w.write(bytes([out]))
    elif op == 20:
        p = read_exact(19)
        if p is None: sys.exit(2)
        sm, he, eau, now, ld = struct.unpack("<BBQQB", p)
        if not sm: out = 1
        elif he and eau >= now: out = 2
        elif ld: out = 2
        else: out = 0
        w.write(bytes([out]))
    else:
        sys.exit(2)
    w.flush()
"#;

        #[test]
        fn pinned_sha256_uppercase_round_trip_all_v2_ops_and_clean_close() {
            let dir = tempdir().unwrap();
            let script = write_mock_script(dir.path(), "mock_v2_ok.py", FULL_MOCK_V2_BODY);
            let digest_upper = hash_file_sha256(&script).unwrap().to_ascii_uppercase();

            let mut client =
                RattleAuthorityClient::spawn(&script, Some(&digest_upper)).expect("valid pin");

            let report = client
                .verify_differential_parity()
                .expect("full v2 parity must pass");
            assert!(report.total_cases() >= 90);
            assert!(report.canonical_digit_cases > 0);
            assert!(report.policy_cases > 0);
            assert!(report.evidence_cases > 0);
            assert!(report.plan_cases > 0);
            assert!(report.scheduler_cases > 0);
            assert!(report.lease_cases > 0);
            assert!(report.adapter_cases > 0);

            // Exceeding MAX_GATE_STEPS fails closed locally without corrupting the session.
            let oversized_steps: Vec<StepOutcome> =
                (0..=MAX_GATE_STEPS).map(|_| StepOutcome::Pass).collect();
            assert!(matches!(
                client.evaluate_gate_steps(&oversized_steps, true),
                Err(RattleAuthorityError::InputOutOfBounds(_))
            ));

            let oversized_bytes = vec![b'1'; MAX_GATE_STEPS + 1];
            assert!(matches!(
                client.compare_canonical_digits(&oversized_bytes, b"1"),
                Err(RattleAuthorityError::InputOutOfBounds(_))
            ));
            assert!(matches!(
                client.compare_canonical_digits(b"1", &oversized_bytes),
                Err(RattleAuthorityError::InputOutOfBounds(_))
            ));

            let oversized_policy: Vec<(bool, PolicyGate)> = (0..=MAX_GATE_STEPS)
                .map(|_| (true, PolicyGate::Pass))
                .collect();
            assert!(matches!(
                client.fold_policy_contributions(&oversized_policy),
                Err(RattleAuthorityError::InputOutOfBounds(_))
            ));

            let oversized_evidence: Vec<EvidenceVerdict> = (0..=MAX_GATE_STEPS)
                .map(|_| EvidenceVerdict::Complete)
                .collect();
            assert!(matches!(
                client.fold_evidence_verdicts(&oversized_evidence),
                Err(RattleAuthorityError::InputOutOfBounds(_))
            ));

            let oversized_edges = vec![
                PlanEdgeCheckInput {
                    node_pos: 1,
                    dep_pos: Some(0),
                };
                MAX_GATE_STEPS + 1
            ];
            assert!(matches!(
                client.verify_plan_certificate_batch(2, 1, 1, 2, &[], &oversized_edges),
                Err(RattleAuthorityError::InputOutOfBounds(_))
            ));

            // Session remains healthy after local bounds rejections.
            assert!(client.ratio_within_total(4, 5).unwrap());
            client.close().expect("clean EOF must exit 0");
        }

        #[test]
        fn parity_helpers_fail_closed_on_divergent_authority() {
            let dir = tempdir().unwrap();
            let lying_body = r#"
import struct, sys
r = sys.stdin.buffer
w = sys.stdout.buffer
r.read(8)
w.write(b"GHRK\x02\x00\xff\x01")
w.flush()
while True:
    t = r.read(1)
    if not t:
        sys.exit(0)
    op = t[0]
    if op == 1:
        r.read(33); w.write(b"\x00")
    elif op == 2:
        r.read(16); w.write(b"\x00")
    elif op == 3:
        r.read(7); w.write(bytes([1, 0, 0, 0, 0, 0, 0]))
    elif op == 4:
        r.read(27); w.write(b"\x04")
    elif op == 5:
        hdr = r.read(5); cnt = int.from_bytes(hdr[1:5], "little"); r.read(cnt); w.write(b"\x03")
    elif op == 6:
        ll, rl = struct.unpack("<II", r.read(8)); r.read(ll + rl); w.write(b"\x02")
    elif op == 7:
        (cnt,) = struct.unpack("<I", r.read(4)); r.read(cnt * 2); w.write(b"\x03")
    elif op == 8:
        r.read(2); w.write(b"\x00")
    elif op == 9:
        r.read(6); w.write(b"\x05")
    elif op == 10:
        (cnt,) = struct.unpack("<I", r.read(4)); r.read(cnt); w.write(b"\x01")
    elif op == 11:
        r.read(3); w.write(b"\x06")
    elif op == 12:
        r.read(6); w.write(b"\x04")
    elif op == 13:
        _, _, _, _, nl, el = struct.unpack("<QQQQII", r.read(40)); r.read(nl * 19 + el * 17); w.write(b"\x0a")
    elif op == 14:
        r.read(26); w.write(b"\x04")
    elif op == 15:
        r.read(3); w.write(b"\x05")
    elif op == 16:
        r.read(17); w.write(b"\x04")
    elif op == 17:
        r.read(19); w.write(b"\x03")
    elif op == 18:
        r.read(19); w.write(b"\x04\x00")
    elif op == 19:
        r.read(41); w.write(b"\x04")
    elif op == 20:
        r.read(19); w.write(b"\x02")
    w.flush()
"#;
            let script = write_mock_script(dir.path(), "lying_mock_v2.py", lying_body);
            let mut client = RattleAuthorityClient::spawn(&script, None).unwrap();

            assert!(matches!(
                client.check_fraction_threshold_parity(4, 5, CmpOp::Eq, 80, 100),
                Err(RattleAuthorityError::ProtocolViolation(_))
            ));
            assert!(matches!(
                client.ratio_within_total_parity(4, 5),
                Err(RattleAuthorityError::ProtocolViolation(_))
            ));
            assert!(matches!(
                client.compare_canonical_digits_parity(b"1", b"2"),
                Err(RattleAuthorityError::ProtocolViolation(_))
            ));
            assert!(matches!(
                client.ratchet_decision_parity(CmpOp::Le, false, Prior::New, false, true),
                Err(RattleAuthorityError::ProtocolViolation(_))
            ));
            assert!(matches!(
                client.evaluate_waiver_parity(false, true, false, 10, 0, 20, 0),
                Err(RattleAuthorityError::ProtocolViolation(_))
            ));
            assert!(matches!(
                client.evaluate_gate_steps_parity(&[StepOutcome::Pass], true),
                Err(RattleAuthorityError::ProtocolViolation(_))
            ));
            assert!(matches!(
                client.fold_policy_contributions_parity(&[(true, PolicyGate::Pass)]),
                Err(RattleAuthorityError::ProtocolViolation(_))
            ));
            assert!(matches!(
                client.policy_combination_valid_parity(true, Violation::Fail),
                Err(RattleAuthorityError::ProtocolViolation(_))
            ));
            assert!(matches!(
                client.verify_artifact_binding_parity(true, true, true, true, true, true),
                Err(RattleAuthorityError::ProtocolViolation(_))
            ));
            assert!(matches!(
                client.fold_evidence_verdicts_parity(&[EvidenceVerdict::Complete]),
                Err(RattleAuthorityError::ProtocolViolation(_))
            ));
            assert!(matches!(
                client.classify_path_membership_parity(true, true, true),
                Err(RattleAuthorityError::ProtocolViolation(_))
            ));
            assert!(matches!(
                client.classify_declaration_merge_parity(true, true, true, true, true, true),
                Err(RattleAuthorityError::ProtocolViolation(_))
            ));
            assert!(matches!(
                client.verify_plan_certificate_batch_parity(2, 1, 1, 2, &[], &[]),
                Err(RattleAuthorityError::ProtocolViolation(_))
            ));
            assert!(matches!(
                client.evaluate_dispatch_parity(SchedulerNodeState::Pending, 0, false, 0, 2),
                Err(RattleAuthorityError::ProtocolViolation(_))
            ));
            assert!(matches!(
                client.transition_on_completion_parity(
                    SchedulerNodeState::Running,
                    CompletionInput::Passed,
                    false
                ),
                Err(RattleAuthorityError::ProtocolViolation(_))
            ));
            assert!(matches!(
                client.evaluate_node_waiver_policy_parity(false, 1, 1),
                Err(RattleAuthorityError::ProtocolViolation(_))
            ));
            assert!(matches!(
                client.decide_acquire_existing_parity(true, 100, 0, ProcessObservation::Dead, true),
                Err(RattleAuthorityError::ProtocolViolation(_))
            ));
            assert!(matches!(
                client.decide_cleanup_parity(
                    ReportGuardState::GuardHeldByOther,
                    100,
                    0,
                    ProcessObservation::Dead,
                    true
                ),
                Err(RattleAuthorityError::ProtocolViolation(_))
            ));
            assert!(matches!(
                client.evaluate_time_window_parity(100, 200, 150, 30, Some(100)),
                Err(RattleAuthorityError::ProtocolViolation(_))
            ));
            assert!(matches!(
                client.evaluate_nonce_claim_parity(true, None, 100, false),
                Err(RattleAuthorityError::ProtocolViolation(_))
            ));
            client.close().unwrap();
        }

        #[test]
        fn bad_handshake_magic_version_and_caps_fail_closed() {
            let dir = tempdir().unwrap();
            for (name, reply) in [
                ("bad_magic.py", r#"b"NOPE\x02\x00\xff\x01""#),
                ("bad_ver.py", r#"b"GHRK\x01\x00\xff\x01""#),
                ("bad_caps.py", r#"b"GHRK\x02\x00\x07\x00""#),
            ] {
                let body = format!(
                    "import sys\nsys.stdin.buffer.read(8)\nsys.stdout.buffer.write({reply})\nsys.stdout.buffer.flush()\n"
                );
                let script = write_mock_script(dir.path(), name, &body);
                let err = RattleAuthorityClient::spawn(&script, None)
                    .err()
                    .expect("bad handshake must fail");
                assert!(matches!(err, RattleAuthorityError::ProtocolViolation(_)));
            }
        }

        #[test]
        fn truncated_response_and_premature_exit_fail_closed() {
            let dir = tempdir().unwrap();
            let body = r#"
import sys
sys.stdin.buffer.read(8)
sys.stdout.buffer.write(b"GHRK\x02\x00\xff\x01")
sys.stdout.buffer.flush()
sys.stdin.buffer.read(1)
sys.exit(2)
"#;
            let script = write_mock_script(dir.path(), "premature_exit.py", body);
            let mut client = RattleAuthorityClient::spawn(&script, None).unwrap();
            let err = client
                .ratio_within_total(1, 2)
                .expect_err("premature exit must fail");
            assert!(matches!(err, RattleAuthorityError::Io(_)));
        }

        #[test]
        fn corrupt_response_bytes_and_nonzero_close_fail_closed() {
            let dir = tempdir().unwrap();
            let corrupt_body = r#"
import sys
sys.stdin.buffer.read(8)
sys.stdout.buffer.write(b"GHRK\x02\x00\xff\x01")
sys.stdout.buffer.flush()
sys.stdin.buffer.read(17)
sys.stdout.buffer.write(b"\x42")
sys.stdout.buffer.flush()
"#;
            let corrupt = write_mock_script(dir.path(), "corrupt_byte.py", corrupt_body);
            let mut client = RattleAuthorityClient::spawn(&corrupt, None).unwrap();
            let err = client
                .ratio_within_total(1, 2)
                .expect_err("corrupt byte must fail");
            assert!(matches!(err, RattleAuthorityError::ProtocolViolation(_)));

            let bad_exit_body = r#"
import sys
sys.stdin.buffer.read(8)
sys.stdout.buffer.write(b"GHRK\x02\x00\xff\x01")
sys.stdout.buffer.flush()
sys.stdin.buffer.read(1)
sys.exit(7)
"#;
            let bad_exit = write_mock_script(dir.path(), "bad_exit.py", bad_exit_body);
            let client = RattleAuthorityClient::spawn(&bad_exit, None).unwrap();
            let err = client.close().expect_err("non-zero exit must fail close");
            assert!(matches!(err, RattleAuthorityError::ProtocolViolation(_)));
        }

        #[test]
        fn spawn_non_executable_file_returns_spawn_failed() {
            let dir = tempdir().unwrap();
            let path = dir.path().join("not_executable");
            fs::write(&path, b"not executable").unwrap();
            let mut perms = fs::metadata(&path).unwrap().permissions();
            perms.set_mode(0o644);
            fs::set_permissions(&path, perms).unwrap();

            let err = RattleAuthorityClient::spawn(&path, None)
                .err()
                .expect("non-executable file must fail spawn");
            assert!(matches!(err, RattleAuthorityError::SpawnFailed { .. }));
        }

        #[test]
        fn from_env_values_happy_path_with_pinned_sha256() {
            let dir = tempdir().unwrap();
            let script = write_mock_script(dir.path(), "env_ok.py", FULL_MOCK_V2_BODY);
            let digest = hash_file_sha256(&script).unwrap();

            let mut client = RattleAuthorityClient::from_env_values(
                Some(script.into_os_string()),
                Some(OsString::from(digest)),
            )
            .expect("valid env config must succeed")
            .expect("configured env must yield Some(client)");
            assert!(client.ratio_within_total(4, 5).unwrap());
            client.close().expect("clean EOF must exit 0");
        }
    }
}
