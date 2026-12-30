//! Fail-closed Rust host client for the GateHouse Rattle verified authority
//! (`GHRA` v1 binary protocol over stdin/stdout).
//!
//! When configured via [`ENV_AUTHORITY_BIN`], all authority checks fail closed
//! on missing binaries, SHA-256 pinning mismatches, handshake errors,
//! unexpected EOF, malformed responses, or non-zero child exit codes. The
//! client never falls back silently to local Rust evaluation.

use gatehouse_verified_kernels::comparison::{self, CmpOp, CmpOrder};
use gatehouse_verified_kernels::ratchet::{
    self, Prior, RatchetAction, RatchetDebt, RatchetDecision, RatchetTrend,
};
use gatehouse_verified_kernels::verdict::{self, GateVerdict, StepOutcome, WaiverDecision};
use sha2::{Digest, Sha256};
use std::env;
use std::ffi::OsString;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, ChildStdin, ChildStdout, Command, Stdio};

/// Environment variable pointing to the Rattle verified authority binary.
pub const ENV_AUTHORITY_BIN: &str = "GATEHOUSE_RATTLE_AUTHORITY";

/// Optional environment variable pinning the expected SHA-256 hex digest of
/// [`ENV_AUTHORITY_BIN`]. Must never be set without [`ENV_AUTHORITY_BIN`].
pub const ENV_AUTHORITY_SHA256: &str = "GATEHOUSE_RATTLE_AUTHORITY_SHA256";

/// Supported `GHRA` wire protocol version.
pub const PROTOCOL_VERSION: u16 = 1;

/// Maximum number of gate steps accepted in a single `evaluate_gate_steps` RPC.
pub const MAX_GATE_STEPS: usize = 65_536;

const REQ_MAGIC: &[u8; 4] = b"GHRA";
const ACK_MAGIC: &[u8; 4] = b"GHRK";
const REQUIRED_CAPS: u16 = 0x0007;

const OP_CHECK_FRACTION_THRESHOLD: u8 = 0x01;
const OP_RATIO_WITHIN_TOTAL: u8 = 0x02;
const OP_RATCHET_DECISION: u8 = 0x03;
const OP_EVALUATE_WAIVER: u8 = 0x04;
const OP_EVALUATE_GATE_STEPS: u8 = 0x05;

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
/// `gatehouse_verified_kernels`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorityOracleReport {
    pub comparison_cases: usize,
    pub ratio_cases: usize,
    pub ratchet_cases: usize,
    pub waiver_cases: usize,
    pub gate_step_cases: usize,
}

impl AuthorityOracleReport {
    /// Total number of differential test cases verified across all kernels.
    pub fn total_cases(&self) -> usize {
        self.comparison_cases
            + self.ratio_cases
            + self.ratchet_cases
            + self.waiver_cases
            + self.gate_step_cases
    }
}

/// Persistent IPC client speaking `GHRA` v1 to a verified Rattle authority
/// subprocess.
pub struct RattleAuthorityClient {
    child: Option<Child>,
    stdin: Option<ChildStdin>,
    stdout: Option<ChildStdout>,
}

impl RattleAuthorityClient {
    /// Validates the target binary (regular file + optional SHA-256 pin),
    /// spawns the child process with piped stdio and a clean environment, and
    /// performs the mandatory `GHRA` v1 handshake.
    pub fn spawn(path: &Path, expected_sha256: Option<&str>) -> Result<Self, RattleAuthorityError> {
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

        let mut child = cmd
            .spawn()
            .map_err(|source| RattleAuthorityError::SpawnFailed {
                path: path.to_path_buf(),
                source,
            })?;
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

        let expected = match sha256 {
            None => None,
            Some(raw) => {
                let s =
                    raw.into_string()
                        .map_err(|_| RattleAuthorityError::InvalidExpectedSha256 {
                            detail: format!("{ENV_AUTHORITY_SHA256} is not valid UTF-8"),
                        })?;
                if s.is_empty() {
                    return Err(RattleAuthorityError::InvalidExpectedSha256 {
                        detail: format!("{ENV_AUTHORITY_SHA256} is set but empty"),
                    });
                }
                Some(s)
            }
        };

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

        let mut resp = [0u8; 1];
        self.exchange(&req, &mut resp)?;
        decode_opt_bool(resp[0])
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

        let mut resp = [0u8; 1];
        self.exchange(&req, &mut resp)?;
        decode_bool(resp[0], "ratio_within_total")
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

        let mut resp = [0u8; 1];
        self.exchange(&req, &mut resp)?;
        decode_waiver_decision(resp[0])
    }

    /// Folds step outcomes with evidence completeness via opcode `0x05`.
    ///
    /// Rejects `steps.len() > MAX_GATE_STEPS` before writing to the wire.
    pub fn evaluate_gate_steps(
        &mut self,
        steps: &[StepOutcome],
        evidence_complete: bool,
    ) -> Result<GateVerdict, RattleAuthorityError> {
        if steps.len() > MAX_GATE_STEPS {
            return Err(RattleAuthorityError::InputOutOfBounds(format!(
                "gate step count {} exceeds maximum {}",
                steps.len(),
                MAX_GATE_STEPS
            )));
        }

        let len_u32 = u32::try_from(steps.len()).map_err(|_| {
            RattleAuthorityError::InputOutOfBounds("gate step count overflows u32".into())
        })?;
        let mut req = Vec::with_capacity(6 + steps.len());
        req.push(OP_EVALUATE_GATE_STEPS);
        req.push(u8::from(evidence_complete));
        req.extend_from_slice(&len_u32.to_le_bytes());
        for step in steps {
            req.push(encode_step_outcome(step));
        }

        let mut resp = [0u8; 1];
        self.exchange(&req, &mut resp)?;
        decode_gate_verdict(resp[0])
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
        if remote != local {
            return Err(RattleAuthorityError::ProtocolViolation(format!(
                "ratio parity mismatch for ({covered}/{total}): remote={remote}, local={local}"
            )));
        }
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
        if waiver_discriminant(&remote) != waiver_discriminant(&local) {
            return Err(RattleAuthorityError::ProtocolViolation(format!(
                "waiver parity mismatch: remote={}, local={}",
                waiver_discriminant(&remote),
                waiver_discriminant(&local),
            )));
        }
        Ok(remote)
    }

    /// Shadow-checks `evaluate_gate_steps` against
    /// `gatehouse_verified_kernels::verdict::{combine_step_verdict, finalize_gate_verdict}`.
    pub fn evaluate_gate_steps_parity(
        &mut self,
        steps: &[StepOutcome],
        evidence_complete: bool,
    ) -> Result<GateVerdict, RattleAuthorityError> {
        let remote = self.evaluate_gate_steps(steps, evidence_complete)?;
        let local = reference_evaluate_gate_steps(steps, evidence_complete);
        if verdict_discriminant(&remote) != verdict_discriminant(&local) {
            return Err(RattleAuthorityError::ProtocolViolation(format!(
                "gate steps parity mismatch: remote={}, local={}",
                verdict_discriminant(&remote),
                verdict_discriminant(&local),
            )));
        }
        Ok(remote)
    }

    /// Runs a built-in cross-kernel differential parity smoke check across all
    /// 5 `GHRA` v1 operations.
    pub fn verify_differential_parity(
        &mut self,
    ) -> Result<AuthorityOracleReport, RattleAuthorityError> {
        Ok(AuthorityOracleReport {
            comparison_cases: self.verify_comparison_smoke()?,
            ratio_cases: self.verify_ratio_smoke()?,
            ratchet_cases: self.verify_ratchet_smoke()?,
            waiver_cases: self.verify_waiver_smoke()?,
            gate_step_cases: self.verify_gate_steps_smoke()?,
        })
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
        if (caps & REQUIRED_CAPS) != REQUIRED_CAPS {
            return Err(RattleAuthorityError::ProtocolViolation(format!(
                "insufficient authority capabilities: 0x{caps:04x} (need 0x{REQUIRED_CAPS:04x})"
            )));
        }
        Ok(())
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

fn normalize_sha256(hex: &str) -> Result<String, RattleAuthorityError> {
    if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(RattleAuthorityError::InvalidExpectedSha256 {
            detail: format!("expected 64 ASCII hex chars, got length {}", hex.len()),
        });
    }
    Ok(hex.to_ascii_lowercase())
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
    match order {
        CmpOrder::Less => 0,
        CmpOrder::Equal => 1,
        CmpOrder::Greater => 2,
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
    fn decoders_reject_out_of_range_bytes() {
        assert!(matches!(
            decode_opt_bool(0x42),
            Err(RattleAuthorityError::ProtocolViolation(_))
        ));
        assert!(matches!(
            decode_bool(2, "flag"),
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
            decode_ratchet_response(&[0, 0, 0, 0, 0, 0, 0]),
            Err(RattleAuthorityError::ProtocolViolation(_))
        ));
        assert!(matches!(
            decode_ratchet_response(&[1, 9, 0, 0, 0, 0, 0]),
            Err(RattleAuthorityError::ProtocolViolation(_))
        ));
        assert!(matches!(
            decode_ratchet_response(&[1, 0, 9, 0, 0, 0, 0]),
            Err(RattleAuthorityError::ProtocolViolation(_))
        ));
        assert!(matches!(
            decode_ratchet_response(&[1, 0, 0, 2, 0, 0, 0]),
            Err(RattleAuthorityError::ProtocolViolation(_))
        ));
        assert!(matches!(
            decode_ratchet_response(&[1, 0, 0, 0, 0, 0, 9]),
            Err(RattleAuthorityError::ProtocolViolation(_))
        ));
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

        const FULL_MOCK_BODY: &str = r#"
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
if hs != b"GHRA\x01\x00\x00\x00":
    sys.exit(2)
w.write(b"GHRK\x01\x00\x07\x00")
w.flush()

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
            if order == 1:
                trend = 1
            elif cmp_op in (0, 1):
                trend = 2 if order == 0 else 3
            elif cmp_op in (4, 5):
                trend = 3 if order == 0 else 2
            else:
                if hp == bp: trend = 1
                elif hp == 1: trend = 2
                else: trend = 3
        if hp == 1:
            debt = 2 if base_failed else 0
        elif base_failed:
            debt = [1, 3, 4, 5][trend]
        else:
            debt = 1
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
        if complete == 0:
            acc = 3
        w.write(bytes([acc]))
    else:
        sys.exit(2)
    w.flush()
"#;

        #[test]
        fn pinned_sha256_uppercase_round_trip_all_ops_and_clean_close() {
            let dir = tempdir().unwrap();
            let script = write_mock_script(dir.path(), "mock_ok.py", FULL_MOCK_BODY);
            let digest_upper = hash_file_sha256(&script).unwrap().to_ascii_uppercase();

            let mut client =
                RattleAuthorityClient::spawn(&script, Some(&digest_upper)).expect("valid pin");

            let report = client
                .verify_differential_parity()
                .expect("full parity must pass");
            assert!(report.total_cases() >= 50);

            // Exceeding MAX_GATE_STEPS fails closed locally without corrupting the session.
            let oversized: Vec<StepOutcome> =
                (0..=MAX_GATE_STEPS).map(|_| StepOutcome::Pass).collect();
            let err = client
                .evaluate_gate_steps(&oversized, true)
                .err()
                .expect("oversized steps must fail");
            assert!(matches!(err, RattleAuthorityError::InputOutOfBounds(_)));

            // Session remains healthy after local bounds rejection.
            assert!(client.ratio_within_total(4, 5).unwrap());
            client.close().expect("clean EOF must exit 0");
        }

        #[test]
        fn parity_helpers_fail_closed_on_divergent_authority() {
            let dir = tempdir().unwrap();
            let lying_body = r#"
import sys
r = sys.stdin.buffer
w = sys.stdout.buffer
r.read(8)
w.write(b"GHRK\x01\x00\x07\x00")
w.flush()
while True:
    t = r.read(1)
    if not t:
        sys.exit(0)
    op = t[0]
    if op == 1:
        r.read(33)
        w.write(b"\x00")
    elif op == 2:
        r.read(16)
        w.write(b"\x00")
    elif op == 3:
        r.read(7)
        w.write(bytes([1, 0, 0, 0, 0, 0, 0]))
    elif op == 4:
        r.read(27)
        w.write(b"\x04")
    elif op == 5:
        hdr = r.read(5)
        cnt = int.from_bytes(hdr[1:5], "little")
        r.read(cnt)
        w.write(b"\x03")
    w.flush()
"#;
            let script = write_mock_script(dir.path(), "lying_mock.py", lying_body);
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
            client.close().unwrap();
        }

        #[test]
        fn bad_handshake_magic_version_and_caps_fail_closed() {
            let dir = tempdir().unwrap();
            for (name, reply) in [
                ("bad_magic.py", r#"b"NOPE\x01\x00\x07\x00""#),
                ("bad_ver.py", r#"b"GHRK\x02\x00\x07\x00""#),
                ("bad_caps.py", r#"b"GHRK\x01\x00\x03\x00""#),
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
sys.stdout.buffer.write(b"GHRK\x01\x00\x07\x00")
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
sys.stdout.buffer.write(b"GHRK\x01\x00\x07\x00")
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
sys.stdout.buffer.write(b"GHRK\x01\x00\x07\x00")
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
            let script = write_mock_script(dir.path(), "env_ok.py", FULL_MOCK_BODY);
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
