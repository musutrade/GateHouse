//! Opt-in, host-authorized execution MCP tools (disabled by default).
//!
//! Security invariants:
//! - Never enabled unless the host passes both `--allow-authorized-exec` and
//!   `--execution-grant <PATH>` on the CLI.
//! - Grant and optional Ed25519 key files must be regular, non-symlink files
//!   residing strictly outside the canonicalized workspace root.
//! - Every execution tool re-verifies canonical root, grant immutability,
//!   expiration, invocation budget, exact config snapshot SHA-256s, fresh
//!   in-memory plan binding, and anti-escalation/no-shell step rules BEFORE
//!   running, and re-verifies config immutability AFTER running.
use super::tools::{
    decode_args, sanitize_json_value, sanitize_text, McpContext, ToolCallError, ToolOutput,
};
use crate::config::{StepConfig, StepKind, DEFAULT_CONFIG_PATH, MAX_CONFIG_BYTES};
use crate::project::Project;
use crate::scope::{select_explicit_components_pure, ScopeMode, ScopeResult};
use crate::verify::{ExecutionOptions, SummaryCommand};
use anyhow::{anyhow, bail, ensure, Context, Result};
use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use chrono::{DateTime, Utc};
use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::fs;
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU32, Ordering};

pub(super) const GRANT_SCHEMA: &str = "mcp-execution-grant/v1";
const GRANT_SIGNING_DOMAIN: &[u8] = b"harness-gate/mcp-execution-grant/v1\0";
const PLAN_BINDING_DOMAIN: &[u8] = b"harness-gate/mcp-plan-binding/v1\0";
const MAX_GRANT_BYTES: u64 = 64 * 1024;
const MAX_KEY_BYTES: u64 = 16 * 1024;
const MAX_INVOCATIONS_LIMIT: u32 = 64;
const MAX_EXECUTION_ORDER: usize = 128;
const MAX_FAILURE_TAIL_LINES: usize = 20;

const CLOSED_EXEC_TOOLS: &[&str] = &["exec_verify", "exec_step", "exec_secrets", "exec_audit"];

const FORBIDDEN_ESCALATION_PROGRAMS: &[&str] = &[
    "sudo", "su", "doas", "pkexec", "runas", "chroot", "nsenter", "unshare",
];

const FORBIDDEN_WRAPPER_PROGRAMS: &[&str] = &["env", "xargs", "nohup", "nice", "timeout", "stdbuf"];

const FORBIDDEN_INSTALLER_PROGRAMS: &[&str] = &[
    "curl", "wget", "rustup", "apt", "apt-get", "yum", "dnf", "pacman", "apk", "brew", "pip",
    "pip3", "npm", "npx", "pnpm", "yarn", "winget", "choco",
];

const SHELL_PROGRAMS: &[&str] = &[
    "sh",
    "bash",
    "dash",
    "zsh",
    "ksh",
    "csh",
    "tcsh",
    "fish",
    "cmd",
    "cmd.exe",
    "powershell",
    "pwsh",
];

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ExecutionGrant {
    pub schema: String,
    pub grant_id: String,
    pub workspace_root: String,
    pub config_snapshot: ConfigSnapshotBinding,
    pub allowed_tools: Vec<String>,
    pub plan_binding: PlanBinding,
    pub expires_at: String,
    pub max_invocations: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<GrantSignature>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct ConfigSnapshotBinding {
    pub config_path: String,
    pub flow_sha256: String,
    pub configuration_digest: String,
    pub audit_sha256: String,
    pub secrets_sha256: String,
    pub quality_sha256: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct PlanBinding {
    pub profile: String,
    pub scope_mode: String,
    #[serde(default)]
    pub components: Vec<String>,
    pub execution_order: Vec<String>,
    #[serde(default)]
    pub allowed_steps: Vec<String>,
    pub secrets_mode: String,
    pub plan_digest: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(super) struct GrantSignature {
    pub key_id: String,
    pub signature: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TrustedKeyDoc {
    key_id: String,
    public_key: String,
}

pub(super) struct ExecutionAuth {
    pub grant: ExecutionGrant,
    pub grant_path: PathBuf,
    pub grant_sha256: String,
    pub raw_root: PathBuf,
    pub canonical_root: PathBuf,
    pub expires_at: DateTime<Utc>,
    pub invocations_used: AtomicU32,
}

impl ExecutionAuth {
    pub(super) fn allows_tool(&self, name: &str) -> bool {
        self.grant.allowed_tools.iter().any(|t| t == name)
    }
}

pub(super) fn load_execution_auth(
    raw_root: &Path,
    canonical_root: &Path,
    config_override: Option<&Path>,
    plugins: &crate::plugins::HostOptions,
    grant_path: &Path,
    trusted_key_path: Option<&Path>,
) -> Result<ExecutionAuth> {
    verify_root_not_symlink(raw_root, canonical_root)?;
    let (canonical_grant_path, grant_bytes) = read_outside_workspace_file(
        grant_path,
        canonical_root,
        MAX_GRANT_BYTES,
        "execution grant",
    )?;
    let grant_sha256 = sha256_hex(&grant_bytes);
    let grant = parse_execution_grant(&grant_bytes)?;
    verify_grant_signature(&grant, trusted_key_path, canonical_root)?;
    let expires_at = validate_grant_structure(&grant, canonical_root)?;
    let auth = ExecutionAuth {
        grant,
        grant_path: canonical_grant_path,
        grant_sha256,
        raw_root: raw_root.to_path_buf(),
        canonical_root: canonical_root.to_path_buf(),
        expires_at,
        invocations_used: AtomicU32::new(0),
    };
    let startup_ctx = McpContext {
        root: canonical_root.to_path_buf(),
        config: config_override.map(Path::to_path_buf),
        plugins: plugins.clone(),
        replay_state_dir: None,
        step_cache_dir: None,
        exec_auth: None,
    };
    verify_live_state(&startup_ctx, &auth, None)?;
    Ok(auth)
}

fn parse_execution_grant(grant_bytes: &[u8]) -> Result<ExecutionGrant> {
    let grant_text =
        std::str::from_utf8(grant_bytes).context("execution grant must be valid UTF-8")?;
    let parsed = harness_gate::quality::parse(grant_text)
        .map_err(|_| anyhow!("execution grant is not valid strict JSON"))?;
    serde_json::from_value(parsed)
        .context("execution grant failed strict mcp-execution-grant/v1 schema validation")
}

fn verify_root_not_symlink(raw_root: &Path, canonical_root: &Path) -> Result<()> {
    let meta = fs::symlink_metadata(raw_root).context("inspect workspace root")?;
    ensure!(
        meta.is_dir() && !meta.file_type().is_symlink(),
        "authorized MCP workspace root must be a real directory, not a symbolic link"
    );
    let resolved = raw_root
        .canonicalize()
        .context("canonicalize workspace root")?;
    ensure!(
        resolved == canonical_root,
        "workspace root canonical path drifted after authorization"
    );
    Ok(())
}

fn read_outside_workspace_file(
    path: &Path,
    canonical_root: &Path,
    max_bytes: u64,
    label: &str,
) -> Result<(PathBuf, Vec<u8>)> {
    let meta = fs::symlink_metadata(path).context("inspect host-owned authorization file")?;
    ensure!(
        meta.is_file() && !meta.file_type().is_symlink(),
        "{label} must be a regular file, not a symbolic link"
    );
    ensure!(
        meta.len() <= max_bytes,
        "{label} exceeds {max_bytes} byte limit"
    );
    let canonical = path
        .canonicalize()
        .context("canonicalize host-owned authorization file")?;
    ensure!(
        !canonical.starts_with(canonical_root),
        "{label} must reside outside the untrusted workspace root"
    );
    let bytes = read_bounded_bytes(&canonical, max_bytes, label)?;
    Ok((canonical, bytes))
}

fn read_bounded_bytes(path: &Path, max_bytes: u64, label: &str) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    fs::File::open(path)?
        .take(max_bytes + 1)
        .read_to_end(&mut bytes)
        .context("read bounded authorization input")?;
    ensure!(
        bytes.len() as u64 <= max_bytes,
        "{label} exceeds {max_bytes} byte limit"
    );
    Ok(bytes)
}

fn verify_grant_signature(
    grant: &ExecutionGrant,
    trusted_key_path: Option<&Path>,
    canonical_root: &Path,
) -> Result<()> {
    match (trusted_key_path, &grant.signature) {
        (None, None) => Ok(()),
        (None, Some(_)) => bail!("signed execution grant requires --execution-trusted-key"),
        (Some(_), None) => {
            bail!("--execution-trusted-key was provided but execution grant is unsigned")
        }
        (Some(key_path), Some(sig)) => {
            let key_doc = load_trusted_key_doc(key_path, canonical_root)?;
            ensure!(
                key_doc.key_id == sig.key_id,
                "execution grant key_id does not match trusted key"
            );
            let verifying = decode_verifying_key(&key_doc.public_key)?;
            let signature = decode_signature(&sig.signature)?;
            let payload = canonical_grant_signing_payload(grant)?;
            verifying
                .verify_strict(&payload, &signature)
                .context("execution grant Ed25519 signature verification failed")?;
            Ok(())
        }
    }
}

fn load_trusted_key_doc(key_path: &Path, canonical_root: &Path) -> Result<TrustedKeyDoc> {
    let (_, key_bytes) = read_outside_workspace_file(
        key_path,
        canonical_root,
        MAX_KEY_BYTES,
        "execution trusted key",
    )?;
    let key_text = std::str::from_utf8(&key_bytes).context("trusted key must be valid UTF-8")?;
    let key_val = harness_gate::quality::parse(key_text)
        .map_err(|_| anyhow!("trusted key is not valid strict JSON"))?;
    serde_json::from_value(key_val).context("invalid trusted key JSON")
}

fn decode_verifying_key(b64: &str) -> Result<VerifyingKey> {
    let pub_raw = BASE64
        .decode(b64.as_bytes())
        .context("decode Ed25519 public key")?;
    let pub_arr: [u8; 32] = pub_raw
        .try_into()
        .map_err(|_| anyhow!("Ed25519 public key must be 32 bytes"))?;
    VerifyingKey::from_bytes(&pub_arr).context("parse Ed25519 verifying key")
}

fn decode_signature(b64: &str) -> Result<Signature> {
    let sig_raw = BASE64
        .decode(b64.as_bytes())
        .context("decode Ed25519 signature")?;
    let sig_arr: [u8; 64] = sig_raw
        .try_into()
        .map_err(|_| anyhow!("Ed25519 signature must be 64 bytes"))?;
    Ok(Signature::from_bytes(&sig_arr))
}

pub(super) fn canonical_grant_signing_payload(grant: &ExecutionGrant) -> Result<Vec<u8>> {
    let mut unsigned = grant.clone();
    unsigned.signature = None;
    let body = serde_json::to_vec(&serde_json::to_value(&unsigned)?)?;
    let mut payload = Vec::with_capacity(GRANT_SIGNING_DOMAIN.len() + body.len());
    payload.extend_from_slice(GRANT_SIGNING_DOMAIN);
    payload.extend_from_slice(&body);
    Ok(payload)
}

fn validate_grant_structure(
    grant: &ExecutionGrant,
    canonical_root: &Path,
) -> Result<DateTime<Utc>> {
    ensure!(
        grant.schema == GRANT_SCHEMA,
        "unsupported execution grant schema; expected {GRANT_SCHEMA}"
    );
    ensure!(
        is_valid_grant_id(&grant.grant_id),
        "execution grant_id must be 1..=128 safe ASCII characters"
    );
    let grant_root = Path::new(&grant.workspace_root);
    ensure!(
        grant_root.is_absolute() && grant_root == canonical_root,
        "execution grant workspace_root does not match canonical trusted workspace root"
    );
    validate_config_snapshot_format(&grant.config_snapshot)?;
    validate_allowed_tools(&grant.allowed_tools)?;
    validate_plan_binding_format(grant)?;
    ensure!(
        (1..=MAX_INVOCATIONS_LIMIT).contains(&grant.max_invocations),
        "execution grant max_invocations must be between 1 and {MAX_INVOCATIONS_LIMIT}"
    );
    let expires_at = DateTime::parse_from_rfc3339(&grant.expires_at)
        .context("execution grant expires_at must be RFC3339")?
        .with_timezone(&Utc);
    ensure!(Utc::now() < expires_at, "execution grant has expired");
    Ok(expires_at)
}

fn validate_config_snapshot_format(snapshot: &ConfigSnapshotBinding) -> Result<()> {
    ensure!(
        !snapshot.config_path.is_empty() && snapshot.config_path.len() <= 256,
        "config_snapshot.config_path must be non-empty and bounded"
    );
    ensure!(
        is_hex_sha256(&snapshot.flow_sha256)
            && is_hex_sha256(&snapshot.audit_sha256)
            && is_hex_sha256(&snapshot.secrets_sha256),
        "config_snapshot hashes must be 64-character lowercase SHA-256 hex"
    );
    let config_digest_hex = snapshot
        .configuration_digest
        .strip_prefix("sha256:")
        .context("config_snapshot.configuration_digest must start with sha256:")?;
    ensure!(
        is_hex_sha256(config_digest_hex),
        "config_snapshot.configuration_digest must contain 64-character lowercase SHA-256 hex"
    );
    if let Some(quality_sha) = &snapshot.quality_sha256 {
        ensure!(
            is_hex_sha256(quality_sha),
            "config_snapshot.quality_sha256 must be 64-character lowercase SHA-256 hex"
        );
    }
    Ok(())
}

fn validate_allowed_tools(tools: &[String]) -> Result<()> {
    ensure!(
        !tools.is_empty(),
        "execution grant allowed_tools must not be empty"
    );
    let mut seen = BTreeSet::new();
    for tool in tools {
        ensure!(
            CLOSED_EXEC_TOOLS.contains(&tool.as_str()),
            "tool {:?} is forbidden in host execution grants",
            sanitize_text(tool)
        );
        ensure!(
            seen.insert(tool.as_str()),
            "duplicate tool in execution grant allowed_tools"
        );
    }
    Ok(())
}

fn validate_plan_binding_format(grant: &ExecutionGrant) -> Result<()> {
    let binding = &grant.plan_binding;
    ensure!(
        !binding.profile.is_empty() && binding.profile.len() <= 128,
        "plan_binding.profile must be non-empty and bounded"
    );
    validate_scope_binding(binding)?;
    validate_steps_binding(grant, binding)?;
    let expected = compute_plan_binding_digest(
        &grant.workspace_root,
        &grant.config_snapshot,
        &grant.allowed_tools,
        binding,
    );
    ensure!(
        is_hex_sha256(&binding.plan_digest) && binding.plan_digest == expected,
        "plan_binding.plan_digest does not match canonical grant binding"
    );
    Ok(())
}

fn validate_scope_binding(binding: &PlanBinding) -> Result<()> {
    match binding.scope_mode.as_str() {
        "all" => ensure!(
            binding.components.is_empty(),
            "plan_binding.components must be empty when scope_mode is all"
        ),
        "components" => ensure!(
            !binding.components.is_empty() && binding.components.len() <= 64,
            "plan_binding.components must be non-empty when scope_mode is components"
        ),
        _ => bail!("plan_binding.scope_mode must be \"all\" or \"components\""),
    }
    ensure!(
        matches!(binding.secrets_mode.as_str(), "working-tree" | "staged"),
        "plan_binding.secrets_mode must be \"working-tree\" or \"staged\""
    );
    Ok(())
}

fn validate_steps_binding(grant: &ExecutionGrant, binding: &PlanBinding) -> Result<()> {
    ensure!(
        !binding.execution_order.is_empty() && binding.execution_order.len() <= MAX_EXECUTION_ORDER,
        "plan_binding.execution_order must contain 1..={MAX_EXECUTION_ORDER} steps"
    );
    if grant.allowed_tools.iter().any(|t| t == "exec_step") {
        ensure!(
            !binding.allowed_steps.is_empty(),
            "exec_step requires non-empty plan_binding.allowed_steps"
        );
    }
    for step_id in &binding.allowed_steps {
        ensure!(
            binding.execution_order.iter().any(|id| id == step_id),
            "plan_binding.allowed_steps entry must belong to execution_order"
        );
        ensure!(
            !matches!(
                step_id.as_str(),
                "builtin.secret-scan" | "builtin.architecture-audit"
            ),
            "built-in gates cannot be listed in allowed_steps"
        );
    }
    Ok(())
}

pub(super) fn compute_plan_binding_digest(
    workspace_root: &str,
    snapshot: &ConfigSnapshotBinding,
    allowed_tools: &[String],
    binding: &PlanBinding,
) -> String {
    let mut sorted_tools: Vec<&str> = allowed_tools.iter().map(String::as_str).collect();
    sorted_tools.sort_unstable();
    let mut sorted_components: Vec<&str> = binding.components.iter().map(String::as_str).collect();
    sorted_components.sort_unstable();
    let mut sorted_steps: Vec<&str> = binding.allowed_steps.iter().map(String::as_str).collect();
    sorted_steps.sort_unstable();
    let canonical = json!({
        "allowed_steps": sorted_steps,
        "allowed_tools": sorted_tools,
        "audit_sha256": snapshot.audit_sha256,
        "components": sorted_components,
        "config_path": snapshot.config_path,
        "configuration_digest": snapshot.configuration_digest,
        "execution_order": binding.execution_order,
        "flow_sha256": snapshot.flow_sha256,
        "profile": binding.profile,
        "quality_sha256": snapshot.quality_sha256,
        "scope_mode": binding.scope_mode,
        "secrets_mode": binding.secrets_mode,
        "secrets_sha256": snapshot.secrets_sha256,
        "workspace_root": workspace_root,
    });
    let encoded = serde_json::to_vec(&canonical).unwrap_or_default();
    let mut hasher = Sha256::new();
    hasher.update(PLAN_BINDING_DOMAIN);
    hasher.update(&encoded);
    format!("{:x}", hasher.finalize())
}

fn verify_live_state(
    ctx: &McpContext,
    auth: &ExecutionAuth,
    selected_step: Option<&str>,
) -> Result<Project> {
    verify_root_not_symlink(&auth.raw_root, &auth.canonical_root)?;
    let (_, live_grant_bytes) = read_outside_workspace_file(
        &auth.grant_path,
        &auth.canonical_root,
        MAX_GRANT_BYTES,
        "execution grant",
    )?;
    ensure!(
        sha256_hex(&live_grant_bytes) == auth.grant_sha256,
        "execution grant changed on disk after startup; re-authorize"
    );
    ensure!(Utc::now() < auth.expires_at, "execution grant has expired");
    let used = auth.invocations_used.load(Ordering::SeqCst);
    ensure!(
        used < auth.grant.max_invocations,
        "execution grant invocation budget exhausted"
    );
    let (project, live_snapshot) =
        capture_live_config_snapshot(&auth.canonical_root, ctx.config.as_deref())?;
    ensure!(
        live_snapshot == auth.grant.config_snapshot,
        "workspace configuration snapshot mutated after authorization; re-authorize"
    );
    crate::plugins::check_readonly(&project.execution_root, &ctx.plugins)?;
    verify_live_plan_binding(&project, &auth.grant, selected_step)?;
    Ok(project)
}

fn capture_live_config_snapshot(
    canonical_root: &Path,
    config_override: Option<&Path>,
) -> Result<(Project, ConfigSnapshotBinding)> {
    let config_rel = resolve_relative_config(canonical_root, config_override)?;
    let flow_bytes = read_confined_regular_bytes(canonical_root, &config_rel, "workflow config")?;
    let project = Project::discover_for_plan(
        Some(canonical_root.to_path_buf()),
        config_override.map(Path::to_path_buf),
    )?;
    project
        .config
        .validate_impact_inputs(&project.execution_root)?;
    let audit_bytes = read_confined_regular_bytes(
        canonical_root,
        Path::new(&project.config.paths.audit_config),
        "audit config",
    )?;
    let secrets_bytes = read_confined_regular_bytes(
        canonical_root,
        Path::new(&project.config.paths.secrets_config),
        "secrets config",
    )?;
    let quality_rel = Path::new(crate::config::quality::QUALITY_CONFIG_PATH);
    let quality_sha256 = read_optional_confined_sha256(canonical_root, quality_rel)?;
    let snapshot = ConfigSnapshotBinding {
        config_path: path_to_posix(&config_rel)?,
        flow_sha256: sha256_hex(&flow_bytes),
        configuration_digest: project.input().configuration_digest.clone(),
        audit_sha256: sha256_hex(&audit_bytes),
        secrets_sha256: sha256_hex(&secrets_bytes),
        quality_sha256,
    };
    Ok((project, snapshot))
}

fn resolve_relative_config(
    canonical_root: &Path,
    config_override: Option<&Path>,
) -> Result<PathBuf> {
    let input = config_override.unwrap_or_else(|| Path::new(DEFAULT_CONFIG_PATH));
    if input.is_absolute() {
        let stripped = input
            .strip_prefix(canonical_root)
            .context("config path must be inside the workspace root")?;
        return Ok(stripped.to_path_buf());
    }
    Ok(input.to_path_buf())
}

fn read_optional_confined_sha256(root: &Path, rel: &Path) -> Result<Option<String>> {
    let target = root.join(rel);
    match fs::symlink_metadata(&target) {
        Ok(_) => {
            let bytes = read_confined_regular_bytes(root, rel, "quality config")?;
            Ok(Some(sha256_hex(&bytes)))
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error.into()),
    }
}

fn read_confined_regular_bytes(root: &Path, rel: &Path, label: &str) -> Result<Vec<u8>> {
    let target = validate_confined_file_path(root, rel, label)?;
    read_bounded_bytes(&target, MAX_CONFIG_BYTES, label)
}

fn validate_confined_file_path(root: &Path, rel: &Path, label: &str) -> Result<PathBuf> {
    ensure!(
        !rel.is_absolute(),
        "{label} must be repository-relative, not absolute"
    );
    let mut cursor = root.to_path_buf();
    let components: Vec<Component<'_>> = rel.components().collect();
    ensure!(!components.is_empty(), "{label} path must not be empty");
    for (idx, component) in components.iter().enumerate() {
        match component {
            Component::Normal(segment) => cursor.push(segment),
            Component::CurDir => continue,
            _ => bail!("{label} path contains forbidden traversal component"),
        }
        verify_confined_component(&cursor, idx + 1 < components.len(), label)?;
    }
    ensure!(
        cursor.canonicalize()?.starts_with(root),
        "{label} escapes workspace root"
    );
    Ok(cursor)
}

fn verify_confined_component(path: &Path, expect_dir: bool, label: &str) -> Result<()> {
    let meta = fs::symlink_metadata(path).context("inspect confined workspace component")?;
    ensure!(
        !meta.file_type().is_symlink(),
        "{label} traverses a symbolic link"
    );
    if expect_dir {
        ensure!(meta.is_dir(), "{label} parent is not a directory");
    } else {
        ensure!(meta.is_file(), "{label} is not a regular file");
        ensure!(
            meta.len() <= MAX_CONFIG_BYTES,
            "{label} exceeds {MAX_CONFIG_BYTES} byte limit"
        );
    }
    Ok(())
}

fn verify_live_plan_binding(
    project: &Project,
    grant: &ExecutionGrant,
    selected_step: Option<&str>,
) -> Result<()> {
    let binding = &grant.plan_binding;
    let scope = match binding.scope_mode.as_str() {
        "all" => ScopeResult::all(project),
        "components" => select_explicit_components_pure(project, &binding.components)?,
        _ => bail!("unsupported bound scope_mode"),
    };
    let plan = crate::verify::inspection::build(project, &scope, &binding.profile, true)?;
    let observed_order: Vec<String> = plan["execution_order"]
        .as_array()
        .context("plan missing execution_order")?
        .iter()
        .map(|v| {
            v.as_str()
                .map(str::to_owned)
                .context("execution_order contains non-string entry")
        })
        .collect::<Result<Vec<_>>>()?;
    ensure!(
        observed_order == binding.execution_order,
        "computed verification execution_order drifted from host-authorized plan"
    );
    if grant.allowed_tools.iter().any(|t| t == "exec_step") {
        ensure!(
            binding.profile == project.config.project.default_profile,
            "exec_step requires plan_binding.profile to match project.default_profile"
        );
        verify_allowed_steps_closure(project, &observed_order, &binding.allowed_steps)?;
    }
    validate_selected_steps_safety(project, &observed_order, selected_step)?;
    Ok(())
}

fn verify_allowed_steps_closure(
    project: &Project,
    execution_order: &[String],
    allowed_steps: &[String],
) -> Result<()> {
    let mut visited = BTreeSet::new();
    let mut stack: Vec<&str> = allowed_steps.iter().map(String::as_str).collect();
    while let Some(step_id) = stack.pop() {
        if !visited.insert(step_id) {
            continue;
        }
        ensure!(
            execution_order.iter().any(|id| id == step_id),
            "allowed step or transitive dependency {:?} is missing from authorized execution_order",
            step_id
        );
        let step = project
            .config
            .step(step_id)
            .context("allowed step or transitive dependency missing from workflow config")?;
        check_step_safety(step)?;
        for dep in &step.depends_on {
            stack.push(dep.as_str());
        }
    }
    Ok(())
}

fn validate_selected_steps_safety(
    project: &Project,
    execution_order: &[String],
    selected_step: Option<&str>,
) -> Result<()> {
    for step_id in execution_order {
        if let Some(step) = project.config.step(step_id) {
            check_step_safety(step)?;
        }
    }
    if let Some(step_id) = selected_step {
        let step = project
            .config
            .step(step_id)
            .context("authorized step not found in workflow configuration")?;
        check_step_safety(step)?;
    }
    Ok(())
}

/// Reject steps that attempt arbitrary shell command passthrough, privilege
/// escalation, or implicit network installation under MCP execution.
pub(super) fn check_step_safety(step: &StepConfig) -> Result<()> {
    if step.kind == Some(StepKind::BuiltinGate) {
        return Ok(());
    }
    let program = step.program.to_ascii_lowercase();
    if FORBIDDEN_ESCALATION_PROGRAMS.contains(&program.as_str()) {
        bail!(
            "step {:?} program {:?} is forbidden (privilege escalation prohibited in MCP execution)",
            step.id,
            step.program
        );
    }
    if FORBIDDEN_WRAPPER_PROGRAMS.contains(&program.as_str()) {
        bail!(
            "step {:?} program {:?} is forbidden (command wrapper prohibited in MCP execution)",
            step.id,
            step.program
        );
    }
    if FORBIDDEN_INSTALLER_PROGRAMS.contains(&program.as_str()) {
        bail!(
            "step {:?} program {:?} is forbidden (implicit network/package installer prohibited in MCP execution)",
            step.id,
            step.program
        );
    }
    if SHELL_PROGRAMS.contains(&program.as_str())
        && step.args.iter().any(|arg| is_forbidden_shell_flag(arg))
    {
        bail!(
            "step {:?} attempts shell command passthrough, which is prohibited in MCP execution",
            step.id
        );
    }
    check_cargo_subcommand_safety(step, &program)
}

fn check_cargo_subcommand_safety(step: &StepConfig, program: &str) -> Result<()> {
    if program != "cargo" {
        return Ok(());
    }
    for arg in step.args.iter().take_while(|arg| arg.as_str() != "--") {
        if matches!(
            arg.to_ascii_lowercase().as_str(),
            "install" | "login" | "publish" | "yank"
        ) {
            bail!(
                "step {:?} cargo subcommand {:?} is forbidden in MCP execution",
                step.id,
                arg
            );
        }
    }
    Ok(())
}

fn is_forbidden_shell_flag(arg: &str) -> bool {
    let lower = arg.to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "/c" | "/k" | "-c" | "-e" | "-command" | "-encodedcommand" | "-enc" | "--command"
    ) || lower.starts_with("--command=")
    {
        return true;
    }
    arg.starts_with('-') && !arg.starts_with("--") && arg[1..].contains('c')
}

pub(super) fn exec_tool_definitions(auth: &ExecutionAuth) -> Vec<Value> {
    let mut defs = Vec::new();
    if auth.allows_tool("exec_verify") {
        defs.push(json!({
            "name": "exec_verify",
            "description": "Host-authorized execution of the exact bound verification plan (returns sanitized verification-result-summary/v1).",
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "required": ["grant_id", "plan_digest", "config_sha256", "profile", "scope_mode"],
                "properties": {
                    "grant_id": { "type": "string", "minLength": 1, "maxLength": 128 },
                    "plan_digest": { "type": "string", "minLength": 64, "maxLength": 64 },
                    "config_sha256": { "type": "string", "minLength": 64, "maxLength": 64 },
                    "profile": { "type": "string", "minLength": 1, "maxLength": 128 },
                    "scope_mode": { "type": "string", "enum": ["all", "components"] },
                    "components": {
                        "type": "array",
                        "minItems": 1,
                        "maxItems": 64,
                        "items": { "type": "string", "minLength": 1, "maxLength": 128 }
                    },
                    "failure_tail_lines": { "type": "integer", "minimum": 0, "maximum": MAX_FAILURE_TAIL_LINES }
                }
            }
        }));
    }
    if auth.allows_tool("exec_step") {
        defs.push(json!({
            "name": "exec_step",
            "description": "Host-authorized execution of one allowlisted full-profile step after mandatory secrets and audit gates.",
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "required": ["grant_id", "plan_digest", "config_sha256", "step_id"],
                "properties": {
                    "grant_id": { "type": "string", "minLength": 1, "maxLength": 128 },
                    "plan_digest": { "type": "string", "minLength": 64, "maxLength": 64 },
                    "config_sha256": { "type": "string", "minLength": 64, "maxLength": 64 },
                    "step_id": { "type": "string", "minLength": 1, "maxLength": 128 },
                    "failure_tail_lines": { "type": "integer", "minimum": 0, "maximum": MAX_FAILURE_TAIL_LINES }
                }
            }
        }));
    }
    if auth.allows_tool("exec_secrets") {
        defs.push(json!({
            "name": "exec_secrets",
            "description": "Host-authorized execution of the built-in secret scan (never emits raw credential values).",
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "required": ["grant_id", "plan_digest", "config_sha256", "mode"],
                "properties": {
                    "grant_id": { "type": "string", "minLength": 1, "maxLength": 128 },
                    "plan_digest": { "type": "string", "minLength": 64, "maxLength": 64 },
                    "config_sha256": { "type": "string", "minLength": 64, "maxLength": 64 },
                    "mode": { "type": "string", "enum": ["working-tree", "staged"] }
                }
            }
        }));
    }
    if auth.allows_tool("exec_audit") {
        defs.push(json!({
            "name": "exec_audit",
            "description": "Host-authorized execution of the built-in deterministic architecture audit.",
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "required": ["grant_id", "plan_digest", "config_sha256"],
                "properties": {
                    "grant_id": { "type": "string", "minLength": 1, "maxLength": 128 },
                    "plan_digest": { "type": "string", "minLength": 64, "maxLength": 64 },
                    "config_sha256": { "type": "string", "minLength": 64, "maxLength": 64 }
                }
            }
        }));
    }
    defs
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ExecVerifyArgs {
    grant_id: String,
    plan_digest: String,
    config_sha256: String,
    profile: String,
    scope_mode: String,
    components: Option<Vec<String>>,
    failure_tail_lines: Option<usize>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ExecStepArgs {
    grant_id: String,
    plan_digest: String,
    config_sha256: String,
    step_id: String,
    failure_tail_lines: Option<usize>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ExecSecretsArgs {
    grant_id: String,
    plan_digest: String,
    config_sha256: String,
    mode: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ExecAuditArgs {
    grant_id: String,
    plan_digest: String,
    config_sha256: String,
}

pub(super) fn call_exec_tool(
    ctx: &McpContext,
    auth: &ExecutionAuth,
    name: &str,
    arguments: Value,
) -> std::result::Result<ToolOutput, ToolCallError> {
    if !auth.allows_tool(name) {
        return Err(ToolCallError::UnknownTool(format!(
            "tool {} is not authorized by the host execution grant",
            sanitize_text(name)
        )));
    }
    match name {
        "exec_verify" => call_exec_verify(ctx, auth, arguments),
        "exec_step" => call_exec_step(ctx, auth, arguments),
        "exec_secrets" => call_exec_secrets(ctx, auth, arguments),
        "exec_audit" => call_exec_audit(ctx, auth, arguments),
        _ => Err(ToolCallError::UnknownTool(format!(
            "unknown tool: {}",
            sanitize_text(name)
        ))),
    }
}

fn verify_common_call_binding(
    auth: &ExecutionAuth,
    grant_id: &str,
    plan_digest: &str,
    config_sha256: &str,
) -> std::result::Result<(), ToolCallError> {
    if grant_id != auth.grant.grant_id {
        return Err(ToolCallError::InvalidParams(
            "grant_id does not match host execution grant".into(),
        ));
    }
    if config_sha256 != auth.grant.config_snapshot.flow_sha256 {
        return Err(ToolCallError::InvalidParams(
            "config_sha256 does not match authorized config snapshot".into(),
        ));
    }
    if plan_digest != auth.grant.plan_binding.plan_digest {
        return Err(ToolCallError::InvalidParams(
            "plan_digest does not match host-authorized plan binding".into(),
        ));
    }
    Ok(())
}

fn validate_tail_lines(raw: Option<usize>) -> std::result::Result<usize, ToolCallError> {
    let lines = raw.unwrap_or(0);
    if lines > MAX_FAILURE_TAIL_LINES {
        return Err(ToolCallError::InvalidParams(format!(
            "failure_tail_lines must be between 0 and {MAX_FAILURE_TAIL_LINES}"
        )));
    }
    Ok(lines)
}

fn auth_denied_output(schema: &str, code: &str, error: &anyhow::Error) -> ToolOutput {
    ToolOutput {
        payload: json!({
            "schema": schema,
            "authorized": false,
            "truncated": false,
            "error": {
                "code": code,
                "message": sanitize_text(&format!("{error:#}")),
            },
        }),
        is_error: true,
    }
}

fn authorize_and_prepare(
    ctx: &McpContext,
    auth: &ExecutionAuth,
    selected_step: Option<&str>,
) -> Result<Project> {
    verify_live_state(ctx, auth, selected_step)?;
    let prev = auth.invocations_used.fetch_add(1, Ordering::SeqCst);
    ensure!(
        prev < auth.grant.max_invocations,
        "execution grant invocation budget exhausted"
    );
    let mut project = Project::discover(Some(auth.canonical_root.clone()), ctx.config.clone())?;
    ensure!(
        project.input().configuration_digest == auth.grant.config_snapshot.configuration_digest,
        "discovered project configuration_digest drifted before execution; re-authorize"
    );
    project.replay_state_dir = ctx.replay_state_dir.clone();
    project.plugins = ctx.plugins.clone();
    project.step_cache_dir = ctx.step_cache_dir.clone();
    project.prepare()?;
    Ok(project)
}

fn finalize_exec_output(
    ctx: &McpContext,
    auth: &ExecutionAuth,
    schema: &str,
    payload: Value,
    passed: bool,
) -> ToolOutput {
    if let Err(error) = verify_post_exec_snapshot(ctx, auth) {
        return auth_denied_output(schema, "CONFIG_MUTATED_DURING_EXEC", &error);
    }
    ToolOutput {
        payload,
        is_error: !passed,
    }
}

fn verify_post_exec_snapshot(ctx: &McpContext, auth: &ExecutionAuth) -> Result<()> {
    let (_, after) = capture_live_config_snapshot(&auth.canonical_root, ctx.config.as_deref())?;
    ensure!(
        after == auth.grant.config_snapshot,
        "workspace configuration mutated during MCP execution"
    );
    Ok(())
}

fn validate_exec_verify_args(
    auth: &ExecutionAuth,
    arguments: Value,
) -> std::result::Result<usize, ToolCallError> {
    let args: ExecVerifyArgs = decode_args(arguments)?;
    verify_common_call_binding(auth, &args.grant_id, &args.plan_digest, &args.config_sha256)?;
    let tail_lines = validate_tail_lines(args.failure_tail_lines)?;
    let binding = &auth.grant.plan_binding;
    if args.profile != binding.profile || args.scope_mode != binding.scope_mode {
        return Err(ToolCallError::InvalidParams(
            "profile or scope_mode does not match host-authorized plan binding".into(),
        ));
    }
    if args.components.unwrap_or_default() != binding.components {
        return Err(ToolCallError::InvalidParams(
            "components do not match host-authorized plan binding".into(),
        ));
    }
    Ok(tail_lines)
}

fn call_exec_verify(
    ctx: &McpContext,
    auth: &ExecutionAuth,
    arguments: Value,
) -> std::result::Result<ToolOutput, ToolCallError> {
    let tail_lines = validate_exec_verify_args(auth, arguments)?;
    let project = match authorize_and_prepare(ctx, auth, None) {
        Ok(project) => project,
        Err(error) => {
            return Ok(auth_denied_output(
                "mcp-exec-verify/v1",
                "AUTH_INVALID",
                &error,
            ))
        }
    };
    let binding = &auth.grant.plan_binding;
    let (scope_mode, components) = match binding.scope_mode.as_str() {
        "all" => (ScopeMode::All, Vec::new()),
        _ => (ScopeMode::WorkingTree, binding.components.clone()),
    };
    let selected = match crate::verify::select_scope(&project, &scope_mode, &components, false) {
        Ok(scope) => scope,
        Err(error) => {
            return Ok(auth_denied_output(
                "mcp-exec-verify/v1",
                "SCOPE_FAILED",
                &anyhow!("{error}"),
            ));
        }
    };
    let options = ExecutionOptions {
        json: true,
        failure_tail_lines: tail_lines,
    };
    let outcome =
        crate::verify::run_with_options(&project, selected, &binding.profile, false, options);
    let summary = build_sanitized_summary(
        SummaryCommand::Verify,
        &project,
        &outcome,
        Some(binding.profile.clone()),
        Some(binding.scope_mode.clone()),
        tail_lines,
    );
    let passed = summary["passed"].as_bool().unwrap_or(false);
    let payload = json!({
        "schema": "mcp-exec-verify/v1",
        "authorized": true,
        "grant_id": auth.grant.grant_id,
        "plan_digest": binding.plan_digest,
        "truncated": false,
        "result": summary,
    });
    Ok(finalize_exec_output(
        ctx,
        auth,
        "mcp-exec-verify/v1",
        payload,
        passed,
    ))
}

fn call_exec_step(
    ctx: &McpContext,
    auth: &ExecutionAuth,
    arguments: Value,
) -> std::result::Result<ToolOutput, ToolCallError> {
    let args: ExecStepArgs = decode_args(arguments)?;
    verify_common_call_binding(auth, &args.grant_id, &args.plan_digest, &args.config_sha256)?;
    let tail_lines = validate_tail_lines(args.failure_tail_lines)?;
    let binding = &auth.grant.plan_binding;
    if !binding.allowed_steps.iter().any(|s| s == &args.step_id) {
        return Err(ToolCallError::InvalidParams(
            "step_id is not in host-authorized allowed_steps".into(),
        ));
    }
    let project = match authorize_and_prepare(ctx, auth, Some(&args.step_id)) {
        Ok(project) => project,
        Err(error) => {
            return Ok(auth_denied_output(
                "mcp-exec-step/v1",
                "AUTH_INVALID",
                &error,
            ))
        }
    };
    let options = ExecutionOptions {
        json: true,
        failure_tail_lines: tail_lines,
    };
    let outcome = crate::verify::run_step_with_options(&project, &args.step_id, options);
    let summary = build_sanitized_summary(
        SummaryCommand::Step,
        &project,
        &outcome,
        Some(format!("step:{}", args.step_id)),
        Some(project.input().mode.as_str().to_string()),
        tail_lines,
    );
    let passed = summary["passed"].as_bool().unwrap_or(false);
    let payload = json!({
        "schema": "mcp-exec-step/v1",
        "authorized": true,
        "grant_id": auth.grant.grant_id,
        "plan_digest": binding.plan_digest,
        "step_id": sanitize_text(&args.step_id),
        "truncated": false,
        "result": summary,
    });
    Ok(finalize_exec_output(
        ctx,
        auth,
        "mcp-exec-step/v1",
        payload,
        passed,
    ))
}

fn call_exec_secrets(
    ctx: &McpContext,
    auth: &ExecutionAuth,
    arguments: Value,
) -> std::result::Result<ToolOutput, ToolCallError> {
    let args: ExecSecretsArgs = decode_args(arguments)?;
    verify_common_call_binding(auth, &args.grant_id, &args.plan_digest, &args.config_sha256)?;
    if args.mode != auth.grant.plan_binding.secrets_mode {
        return Err(ToolCallError::InvalidParams(
            "mode does not match host-authorized secrets_mode".into(),
        ));
    }
    let project = match authorize_and_prepare(ctx, auth, None) {
        Ok(project) => project,
        Err(error) => {
            return Ok(auth_denied_output(
                "mcp-exec-secrets/v1",
                "AUTH_INVALID",
                &error,
            ));
        }
    };
    let mode = if args.mode == "staged" {
        crate::secrets::SecretMode::Staged
    } else {
        crate::secrets::SecretMode::WorkingTree
    };
    let outcome = match crate::secrets::scan_detailed(&project, mode) {
        Ok(outcome) => outcome,
        Err(error) => {
            return Ok(auth_denied_output(
                "mcp-exec-secrets/v1",
                "SECRETS_SCAN_FAILED",
                &anyhow!("{error}"),
            ));
        }
    };
    let passed = outcome.findings.is_empty();
    let payload = sanitize_json_value(&json!({
        "schema": "mcp-exec-secrets/v1",
        "authorized": true,
        "grant_id": auth.grant.grant_id,
        "plan_digest": auth.grant.plan_binding.plan_digest,
        "mode": args.mode,
        "passed": passed,
        "findings": outcome.findings,
        "details": outcome.details,
        "details_truncated": outcome.details_truncated,
        "truncated": false,
    }));
    Ok(finalize_exec_output(
        ctx,
        auth,
        "mcp-exec-secrets/v1",
        payload,
        passed,
    ))
}

fn call_exec_audit(
    ctx: &McpContext,
    auth: &ExecutionAuth,
    arguments: Value,
) -> std::result::Result<ToolOutput, ToolCallError> {
    let args: ExecAuditArgs = decode_args(arguments)?;
    verify_common_call_binding(auth, &args.grant_id, &args.plan_digest, &args.config_sha256)?;
    let project = match authorize_and_prepare(ctx, auth, None) {
        Ok(project) => project,
        Err(error) => {
            return Ok(auth_denied_output(
                "mcp-exec-audit/v1",
                "AUTH_INVALID",
                &error,
            ))
        }
    };
    let outcome = match crate::audit::run(
        &project.execution_root,
        &project.audit_config,
        &project.reports,
        false,
    ) {
        Ok(outcome) => outcome,
        Err(error) => {
            return Ok(auth_denied_output(
                "mcp-exec-audit/v1",
                "AUDIT_FAILED",
                &anyhow!("{error}"),
            ));
        }
    };
    let passed = outcome.total_violations == 0;
    let payload = json!({
        "schema": "mcp-exec-audit/v1",
        "authorized": true,
        "grant_id": auth.grant.grant_id,
        "plan_digest": auth.grant.plan_binding.plan_digest,
        "passed": passed,
        "total_violations": outcome.total_violations,
        "blocker_count": outcome.blocker_count,
        "error_count": outcome.error_count,
        "warning_count": outcome.warning_count,
        "truncated": false,
    });
    Ok(finalize_exec_output(
        ctx,
        auth,
        "mcp-exec-audit/v1",
        payload,
        passed,
    ))
}

fn build_sanitized_summary(
    command: SummaryCommand,
    project: &Project,
    outcome: &crate::verify::ExecutionOutcome,
    profile_hint: Option<String>,
    input_mode_hint: Option<String>,
    tail_lines: usize,
) -> Value {
    let command_error = outcome
        .error
        .as_ref()
        .map(|error| crate::verify::CommandErrorSummary {
            code: crate::error::CodedError::code(error).to_string(),
            message: sanitize_text(&error.to_string()),
        });
    let summary = crate::verify::build_execution_summary(
        command,
        Some(project),
        outcome.report.as_ref(),
        outcome.invocation_id.as_deref(),
        outcome.invocation_state,
        profile_hint,
        input_mode_hint,
        command_error,
        tail_lines,
    );
    let raw = serde_json::to_value(summary).unwrap_or_else(|_| json!({"passed": false}));
    sanitize_json_value(&raw)
}

fn path_to_posix(path: &Path) -> Result<String> {
    let mut parts = Vec::new();
    for component in path.components() {
        match component {
            Component::Normal(segment) => parts.push(
                segment
                    .to_str()
                    .context("non-UTF-8 configuration path")?
                    .to_owned(),
            ),
            Component::CurDir => continue,
            _ => bail!("configuration path contains invalid component"),
        }
    }
    ensure!(!parts.is_empty(), "configuration path is empty");
    Ok(parts.join("/"))
}

fn sha256_hex(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn is_hex_sha256(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn is_valid_grant_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-' || b == b'_')
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::StepInput;
    use ed25519_dalek::{Signer, SigningKey};

    fn sample_step(program: &str, args: &[&str]) -> StepConfig {
        StepConfig {
            id: "test.step".into(),
            label: "test".into(),
            kind: None,
            gate_type: None,
            component: "project".into(),
            profiles: vec!["full".into()].into_iter().collect(),
            program: program.into(),
            args: args.iter().map(|s| (*s).into()).collect(),
            cwd: "{root}".into(),
            log: "test.log".into(),
            timeout_secs: 10,
            timeout_env: None,
            parser: None,
            depends_on: Vec::new(),
            services: Vec::new(),
            remove_env: Vec::new(),
            runner: None,
            input: StepInput::Repository,
            cache: None,
        }
    }

    fn sample_grant(root: &str) -> ExecutionGrant {
        let snap = ConfigSnapshotBinding {
            config_path: ".harness-gate/flow.toml".into(),
            flow_sha256: "a".repeat(64),
            configuration_digest: format!("sha256:{}", "b".repeat(64)),
            audit_sha256: "c".repeat(64),
            secrets_sha256: "d".repeat(64),
            quality_sha256: None,
        };
        let tools = vec!["exec_verify".into(), "exec_step".into()];
        let mut binding = PlanBinding {
            profile: "full".into(),
            scope_mode: "all".into(),
            components: vec![],
            execution_order: vec!["builtin.secret-scan".into(), "project.ok".into()],
            allowed_steps: vec!["project.ok".into()],
            secrets_mode: "working-tree".into(),
            plan_digest: String::new(),
        };
        binding.plan_digest = compute_plan_binding_digest(root, &snap, &tools, &binding);
        ExecutionGrant {
            schema: GRANT_SCHEMA.into(),
            grant_id: "g-1".into(),
            workspace_root: root.into(),
            config_snapshot: snap,
            allowed_tools: tools,
            plan_binding: binding,
            expires_at: "2099-01-01T00:00:00Z".into(),
            max_invocations: 2,
            signature: None,
        }
    }

    #[test]
    fn step_safety_blocks_escalation_installers_and_shell_passthrough() {
        let mut builtin = sample_step("sudo", &[]);
        builtin.kind = Some(StepKind::BuiltinGate);
        assert!(check_step_safety(&builtin).is_ok());
        assert!(check_step_safety(&sample_step("git", &["diff", "--check"])).is_ok());
        assert!(check_step_safety(&sample_step("cargo", &["test", "--locked"])).is_ok());
        assert!(check_step_safety(&sample_step("cargo", &["test", "--", "install"])).is_ok());
        for bad in [
            sample_step("sudo", &["true"]),
            sample_step("pkexec", &["true"]),
            sample_step("env", &["sudo", "id"]),
            sample_step("xargs", &["sh", "-c", "id"]),
            sample_step("curl", &["https://example.invalid"]),
            sample_step("pip", &["install", "pkg"]),
            sample_step("npm", &["install"]),
            sample_step("cargo", &["install", "ripgrep"]),
            sample_step("cargo", &["+stable", "install", "evil-crate"]),
            sample_step(
                "cargo",
                &["--config", "net.offline=false", "install", "evil"],
            ),
            sample_step("cargo", &["-C", "/tmp", "publish"]),
            sample_step("cargo", &["-Z", "unstable-options", "install", "evil"]),
            sample_step("cargo", &["--locked", "publish"]),
            sample_step("sh", &["-c", "echo hi"]),
            sample_step("bash", &["-ec", "echo hi"]),
            sample_step("cmd.exe", &["/C", "dir"]),
            sample_step("powershell", &["-Command", "Get-ChildItem"]),
            sample_step("pwsh", &["-EncodedCommand", "AAA"]),
        ] {
            assert!(check_step_safety(&bad).is_err());
        }
    }

    #[test]
    fn grant_signature_and_structure_validation_cover_negative_paths() {
        let ws = tempfile::tempdir().unwrap();
        let root = ws.path().canonicalize().unwrap();
        let host = tempfile::tempdir().unwrap();
        let key = SigningKey::from_bytes(&[11u8; 32]);
        let key_path = host.path().join("key.json");
        fs::write(
            &key_path,
            serde_json::to_vec(&json!({
                "key_id": "k1",
                "public_key": BASE64.encode(key.verifying_key().as_bytes())
            }))
            .unwrap(),
        )
        .unwrap();

        let mut grant = sample_grant(root.to_str().unwrap());
        // Unsigned with trusted key rejected
        assert!(verify_grant_signature(&grant, Some(&key_path), &root).is_err());
        // Valid signature passes
        let payload = canonical_grant_signing_payload(&grant).unwrap();
        let sig = key.sign(&payload);
        grant.signature = Some(GrantSignature {
            key_id: "k1".into(),
            signature: BASE64.encode(sig.to_bytes()),
        });
        assert!(verify_grant_signature(&grant, Some(&key_path), &root).is_ok());
        // Wrong key_id, bad base64, wrong length rejected
        grant.signature.as_mut().unwrap().key_id = "other".into();
        assert!(verify_grant_signature(&grant, Some(&key_path), &root).is_err());
        assert!(decode_verifying_key("!!!").is_err());
        assert!(decode_verifying_key(&BASE64.encode([0u8; 4])).is_err());
        assert!(decode_signature("!!!").is_err());
        assert!(decode_signature(&BASE64.encode([0u8; 4])).is_err());
        // Structure edge cases
        grant.signature = None;
        assert!(validate_grant_structure(&grant, &root).is_ok());
        let mut bad = grant.clone();
        bad.plan_binding.scope_mode = "components".into();
        assert!(validate_scope_binding(&bad.plan_binding).is_err());
        bad.plan_binding.scope_mode = "working-tree".into();
        assert!(validate_scope_binding(&bad.plan_binding).is_err());
        let mut bad_steps = grant.clone();
        bad_steps.plan_binding.allowed_steps = vec!["builtin.secret-scan".into()];
        assert!(validate_steps_binding(&bad_steps, &bad_steps.plan_binding).is_err());
        bad_steps.plan_binding.allowed_steps.clear();
        assert!(validate_steps_binding(&bad_steps, &bad_steps.plan_binding).is_err());
        let mut dup_tools = grant.clone();
        dup_tools.allowed_tools = vec!["exec_audit".into(), "exec_audit".into()];
        assert!(validate_allowed_tools(&dup_tools.allowed_tools).is_err());
        // Confined file path checks
        assert!(validate_confined_file_path(&root, Path::new("/etc/passwd"), "cfg").is_err());
        assert!(validate_confined_file_path(&root, Path::new("../x"), "cfg").is_err());
        assert!(path_to_posix(Path::new("../x")).is_err());
        assert!(path_to_posix(Path::new("./.harness-gate/flow.toml")).is_ok());
    }
}
