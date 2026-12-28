mod quality_view;
mod rendering;

#[cfg(test)]
use rendering::{junit, markdown};
use rendering::{junit_with_verdict, markdown_with_verdict};

use super::{
    gate_verdict_label, gate_verdict_passed, step_outcome, step_outcome_label, VerificationReport,
};
use crate::failure::FailureCode;
use crate::project::Project;
use crate::service::{ReportDirectoryGuard, ResourceLease};
use crate::utils::redaction::{redact_text, REDACTION_TEXT_LIMIT};
use anyhow::{bail, Context, Result};
use gatehouse_verified_kernels::verdict::GateVerdict;
use serde::{ser::Serializer, Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

static INVOCATION_COUNTER: AtomicU64 = AtomicU64::new(1);
pub(super) const MACHINE_RESULT_SCHEMA_VERSION: &str = "1";
pub(super) const ARTIFACT_MANIFEST_SCHEMA_VERSION: &str = "1";
const ARTIFACT_REGISTRY_SCHEMA_VERSION: &str = "1";
const ARTIFACT_REGISTRY_FILE: &str = "artifact-registry.json";
const MANIFEST_FILE: &str = "manifest.json";
const MACHINE_RESULT_FILE: &str = "test_result.json";
const MAX_RETAINED_INVOCATIONS: usize = 50;
const MAX_INVOCATION_EVIDENCE_BYTES: u64 = 256 * 1024 * 1024;

#[derive(Debug, Serialize)]
struct MachineResult {
    schema_version: &'static str,
    invocation_id: String,
    executor_version: String,
    report_directory: String,
    timestamp: String,
    profile: String,
    input_mode: String,
    project_identity: String,
    source_identity: String,
    execution_root: String,
    configuration_digest: String,
    identities: serde_json::Value,
    scope: crate::scope::ScopeResult,
    services: Vec<MachineService>,
    steps: Vec<MachineStep>,
    skipped_steps: Vec<MachineSkippedStep>,
    warnings: Vec<MachineWarning>,
    failures: Vec<MachineFailure>,
    artifacts: Vec<MachineArtifact>,
    evidence_complete: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    quality: Option<serde_json::Value>,
    /// Kept for consumers of the pre-schema report while `status` is adopted.
    passed: bool,
    status: &'static str,
}

#[derive(Debug, Serialize)]
struct MachineStep {
    #[serde(skip_serializing_if = "Option::is_none")]
    cache: Option<crate::process::CacheEvidence>,
    step_id: Option<String>,
    invocation_id: Option<String>,
    label: String,
    passed: bool,
    status: &'static str,
    timed_out: bool,
    cancelled: bool,
    duration_ms: u128,
    log: String,
    detail: Option<String>,
    failure_code: Option<String>,
    waived: bool,
    waiver: Option<crate::process::WaiverEvidence>,
    runner: Option<crate::process::RunnerExecution>,
    attempts: Vec<MachineAttempt>,
    retry_count: u32,
    flaky: bool,
    retry_class: Option<String>,
    parser: Option<MachineParser>,
}

#[derive(Debug, Serialize)]
struct MachineParser {
    mode: String,
    version: u32,
    observed: usize,
    minimum: usize,
    complete: bool,
}

#[derive(Debug, Serialize)]
struct MachineAttempt {
    attempt: u32,
    status: &'static str,
    started_at: Option<String>,
    finished_at: Option<String>,
    duration_ms: u128,
    timed_out: bool,
    cancelled: bool,
    log: String,
    detail: Option<String>,
}

#[derive(Debug, Serialize)]
struct MachineSkippedStep {
    id: String,
    label: String,
    status: &'static str,
    reason: String,
}

#[derive(Debug, Serialize)]
struct MachineWarning {
    code: String,
    message: String,
}

#[derive(Debug, Clone, Serialize)]
struct MachineFailure {
    step_id: Option<String>,
    code: String,
    message: String,
}

#[derive(Debug, Serialize)]
struct MachineArtifact {
    path: String,
    kind: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    invocation_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    step_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    size_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    sha256: Option<String>,
}

#[derive(Debug, Serialize)]
struct MachineService {
    id: String,
    status: &'static str,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ArtifactManifest {
    schema_version: String,
    invocation_id: String,
    generated_at: String,
    artifacts: Vec<ManifestArtifact>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct ArtifactRegistry {
    schema_version: String,
    invocation_id: String,
    artifacts: Vec<ArtifactBinding>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct ArtifactBinding {
    invocation_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    step_id: Option<String>,
    kind: String,
    path: String,
    size_bytes: u64,
    sha256: String,
}

#[derive(Debug, Clone)]
struct EvidenceAssessment {
    bindings: Vec<ArtifactBinding>,
    failures: Vec<MachineFailure>,
}

impl EvidenceAssessment {
    fn complete(&self) -> bool {
        self.failures.is_empty()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
struct ManifestArtifact {
    path: String,
    kind: String,
    size_bytes: u64,
    sha256: String,
}

#[derive(Debug, Deserialize)]
struct MachineResultHeader {
    schema_version: String,
}

#[derive(Debug, Deserialize)]
struct InvocationMetadataRecord {
    invocation_id: String,
    input_mode: String,
    project_identity: String,
    source_identity: String,
    execution_root: String,
    configuration_digest: String,
}

#[derive(Debug, Deserialize)]
struct MachineResultEvidence {
    schema_version: String,
    invocation_id: String,
    evidence_complete: bool,
    status: String,
    artifacts: Vec<MachineArtifactEvidence>,
}

#[derive(Debug, Deserialize)]
struct MachineArtifactEvidence {
    path: String,
    kind: String,
    invocation_id: Option<String>,
    step_id: Option<String>,
    size_bytes: Option<u64>,
    sha256: Option<String>,
}

#[derive(Debug, Clone)]
pub(crate) struct VerifiedArtifact {
    pub step_id: Option<String>,
    pub kind: String,
    pub size_bytes: u64,
    pub sha256: String,
    pub excerpt_unsafe_reason: Option<&'static str>,
}

#[derive(Debug, Clone)]
pub(super) struct PublicationOutcome {
    pub status: &'static str,
    pub evidence_complete: bool,
    pub machine_result: serde_json::Value,
    pub verified_artifacts: BTreeMap<String, VerifiedArtifact>,
}

#[derive(Debug)]
pub(super) enum WriteOutcome {
    Finalized(PublicationOutcome),
    FinalizedWithPostError {
        outcome: PublicationOutcome,
        error: anyhow::Error,
    },
    Failed {
        machine_result: Option<serde_json::Value>,
        error: anyhow::Error,
    },
}

#[derive(Debug)]
struct WriteCoreError {
    machine_result: Option<serde_json::Value>,
    error: anyhow::Error,
}

impl From<anyhow::Error> for WriteCoreError {
    fn from(error: anyhow::Error) -> Self {
        Self {
            machine_result: None,
            error,
        }
    }
}

impl Serialize for VerificationReport {
    fn serialize<S>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        if let Some(published) = &self.published_machine_result {
            return published.serialize(serializer);
        }
        machine_result(self).serialize(serializer)
    }
}

fn machine_result(report: &VerificationReport) -> MachineResult {
    let mut artifacts = Vec::new();
    let mut evidence_complete = true;
    let mut failures = Vec::new();
    if let Some(quality) = &report.quality {
        if !quality.passed() {
            failures.push(MachineFailure {
                step_id: None,
                code: FailureCode::QualityBlocked.to_string(),
                message: super::quality::diagnostics(quality),
            });
        }
    }
    let steps = report
        .steps
        .iter()
        .map(|step| {
            let status = task_status(step);
            if step.step_id.is_none() {
                evidence_complete = false;
            }
            if !step.passed {
                failures.push(MachineFailure {
                    step_id: step.step_id.clone(),
                    code: failure_code(step).to_string(),
                    message: step
                        .detail
                        .clone()
                        .map(|detail| redact_text(&detail))
                        .unwrap_or_else(|| "verification step failed".into()),
                });
            }
            if !step.log.is_empty() {
                match invocation_relative_path(&report.report_directory, &step.log) {
                    Some(path) => artifacts.push(MachineArtifact {
                        path,
                        kind: "step-log".into(),
                        invocation_id: None,
                        step_id: None,
                        size_bytes: None,
                        sha256: None,
                    }),
                    None => {
                        evidence_complete = false;
                        failures.push(MachineFailure {
                            step_id: step.step_id.clone(),
                            code: FailureCode::EvidencePathEscape.to_string(),
                            message: format!(
                                "step log is outside invocation directory: {}",
                                step.log
                            ),
                        });
                    }
                }
            }
            let attempts = if step.attempts.is_empty() {
                vec![MachineAttempt {
                    attempt: step.attempt.unwrap_or(1),
                    status,
                    started_at: step.started_at.clone(),
                    finished_at: step.finished_at.clone(),
                    duration_ms: step.duration_ms,
                    timed_out: step.timed_out,
                    cancelled: step.cancelled,
                    log: step.log.clone(),
                    detail: step.detail.as_deref().map(redact_text),
                }]
            } else {
                step.attempts
                    .iter()
                    .map(|attempt| MachineAttempt {
                        attempt: attempt.attempt,
                        status: if attempt.cancelled {
                            "CANCELLED"
                        } else if attempt.status == "PASS" {
                            "PASS"
                        } else {
                            "FAIL"
                        },
                        started_at: attempt.started_at.clone(),
                        finished_at: attempt.finished_at.clone(),
                        duration_ms: attempt.duration_ms,
                        timed_out: attempt.timed_out,
                        cancelled: attempt.cancelled,
                        log: attempt.log.clone(),
                        detail: attempt.detail.as_deref().map(redact_text),
                    })
                    .collect()
            };
            MachineStep {
                cache: step.cache.clone(),
                step_id: step.step_id.clone(),
                invocation_id: step.invocation_id.clone(),
                label: step.label.clone(),
                passed: step.passed,
                status,
                timed_out: step.timed_out,
                cancelled: step.cancelled,
                duration_ms: step.duration_ms,
                log: step.log.clone(),
                detail: step.detail.as_deref().map(redact_text),
                failure_code: step
                    .failure_code
                    .map(|code| code.to_string())
                    .or_else(|| (!step.passed).then(|| failure_code(step).to_string())),
                waived: step.waived,
                waiver: step.waiver.clone().map(redact_waiver),
                runner: step.runner.clone().map(redact_runner),
                attempts,
                retry_count: step.attempts.len().saturating_sub(1) as u32,
                flaky: step.flaky,
                retry_class: step.retry_class.map(|class| class.to_string()),
                parser: step.parser.as_ref().map(|parser| MachineParser {
                    mode: parser.mode.clone(),
                    version: parser.version,
                    observed: parser.observed,
                    minimum: parser.minimum,
                    complete: parser.complete,
                }),
            }
        })
        .collect::<Vec<_>>();
    let skipped_steps = report
        .skipped_steps
        .iter()
        .map(|step| MachineSkippedStep {
            id: step.id.clone(),
            label: step.label.clone(),
            status: "SKIPPED",
            reason: redact_text(&step.reason),
        })
        .collect::<Vec<_>>();
    let verdict = report.gate_verdict(evidence_complete);
    let status = gate_verdict_label(&verdict);
    if status == "CANCELLED" {
        failures.retain(|failure| failure.code != "STEP_CANCELLED");
    }
    artifacts.sort_by(|left, right| left.path.cmp(&right.path));
    artifacts.dedup_by(|left, right| left.path == right.path);
    MachineResult {
        schema_version: MACHINE_RESULT_SCHEMA_VERSION,
        invocation_id: report.invocation_id.clone(),
        executor_version: report.executor_version.clone(),
        report_directory: report.report_directory.clone(),
        timestamp: report.timestamp.clone(),
        profile: report.profile.clone(),
        input_mode: report.input_mode.clone(),
        project_identity: report.project_identity.clone(),
        source_identity: report.source_identity.clone(),
        execution_root: report.execution_root.clone(),
        configuration_digest: report.configuration_digest.clone(),
        identities: report.identities.clone(),
        scope: report.scope.clone(),
        services: report
            .services
            .iter()
            .map(|service| MachineService {
                id: service.id.clone(),
                status: match service.status.as_str() {
                    "READY" => "READY",
                    "FAILED" => "FAILED",
                    "LEAKED" => "LEAKED",
                    _ => "CLEANED",
                },
            })
            .collect(),
        steps,
        skipped_steps,
        warnings: Vec::new(),
        failures,
        artifacts,
        evidence_complete,
        quality: report
            .quality
            .as_ref()
            .map(|quality| serde_json::to_value(quality).expect("quality report serialization")),
        passed: gate_verdict_passed(&verdict),
        status,
    }
}

fn machine_result_with_assessment(
    report: &VerificationReport,
    assessment: &EvidenceAssessment,
) -> MachineResult {
    let mut result = machine_result(report);
    let baseline_complete = result.evidence_complete;
    result.artifacts = assessment
        .bindings
        .iter()
        .map(|binding| MachineArtifact {
            path: binding.path.clone(),
            kind: binding.kind.clone(),
            invocation_id: Some(binding.invocation_id.clone()),
            step_id: binding.step_id.clone(),
            size_bytes: Some(binding.size_bytes),
            sha256: Some(binding.sha256.clone()),
        })
        .collect();
    let complete = baseline_complete && assessment.complete();
    let verdict = report.gate_verdict(complete);
    result.evidence_complete = complete;
    result.passed = gate_verdict_passed(&verdict);
    result.status = gate_verdict_label(&verdict);
    result
        .failures
        .extend(assessment.failures.iter().cloned().map(|mut failure| {
            failure.message = redact_text(&failure.message);
            failure
        }));
    result
}

fn ensure_supported_machine_result(raw: &[u8]) -> Result<()> {
    let value: Value = serde_json::from_slice(raw).context("parse machine-result schema")?;
    let header: MachineResultHeader =
        serde_json::from_value(value.clone()).context("parse machine-result schema header")?;
    if header.schema_version != MACHINE_RESULT_SCHEMA_VERSION {
        bail!(
            "unsupported machine-result schema version {:?}",
            header.schema_version
        );
    }
    if let Some(steps) = value.get("steps").and_then(Value::as_array) {
        for (index, step) in steps.iter().enumerate() {
            validate_wire_failure_code(
                step.get("failure_code"),
                &format!("steps[{index}].failure_code"),
            )?;
            validate_wire_retry_class(
                step.get("retry_class"),
                &format!("steps[{index}].retry_class"),
            )?;
        }
    }
    if let Some(failures) = value.get("failures").and_then(Value::as_array) {
        for (index, failure) in failures.iter().enumerate() {
            validate_wire_failure_code(failure.get("code"), &format!("failures[{index}].code"))?;
        }
    }
    Ok(())
}

fn validate_wire_failure_code(value: Option<&Value>, path: &str) -> Result<()> {
    match value {
        None | Some(Value::Null) => Ok(()),
        Some(Value::String(code)) if FailureCode::try_from(code.as_str()).is_ok() => Ok(()),
        Some(Value::String(code)) => bail!("unknown failure code at {path}: {code:?}"),
        Some(_) => bail!("failure code at {path} must be a string or null"),
    }
}

fn validate_wire_retry_class(value: Option<&Value>, path: &str) -> Result<()> {
    match value {
        None | Some(Value::Null) => Ok(()),
        Some(Value::String(class))
            if crate::failure::RetryClass::try_from(class.as_str()).is_ok() =>
        {
            Ok(())
        }
        Some(Value::String(class)) => bail!("unknown retry class at {path}: {class:?}"),
        Some(_) => bail!("retry class at {path} must be a string or null"),
    }
}

fn task_status(step: &crate::process::TaskResult) -> &'static str {
    step_outcome_label(&step_outcome(step))
}

fn failure_code(step: &crate::process::TaskResult) -> FailureCode {
    if let Some(code) = step.failure_code {
        return code;
    }
    if step.cancelled {
        FailureCode::StepCancelled
    } else if step.timed_out {
        FailureCode::StepTimeout
    } else {
        FailureCode::StepFailed
    }
}

pub(super) fn invocation_relative_path(report_directory: &str, path: &str) -> Option<String> {
    let report_root = Path::new(report_directory);
    let candidate = Path::new(path);
    let relative = if candidate.is_absolute() {
        candidate.strip_prefix(report_root).ok()?.to_path_buf()
    } else {
        candidate.to_path_buf()
    };
    if relative.as_os_str().is_empty()
        || relative.is_absolute()
        || relative.components().any(|component| {
            matches!(
                component,
                Component::ParentDir | Component::RootDir | Component::Prefix(_)
            )
        })
    {
        return None;
    }
    Some(relative.to_string_lossy().replace('\\', "/"))
}

#[derive(Debug)]
pub(super) struct Invocation {
    pub(super) id: String,
    pub(super) root: PathBuf,
    pub(super) _lease: ResourceLease,
}

#[derive(Debug, Serialize)]
struct InvocationMetadata<'a> {
    metadata_version: u32,
    candidate_manifest: &'a Option<crate::project::content::ContentManifest>,
    invocation_id: &'a str,
    created_at: String,
    profile: &'a str,
    staged: bool,
    input_mode: &'a str,
    project_identity: &'a str,
    source_identity: &'a str,
    execution_root: String,
    configuration_digest: &'a str,
    executor_version: &'static str,
    commit: String,
    platform: String,
    toolchain: String,
    request_id: Option<String>,
}

pub(super) fn allocate_invocation(project: &Project) -> Result<Invocation> {
    let repository = project
        .root
        .canonicalize()
        .with_context(|| format!("resolve project root {}", project.root.display()))?;
    let reports = resolve_report_root(project, &repository)?;
    let invocations = reports.join("invocations");
    fs::create_dir_all(&invocations)
        .with_context(|| format!("create invocation directory {}", invocations.display()))?;
    let resolved_invocations = invocations
        .canonicalize()
        .with_context(|| format!("resolve invocation directory {}", invocations.display()))?;
    if !resolved_invocations.starts_with(&reports) {
        bail!("invocation directory escapes report directory");
    }

    for _ in 0..32 {
        let id = next_invocation_id();
        let root = invocations.join(&id);
        match fs::create_dir(&root) {
            Ok(()) => {
                fs::create_dir_all(root.join("logs"))
                    .with_context(|| format!("create invocation logs {}", root.display()))?;
                let lease = ResourceLease::acquire(
                    project,
                    format!("invocation:{id}"),
                    "report-directory",
                    id.clone(),
                    Some(root.to_string_lossy().into_owned()),
                    None,
                )
                .with_context(|| format!("acquire invocation lease {id:?}"))?;
                return Ok(Invocation {
                    id,
                    root,
                    _lease: lease,
                });
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(error) => {
                return Err(error)
                    .with_context(|| format!("create invocation root {}", root.display()));
            }
        }
    }
    bail!("could not allocate a collision-free invocation id")
}

pub(super) fn write_invocation_metadata(
    invocation: &Invocation,
    project: &Project,
    profile: &str,
    staged: bool,
) -> Result<()> {
    write_invocation_metadata_with_request(invocation, project, profile, staged, None)
}

pub(super) fn write_invocation_metadata_with_request(
    invocation: &Invocation,
    project: &Project,
    profile: &str,
    staged: bool,
    request_id: Option<&str>,
) -> Result<()> {
    let metadata = InvocationMetadata {
        metadata_version: 2,
        candidate_manifest: &project.input().content,
        invocation_id: &invocation.id,
        created_at: chrono::Utc::now().to_rfc3339(),
        profile,
        staged,
        input_mode: project.input().mode.as_str(),
        project_identity: &project.input().project_identity,
        source_identity: &project.input().source_identity,
        execution_root: project
            .input()
            .execution_root
            .to_string_lossy()
            .into_owned(),
        configuration_digest: &project.input().configuration_digest,
        executor_version: env!("CARGO_PKG_VERSION"),
        commit: project.input().commit.clone(),
        platform: format!("{}-{}", std::env::consts::OS, std::env::consts::ARCH),
        // Compatibility placeholder: actual tool identities belong to the
        // selected runner/collector evidence, not a probe of ambient PATH.
        toolchain: "unknown".into(),
        request_id: request_id.map(str::to_string),
    };
    let contents = serde_json::to_vec_pretty(&metadata).context("serialize invocation metadata")?;
    crate::utils::fs::confined_atomic_write(
        &invocation.root,
        Path::new("invocation.json"),
        &contents,
        false,
    )
    .map(|_| ())
}

pub(super) fn mirror_legacy_outputs(
    invocation_project: &Project,
    legacy_project: &Project,
) -> Result<()> {
    let mut paths = vec![
        "test_result.json".to_string(),
        "test_result.md".to_string(),
        "test_result.html".to_string(),
    ];
    if let Some(path) = &legacy_project.config.report_templates.junit {
        if !paths.iter().any(|candidate| candidate == path) {
            paths.push(path.clone());
        }
    }
    for relative in paths {
        let source = invocation_project.reports.join(&relative);
        if source.is_file() {
            let contents = fs::read(&source)
                .with_context(|| format!("read invocation report {}", source.display()))?;
            crate::utils::fs::confined_atomic_write(
                &legacy_project.reports,
                Path::new(&relative),
                &contents,
                true,
            )
            .with_context(|| format!("mirror legacy report {relative}"))?;
        }
    }
    let invocation_logs = invocation_project.reports.join("logs");
    if invocation_logs.is_dir() {
        for entry in fs::read_dir(&invocation_logs)
            .with_context(|| format!("read invocation logs {}", invocation_logs.display()))?
        {
            let entry = entry.with_context(|| "read invocation log entry")?;
            let path = entry.path();
            if !entry
                .file_type()
                .with_context(|| format!("inspect invocation log {}", path.display()))?
                .is_file()
            {
                continue;
            }
            let Some(name) = path.file_name().and_then(|name| name.to_str()) else {
                continue;
            };
            let relative = format!("logs/{name}");
            let contents = fs::read(&path)
                .with_context(|| format!("read invocation log {}", path.display()))?;
            crate::utils::fs::confined_atomic_write(
                &legacy_project.reports,
                Path::new(&relative),
                &contents,
                true,
            )
            .with_context(|| format!("mirror legacy log {relative}"))?;
        }
    }
    Ok(())
}

fn next_invocation_id() -> String {
    let timestamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default();
    let counter = INVOCATION_COUNTER.fetch_add(1, Ordering::Relaxed);
    format!(
        "inv-{}-{:09}-{}-{}",
        timestamp.as_secs(),
        timestamp.subsec_nanos(),
        std::process::id(),
        counter
    )
}

/// Render only the bundled presentation from a caller-verified completed document.
pub(crate) fn dashboard_document(machine: &serde_json::Value, dashboard: &str) -> Result<String> {
    let mut context = tera::Context::new();
    context.insert("report", machine);
    if machine["quality"].is_object() {
        context.insert(
            "quality_view",
            &quality_view::project_document(&machine["quality"]),
        );
    }
    // This fragment is generated by the history renderer, which escapes all input.
    context.insert("dashboard", dashboard);
    tera::Tera::one_off(
        include_str!("../../templates/verification.html"),
        &context,
        true,
    )
    .context("render completed report dashboard")
}

/// Report output boundary. The verifier produces a report model; this module
/// owns local serialization and two-phase evidence publication.
#[cfg(test)]
pub(super) fn write(report: &VerificationReport, project: &Project) -> Result<PublicationOutcome> {
    match write_with_outcome(report, project) {
        WriteOutcome::Finalized(outcome) => Ok(outcome),
        WriteOutcome::FinalizedWithPostError { error, .. } | WriteOutcome::Failed { error, .. } => {
            Err(error)
        }
    }
}

pub(super) fn write_with_outcome(report: &VerificationReport, project: &Project) -> WriteOutcome {
    match write_core(report, project) {
        Ok((outcome, None)) => WriteOutcome::Finalized(outcome),
        Ok((outcome, Some(error))) => WriteOutcome::FinalizedWithPostError { outcome, error },
        Err(WriteCoreError {
            machine_result,
            error,
        }) => WriteOutcome::Failed {
            machine_result,
            error,
        },
    }
}

fn verified_artifacts_map(
    bindings: &[ArtifactBinding],
    unsafe_excerpts: &BTreeMap<String, &'static str>,
) -> BTreeMap<String, VerifiedArtifact> {
    bindings
        .iter()
        .map(|binding| {
            (
                binding.path.clone(),
                VerifiedArtifact {
                    step_id: binding.step_id.clone(),
                    kind: binding.kind.clone(),
                    size_bytes: binding.size_bytes,
                    sha256: binding.sha256.clone(),
                    excerpt_unsafe_reason: unsafe_excerpts.get(&binding.path).copied(),
                },
            )
        })
        .collect()
}

fn write_core(
    report: &VerificationReport,
    project: &Project,
) -> std::result::Result<(PublicationOutcome, Option<anyhow::Error>), WriteCoreError> {
    let mut generated = BTreeMap::new();
    if let Some(quality) = &report.quality {
        if !quality.project_report.is_null() {
            write_generated_json(
                project,
                "quality-project-report.json",
                redacted_json_bytes(&quality.project_report)?,
                &mut generated,
            )?;
        }
    }
    // Publish an explicitly incomplete machine result before staging or
    // finalizing presentations. Only closed-set validation may replace it.
    if let Err(error) = write_preliminary_machine_result(report, project, &mut generated) {
        return Err(finish_incomplete_report(report, project, vec![error]));
    }

    let (disk_bytes, unsafe_excerpts) =
        redact_invocation_files_with_generated(project, &generated)?;
    let candidate_verdict = report.gate_verdict(true);
    let status = gate_verdict_label(&candidate_verdict);
    let (staged, render_failures) =
        stage_report_presentations(report, project, &candidate_verdict, disk_bytes);
    if !render_failures.is_empty() {
        publish_failure_fallback_presentations(report, project, &staged);
        return Err(finish_incomplete_report(report, project, render_failures));
    }

    let assessment = assess_evidence_with_staged(report, project, &staged)?;
    if !assessment.complete() {
        let details = format_failures(&assessment.failures);
        publish_failure_fallback_presentations(report, project, &staged);
        let machine_result = write_machine_result(report, project, &assessment, true)?;
        if report.verdict_facts().all_required_satisfied {
            return Err(WriteCoreError {
                machine_result: Some(machine_result),
                error: anyhow::anyhow!("evidence finalization failed: {details}"),
            });
        }
        return Ok((
            PublicationOutcome {
                status: gate_verdict_label(&report.gate_verdict(false)),
                evidence_complete: false,
                machine_result,
                verified_artifacts: BTreeMap::new(),
            },
            None,
        ));
    }

    // Phase 2: publish validated staged presentations, then registry and
    // manifest, verify disk closed set, then commit final machine result and
    // run final combined verification.
    let published_machine_result = match publish_staged_presentations(project, &staged)
        .and_then(|()| write_registry(report, project, &assessment.bindings))
        .and_then(|()| write_manifest(report, project, &assessment.bindings))
        .and_then(|()| verify_manifest_without_result(project))
        .and_then(|()| write_machine_result(report, project, &assessment, true))
        .and_then(|machine_result| verify_manifest(project).map(|()| machine_result))
    {
        Ok(machine_result) => machine_result,
        Err(error) => {
            rollback_failed_publication(report, project, &staged);
            return Err(record_finalization_failure(
                report,
                project,
                &assessment.bindings,
                error,
            ));
        }
    };

    let outcome = PublicationOutcome {
        status,
        evidence_complete: true,
        machine_result: published_machine_result,
        verified_artifacts: verified_artifacts_map(&assessment.bindings, &unsafe_excerpts),
    };

    // Post-finalization archiving and retention run strictly after verified
    // publication and must never rewrite the verified result on error.
    let post_error = crate::report_history::record(project)
        .with_context(|| {
            format!(
                "completed report preserved (status={status}); automatic history archive failed"
            )
        })
        .and_then(|()| {
            prune_old_invocations(project, &report.invocation_id).with_context(|| {
                format!(
                    "completed report preserved (status={status}); invocation retention pruning failed"
                )
            })
        })
        .err();
    Ok((outcome, post_error))
}

fn write_preliminary_machine_result(
    report: &VerificationReport,
    project: &Project,
    generated: &mut BTreeMap<String, String>,
) -> Result<()> {
    let preliminary = EvidenceAssessment {
        bindings: Vec::new(),
        failures: vec![MachineFailure {
            step_id: None,
            code: FailureCode::EvidencePending.to_string(),
            message: "invocation evidence has not been finalized".into(),
        }],
    };
    let json = redacted_json_bytes(&machine_result_with_assessment(report, &preliminary))
        .context("serialize verification report as JSON")?;
    ensure_supported_machine_result(&json)?;
    write_generated_json(project, MACHINE_RESULT_FILE, json, generated)
}

fn redact_staged_text(relative: &str, text: String) -> Result<Vec<u8>> {
    if text.len() > REDACTION_TEXT_LIMIT {
        bail!("staged report exceeds redaction limit: {relative}");
    }
    let redacted = redact_text(&text);
    if redacted.len() > REDACTION_TEXT_LIMIT {
        bail!("redacted staged report exceeds redaction limit: {relative}");
    }
    Ok(redacted.into_bytes())
}

/// Render and redact all configured presentation formats in memory before any
/// official presentation file is published.
fn stage_report_presentations(
    report: &VerificationReport,
    project: &Project,
    verdict: &GateVerdict,
    mut total_bytes: u64,
) -> (BTreeMap<String, Vec<u8>>, Vec<anyhow::Error>) {
    let mut staged = BTreeMap::new();
    let mut failures = Vec::new();
    let mut record = |relative: String, rendered: Result<String>| {
        let result = rendered
            .and_then(|text| redact_staged_text(&relative, text))
            .and_then(|bytes| {
                report_target(project, &relative)?;
                total_bytes = total_bytes
                    .checked_add(bytes.len() as u64)
                    .ok_or_else(|| anyhow::anyhow!("invocation evidence byte budget overflow"))?;
                if total_bytes > MAX_INVOCATION_EVIDENCE_BYTES {
                    bail!(
                        "invocation evidence exceeds {} bytes (observed {})",
                        MAX_INVOCATION_EVIDENCE_BYTES,
                        total_bytes
                    );
                }
                Ok(bytes)
            });
        match result {
            Ok(bytes) => {
                staged.insert(relative, bytes);
            }
            Err(error) => failures.push(error),
        }
    };

    record(
        "test_result.md".into(),
        Ok(markdown_with_verdict(report, verdict)),
    );
    match configured_html_with_verdict(report, project, verdict) {
        Ok(Some(rendered)) => record("test_result.html".into(), Ok(rendered)),
        Ok(None) => {}
        Err(error) => record(
            "test_result.html".into(),
            Err(error.context("render configured HTML report")),
        ),
    }
    if let Some(path) = &project.config.report_templates.junit {
        record(path.clone(), Ok(junit_with_verdict(report, verdict)));
    }
    (staged, failures)
}

fn publish_staged_presentations(
    project: &Project,
    staged: &BTreeMap<String, Vec<u8>>,
) -> Result<()> {
    for (relative, bytes) in staged {
        write_report_file(project, relative, bytes)?;
    }
    Ok(())
}

/// Remove any non-base presentation artifacts that could mislead consumers and
/// write a consistent redacted FAIL markdown summary when publication fails.
fn publish_failure_fallback_presentations(
    report: &VerificationReport,
    project: &Project,
    staged: &BTreeMap<String, Vec<u8>>,
) {
    for relative in staged.keys() {
        if relative != "test_result.md" {
            let candidate = project.reports.join(relative);
            if candidate.is_file() {
                let _ = fs::remove_file(candidate);
            }
        }
    }
    if let Ok(bytes) = redact_staged_text(
        "test_result.md",
        markdown_with_verdict(report, &report.gate_verdict(false)),
    ) {
        let _ = write_report_file(project, "test_result.md", bytes);
    }
}

fn rollback_failed_publication(
    report: &VerificationReport,
    project: &Project,
    staged: &BTreeMap<String, Vec<u8>>,
) {
    publish_failure_fallback_presentations(report, project, staged);
    for control in [MANIFEST_FILE, ARTIFACT_REGISTRY_FILE] {
        let path = project.reports.join(control);
        if path.is_file() {
            let _ = fs::remove_file(path);
        }
    }
}

fn record_finalization_failure(
    report: &VerificationReport,
    project: &Project,
    bindings: &[ArtifactBinding],
    error: anyhow::Error,
) -> WriteCoreError {
    let failure = EvidenceAssessment {
        bindings: bindings.to_vec(),
        failures: vec![MachineFailure {
            step_id: None,
            code: FailureCode::EvidenceFinalizationFailure.to_string(),
            message: redact_text(&format!("{error:#}")),
        }],
    };
    let machine_result = write_machine_result(report, project, &failure, true)
        .ok()
        .or_else(|| {
            redacted_machine_result(report, &failure)
                .ok()
                .map(|(_, machine)| machine)
        });
    WriteCoreError {
        machine_result,
        error,
    }
}

fn finish_incomplete_report(
    report: &VerificationReport,
    project: &Project,
    failures: Vec<anyhow::Error>,
) -> WriteCoreError {
    let details = failures
        .iter()
        .map(|error| redact_text(&format!("{error:#}")))
        .collect::<Vec<_>>()
        .join("; ");
    let assessment = EvidenceAssessment {
        bindings: Vec::new(),
        failures: vec![MachineFailure {
            step_id: None,
            code: FailureCode::EvidencePublicationFailure.to_string(),
            message: details.clone(),
        }],
    };
    let (machine_result, error) = match write_machine_result(report, project, &assessment, true) {
        Ok(machine) => (
            Some(machine),
            anyhow::anyhow!("one or more report outputs failed: {details}"),
        ),
        Err(write_err) => (
            redacted_machine_result(report, &assessment)
                .ok()
                .map(|(_, machine)| machine),
            write_err,
        ),
    };
    WriteCoreError {
        machine_result,
        error,
    }
}

#[cfg(test)]
fn configured_html(report: &VerificationReport, project: &Project) -> Result<Option<String>> {
    configured_html_with_verdict(report, project, &report.gate_verdict(true))
}

fn configured_html_with_verdict(
    report: &VerificationReport,
    project: &Project,
    verdict: &GateVerdict,
) -> Result<Option<String>> {
    let (Some(root), Some(template)) = (
        project.config.report_templates.root.as_deref(),
        project.config.report_templates.template.as_deref(),
    ) else {
        return Ok(None);
    };
    let repository = project
        .root
        .canonicalize()
        .with_context(|| format!("resolve project root {}", project.root.display()))?;
    let root_path = confined_input_path(&repository, root, "report template root")?;
    if !root_path.is_dir() {
        bail!(
            "report template root is not a directory: {}",
            root_path.display()
        );
    }
    let template_path = confined_input_path(&repository, template, "report template")?;
    if !template_path.is_file() || !template_path.starts_with(&root_path) {
        bail!(
            "report template must be a regular file below the configured template root: {}",
            template_path.display()
        );
    }
    let template_name = template_path
        .strip_prefix(&root_path)
        .with_context(|| format!("resolve report template name {}", template_path.display()))?
        .to_string_lossy()
        .replace('\\', "/");
    if template_name.is_empty() {
        bail!("report template name is empty: {}", template_path.display());
    }
    let tera = load_templates(&root_path)?;
    let mut context = tera::Context::from_serialize(report)
        .context("serialize verification report for HTML template")?;
    context.insert("report", report);
    if let Some(quality) = &report.quality {
        context.insert("quality_view", &quality_view::project(quality));
        anyhow::ensure!(
            report.verdict_facts().any_cancelled || !crate::process::cancelled(),
            "HTML report rendering was cancelled"
        );
    }
    context.insert("summary", gate_verdict_label(verdict));
    context.insert(
        "components",
        &report
            .scope
            .components
            .iter()
            .cloned()
            .collect::<Vec<_>>()
            .join(","),
    );
    tera.render(&template_name, &context)
        .with_context(|| format!("render report template {template_name:?}"))
        .map(Some)
}

/// Load every template below the validated root and register it under a root-
/// relative name. Canonical checks are repeated for entries so an include or
/// inheritance target cannot read through an external symlink.
fn load_templates(root: &Path) -> Result<tera::Tera> {
    let mut tera = tera::Tera::default();
    tera.autoescape_on(vec![".html", ".htm", ".tera"]);
    let mut files = Vec::new();
    collect_template_files(root, root, &mut files)?;
    if files.is_empty() {
        bail!(
            "report template root contains no regular files: {}",
            root.display()
        );
    }
    tera.add_template_files(
        files
            .iter()
            .map(|(path, name)| (path, Some(name)))
            .collect::<Vec<_>>(),
    )
    .context("load report templates")?;
    Ok(tera)
}

fn collect_template_files(
    root: &Path,
    directory: &Path,
    files: &mut Vec<(PathBuf, String)>,
) -> Result<()> {
    for entry in fs::read_dir(directory)
        .with_context(|| format!("read report template directory {}", directory.display()))?
    {
        let entry = entry
            .with_context(|| format!("read report template entry in {}", directory.display()))?;
        let path = entry.path();
        let file_type = entry
            .file_type()
            .with_context(|| format!("inspect report template entry {}", path.display()))?;
        if file_type.is_dir() {
            let resolved = path
                .canonicalize()
                .with_context(|| format!("resolve report template directory {}", path.display()))?;
            if !resolved.starts_with(root) {
                bail!(
                    "report template path escapes configured root: {}",
                    path.display()
                );
            }
            collect_template_files(root, &path, files)?;
            continue;
        }
        if !file_type.is_file() && !file_type.is_symlink() {
            continue;
        }
        let resolved = path
            .canonicalize()
            .with_context(|| format!("resolve report template {}", path.display()))?;
        if !resolved.starts_with(root) {
            bail!(
                "report template path escapes configured root: {}",
                path.display()
            );
        }
        if !resolved.is_file() {
            continue;
        }
        let name = path
            .strip_prefix(root)
            .with_context(|| format!("resolve report template name {}", path.display()))?
            .to_string_lossy()
            .replace('\\', "/");
        // Tera only needs text templates. Ignore unrelated files (images,
        // editor backups, etc.) so a template directory can contain assets
        // without making report generation fail on invalid UTF-8.
        let supported = Path::new(&name)
            .extension()
            .and_then(|extension| extension.to_str())
            .is_some_and(|extension| matches!(extension, "html" | "htm" | "tera"));
        if supported && !name.is_empty() {
            files.push((path, name));
        }
    }
    Ok(())
}

fn confined_input_path(repository: &Path, relative: &str, label: &str) -> Result<PathBuf> {
    let path = Path::new(relative);
    if unsafe_relative_path(relative)
        || path.as_os_str().is_empty()
        || path.is_absolute()
        || path.components().any(|component| {
            matches!(
                component,
                Component::ParentDir | Component::RootDir | Component::Prefix(_)
            )
        })
    {
        bail!("{label} must be a repository-relative path: {relative:?}");
    }
    let candidate = repository.join(path);
    let resolved = candidate
        .canonicalize()
        .with_context(|| format!("resolve {label} {}", candidate.display()))?;
    if !resolved.starts_with(repository) {
        bail!("{label} escapes the project root: {}", candidate.display());
    }
    Ok(resolved)
}

fn unsafe_relative_path(value: &str) -> bool {
    value.contains('\0')
        || value.starts_with("\\\\")
        || value.starts_with("//")
        || value
            .as_bytes()
            .get(1)
            .is_some_and(|character| *character == b':')
        || value.split(['/', '\\']).any(|component| component == "..")
}

/// Resolve a report-relative output while protecting the report root from
/// traversal and pre-existing symlink escapes. Configuration validation
/// rejects traversal lexically, but this runtime check also covers callers
/// that construct a `Project` directly in tests or libraries.
fn report_target(project: &Project, relative: &str) -> Result<PathBuf> {
    let path = Path::new(relative);
    if unsafe_relative_path(relative)
        || path.as_os_str().is_empty()
        || path.is_absolute()
        || path.components().any(|component| {
            matches!(
                component,
                Component::ParentDir | Component::RootDir | Component::Prefix(_)
            )
        })
    {
        bail!("report output path must be a report-relative path: {relative:?}");
    }

    let repository = project
        .root
        .canonicalize()
        .with_context(|| format!("resolve project root {}", project.root.display()))?;
    // Validate the nearest existing report ancestor before creating anything.
    // This prevents a missing report path from being created through a
    // symlink that points outside the repository.
    let reports = if fs::symlink_metadata(&project.reports).is_ok() {
        project
            .reports
            .canonicalize()
            .with_context(|| format!("resolve report directory {}", project.reports.display()))?
    } else {
        let mut ancestor = project.reports.as_path();
        while fs::symlink_metadata(ancestor).is_err() {
            ancestor = ancestor
                .parent()
                .ok_or_else(|| anyhow::anyhow!("report directory has no resolvable parent"))?;
        }
        let resolved_ancestor = ancestor
            .canonicalize()
            .with_context(|| format!("resolve report directory {}", ancestor.display()))?;
        if !resolved_ancestor.starts_with(&repository) {
            bail!("report directory escapes project root");
        }
        fs::create_dir_all(&project.reports)
            .with_context(|| format!("create report directory {}", project.reports.display()))?;
        project
            .reports
            .canonicalize()
            .with_context(|| format!("resolve report directory {}", project.reports.display()))?
    };
    if !reports.starts_with(&repository) {
        bail!("report directory escapes project root");
    }
    let target = project.reports.join(path);
    let parent = target
        .parent()
        .ok_or_else(|| anyhow::anyhow!("report output has no parent directory"))?;
    let mut existing = parent;
    while fs::symlink_metadata(existing).is_err() {
        existing = existing
            .parent()
            .ok_or_else(|| anyhow::anyhow!("report output has no resolvable parent"))?;
    }
    let resolved_existing = existing
        .canonicalize()
        .with_context(|| format!("resolve report directory {}", existing.display()))?;
    if !resolved_existing.starts_with(&reports) {
        bail!("report output path escapes report directory: {relative:?}");
    }
    fs::create_dir_all(parent)
        .with_context(|| format!("create report directory {}", parent.display()))?;
    let resolved_parent = parent
        .canonicalize()
        .with_context(|| format!("resolve report directory {}", parent.display()))?;
    if !resolved_parent.starts_with(&reports) {
        bail!("report output path escapes report directory: {relative:?}");
    }
    if fs::symlink_metadata(&target).is_ok() {
        let resolved_target = target
            .canonicalize()
            .with_context(|| format!("resolve report output {}", target.display()))?;
        if !resolved_target.starts_with(&reports) {
            bail!("report output path escapes report directory: {relative:?}");
        }
    }
    Ok(target)
}

/// Redact a Core-owned JSON model without treating the entire document as one
/// untrusted text field. Keep JSON structure and numerical evidence intact.
fn redact_json(value: &mut Value) -> Result<()> {
    fn visit(value: &mut Value, secret: bool, depth: usize) -> Result<()> {
        if depth > 128 {
            bail!("JSON redaction depth exceeds limit");
        }
        match value {
            Value::String(text) => {
                if text.len() > REDACTION_TEXT_LIMIT {
                    bail!("JSON text field exceeds redaction limit");
                }
                *text = if secret {
                    "[REDACTED]".into()
                } else {
                    redact_text(text)
                };
            }
            Value::Array(values) => {
                for value in values {
                    visit(value, false, depth + 1)?;
                }
            }
            Value::Object(values) => {
                static KEYS: std::sync::OnceLock<regex::Regex> = std::sync::OnceLock::new();
                let keys = KEYS.get_or_init(|| {
                    regex::Regex::new(
                        r"(?i)(?:api[_-]?key|token|password|passwd|secret|authorization|cookie)",
                    )
                    .expect("JSON credential key regex")
                });
                let mut redacted = serde_json::Map::new();
                for (key, mut value) in std::mem::take(values) {
                    if key.len() > REDACTION_TEXT_LIMIT {
                        bail!("JSON key exceeds redaction limit");
                    }
                    visit(&mut value, keys.is_match(&key), depth + 1)?;
                    if redacted.insert(redact_text(&key), value).is_some() {
                        bail!("JSON redaction produced duplicate keys");
                    }
                }
                *values = redacted;
            }
            _ => {}
        }
        Ok(())
    }
    visit(value, false, 0)
}

fn redacted_json_bytes(value: &impl Serialize) -> Result<Vec<u8>> {
    let mut value = serde_json::to_value(value).context("serialize Core JSON model")?;
    redact_json(&mut value)?;
    let bytes = serde_json::to_vec_pretty(&value)?;
    if bytes.len() as u64 > MAX_INVOCATION_EVIDENCE_BYTES {
        bail!("generated JSON exceeds invocation evidence budget");
    }
    Ok(bytes)
}

fn write_generated_json(
    project: &Project,
    relative: &str,
    bytes: Vec<u8>,
    generated: &mut BTreeMap<String, String>,
) -> Result<()> {
    let digest = format!("{:x}", Sha256::digest(&bytes));
    write_report_file(project, relative, bytes)?;
    generated.insert(relative.into(), digest);
    Ok(())
}

fn write_report_file(project: &Project, relative: &str, contents: impl AsRef<[u8]>) -> Result<()> {
    report_target(project, relative)?;
    crate::utils::fs::confined_atomic_write(
        &project.reports,
        Path::new(relative),
        contents.as_ref(),
        true,
    )
    .map(|_| ())
    .with_context(|| format!("write report {relative}"))
}

fn redacted_machine_result(
    report: &VerificationReport,
    assessment: &EvidenceAssessment,
) -> Result<(Vec<u8>, serde_json::Value)> {
    let value = machine_result_with_assessment(report, assessment);
    let contents = redacted_json_bytes(&value).context("serialize machine result")?;
    ensure_supported_machine_result(&contents)?;
    let parsed: serde_json::Value =
        serde_json::from_slice(&contents).context("parse redacted machine result")?;
    Ok((contents, parsed))
}

fn write_machine_result(
    report: &VerificationReport,
    project: &Project,
    assessment: &EvidenceAssessment,
    _final: bool,
) -> Result<serde_json::Value> {
    let (contents, parsed) = redacted_machine_result(report, assessment)?;
    write_report_file(project, MACHINE_RESULT_FILE, contents)?;
    Ok(parsed)
}

fn write_registry(
    report: &VerificationReport,
    project: &Project,
    bindings: &[ArtifactBinding],
) -> Result<()> {
    let registry = ArtifactRegistry {
        schema_version: ARTIFACT_REGISTRY_SCHEMA_VERSION.into(),
        invocation_id: report.invocation_id.clone(),
        artifacts: bindings.to_vec(),
    };
    let contents = serde_json::to_vec_pretty(&registry).context("serialize artifact registry")?;
    write_report_file(project, ARTIFACT_REGISTRY_FILE, contents)
}

fn write_manifest(
    report: &VerificationReport,
    project: &Project,
    bindings: &[ArtifactBinding],
) -> Result<()> {
    let artifacts = bindings
        .iter()
        .map(|binding| ManifestArtifact {
            path: binding.path.clone(),
            kind: binding.kind.clone(),
            size_bytes: binding.size_bytes,
            sha256: binding.sha256.clone(),
        })
        .collect();
    let manifest = ArtifactManifest {
        schema_version: ARTIFACT_MANIFEST_SCHEMA_VERSION.into(),
        invocation_id: report.invocation_id.clone(),
        generated_at: chrono::Utc::now().to_rfc3339(),
        artifacts,
    };
    let contents = serde_json::to_vec_pretty(&manifest).context("serialize artifact manifest")?;
    write_report_file(project, MANIFEST_FILE, contents)
}

fn manifest_kind(path: &str) -> String {
    if path.starts_with("logs/") {
        "step-log".into()
    } else if path == "invocation.json" {
        "invocation-metadata".into()
    } else if path.ends_with(".json")
        || path.ends_with(".md")
        || path.ends_with(".html")
        || path.ends_with(".xml")
    {
        "report".into()
    } else {
        "artifact".into()
    }
}

fn declare_artifact(
    root: &Path,
    declarations: &mut BTreeMap<String, (String, Option<String>, bool)>,
    failures: &mut Vec<MachineFailure>,
    path: &str,
    kind: &str,
    step_id: Option<String>,
    required: bool,
) {
    match invocation_relative_path(&root.to_string_lossy(), path) {
        Some(relative) => {
            if let Some((old_kind, old_step, old_required)) = declarations.get(&relative) {
                if old_kind != kind && old_kind != "step-log" && kind != "step-log" {
                    failures.push(MachineFailure {
                        step_id: step_id.clone(),
                        code: FailureCode::EvidenceDuplicatePath.to_string(),
                        message: format!("artifact path has conflicting declarations: {relative}"),
                    });
                } else if kind == "step-log" && old_kind != "step-log" {
                    declarations
                        .insert(relative, (kind.into(), step_id, required || *old_required));
                } else if old_step.is_none() && step_id.is_some() {
                    declarations.insert(
                        relative,
                        (old_kind.clone(), step_id, required || *old_required),
                    );
                } else if old_step.is_some() && step_id.is_some() && old_step != &step_id {
                    failures.push(MachineFailure {
                        step_id: step_id.clone(),
                        code: FailureCode::EvidenceDuplicatePath.to_string(),
                        message: format!("artifact path has conflicting step bindings: {relative}"),
                    });
                }
            } else {
                declarations.insert(relative, (kind.into(), step_id, required));
            }
        }
        None => failures.push(MachineFailure {
            step_id,
            code: FailureCode::EvidencePathEscape.to_string(),
            message: format!("artifact path is outside invocation directory: {path}"),
        }),
    }
}

/// Bind step and retry logs to the current invocation before publication.
fn declare_step_evidence(
    root: &Path,
    report: &VerificationReport,
    declarations: &mut BTreeMap<String, (String, Option<String>, bool)>,
    failures: &mut Vec<MachineFailure>,
) {
    for step in &report.steps {
        let Some(step_id) = step.step_id.clone() else {
            failures.push(MachineFailure {
                step_id: None,
                code: FailureCode::EvidenceStepUnbound.to_string(),
                message: format!("step {:?} has no invocation-bound step id", step.label),
            });
            continue;
        };
        if step.invocation_id.as_deref() != Some(report.invocation_id.as_str()) {
            failures.push(MachineFailure {
                step_id: Some(step_id.clone()),
                code: FailureCode::EvidenceInvocationMismatch.to_string(),
                message: format!(
                    "step {:?} is not bound to invocation {}",
                    step.label, report.invocation_id
                ),
            });
        }
        if !step.log.is_empty() {
            declare_artifact(
                root,
                declarations,
                failures,
                &step.log,
                "step-log",
                Some(step_id.clone()),
                true,
            );
        }
        for attempt in &step.attempts {
            if !attempt.log.is_empty() {
                declare_artifact(
                    root,
                    declarations,
                    failures,
                    &attempt.log,
                    "step-log",
                    Some(step_id.clone()),
                    true,
                );
            }
        }
    }
}

/// Declare coordinator-owned outputs explicitly; unrelated files stay invalid.
fn declare_report_outputs(
    root: &Path,
    report: &VerificationReport,
    project: &Project,
    staged: &BTreeMap<String, Vec<u8>>,
    declarations: &mut BTreeMap<String, (String, Option<String>, bool)>,
    failures: &mut Vec<MachineFailure>,
) {
    // These are deterministic outputs owned by the invocation coordinator.
    // They are declarations, not an implicit directory listing: an unrelated
    // file under the report root remains an evidence failure.
    declare_artifact(
        root,
        declarations,
        failures,
        "invocation.json",
        "invocation-metadata",
        None,
        true,
    );
    declare_artifact(
        root,
        declarations,
        failures,
        "test_result.md",
        "report",
        None,
        true,
    );
    for relative in staged.keys() {
        declare_artifact(root, declarations, failures, relative, "report", None, true);
    }
    if report
        .quality
        .as_ref()
        .is_some_and(|q| !q.project_report.is_null())
    {
        declare_artifact(
            root,
            declarations,
            failures,
            "quality-project-report.json",
            "quality-project-report",
            None,
            true,
        );
    }
    let mut optional_outputs = vec![
        "changed_files.txt".to_string(),
        "scope.json".to_string(),
        "secret_scan.json".to_string(),
        "review_context.json".to_string(),
        "review_context.md".to_string(),
        "test_result.html".to_string(),
    ];
    optional_outputs.extend(audit_report_names(project));
    optional_outputs.sort();
    optional_outputs.dedup();
    for relative in optional_outputs {
        if root.join(&relative).exists() {
            let kind = manifest_kind(&relative);
            declare_artifact(root, declarations, failures, &relative, &kind, None, false);
        }
    }
    if let Some(junit) = &project.config.report_templates.junit {
        if root.join(junit).exists() {
            declare_artifact(root, declarations, failures, junit, "report", None, false);
        }
    }
}

fn binding_for_staged(
    root: &Path,
    relative: &str,
    kind: &str,
    step_id: Option<String>,
    invocation_id: &str,
    bytes: &[u8],
) -> std::result::Result<ArtifactBinding, MachineFailure> {
    let target = root.join(relative);
    let mut current = root.to_path_buf();
    for component in relative.split('/').filter(|part| !part.is_empty()) {
        current.push(component);
        if let Ok(metadata) = fs::symlink_metadata(&current) {
            if metadata.file_type().is_symlink() {
                return Err(MachineFailure {
                    step_id,
                    code: FailureCode::EvidenceSymlink.to_string(),
                    message: format!("staged artifact crosses a symbolic link: {relative}"),
                });
            }
            if current != target && !metadata.is_dir() {
                return Err(MachineFailure {
                    step_id,
                    code: FailureCode::EvidenceInvalidType.to_string(),
                    message: format!("staged artifact parent is not a directory: {relative}"),
                });
            }
            if current == target && !metadata.is_file() {
                return Err(MachineFailure {
                    step_id,
                    code: FailureCode::EvidenceInvalidType.to_string(),
                    message: format!("staged artifact target is not a regular file: {relative}"),
                });
            }
        }
    }
    Ok(ArtifactBinding {
        invocation_id: invocation_id.into(),
        step_id,
        kind: kind.into(),
        path: relative.into(),
        size_bytes: bytes.len() as u64,
        sha256: format!("{:x}", Sha256::digest(bytes)),
    })
}

fn assess_evidence_with_staged(
    report: &VerificationReport,
    project: &Project,
    staged: &BTreeMap<String, Vec<u8>>,
) -> Result<EvidenceAssessment> {
    let root = project.reports.canonicalize().with_context(|| {
        format!(
            "resolve invocation report root {}",
            project.reports.display()
        )
    })?;
    if !root.is_dir() {
        bail!(
            "invocation report root is not a directory: {}",
            root.display()
        );
    }

    let mut declarations = BTreeMap::<String, (String, Option<String>, bool)>::new();
    let mut failures = Vec::new();

    validate_invocation_metadata(&root, report, &mut failures);

    declare_step_evidence(&root, report, &mut declarations, &mut failures);
    declare_report_outputs(
        &root,
        report,
        project,
        staged,
        &mut declarations,
        &mut failures,
    );
    let disk = collect_publishable_files(&root, &root, &mut failures)?;
    let staged_paths = staged.keys().cloned().collect::<BTreeSet<_>>();
    let available = disk.union(&staged_paths).cloned().collect::<BTreeSet<_>>();
    let declared_paths = declarations.keys().cloned().collect::<BTreeSet<_>>();
    for path in declared_paths.difference(&available) {
        if declarations
            .get(path)
            .is_some_and(|(_, _, required)| *required)
        {
            failures.push(MachineFailure {
                step_id: declarations.get(path).and_then(|(_, step, _)| step.clone()),
                code: FailureCode::EvidenceMissing.to_string(),
                message: format!("declared artifact is missing: {path}"),
            });
        }
    }
    for path in disk.difference(&declared_paths) {
        failures.push(MachineFailure {
            step_id: None,
            code: FailureCode::EvidenceUndeclaredFile.to_string(),
            message: format!("publishable file has no declaration: {path}"),
        });
    }

    let mut bindings = Vec::new();
    for (path, (kind, step_id, _required)) in declarations {
        if let Some(bytes) = staged.get(&path) {
            match binding_for_staged(
                &root,
                &path,
                &kind,
                step_id.clone(),
                &report.invocation_id,
                bytes,
            ) {
                Ok(binding) => bindings.push(binding),
                Err(failure) => failures.push(failure),
            }
            continue;
        }
        if !disk.contains(&path) {
            continue;
        }
        match binding_for(&root, &path, &kind, step_id.clone(), &report.invocation_id) {
            Ok(binding) => bindings.push(binding),
            Err(failure) => failures.push(failure),
        }
    }
    bindings.sort_by(|left, right| left.path.cmp(&right.path));
    Ok(EvidenceAssessment { bindings, failures })
}

fn audit_report_names(project: &Project) -> Vec<String> {
    let Ok(source) = fs::read_to_string(&project.audit_config) else {
        return Vec::new();
    };
    let Ok(value) = toml::from_str::<toml::Value>(&source) else {
        return Vec::new();
    };
    let Some(engine) = value.get("engine").and_then(toml::Value::as_table) else {
        return Vec::new();
    };
    ["json_report_filename", "markdown_report_filename"]
        .into_iter()
        .filter_map(|field| engine.get(field).and_then(toml::Value::as_str))
        .map(str::to_string)
        .collect()
}

fn validate_invocation_metadata(
    root: &Path,
    report: &VerificationReport,
    failures: &mut Vec<MachineFailure>,
) {
    let path = root.join("invocation.json");
    match fs::symlink_metadata(&path) {
        Ok(metadata) if metadata.file_type().is_symlink() => {
            failures.push(MachineFailure {
                step_id: None,
                code: FailureCode::EvidenceSymlink.to_string(),
                message: "invocation metadata is a symbolic link".into(),
            });
            return;
        }
        Ok(metadata) if !metadata.is_file() => {
            failures.push(MachineFailure {
                step_id: None,
                code: FailureCode::EvidenceInvalidType.to_string(),
                message: "invocation metadata is not a regular file".into(),
            });
            return;
        }
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return,
        Err(error) => {
            failures.push(MachineFailure {
                step_id: None,
                code: FailureCode::EvidenceReadFailure.to_string(),
                message: format!("inspect invocation metadata: {error}"),
            });
            return;
        }
    };
    let bytes = match fs::read(&path) {
        Ok(bytes) => bytes,
        Err(error) => {
            failures.push(MachineFailure {
                step_id: None,
                code: FailureCode::EvidenceReadFailure.to_string(),
                message: format!("read invocation metadata: {error}"),
            });
            return;
        }
    };
    let record: InvocationMetadataRecord = match serde_json::from_slice(&bytes) {
        Ok(record) => record,
        Err(error) => {
            failures.push(MachineFailure {
                step_id: None,
                code: FailureCode::EvidenceInvalidMetadata.to_string(),
                message: format!("parse invocation metadata: {error}"),
            });
            return;
        }
    };
    let expected = [
        (
            "invocation_id",
            record.invocation_id.as_str(),
            report.invocation_id.as_str(),
        ),
        (
            "input_mode",
            record.input_mode.as_str(),
            report.input_mode.as_str(),
        ),
        (
            "project_identity",
            record.project_identity.as_str(),
            report.project_identity.as_str(),
        ),
        (
            "source_identity",
            record.source_identity.as_str(),
            report.source_identity.as_str(),
        ),
        (
            "execution_root",
            record.execution_root.as_str(),
            report.execution_root.as_str(),
        ),
        (
            "configuration_digest",
            record.configuration_digest.as_str(),
            report.configuration_digest.as_str(),
        ),
    ];
    for (field, actual, expected) in expected {
        if actual != expected {
            failures.push(MachineFailure {
                step_id: None,
                code: FailureCode::EvidenceInvocationMismatch.to_string(),
                message: format!("invocation metadata field {field} does not match the report"),
            });
        }
    }
}

fn collect_publishable_files(
    root: &Path,
    directory: &Path,
    failures: &mut Vec<MachineFailure>,
) -> Result<BTreeSet<String>> {
    let mut files = BTreeSet::new();
    for entry in fs::read_dir(directory)
        .with_context(|| format!("read invocation evidence directory {}", directory.display()))?
    {
        let entry = entry.context("read invocation evidence entry")?;
        let path = entry.path();
        let metadata = fs::symlink_metadata(&path)
            .with_context(|| format!("inspect invocation evidence entry {}", path.display()))?;
        if metadata.file_type().is_symlink() {
            failures.push(MachineFailure {
                step_id: None,
                code: FailureCode::EvidenceSymlink.to_string(),
                message: format!(
                    "invocation evidence contains a symbolic link: {}",
                    path.display()
                ),
            });
            continue;
        }
        if metadata.is_dir() {
            let relative = path
                .strip_prefix(root)
                .with_context(|| format!("resolve invocation evidence path {}", path.display()))?
                .to_string_lossy()
                .replace('\\', "/");
            if is_internal_directory(&relative) {
                continue;
            }
            collect_publishable_files(root, &path, failures)?
                .into_iter()
                .for_each(|file| {
                    files.insert(file);
                });
            continue;
        }
        if !metadata.is_file() {
            failures.push(MachineFailure {
                step_id: None,
                code: FailureCode::EvidenceInvalidType.to_string(),
                message: format!(
                    "invocation evidence is not a regular file: {}",
                    path.display()
                ),
            });
            continue;
        }
        let relative = path
            .strip_prefix(root)
            .with_context(|| format!("resolve invocation evidence path {}", path.display()))?
            .to_string_lossy()
            .replace('\\', "/");
        // Control files are finalized separately. A leftover temporary is
        // deliberately *not* ignored: it indicates an incomplete publication
        // and must be reported as undeclared evidence.
        if is_control_file(&relative) {
            continue;
        }
        files.insert(relative);
    }
    Ok(files)
}

fn is_control_file(relative: &str) -> bool {
    matches!(
        relative,
        MACHINE_RESULT_FILE | ARTIFACT_REGISTRY_FILE | MANIFEST_FILE
    )
}

fn is_internal_directory(relative: &str) -> bool {
    relative == "isolation"
}

fn binding_for(
    root: &Path,
    relative: &str,
    kind: &str,
    step_id: Option<String>,
    invocation_id: &str,
) -> std::result::Result<ArtifactBinding, MachineFailure> {
    let target = root.join(relative);
    let components = relative
        .split('/')
        .filter(|component| !component.is_empty());
    let mut current = root.to_path_buf();
    for component in components {
        current.push(component);
        let metadata = fs::symlink_metadata(&current).map_err(|error| MachineFailure {
            step_id: step_id.clone(),
            code: FailureCode::EvidenceMissing.to_string(),
            message: format!("inspect declared artifact {relative}: {error}"),
        })?;
        if metadata.file_type().is_symlink() {
            return Err(MachineFailure {
                step_id: step_id.clone(),
                code: FailureCode::EvidenceSymlink.to_string(),
                message: format!("declared artifact crosses a symbolic link: {relative}"),
            });
        }
        if current != target && !metadata.is_dir() {
            return Err(MachineFailure {
                step_id: step_id.clone(),
                code: FailureCode::EvidenceInvalidType.to_string(),
                message: format!("declared artifact parent is not a directory: {relative}"),
            });
        }
        if current == target && !metadata.is_file() {
            return Err(MachineFailure {
                step_id: step_id.clone(),
                code: FailureCode::EvidenceInvalidType.to_string(),
                message: format!("declared artifact is not a regular file: {relative}"),
            });
        }
    }
    let metadata = fs::metadata(&target).map_err(|error| MachineFailure {
        step_id: step_id.clone(),
        code: FailureCode::EvidenceMissing.to_string(),
        message: format!("inspect declared artifact {relative}: {error}"),
    })?;
    let sha256 = sha256_file(&target).map_err(|error| MachineFailure {
        step_id: step_id.clone(),
        code: FailureCode::EvidenceReadFailure.to_string(),
        message: format!("digest declared artifact {relative}: {error:#}"),
    })?;
    Ok(ArtifactBinding {
        invocation_id: invocation_id.into(),
        step_id,
        kind: kind.into(),
        path: relative.into(),
        size_bytes: metadata.len(),
        sha256,
    })
}

fn sha256_file(path: &Path) -> Result<String> {
    let mut file = fs::File::open(path)
        .with_context(|| format!("open artifact {}", path.display()))?
        .take(MAX_INVOCATION_EVIDENCE_BYTES + 1);
    let mut hasher = Sha256::new();
    let mut total = 0_u64;
    let mut buffer = [0_u8; 64 * 1024];
    loop {
        let read = file
            .read(&mut buffer)
            .with_context(|| format!("read artifact {}", path.display()))?;
        if read == 0 {
            break;
        }
        total += read as u64;
        if total > MAX_INVOCATION_EVIDENCE_BYTES {
            bail!("artifact exceeds invocation evidence byte budget while hashing");
        }
        hasher.update(&buffer[..read]);
    }
    Ok(format!("{:x}", hasher.finalize()))
}

fn verify_manifest_without_result(project: &Project) -> Result<()> {
    verify_manifest_without_result_at(&project.reports)
}

fn verify_manifest_without_result_at(reports: &Path) -> Result<()> {
    let path = reports.join(MANIFEST_FILE);
    let bytes =
        fs::read(&path).with_context(|| format!("read artifact manifest {}", path.display()))?;
    let manifest: ArtifactManifest =
        serde_json::from_slice(&bytes).context("parse artifact manifest")?;
    if manifest.schema_version != ARTIFACT_MANIFEST_SCHEMA_VERSION {
        bail!(
            "unsupported artifact manifest schema version {:?}",
            manifest.schema_version
        );
    }
    let registry_path = reports.join(ARTIFACT_REGISTRY_FILE);
    let registry: ArtifactRegistry = serde_json::from_slice(
        &fs::read(&registry_path)
            .with_context(|| format!("read artifact registry {}", registry_path.display()))?,
    )
    .context("parse artifact registry")?;
    if registry.schema_version != ARTIFACT_REGISTRY_SCHEMA_VERSION {
        bail!(
            "unsupported artifact registry schema version {:?}",
            registry.schema_version
        );
    }
    if registry.invocation_id != manifest.invocation_id {
        bail!("artifact registry and manifest invocation IDs differ");
    }
    if manifest.artifacts.is_empty() {
        bail!("artifact manifest contains no invocation artifacts");
    }
    let registry_manifest = registry
        .artifacts
        .iter()
        .map(|binding| ManifestArtifact {
            path: binding.path.clone(),
            kind: binding.kind.clone(),
            size_bytes: binding.size_bytes,
            sha256: binding.sha256.clone(),
        })
        .collect::<Vec<_>>();
    if registry_manifest != manifest.artifacts {
        bail!("artifact registry and manifest entries differ");
    }
    let report_root = reports
        .canonicalize()
        .with_context(|| format!("resolve invocation directory {}", reports.display()))?;
    let mut failures = Vec::new();
    let disk = collect_publishable_files(&report_root, &report_root, &mut failures)?;
    if !failures.is_empty() {
        bail!(
            "manifest evidence validation failed: {}",
            format_failures(&failures)
        );
    }
    let manifest_paths = manifest
        .artifacts
        .iter()
        .map(|artifact| artifact.path.clone())
        .collect::<BTreeSet<_>>();
    if manifest_paths.len() != manifest.artifacts.len() {
        bail!("duplicate artifact path in manifest");
    }
    if manifest_paths != disk {
        bail!("manifest and publishable disk artifact sets differ");
    }
    for artifact in &manifest.artifacts {
        let binding = registry
            .artifacts
            .iter()
            .find(|binding| binding.path == artifact.path)
            .ok_or_else(|| {
                anyhow::anyhow!("artifact registry entry is missing: {}", artifact.path)
            })?;
        if binding.invocation_id != manifest.invocation_id {
            bail!("artifact invocation binding differs: {}", artifact.path);
        }
        let actual = binding_for(
            &report_root,
            &artifact.path,
            &artifact.kind,
            binding.step_id.clone(),
            &manifest.invocation_id,
        )
        .map_err(|failure| anyhow::anyhow!("{}: {}", failure.code, failure.message))?;
        if actual.size_bytes != artifact.size_bytes || actual.sha256 != artifact.sha256 {
            bail!("artifact digest or size changed: {}", artifact.path);
        }
    }
    Ok(())
}

fn verify_manifest(project: &Project) -> Result<()> {
    verify_manifest_at(&project.reports)
}

pub(crate) fn verify_manifest_at(reports: &Path) -> Result<()> {
    verify_manifest_without_result_at(reports)?;
    let result_path = reports.join(MACHINE_RESULT_FILE);
    let result_bytes = fs::read(&result_path)
        .with_context(|| format!("read machine result {}", result_path.display()))?;
    let result: MachineResultEvidence =
        serde_json::from_slice(&result_bytes).context("parse final machine result")?;
    if result.schema_version != MACHINE_RESULT_SCHEMA_VERSION {
        bail!(
            "unsupported final machine-result schema version {:?}",
            result.schema_version
        );
    }
    let manifest: ArtifactManifest = serde_json::from_slice(
        &fs::read(reports.join(MANIFEST_FILE)).context("read final artifact manifest")?,
    )
    .context("parse final artifact manifest")?;
    if result.invocation_id != manifest.invocation_id {
        bail!("machine result and manifest invocation IDs differ");
    }
    if !result.evidence_complete {
        bail!("final machine result does not claim complete evidence");
    }
    let result_artifacts = result
        .artifacts
        .iter()
        .map(|artifact| {
            let invocation_id = artifact.invocation_id.as_deref().ok_or_else(|| {
                anyhow::anyhow!(
                    "machine artifact has no invocation binding: {}",
                    artifact.path
                )
            })?;
            let size_bytes = artifact.size_bytes.ok_or_else(|| {
                anyhow::anyhow!("machine artifact has no size: {}", artifact.path)
            })?;
            let sha256 = artifact.sha256.as_deref().ok_or_else(|| {
                anyhow::anyhow!("machine artifact has no digest: {}", artifact.path)
            })?;
            if invocation_id != result.invocation_id {
                bail!(
                    "machine artifact invocation binding differs: {}",
                    artifact.path
                );
            }
            let _ = &artifact.step_id;
            Ok(ManifestArtifact {
                path: artifact.path.clone(),
                kind: artifact.kind.clone(),
                size_bytes,
                sha256: sha256.to_string(),
            })
        })
        .collect::<Result<Vec<_>>>()?;
    if result_artifacts != manifest.artifacts {
        bail!("machine result and manifest artifact entries differ");
    }
    if matches!(result.status.as_str(), "PASS" | "WAIVED") && !result.evidence_complete {
        bail!("successful machine result cannot omit complete evidence");
    }
    Ok(())
}

fn format_failures(failures: &[MachineFailure]) -> String {
    failures
        .iter()
        .map(|failure| format!("{}: {}", failure.code, redact_text(&failure.message)))
        .collect::<Vec<_>>()
        .join("; ")
}

#[cfg(test)]
fn redact_invocation_files(project: &Project) -> Result<()> {
    redact_invocation_files_with_generated(project, &BTreeMap::new()).map(|_| ())
}

fn redact_invocation_files_with_generated(
    project: &Project,
    generated: &BTreeMap<String, String>,
) -> Result<(u64, BTreeMap<String, &'static str>)> {
    if !project.reports.exists() {
        return Ok((0, BTreeMap::new()));
    }

    let repository = project
        .root
        .canonicalize()
        .with_context(|| format!("resolve project root {}", project.root.display()))?;
    let reports = project
        .reports
        .canonicalize()
        .with_context(|| format!("resolve report directory {}", project.reports.display()))?;
    if !reports.starts_with(&repository) {
        bail!("report directory escapes project root");
    }
    let mut total_bytes = 0_u64;
    let mut unsafe_excerpts = BTreeMap::new();
    redact_directory(
        &reports,
        &reports,
        &mut total_bytes,
        generated,
        &mut unsafe_excerpts,
    )?;
    Ok((total_bytes, unsafe_excerpts))
}

fn redact_directory(
    root: &Path,
    directory: &Path,
    total_bytes: &mut u64,
    generated: &BTreeMap<String, String>,
    unsafe_excerpts: &mut BTreeMap<String, &'static str>,
) -> Result<()> {
    if !directory.exists() {
        return Ok(());
    }
    for entry in fs::read_dir(directory)
        .with_context(|| format!("read evidence directory {}", directory.display()))?
    {
        let entry = entry.with_context(|| "read evidence entry")?;
        let path = entry.path();
        let file_type = entry
            .file_type()
            .with_context(|| format!("inspect evidence entry {}", path.display()))?;
        if file_type.is_dir() {
            redact_directory(root, &path, total_bytes, generated, unsafe_excerpts)?;
            continue;
        }
        if !file_type.is_file() {
            continue;
        }
        redact_evidence_file(root, &path, total_bytes, generated, unsafe_excerpts)?;
    }
    Ok(())
}

fn account_evidence_bytes(total_bytes: &mut u64, size: u64) -> Result<()> {
    *total_bytes = total_bytes
        .checked_add(size)
        .ok_or_else(|| anyhow::anyhow!("invocation evidence byte budget overflow"))?;
    if *total_bytes > MAX_INVOCATION_EVIDENCE_BYTES {
        bail!(
            "invocation evidence exceeds {} bytes (observed {})",
            MAX_INVOCATION_EVIDENCE_BYTES,
            *total_bytes
        );
    }
    Ok(())
}

fn is_skipped_redaction_entry(path: &Path) -> bool {
    path.file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| name == "manifest.json" || name.ends_with(".tmp"))
}

fn redact_evidence_file(
    root: &Path,
    path: &Path,
    total_bytes: &mut u64,
    generated: &BTreeMap<String, String>,
    unsafe_excerpts: &mut BTreeMap<String, &'static str>,
) -> Result<()> {
    // Check the declared size before allocating a buffer. Report files
    // are untrusted evidence and must not turn redaction into a memory
    // amplification path.
    let metadata = fs::symlink_metadata(path)
        .with_context(|| format!("inspect evidence {}", path.display()))?;
    account_evidence_bytes(total_bytes, metadata.len())?;
    let relative = path.strip_prefix(root).context("resolve evidence path")?;
    if let Some(expected) = relative.to_str().and_then(|name| generated.get(name)) {
        // Only exact bytes redacted from the Core-owned model qualify. A
        // filename, extension or pre-existing file grants no exemption.
        if sha256_file(path)? != *expected {
            bail!("generated JSON changed after redaction: {}", path.display());
        }
        return Ok(());
    }
    if metadata.len() > REDACTION_TEXT_LIMIT as u64 {
        bail!("text evidence exceeds redaction limit: {}", path.display());
    }
    if is_skipped_redaction_entry(path) {
        return Ok(());
    }
    let bytes = fs::read(path).with_context(|| format!("read evidence {}", path.display()))?;
    if let Some(reason) = super::terminal::detect_unsafe_excerpt_reason(&bytes) {
        let rel_key = relative.to_string_lossy().replace('\\', "/");
        unsafe_excerpts.insert(rel_key, reason);
    }
    // Invalid UTF-8 (truncated multibyte output, binary fragments, UTF-16)
    // must not exempt a file from redaction. Decode the whole file lossily
    // so patterns spanning an invalid byte still match; untouched files
    // keep their original bytes, redacted ones are published as UTF-8.
    let text = String::from_utf8_lossy(&bytes);
    let redacted = redact_text(&text);
    if redacted != text {
        crate::utils::fs::confined_atomic_write(root, relative, redacted.as_bytes(), true)
            .with_context(|| format!("publish redacted evidence {}", path.display()))?;
    }
    Ok(())
}

fn redact_runner(mut runner: crate::process::RunnerExecution) -> crate::process::RunnerExecution {
    runner.environment = runner
        .environment
        .into_iter()
        .map(|(key, value)| (key, redact_text(&value)))
        .collect();
    runner
}

fn redact_waiver(mut waiver: crate::process::WaiverEvidence) -> crate::process::WaiverEvidence {
    waiver.id = redact_text(&waiver.id);
    waiver.risk = redact_text(&waiver.risk);
    waiver.owner = redact_text(&waiver.owner);
    waiver.approved_by = redact_text(&waiver.approved_by);
    waiver.created_at = redact_text(&waiver.created_at);
    waiver.expires_at = redact_text(&waiver.expires_at);
    waiver.compensating_control = redact_text(&waiver.compensating_control);
    waiver
}

fn prune_old_invocations(project: &Project, current_id: &str) -> Result<()> {
    prune_old_invocations_with(project, current_id, |_| {})
}

fn prune_old_invocations_with(
    project: &Project,
    current_id: &str,
    before_delete: impl FnMut(&Path),
) -> Result<()> {
    prune_old_invocations_with_age(project, current_id, before_delete, |entry| {
        entry.metadata().and_then(|metadata| metadata.modified())
    })
}

fn prune_old_invocations_with_age(
    project: &Project,
    current_id: &str,
    mut before_delete: impl FnMut(&Path),
    mut read_age: impl FnMut(&fs::DirEntry) -> std::io::Result<std::time::SystemTime>,
) -> Result<()> {
    let Some(invocations) = project.reports.parent() else {
        return Ok(());
    };
    if invocations.file_name().and_then(|name| name.to_str()) != Some("invocations") {
        return Ok(());
    }
    let mut directories = Vec::new();
    for entry in fs::read_dir(invocations).with_context(|| {
        format!(
            "read invocation retention directory {}",
            invocations.display()
        )
    })? {
        let entry = entry.context("read invocation retention entry")?;
        let path = entry.path();
        if !entry.file_type()?.is_dir()
            || path.file_name().and_then(|name| name.to_str()) == Some(current_id)
        {
            continue;
        }
        let Ok(modified) = read_age(&entry) else {
            continue; // An unreadable age is uncertainty, not the oldest age.
        };
        directories.push((modified, path));
    }
    if directories.len() <= MAX_RETAINED_INVOCATIONS {
        return Ok(());
    }
    directories.sort_by_key(|(modified, _)| *modified);
    let cutoff = std::time::SystemTime::now()
        .checked_sub(Duration::from_secs(15 * 60))
        .unwrap_or(std::time::SystemTime::UNIX_EPOCH);
    let mut remove_count = directories.len() - MAX_RETAINED_INVOCATIONS;
    for (modified, path) in directories {
        if remove_count == 0 || modified >= cutoff {
            break;
        }
        let Some(id) = path.file_name().and_then(|name| name.to_str()) else {
            continue;
        };
        let guard = match ReportDirectoryGuard::try_acquire(project, id) {
            Ok(Some(guard)) => guard,
            Ok(None) | Err(_) => continue,
        };
        // The lock remains held across all checks and the actual deletion.
        // Marker absence alone (including a failed heartbeat/release) is not a
        // completion certificate. Unknown and retained markers always survive.
        if !guard.release_is_proven(&path).unwrap_or(false)
            || !retention_completion_is_bound(project, &path, id).unwrap_or(false)
        {
            continue;
        }
        let Ok(metadata) = fs::symlink_metadata(&path) else {
            continue;
        };
        if !metadata.is_dir()
            || metadata.file_type().is_symlink()
            || !metadata.modified().is_ok_and(|time| time < cutoff)
        {
            continue;
        }
        before_delete(&path);
        fs::remove_dir_all(&path)
            .with_context(|| format!("remove expired invocation {}", path.display()))?;
        remove_count -= 1;
    }
    Ok(())
}

fn retention_completion_is_bound(project: &Project, root: &Path, id: &str) -> Result<bool> {
    fn read_document(path: &Path) -> Result<Vec<u8>> {
        let metadata = fs::symlink_metadata(path)?;
        if !metadata.is_file() || metadata.file_type().is_symlink() {
            bail!("retention metadata is not a regular file");
        }
        let mut contents = Vec::new();
        fs::File::open(path)?
            .take(MAX_INVOCATION_EVIDENCE_BYTES + 1)
            .read_to_end(&mut contents)?;
        if contents.len() as u64 > MAX_INVOCATION_EVIDENCE_BYTES {
            bail!("retention metadata exceeds the existing evidence limit");
        }
        Ok(contents)
    }
    let metadata: Value = serde_json::from_slice(&read_document(&root.join("invocation.json"))?)?;
    let contents = read_document(&root.join(MACHINE_RESULT_FILE))?;
    ensure_supported_machine_result(&contents)?;
    let result: Value = serde_json::from_slice(&contents)?;
    let identity = project.input().project_identity.as_str();
    Ok(metadata["invocation_id"].as_str() == Some(id)
        && metadata["project_identity"].as_str() == Some(identity)
        && result["invocation_id"].as_str() == Some(id)
        && result["project_identity"].as_str() == Some(identity)
        && result["report_directory"].as_str() == Some(root.to_string_lossy().as_ref())
        && result["evidence_complete"].as_bool() == Some(true))
}

fn resolve_report_root(project: &Project, repository: &Path) -> Result<PathBuf> {
    let reports = if fs::symlink_metadata(&project.reports).is_ok() {
        project
            .reports
            .canonicalize()
            .with_context(|| format!("resolve report directory {}", project.reports.display()))?
    } else {
        let mut ancestor = project.reports.as_path();
        while fs::symlink_metadata(ancestor).is_err() {
            ancestor = ancestor
                .parent()
                .ok_or_else(|| anyhow::anyhow!("report directory has no resolvable parent"))?;
        }
        let resolved_ancestor = ancestor
            .canonicalize()
            .with_context(|| format!("resolve report directory {}", ancestor.display()))?;
        if !resolved_ancestor.starts_with(repository) {
            bail!("report directory escapes project root");
        }
        fs::create_dir_all(&project.reports)
            .with_context(|| format!("create report directory {}", project.reports.display()))?;
        project
            .reports
            .canonicalize()
            .with_context(|| format!("resolve report directory {}", project.reports.display()))?
    };
    if !reports.starts_with(repository) {
        bail!("report directory escapes project root");
    }
    Ok(reports)
}

#[cfg(test)]
mod tests {
    use super::{
        allocate_invocation, configured_html, ensure_supported_machine_result, junit,
        machine_result, markdown, redact_invocation_files, redact_text, report_target,
        verify_manifest, write, write_invocation_metadata, ARTIFACT_REGISTRY_FILE,
        MACHINE_RESULT_FILE, MANIFEST_FILE, REDACTION_TEXT_LIMIT,
    };
    use crate::process::TaskResult;
    use crate::scope::ScopeResult;
    use crate::verify::{SkippedStep, VerificationReport};
    use std::io::Write;
    use std::time::Duration;

    fn report() -> VerificationReport {
        VerificationReport {
            quality: None,
            invocation_id: "inv-test".into(),
            executor_version: "0.3.3".into(),
            report_directory: "reports/invocations/inv-test".into(),
            timestamp: "2026-01-01T00:00:00Z".into(),
            profile: "full".into(),
            input_mode: "working-tree".into(),
            project_identity: "/repository".into(),
            source_identity: "working-tree:fixture".into(),
            execution_root: "/repository".into(),
            configuration_digest: format!("sha256:{}", "0".repeat(64)),
            identities: serde_json::Value::Null,
            scope: ScopeResult {
                mode: "all".into(),
                changed_files: vec![],
                components: ["api".to_string()].into_iter().collect(),
                unmatched_files: vec![],
            },
            services: vec![],
            steps: vec![TaskResult {
                step_id: None,
                invocation_id: None,
                attempt: None,
                started_at: None,
                finished_at: None,
                label: "unit tests".into(),
                passed: false,
                timed_out: false,
                cancelled: false,
                duration_ms: 42,
                log: "logs/unit.log".into(),
                detail: Some("exit code 1".into()),
                failure_code: None,
                attempts: Vec::new(),
                flaky: false,
                retry_class: None,
                parser: None,
                waived: false,
                waiver: None,
                runner: None,
                cache: None,
            }],
            skipped_steps: vec![],
            passed: false,
            verdict: None,
            published_machine_result: None,
            verified_artifacts: std::collections::BTreeMap::new(),
        }
    }

    fn complete_invocation_fixture(
        name: &str,
    ) -> (
        crate::test_support::TestWorkspace,
        crate::project::Project,
        super::Invocation,
        crate::project::Project,
        VerificationReport,
    ) {
        let workspace = crate::test_support::TestWorkspace::new(name);
        crate::preset::init(&workspace.root, "generic", false).expect("initialize fixture");
        workspace.init_git();
        let project = crate::project::Project::discover(Some(workspace.root.clone()), None)
            .expect("discover fixture");
        let invocation = allocate_invocation(&project).expect("allocate invocation");
        write_invocation_metadata(&invocation, &project, "full", false)
            .expect("write invocation metadata");
        let mut invocation_project = project.clone();
        invocation_project.reports = invocation.root.clone();
        let mut current = report();
        current.invocation_id = invocation.id.clone();
        current.report_directory = invocation.root.to_string_lossy().into_owned();
        current.input_mode = project.input().mode.as_str().into();
        current.project_identity = project.input().project_identity.clone();
        current.source_identity = project.input().source_identity.clone();
        current.execution_root = project
            .input()
            .execution_root
            .to_string_lossy()
            .into_owned();
        current.configuration_digest = project.input().configuration_digest.clone();
        current.passed = true;
        current.steps[0].passed = true;
        current.steps[0].detail = None;
        current.steps[0].step_id = Some("unit.tests".into());
        current.steps[0].invocation_id = Some(invocation.id.clone());
        std::fs::write(invocation.root.join("logs/unit.log"), b"complete\n")
            .expect("write fixture log");
        (workspace, project, invocation, invocation_project, current)
    }

    fn assert_incomplete_result(project: &crate::project::Project) {
        let bytes = std::fs::read(project.reports.join(MACHINE_RESULT_FILE))
            .expect("read incomplete machine result");
        let value: serde_json::Value = serde_json::from_slice(&bytes).expect("parse result");
        assert_eq!(value["evidence_complete"], false);
        assert_eq!(value["passed"], false);
    }

    // A retained root is opt-in for the serial measurement role. Assertions,
    // child stdout/stderr and filesystem fixtures survive both green and red.
    fn retention_project(name: &str) -> (Option<tempfile::TempDir>, crate::project::Project) {
        let (temporary, root) = match std::env::var_os("GH286_RETENTION_EVIDENCE") {
            Some(parent) => {
                std::fs::create_dir_all(&parent).unwrap();
                let temporary = tempfile::Builder::new()
                    .prefix(name)
                    .tempdir_in(parent)
                    .unwrap();
                (None, temporary.keep())
            }
            None => {
                let temporary = tempfile::Builder::new().prefix(name).tempdir().unwrap();
                let root = temporary.path().to_path_buf();
                (Some(temporary), root)
            }
        };
        crate::preset::init(&root, "generic", false).unwrap();
        let output = std::process::Command::new("git")
            .args(["init", "--quiet"])
            .current_dir(&root)
            .output()
            .unwrap();
        assert!(output.status.success());
        let project = crate::project::Project::discover(Some(root), None).unwrap();
        (temporary, project)
    }

    #[test]
    fn invocation_metadata_reuses_checkout_context_and_keeps_legacy_reading() {
        let (_temporary, mut project) = retention_project("metadata-v2");
        project.invocation_input.commit = "a".repeat(40);
        let invocation = allocate_invocation(&project).unwrap();
        super::write_invocation_metadata(&invocation, &project, "full", false).unwrap();
        let mut metadata: serde_json::Value = serde_json::from_slice(
            &std::fs::read(invocation.root.join("invocation.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(metadata["metadata_version"], 2);
        assert_eq!(metadata["commit"], "a".repeat(40));
        assert_eq!(metadata["toolchain"], "unknown");
        assert_eq!(metadata["executor_version"], env!("CARGO_PKG_VERSION"));
        let report = retention_report(&invocation, &project);
        let mut failures = Vec::new();
        super::validate_invocation_metadata(&invocation.root, &report, &mut failures);
        assert!(failures.is_empty(), "{failures:?}");
        // Version 1 records remain valid; no historical artifact is rewritten.
        metadata.as_object_mut().unwrap().remove("metadata_version");
        metadata["toolchain"] = serde_json::json!("rustc legacy-ambient-version");
        std::fs::write(
            invocation.root.join("invocation.json"),
            serde_json::to_vec(&metadata).unwrap(),
        )
        .unwrap();
        super::validate_invocation_metadata(&invocation.root, &report, &mut failures);
        assert!(failures.is_empty(), "{failures:?}");
    }

    fn retention_report(
        invocation: &super::Invocation,
        project: &crate::project::Project,
    ) -> VerificationReport {
        let mut current = report();
        current.invocation_id = invocation.id.clone();
        current.report_directory = invocation.root.to_string_lossy().into_owned();
        current.project_identity = project.input().project_identity.clone();
        current.source_identity = project.input().source_identity.clone();
        current.input_mode = project.input().mode.as_str().into();
        current.execution_root = project
            .input()
            .execution_root
            .to_string_lossy()
            .into_owned();
        current.configuration_digest = project.input().configuration_digest.clone();
        current.passed = true;
        current.steps[0].passed = true;
        current.steps[0].detail = None;
        current.steps[0].step_id = Some("unit.tests".into());
        current.steps[0].invocation_id = Some(invocation.id.clone());
        current
    }

    fn retention_completed(project: &crate::project::Project) -> std::path::PathBuf {
        let invocation = allocate_invocation(project).unwrap();
        // Small sibling headers model completed evidence, but use real
        // allocation, heartbeat shutdown and checked release, not forged leases.
        std::fs::write(invocation.root.join("invocation.json"), serde_json::to_vec(&serde_json::json!({
            "invocation_id": invocation.id, "project_identity": project.input().project_identity,
        })).unwrap()).unwrap();
        std::fs::write(
            invocation.root.join(MACHINE_RESULT_FILE),
            serde_json::to_vec(&serde_json::json!({
                "schema_version": "1", "invocation_id": invocation.id,
                "project_identity": project.input().project_identity,
                "report_directory": invocation.root, "evidence_complete": true,
            }))
            .unwrap(),
        )
        .unwrap();
        std::fs::write(
            invocation.root.join("logs/unit.log"),
            b"completed sibling\n",
        )
        .unwrap();
        let root = invocation.root.clone();
        drop(invocation);
        root
    }

    fn age_retention_directory(root: &std::path::Path, seconds: u64) {
        let mut options = std::fs::OpenOptions::new();
        options.read(true);
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            // FILE_FLAG_BACKUP_SEMANTICS permits a directory handle;
            // FILE_WRITE_ATTRIBUTES is sufficient to set its timestamps.
            options.custom_flags(0x0200_0000).access_mode(0x0100);
        }
        options
            .open(root)
            .unwrap()
            .set_times(
                std::fs::FileTimes::new()
                    .set_modified(std::time::SystemTime::now() - Duration::from_secs(seconds)),
            )
            .unwrap();
        assert!(
            std::fs::metadata(root).unwrap().modified().unwrap()
                < std::time::SystemTime::now() - Duration::from_secs(15 * 60)
        );
    }

    fn retention_marker(project: &crate::project::Project, id: &str) -> std::path::PathBuf {
        use sha2::Digest;
        let key = format!("{:x}", sha2::Sha256::digest(format!("invocation:{id}")));
        project.resource_leases.join(format!("{}.json", &key[..16]))
    }

    struct RetentionChild {
        child: std::process::Child,
        control: std::path::PathBuf,
    }

    impl RetentionChild {
        fn start(
            project: &crate::project::Project,
            mode: &str,
            current: &str,
            target: &std::path::Path,
        ) -> Self {
            let control = project.root.join(format!("retention-child-{mode}"));
            std::fs::create_dir(&control).unwrap();
            let stdout = std::fs::File::create(control.join("stdout.log")).unwrap();
            let stderr = std::fs::File::create(control.join("stderr.log")).unwrap();
            let args = [
                "--exact",
                "verify::report::tests::retention_child_owner",
                "--nocapture",
                "--test-threads=1",
            ];
            std::fs::write(
                control.join("command.json"),
                serde_json::to_vec(&args).unwrap(),
            )
            .unwrap();
            let child = std::process::Command::new(std::env::current_exe().unwrap())
                .args(args)
                .env("GH286_CHILD_ROOT", &project.root)
                .env("GH286_CHILD_CONTROL", &control)
                .env("GH286_CHILD_MODE", mode)
                .env("GH286_CHILD_CURRENT", current)
                .env("GH286_CHILD_TARGET", target)
                .stdin(std::process::Stdio::piped())
                .stdout(stdout)
                .stderr(stderr)
                .spawn()
                .unwrap();
            Self { child, control }
        }

        fn wait_for(&mut self, name: &str) -> Vec<u8> {
            let deadline = std::time::Instant::now() + Duration::from_secs(20);
            loop {
                if let Ok(bytes) = std::fs::read(self.control.join(name)) {
                    return bytes;
                }
                let status = self.child.try_wait().unwrap();
                assert!(
                    status.is_none(),
                    "retention child exited before {name}; logs: {}\n{}",
                    self.control.display(),
                    retention_child_exit_diagnostic(&self.control, status.as_ref().unwrap())
                );
                assert!(
                    std::time::Instant::now() < deadline,
                    "retention child timed out at {name}; logs: {}",
                    self.control.display()
                );
                std::thread::sleep(Duration::from_millis(10));
            }
        }

        fn send(&mut self, command: &str) {
            writeln!(self.child.stdin.as_mut().unwrap(), "{command}").unwrap();
        }

        fn finish(&mut self) {
            let deadline = std::time::Instant::now() + Duration::from_secs(20);
            loop {
                if let Some(status) = self.child.try_wait().unwrap() {
                    std::fs::write(self.control.join("status.json"), serde_json::to_vec(&serde_json::json!({"success": status.success(), "code": status.code()})).unwrap()).unwrap();
                    assert!(
                        status.success(),
                        "retention child failed; logs: {}\n{}",
                        self.control.display(),
                        retention_child_exit_diagnostic(&self.control, &status)
                    );
                    return;
                }
                assert!(
                    std::time::Instant::now() < deadline,
                    "retention child did not finish"
                );
                std::thread::sleep(Duration::from_millis(10));
            }
        }
    }

    impl Drop for RetentionChild {
        fn drop(&mut self) {
            if self.child.try_wait().ok().flatten().is_none() {
                let _ = self.child.kill();
                let _ = self.child.wait();
            }
        }
    }

    #[test]
    fn retention_child_owner() {
        let Some(root) = std::env::var_os("GH286_CHILD_ROOT") else {
            return;
        };
        use std::io::BufRead;
        let control = std::path::PathBuf::from(std::env::var_os("GH286_CHILD_CONTROL").unwrap());
        let mut project = crate::project::Project::discover(Some(root.into()), None).unwrap();
        let mode = std::env::var("GH286_CHILD_MODE").unwrap();
        let mut commands = std::io::stdin().lock().lines();
        if mode == "live" {
            let mut invocation = allocate_invocation(&project).unwrap();
            write_invocation_metadata(&invocation, &project, "full", false).unwrap();
            let current = retention_report(&invocation, &project);
            project.reports = invocation.root.clone();
            std::fs::write(project.reports.join("logs/unit.log"), b"live initial\n").unwrap();
            write(&current, &project).unwrap();
            // The fresh control directory has no ready.json target. Closing a
            // complete sibling temporary before rename also publishes atomically
            // on Windows, without replacing an existing destination.
            let ready_temporary = control.join("ready.json.tmp");
            std::fs::write(&ready_temporary, serde_json::to_vec(&serde_json::json!({
                "root": invocation.root, "invocation_id": invocation.id, "pid": std::process::id(),
            })).unwrap()).unwrap();
            std::fs::rename(ready_temporary, control.join("ready.json")).unwrap();
            assert_eq!(commands.next().unwrap().unwrap(), "append");
            writeln!(
                std::fs::OpenOptions::new()
                    .append(true)
                    .open(project.reports.join("logs/unit.log"))
                    .unwrap(),
                "live append"
            )
            .unwrap();
            std::fs::write(control.join("appended"), b"ready").unwrap();
            assert_eq!(commands.next().unwrap().unwrap(), "release");
            write(&current, &project).unwrap();
            verify_manifest(&project).unwrap();
            invocation._lease.release_before_guard_close().unwrap();
            std::fs::write(
                control.join("checked-release"),
                b"marker removed; guard held",
            )
            .unwrap();
            assert_eq!(commands.next().unwrap().unwrap(), "close");
            drop(invocation);
            std::fs::write(control.join("released"), b"ready").unwrap();
        } else {
            let current = std::env::var("GH286_CHILD_CURRENT").unwrap();
            project.reports = project.reports.join("invocations").join(&current);
            let target = std::path::PathBuf::from(std::env::var_os("GH286_CHILD_TARGET").unwrap());
            super::prune_old_invocations_with(&project, &current, |path| {
                if mode == "prune-blocked" && path == target {
                    std::fs::write(control.join("checked"), b"guard held").unwrap();
                    assert_eq!(commands.next().unwrap().unwrap(), "delete");
                }
            })
            .unwrap();
            std::fs::write(control.join("finished"), b"ready").unwrap();
        }
    }

    #[test]
    fn retention_preserves_aged_live_child_and_prunes_released_siblings() {
        let (_temporary, project) = retention_project("gh286-live-");
        let current = allocate_invocation(&project).unwrap();
        let mut child = RetentionChild::start(&project, "live", &current.id, &current.root);
        let ready: serde_json::Value =
            serde_json::from_slice(&child.wait_for("ready.json")).unwrap();
        assert_ne!(
            ready["pid"].as_u64().unwrap(),
            u64::from(std::process::id())
        );
        let live = std::path::PathBuf::from(ready["root"].as_str().unwrap());
        let live_id = ready["invocation_id"].as_str().unwrap();
        let marker = retention_marker(&project, live_id);
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        let lease_record: serde_json::Value = loop {
            if let Ok(bytes) = std::fs::read(&marker) {
                if let Ok(record) = serde_json::from_slice(&bytes) {
                    break record;
                }
            }
            assert!(
                std::time::Instant::now() < deadline,
                "real live lease marker was not readable"
            );
            std::thread::sleep(Duration::from_millis(10));
        };
        assert_eq!(lease_record["pid"], ready["pid"]);
        assert_eq!(lease_record["resource_kind"], "report-directory");
        assert_eq!(lease_record["invocation_id"], live_id);
        assert!(!lease_record["process_start_identity"]
            .as_str()
            .unwrap()
            .starts_with("unavailable:"));
        let siblings: Vec<_> = (0..52).map(|_| retention_completed(&project)).collect();
        age_retention_directory(&live, 7200);
        age_retention_directory(&current.root, 7200);
        for (index, path) in siblings.iter().take(4).enumerate() {
            age_retention_directory(path, 3600 - index as u64);
        }
        let aged = std::fs::metadata(&live).unwrap().modified().unwrap();
        child.send("append");
        child.wait_for("appended");
        assert_eq!(
            std::fs::metadata(&live).unwrap().modified().unwrap(),
            aged,
            "appending an existing log cannot freshen its parent"
        );
        let log = std::fs::read(live.join("logs/unit.log")).unwrap();
        let machine = std::fs::read(live.join(MACHINE_RESULT_FILE)).unwrap();
        assert!(
            crate::service::ReportDirectoryGuard::try_acquire(&project, live_id)
                .unwrap()
                .is_none()
        );
        let mut invocation_project = project.clone();
        invocation_project.reports = current.root.clone();
        super::prune_old_invocations(&invocation_project, &current.id).unwrap();
        assert_eq!(std::fs::read(live.join("logs/unit.log")).unwrap(), log);
        assert_eq!(
            std::fs::read(live.join(MACHINE_RESULT_FILE)).unwrap(),
            machine
        );
        assert!(current.root.is_dir());
        assert_eq!(
            siblings.iter().filter(|path| !path.exists()).count(),
            3,
            "protected candidates must not prevent eligible completed siblings from being pruned"
        );
        child.send("release");
        child.wait_for("checked-release");
        // The child's final publication refreshed the directory mtime. It now
        // waits for "close" with the guard held, so re-age after that barrier.
        age_retention_directory(&live, 7200);
        assert!(
            std::fs::metadata(&live).unwrap().modified().unwrap()
                < std::time::SystemTime::now() - Duration::from_secs(15 * 60),
            "release-window protection must be exercised on an aged directory"
        );
        assert!(!retention_marker(&project, live_id).exists());
        assert!(
            crate::service::ReportDirectoryGuard::try_acquire(&project, live_id)
                .unwrap()
                .is_none()
        );
        let final_log = std::fs::read(live.join("logs/unit.log")).unwrap();
        let final_machine = std::fs::read(live.join(MACHINE_RESULT_FILE)).unwrap();
        retention_completed(&project);
        super::prune_old_invocations(&invocation_project, &current.id).unwrap();
        assert_eq!(
            std::fs::read(live.join("logs/unit.log")).unwrap(),
            final_log
        );
        assert_eq!(
            std::fs::read(live.join(MACHINE_RESULT_FILE)).unwrap(),
            final_machine
        );
        child.send("close");
        child.wait_for("released");
        child.finish();
        assert!(!retention_marker(&project, live_id).exists());
        let mut live_project = project.clone();
        live_project.reports = live.clone();
        verify_manifest(&live_project).unwrap();
        // Restore pressure after actual child release: the same aged directory
        // now becomes eligible. It was not kept by disabling retention.
        retention_completed(&project);
        super::prune_old_invocations(&invocation_project, &current.id).unwrap();
        assert!(!live.exists());
    }

    #[test]
    fn retention_keeps_unknown_markers_metadata_and_failed_release() {
        let (_temporary, project) = retention_project("gh286-unknown-");
        let current = allocate_invocation(&project).unwrap();
        let mut protected = Vec::new();
        for case in 0..11 {
            let root = retention_completed(&project);
            let id = root.file_name().unwrap().to_str().unwrap();
            let marker = retention_marker(&project, id);
            match case {
                0 => std::fs::write(&marker, b"malformed marker").unwrap(),
                1 => std::fs::write(&marker, br#"{"schema_version":999,"pid":0,"expires_at":0}"#)
                    .unwrap(),
                2 => std::fs::create_dir(&marker).unwrap(), // real read/type failure
                3 => std::fs::write(
                    root.join("invocation.json"),
                    br#"{"invocation_id":"other","project_identity":"other"}"#,
                )
                .unwrap(),
                4 => {
                    std::fs::remove_file(root.join("invocation.json")).unwrap();
                    std::fs::create_dir(root.join("invocation.json")).unwrap();
                }
                5 => std::fs::write(
                    root.join(MACHINE_RESULT_FILE),
                    br#"{"schema_version":"999"}"#,
                )
                .unwrap(),
                6 => std::fs::write(
                    root.join(MACHINE_RESULT_FILE),
                    br#"{"schema_version":"1","evidence_complete":false}"#,
                )
                .unwrap(),
                7 => {
                    let key = marker.file_stem().unwrap();
                    let lock = project
                        .resource_leases
                        .join("report-directory-locks")
                        .join(key)
                        .with_extension("lock");
                    std::fs::write(lock, b"unknown release state").unwrap();
                }
                8 => {
                    let guard = crate::service::ReportDirectoryGuard::try_acquire(&project, id)
                        .unwrap()
                        .unwrap();
                    assert!(guard.release_is_proven(&root).unwrap());
                    drop(guard);
                    // Reacquire real ownership, then force its checked release
                    // to fail even if no heartbeat poll has happened yet.
                    let lease = crate::service::ResourceLease::acquire(
                        &project,
                        format!("invocation:{id}"),
                        "report-directory",
                        id,
                        Some(root.to_string_lossy().into_owned()),
                        None,
                    )
                    .unwrap();
                    std::fs::remove_file(marker).unwrap();
                    assert!(lease.release_checked().is_err());
                }
                9 => {
                    let key = marker.file_stem().unwrap();
                    let lock = project
                        .resource_leases
                        .join("report-directory-locks")
                        .join(key)
                        .with_extension("lock");
                    // No release certificate from an older implementation is
                    // ownership uncertainty, not automatic migration authority.
                    std::fs::write(lock, b"").unwrap();
                }
                _ => {} // A timestamp read fault is injected at its actual read boundary below.
            }
            age_retention_directory(&root, 7200 - case);
            protected.push(root);
        }
        let expired = retention_completed(&project);
        age_retention_directory(&expired, 3600);
        let recent: Vec<_> = (0..52).map(|_| retention_completed(&project)).collect();
        let mut invocation_project = project.clone();
        invocation_project.reports = current.root.clone();
        let unreadable_age = protected.last().unwrap();
        super::prune_old_invocations_with_age(
            &invocation_project,
            &current.id,
            |_| {},
            |entry| {
                if entry.path() == *unreadable_age {
                    Err(std::io::Error::new(
                        std::io::ErrorKind::PermissionDenied,
                        "injected directory timestamp read fault",
                    ))
                } else {
                    entry.metadata().and_then(|metadata| metadata.modified())
                }
            },
        )
        .unwrap();
        assert!(protected
            .iter()
            .all(|root| root.join("logs/unit.log").is_file()));
        assert!(
            !expired.exists(),
            "normally released expired evidence must still be cleaned"
        );
        assert!(recent.iter().all(|root| root.exists()));
    }

    #[test]
    fn retention_serializes_real_check_delete_and_competing_processes() {
        let (_temporary, project) = retention_project("gh286-delete-race-");
        let current = allocate_invocation(&project).unwrap();
        let victim = retention_completed(&project);
        age_retention_directory(&victim, 7200);
        for _ in 0..51 {
            retention_completed(&project);
        }
        let mut deleting = RetentionChild::start(&project, "prune-blocked", &current.id, &victim);
        deleting.wait_for("checked"); // after all eligibility checks, before remove_dir_all
        let id = victim.file_name().unwrap().to_str().unwrap();
        assert!(
            crate::service::ReportDirectoryGuard::try_acquire(&project, id)
                .unwrap()
                .is_none()
        );
        let error = crate::service::ResourceLease::acquire(
            &project,
            format!("invocation:{id}"),
            "report-directory",
            id,
            Some(victim.to_string_lossy().into_owned()),
            None,
        )
        .unwrap_err();
        assert!(error
            .to_string()
            .contains("report-directory lease conflict"));
        let mut competing = RetentionChild::start(&project, "prune-once", &current.id, &victim);
        competing.wait_for("finished");
        competing.finish();
        assert!(victim.join("logs/unit.log").is_file(), "the second real pruner cannot delete while the first holds the checked-delete boundary");
        deleting.send("delete");
        deleting.wait_for("finished");
        deleting.finish();
        assert!(!victim.exists());
        assert!(current.root.is_dir());
    }

    #[test]
    fn markdown_keeps_legacy_summary_shape() {
        let output = markdown(&report());
        assert!(output.contains("=== Verification report ==="));
        assert!(output.contains("TEST_SUMMARY: FAIL"));
        assert!(output.contains("logs/unit.log"));
    }

    #[test]
    fn machine_result_uses_versioned_status_attempts_and_artifact_references() {
        let value = serde_json::to_value(machine_result(&report())).expect("machine result JSON");
        assert_eq!(value["schema_version"], "1");
        assert_eq!(value["status"], "FAIL");
        assert!(value["services"].as_array().is_some());
        assert_eq!(value["steps"][0]["status"], "FAIL");
        assert_eq!(value["steps"][0]["attempts"][0]["attempt"], 1);
        assert_eq!(value["artifacts"][0]["path"], "logs/unit.log");
        assert_eq!(value["artifacts"][0]["kind"], "step-log");
        assert_eq!(value["evidence_complete"], false);
        assert_eq!(value["failures"][0]["code"], "STEP_FAILED");
    }

    #[test]
    fn machine_result_keeps_cancellation_distinct_from_failure() {
        let mut report = report();
        report.steps[0].passed = false;
        report.steps[0].cancelled = true;
        report.steps[0].step_id = Some("unit.tests".into());
        report.skipped_steps.push(SkippedStep {
            id: "dependent.tests".into(),
            label: "dependent tests".into(),
            reason: "verification cancelled before dispatch".into(),
            cancelled: true,
        });
        let value = serde_json::to_value(machine_result(&report)).expect("machine result JSON");
        assert_eq!(value["status"], "CANCELLED");
        assert_eq!(value["steps"][0]["status"], "CANCELLED");
        assert_eq!(value["skipped_steps"][0]["status"], "SKIPPED");
        assert!(value["failures"]
            .as_array()
            .expect("failures array")
            .is_empty());
    }

    #[test]
    fn machine_status_does_not_infer_cancellation_from_skip_wording() {
        let mut report = report();
        report.skipped_steps.push(SkippedStep {
            id: "dependent.tests".into(),
            label: "dependent tests".into(),
            reason: "wording mentions cancellation but was blocked by a failed prerequisite".into(),
            cancelled: false,
        });
        let value = serde_json::to_value(machine_result(&report)).expect("machine result JSON");
        assert_eq!(value["status"], "FAIL");
    }

    #[test]
    fn machine_result_rejects_artifacts_outside_the_invocation() {
        let mut report = report();
        report.passed = true;
        report.steps[0].passed = true;
        report.steps[0].step_id = Some("unit.tests".into());
        report.steps[0].log = "/tmp/outside-invocation.log".into();
        let value = serde_json::to_value(machine_result(&report)).expect("machine result JSON");
        assert_eq!(value["status"], "FAIL");
        assert_eq!(value["passed"], false);
        assert_eq!(value["evidence_complete"], false);
        assert_eq!(value["failures"][0]["code"], "EVIDENCE_PATH_ESCAPE");
        assert!(value["artifacts"]
            .as_array()
            .expect("artifacts array")
            .is_empty());
    }

    #[test]
    fn unsupported_machine_result_versions_fail_closed() {
        let error = ensure_supported_machine_result(br#"{"schema_version":"2"}"#)
            .expect_err("unsupported schema version must fail");
        assert!(error
            .to_string()
            .contains("unsupported machine-result schema"));
    }

    #[test]
    fn unknown_machine_failure_contracts_fail_closed() {
        let error = ensure_supported_machine_result(
            br#"{"schema_version":"1","steps":[{"failure_code":"FUTURE_CODE","retry_class":"timeout"}]}"#,
        )
        .expect_err("unknown failure code must fail");
        assert!(error.to_string().contains("unknown failure code"));

        let error = ensure_supported_machine_result(
            br#"{"schema_version":"1","steps":[{"failure_code":null,"retry_class":"future"}]}"#,
        )
        .expect_err("unknown retry class must fail");
        assert!(error.to_string().contains("unknown retry class"));
    }

    #[test]
    fn redaction_removes_credentials_from_exported_text() {
        let auth_header = ["Author", "ization"].concat();
        let bearer = ["Bear", "er"].concat();
        let cookie_header = ["cook", "ie"].concat();
        let db_scheme = ["post", "gres"].concat();
        let private_key = ["PRIVATE", " KEY"].concat();
        let password_key = ["pass", "word"].concat();
        let text = format!(
            "{auth_header}: {bearer} opaque-value\n{cookie_header}: session=opaque-cookie\nDATABASE_URL={db_scheme}://user:opaque-pass@db.example.test/app\n{password_key}=opaque-value\n{{\"api_key\":\"opaque-json\"}}\n-----BEGIN {private_key}-----\nopaque-material\n-----END {private_key}-----"
        );
        let redacted = redact_text(&text);
        for secret in [
            "opaque-value",
            "opaque-cookie",
            "opaque-pass@db.example.test",
            "opaque-json",
            "opaque-material",
        ] {
            assert!(!redacted.contains(secret), "secret leaked: {secret}");
        }
        assert!(redacted.contains("[REDACTED]"));
    }

    #[test]
    fn redaction_rejects_oversized_evidence_before_reading_it() {
        let workspace = crate::test_support::TestWorkspace::new("report-size-limit");
        crate::preset::init(&workspace.root, "generic", false).expect("initialize fixture");
        workspace.init_git();
        let project = crate::project::Project::discover(Some(workspace.root.clone()), None)
            .expect("discover fixture");
        let invocation = allocate_invocation(&project).expect("allocate invocation");
        let oversized = invocation.root.join("large-evidence.bin");
        std::fs::File::create(&oversized)
            .expect("create sparse evidence")
            .set_len(REDACTION_TEXT_LIMIT as u64 + 1)
            .expect("set sparse evidence size");
        let mut invocation_project = project;
        invocation_project.reports = invocation.root.clone();

        let error = redact_invocation_files(&invocation_project)
            .expect_err("oversized evidence must fail before reading");
        assert!(error.to_string().contains("redaction limit"));
    }

    #[test]
    fn manifest_records_digests_and_detects_tampering() {
        let workspace = crate::test_support::TestWorkspace::new("report-manifest");
        crate::preset::init(&workspace.root, "generic", false).expect("initialize fixture");
        workspace.init_git();
        let project = crate::project::Project::discover(Some(workspace.root.clone()), None)
            .expect("discover fixture");
        let invocation = allocate_invocation(&project).expect("allocate invocation");
        write_invocation_metadata(&invocation, &project, "full", false).expect("write metadata");
        let password_key = ["pass", "word"].concat();
        std::fs::write(
            invocation.root.join("logs/unit.log"),
            format!("{password_key}=opaque-value\n"),
        )
        .expect("write log");
        let mut invocation_project = project.clone();
        invocation_project.reports = invocation.root.clone();
        let mut current = report();
        current.invocation_id = invocation.id.clone();
        current.report_directory = invocation.root.to_string_lossy().into_owned();
        current.input_mode = project.input().mode.as_str().into();
        current.project_identity = project.input().project_identity.clone();
        current.source_identity = project.input().source_identity.clone();
        current.execution_root = project
            .input()
            .execution_root
            .to_string_lossy()
            .into_owned();
        current.configuration_digest = project.input().configuration_digest.clone();
        current.steps[0].step_id = Some("unit.tests".into());
        current.steps[0].invocation_id = Some(invocation.id.clone());
        write(&current, &invocation_project).expect("write reports and manifest");

        let manifest_path = invocation.root.join("manifest.json");
        let manifest: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&manifest_path).expect("read manifest"))
                .expect("parse manifest");
        let log = manifest["artifacts"]
            .as_array()
            .expect("manifest artifacts")
            .iter()
            .find(|artifact| artifact["path"] == "logs/unit.log")
            .expect("log manifest entry");
        assert_eq!(log["size_bytes"], 11);
        assert_eq!(log["sha256"].as_str().unwrap().len(), 64);
        assert_eq!(
            std::fs::read_to_string(invocation.root.join("logs/unit.log"))
                .expect("read redacted log"),
            "[REDACTED]\n"
        );
        verify_manifest(&invocation_project).expect("manifest should verify");
        // Mirrored duplicates in both controls must not disappear into a set.
        let mut original_controls = Vec::new();
        for name in ["manifest.json", "artifact-registry.json"] {
            let path = invocation.root.join(name);
            let bytes = std::fs::read(&path).unwrap();
            let mut value: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            let entries = value["artifacts"].as_array_mut().unwrap();
            entries.push(entries[0].clone());
            std::fs::write(&path, serde_json::to_vec(&value).unwrap()).unwrap();
            original_controls.push((path, bytes));
        }
        let error = verify_manifest(&invocation_project).unwrap_err();
        assert!(
            error.to_string().contains("duplicate artifact path"),
            "{error:#}"
        );
        for (path, bytes) in original_controls {
            std::fs::write(path, bytes).unwrap();
        }
        std::fs::write(invocation.root.join("logs/unit.log"), "tampered\n").expect("tamper log");
        assert!(verify_manifest(&invocation_project).is_err());
        drop(invocation);
    }

    #[test]
    fn publication_redacts_escaped_json_prefixed_headers_and_unclosed_private_keys() {
        for label in ["PRIVATE KEY", "RSA PRIVATE KEY", "ENCRYPTED PRIVATE KEY"] {
            let (_workspace, _original, invocation, project, current) =
                complete_invocation_fixture("text-redaction-publication");
            let json = r#"{"password":"postgres://u:p@db/PREFIX\"QUOTE_SUFFIX","token":"redis://u:p@db/PREFIX\\\"ODD_SUFFIX","secret":"\u0053UNICODE_SUFFIX","context":"public-context","count":7}"#;
            let even = r#"{"token":"EVEN_PREFIX\\","context":"public-even"}"#;
            let log = format!(
                "INFO request {json}\n{even}\n{json}\n  Cookie: session=COOKIE_SECRET; other=COOKIE_OTHER; Path=/private path\r\n[2026-10-08T12:00:00Z] [INFO] Set-Cookie: session=SET_COOKIE_SECRET; SameSite=Lax; HttpOnly\r\nA guide mentions cookie: public example.\npublic-before-key\r\n-----BEGIN {label}-----\r\nPEM_SECRET\r\nPEM_EOF_SECRET"
            );
            std::fs::write(invocation.root.join("logs/unit.log"), log).unwrap();

            write(&current, &project).expect("publish redacted evidence");
            let published = std::fs::read_to_string(invocation.root.join("logs/unit.log"))
                .expect("read final published evidence");
            for secret in [
                "PREFIX",
                "QUOTE_SUFFIX",
                "ODD_SUFFIX",
                "UNICODE_SUFFIX",
                "\\u0053",
                "EVEN_PREFIX",
                "COOKIE_SECRET",
                "COOKIE_OTHER",
                "SET_COOKIE_SECRET",
                "/private path",
                "PEM_SECRET",
                "PEM_EOF_SECRET",
            ] {
                assert!(!published.contains(secret), "published secret: {secret}");
            }
            for context in [
                "INFO request ",
                "public-context",
                "public-even",
                "\"count\":7",
                "  [REDACTED]\r\n",
                "[2026-10-08T12:00:00Z] [INFO] [REDACTED]\r\n",
                "A guide mentions cookie: public example.",
                "public-before-key\r\n",
            ] {
                assert!(published.contains(context), "missing context: {context}");
            }
            assert!(published.ends_with("[REDACTED]"));
            verify_manifest(&project).expect("manifest binds the final redacted bytes");
            let result: serde_json::Value = serde_json::from_slice(
                &std::fs::read(invocation.root.join(MACHINE_RESULT_FILE)).unwrap(),
            )
            .unwrap();
            assert_eq!(result["evidence_complete"], true);
            assert_eq!(result["passed"], true);
        }
    }

    #[test]
    fn publication_redacts_evidence_containing_invalid_utf8() {
        let (_workspace, _original, invocation, project, current) =
            complete_invocation_fixture("non-utf8-redaction-publication");
        let mut log = b"\x1b[31mtruncated \xe2\x82 output\n".to_vec();
        log.extend_from_slice(b"Authorization: Bearer BEARER_SECRET\n");
        log.extend_from_slice(b"password=PASSWORD_SECRET \xff\xfe binary\n");
        log.extend_from_slice(b"-----BEGIN ");
        log.extend_from_slice(b"PRIVATE KEY-----\nPEM_HEAD\x80\x81PEM_TAIL\n");
        log.extend_from_slice(b"-----END PRIVATE KEY-----\npublic-after-key\n");
        std::fs::write(invocation.root.join("logs/unit.log"), &log).unwrap();

        write(&current, &project).expect("publish redacted evidence");
        verify_manifest(&project).expect("manifest binds the final redacted bytes");
        let manifest: serde_json::Value =
            serde_json::from_slice(&std::fs::read(invocation.root.join("manifest.json")).unwrap())
                .unwrap();
        assert!(manifest.to_string().contains("logs/unit.log"));
        let published = std::fs::read(invocation.root.join("logs/unit.log")).unwrap();
        let published = String::from_utf8(published).expect("redacted evidence is UTF-8");
        for secret in ["BEARER_SECRET", "PASSWORD_SECRET", "PEM_HEAD", "PEM_TAIL"] {
            assert!(!published.contains(secret), "published secret: {secret}");
        }
        assert!(published.contains("truncated") && published.contains("public-after-key"));

        let (_workspace, _original, invocation, project, current) =
            complete_invocation_fixture("non-utf8-untouched-publication");
        let untouched = b"plain \xff\xfe binary without credentials\n".to_vec();
        std::fs::write(invocation.root.join("logs/unit.log"), &untouched).unwrap();
        write(&current, &project).expect("publish untouched evidence");
        verify_manifest(&project).expect("manifest binds the original bytes");
        assert_eq!(
            std::fs::read(invocation.root.join("logs/unit.log")).unwrap(),
            untouched,
            "evidence without credentials keeps its original bytes"
        );
    }

    #[test]
    fn json_redaction_preserves_structure_and_decodes_escaped_values() {
        let mut value = serde_json::json!({
            "api_token": "opaque-json-secret", "count": 1778,
            "nested": [{"enabled": true, "missing": null,
                "message": concat!("-----BEGIN ", "PRIVATE KEY-----\nopaque-key\n-----END PRIVATE KEY-----")}],
            "token-policy": {"state": "fail", "limit": 30},
            "url": concat!("postgres://", "user:opaque-password@db.example.test/app")
        });
        super::redact_json(&mut value).unwrap();
        assert_eq!(value["api_token"], "[REDACTED]");
        assert_eq!(value["count"], 1778);
        assert_eq!(value["token-policy"]["state"], "fail");
        assert_eq!(value["nested"][0]["enabled"], true);
        assert!(value["nested"][0]["missing"].is_null());
        let encoded = serde_json::to_string(&value).unwrap();
        for secret in ["opaque-json-secret", "opaque-key", "opaque-password"] {
            assert!(!encoded.contains(secret));
        }
        assert!(serde_json::from_str::<serde_json::Value>(&encoded).is_ok());
    }

    #[test]
    fn json_redaction_rejects_oversized_scalars_keys_depth_and_key_collisions() {
        let oversized = "x".repeat(super::REDACTION_TEXT_LIMIT + 1);
        let mut scalar = serde_json::Value::String(oversized.clone());
        assert!(super::redact_json(&mut scalar).is_err());
        let mut key = serde_json::json!({oversized: 1});
        assert!(super::redact_json(&mut key).is_err());
        let mut deep = serde_json::Value::Null;
        for _ in 0..130 {
            deep = serde_json::json!([deep]);
        }
        assert!(super::redact_json(&mut deep).is_err());
        let mut collisions = serde_json::json!({"password=one": 1, "password=two": 2});
        assert!(super::redact_json(&mut collisions).is_err());
    }

    #[test]
    fn large_core_quality_json_is_redacted_and_finalized_without_truncation() {
        let (_workspace, _original, invocation, project, mut current) =
            complete_invocation_fixture("large-native-quality-report");
        let records = vec![
            serde_json::json!({"source": "x".repeat(1024 * 1024),
            "password": "opaque-large-report-secret", "covered": 9, "total": 10});
            17
        ];
        current.passed = false;
        current.quality = Some(crate::verify::quality::QualityResult {
            schema: "quality-verification/v1",
            status: "fail",
            phase: "complete",
            error: None,
            selection: serde_json::Value::Null,
            inputs: serde_json::Value::Null,
            evidence: serde_json::json!([]),
            baseline: serde_json::json!({"status":"available"}),
            project_report: serde_json::json!({"aggregate":{"state":"fail"}, "gates":{}, "records":records}),
            project_report_path: Some("quality-project-report.json".into()),
            output: None,
            formats: Default::default(),
            evaluation_time: None,
            participation: serde_json::json!({"profile":"full"}),
            full_quality_status: "fail",
            producers: serde_json::json!({"native":"collected"}),
            runtime: serde_json::Value::Null,
        });
        write(&current, &project).expect("finalize large Core-owned report");
        verify_manifest(&project).expect("large artifact digests remain verifiable");
        for name in ["quality-project-report.json", MACHINE_RESULT_FILE] {
            let bytes = std::fs::read(invocation.root.join(name)).unwrap();
            assert!(bytes.len() > REDACTION_TEXT_LIMIT);
            assert!(!String::from_utf8_lossy(&bytes).contains("opaque-large-report-secret"));
            let value: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            let report = if name == MACHINE_RESULT_FILE {
                &value["quality"]["project_report"]
            } else {
                &value
            };
            assert_eq!(report["records"].as_array().unwrap().len(), 17);
            assert_eq!(report["records"][16]["covered"], 9);
            assert_eq!(report["aggregate"]["state"], "fail");
        }
    }

    #[test]
    fn generated_json_exemption_requires_the_exact_redacted_bytes() {
        let (_workspace, _original, _invocation, project, _current) =
            complete_invocation_fixture("generated-json-digest");
        let mut generated = std::collections::BTreeMap::new();
        let bytes =
            super::redacted_json_bytes(&serde_json::json!({"password":"opaque-before"})).unwrap();
        super::write_generated_json(
            &project,
            "quality-project-report.json",
            bytes,
            &mut generated,
        )
        .unwrap();
        super::redact_invocation_files_with_generated(&project, &generated).unwrap();
        std::fs::write(
            project.reports.join("quality-project-report.json"),
            r#"{"password":"opaque-after"}"#,
        )
        .unwrap();
        let error =
            super::redact_invocation_files_with_generated(&project, &generated).unwrap_err();
        assert!(error.to_string().contains("changed after redaction"));
        std::fs::File::create(project.reports.join("quality-project-report.json"))
            .unwrap()
            .set_len(REDACTION_TEXT_LIMIT as u64 + 1)
            .unwrap();
        assert!(redact_invocation_files(&project)
            .unwrap_err()
            .to_string()
            .contains("redaction limit"));
    }

    #[test]
    fn configured_formats_are_declared_and_verified() {
        let (workspace, _project, invocation, mut project, current) =
            complete_invocation_fixture("report-all-formats");
        let templates = workspace.root.join("templates");
        std::fs::create_dir_all(&templates).unwrap();
        std::fs::write(templates.join("report.html"), "<p>{{ summary }}</p>").unwrap();
        project.config.report_templates.root = Some("templates".into());
        project.config.report_templates.template = Some("templates/report.html".into());
        project.config.report_templates.junit = Some("junit.xml".into());
        write(&current, &project).expect("publish every configured format");
        verify_manifest(&project).expect("all formats have valid bindings");
        assert!(invocation.root.join("test_result.html").is_file());
        assert!(std::fs::read_to_string(invocation.root.join("junit.xml"))
            .unwrap()
            .contains("<testsuite"));
    }

    #[test]
    fn format_write_failures_leave_machine_result_incomplete() {
        for path in ["test_result.md", "test_result.html", "junit.xml"] {
            let (workspace, _project, invocation, mut project, current) =
                complete_invocation_fixture("report-format-write-failure");
            let templates = workspace.root.join("templates");
            std::fs::create_dir_all(&templates).unwrap();
            std::fs::write(templates.join("report.html"), "<p>{{ summary }}</p>").unwrap();
            project.config.report_templates.root = Some("templates".into());
            project.config.report_templates.template = Some("templates/report.html".into());
            project.config.report_templates.junit = Some("junit.xml".into());
            std::fs::create_dir(invocation.root.join(path)).unwrap();
            assert!(write(&current, &project).is_err(), "{path}");
            assert_incomplete_result(&project);
            assert!(!invocation.root.join(MANIFEST_FILE).exists());
        }
    }

    #[test]
    fn control_file_publication_failure_cannot_leave_success() {
        for path in [ARTIFACT_REGISTRY_FILE, MANIFEST_FILE] {
            let (_workspace, _project, invocation, project, current) =
                complete_invocation_fixture("report-control-write-failure");
            std::fs::create_dir(invocation.root.join(path)).unwrap();
            assert!(write(&current, &project).is_err(), "{path}");
            assert_incomplete_result(&project);
            let value: serde_json::Value = serde_json::from_slice(
                &std::fs::read(invocation.root.join(MACHINE_RESULT_FILE)).unwrap(),
            )
            .unwrap();
            assert!(value.to_string().contains("EVIDENCE_FINALIZATION_FAILURE"));
        }
    }

    #[test]
    fn invalid_step_bindings_cannot_publish_complete_evidence() {
        for unbound in [true, false] {
            let (_workspace, _project, invocation, project, mut current) =
                complete_invocation_fixture("report-step-binding-failure");
            let code = if unbound {
                current.steps[0].step_id = None;
                "EVIDENCE_STEP_UNBOUND"
            } else {
                current.steps[0].invocation_id = Some("another-invocation".into());
                "EVIDENCE_INVOCATION_MISMATCH"
            };
            let error = write(&current, &project).expect_err("invalid step binding");
            assert!(format!("{error:#}").contains(code));
            assert_incomplete_result(&project);
            assert!(!invocation.root.join(MANIFEST_FILE).exists());
        }
    }

    #[test]
    fn failed_execution_with_missing_evidence_stays_failed() {
        let (_workspace, _project, invocation, project, mut current) =
            complete_invocation_fixture("report-failed-missing-evidence");
        current.passed = false;
        current.steps[0].passed = false;
        std::fs::remove_file(invocation.root.join("logs/unit.log")).unwrap();
        let outcome = write(&current, &project).expect("report an already failed execution");
        assert_eq!(outcome.status, "FAIL");
        assert!(!outcome.evidence_complete);
        assert_eq!(outcome.machine_result["evidence_complete"], false);
        assert_eq!(outcome.machine_result["status"], "FAIL");
        assert_incomplete_result(&project);
        assert!(!invocation.root.join(MANIFEST_FILE).exists());
    }

    #[test]
    fn missing_required_log_blocks_complete_evidence() {
        let (_workspace, _project, invocation, invocation_project, current) =
            complete_invocation_fixture("report-missing-log");
        std::fs::remove_file(invocation.root.join("logs/unit.log")).expect("remove log");

        let error = write(&current, &invocation_project).expect_err("missing log must fail");
        assert!(error.to_string().contains("EVIDENCE_MISSING"));
        assert_incomplete_result(&invocation_project);
        assert!(!invocation.root.join(MANIFEST_FILE).exists());
    }

    #[cfg(unix)]
    #[test]
    fn symlink_required_log_blocks_publication_without_touching_target() {
        use std::os::unix::fs::symlink;

        let (_workspace, _project, invocation, invocation_project, current) =
            complete_invocation_fixture("report-symlink-log");
        let outside = invocation
            .root
            .parent()
            .expect("invocation root has a parent")
            .join("outside-log.txt");
        std::fs::write(&outside, b"outside\n").expect("write outside fixture");
        let log = invocation.root.join("logs/unit.log");
        std::fs::remove_file(&log).expect("remove regular log");
        symlink(&outside, &log).expect("create log symlink");

        let error = write(&current, &invocation_project).expect_err("symlink log must fail");
        assert!(error.to_string().contains("EVIDENCE_SYMLINK"));
        assert_eq!(std::fs::read(&outside).expect("read outside"), b"outside\n");
        assert_incomplete_result(&invocation_project);
        let _ = std::fs::remove_file(outside);
    }

    #[test]
    fn stale_invocation_metadata_blocks_publication() {
        let (_workspace, _project, invocation, invocation_project, current) =
            complete_invocation_fixture("report-stale-invocation");
        std::fs::write(
            invocation.root.join("invocation.json"),
            serde_json::json!({
                "invocation_id": "inv-stale",
                "input_mode": current.input_mode,
                "project_identity": current.project_identity,
                "source_identity": current.source_identity,
                "execution_root": current.execution_root,
                "configuration_digest": current.configuration_digest,
            })
            .to_string(),
        )
        .expect("forge stale metadata");

        let error = write(&current, &invocation_project).expect_err("stale metadata must fail");
        assert!(error.to_string().contains("EVIDENCE_INVOCATION_MISMATCH"));
        assert_incomplete_result(&invocation_project);
        assert!(!invocation.root.join(MANIFEST_FILE).exists());
    }

    #[test]
    fn undeclared_file_blocks_publication() {
        let (_workspace, _project, invocation, invocation_project, current) =
            complete_invocation_fixture("report-undeclared-file");
        std::fs::write(invocation.root.join("unexpected.txt"), b"unexpected\n")
            .expect("write undeclared file");

        let error = write(&current, &invocation_project).expect_err("undeclared file must fail");
        assert!(error.to_string().contains("EVIDENCE_UNDECLARED_FILE"));
        assert_incomplete_result(&invocation_project);
        assert!(!invocation.root.join(MANIFEST_FILE).exists());
    }

    #[cfg(unix)]
    #[test]
    fn unlink_open_log_blocks_publication() {
        let (_workspace, _project, invocation, invocation_project, current) =
            complete_invocation_fixture("report-unlink-open");
        let log = invocation.root.join("logs/unit.log");
        let handle = std::fs::File::open(&log).expect("open log");
        std::fs::remove_file(&log).expect("unlink open log");

        let error = write(&current, &invocation_project).expect_err("unlinked log must fail");
        assert!(error.to_string().contains("EVIDENCE_MISSING"));
        assert_incomplete_result(&invocation_project);
        drop(handle);
    }

    #[test]
    fn registry_and_machine_result_bindings_are_verified() {
        let (_workspace, _project, invocation, invocation_project, current) =
            complete_invocation_fixture("report-binding-mismatch");
        write(&current, &invocation_project).expect("publish complete evidence");

        let registry_path = invocation.root.join(ARTIFACT_REGISTRY_FILE);
        let mut registry: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&registry_path).expect("read registry"))
                .expect("parse registry");
        registry["artifacts"][0]["invocation_id"] = serde_json::Value::String("other".into());
        std::fs::write(
            &registry_path,
            serde_json::to_vec_pretty(&registry).expect("serialize registry"),
        )
        .expect("tamper registry");
        assert!(verify_manifest(&invocation_project).is_err());

        write(&current, &invocation_project).expect("republish complete evidence");
        let result_path = invocation.root.join(MACHINE_RESULT_FILE);
        let mut result: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&result_path).expect("read result"))
                .expect("parse result");
        result["artifacts"][0]["invocation_id"] = serde_json::Value::String("other".into());
        std::fs::write(
            &result_path,
            serde_json::to_vec_pretty(&result).expect("serialize result"),
        )
        .expect("tamper result");
        assert!(verify_manifest(&invocation_project).is_err());
    }

    #[test]
    fn markdown_and_junit_expose_skipped_steps() {
        let mut report = report();
        report.skipped_steps.push(SkippedStep {
            id: "dependent.tests".into(),
            label: "dependent tests".into(),
            reason: "blocked by a failed prerequisite".into(),
            cancelled: false,
        });
        let markdown_output = markdown(&report);
        assert!(markdown_output.contains("SKIPPED: dependent tests"));
        let junit_output = junit(&report);
        assert!(junit_output.contains("tests=\"2\" failures=\"1\""));
        assert!(junit_output.contains("<skipped message=\"blocked by a failed prerequisite\"/>"));
    }

    #[test]
    fn junit_escapes_values_and_records_failures() {
        let mut report = report();
        report.steps[0].label = "unit <tests>".into();
        let output = junit(&report);
        assert!(output.contains("tests=\"1\" failures=\"1\""));
        assert!(output.contains("unit &lt;tests&gt;"));
        assert!(output.contains("<failure message=\"exit code 1\"/>"));
    }

    #[test]
    fn configured_html_supports_include_and_inheritance() {
        let workspace = crate::test_support::TestWorkspace::new("report-template-tera");
        crate::preset::init(&workspace.root, "generic", false).expect("initialize fixture");
        workspace.init_git();
        let template_root = workspace.root.join("templates");
        std::fs::create_dir_all(&template_root).expect("create template root");
        std::fs::write(
            template_root.join("base.html"),
            "<html><body>{% block content %}{% endblock %}</body></html>",
        )
        .expect("write base template");
        std::fs::write(
            template_root.join("partial.tera"),
            "{{ summary }} / {{ components }}",
        )
        .expect("write partial template");
        std::fs::write(
            template_root.join("report.html"),
            "{% extends \"base.html\" %}{% block content %}{{ profile }} - {% include \"partial.tera\" %}{% endblock %}",
        )
        .expect("write report template");

        let mut project = crate::project::Project::discover(Some(workspace.root.clone()), None)
            .expect("discover fixture");
        project.config.report_templates.root = Some("templates".into());
        project.config.report_templates.template = Some("templates/report.html".into());

        let output = configured_html(&report(), &project)
            .expect("render configured template")
            .expect("configured HTML");
        assert_eq!(output, "<html><body>full - FAIL / api</body></html>");
    }

    #[test]
    fn configured_html_ignores_unrelated_binary_assets() {
        let workspace = crate::test_support::TestWorkspace::new("report-template-assets");
        crate::preset::init(&workspace.root, "generic", false).expect("initialize fixture");
        workspace.init_git();
        let template_root = workspace.root.join("templates");
        std::fs::create_dir_all(&template_root).expect("create template root");
        std::fs::write(template_root.join("report.html"), "{{ summary }}")
            .expect("write report template");
        std::fs::write(template_root.join("logo.bin"), [0_u8, 159, 146, 150])
            .expect("write binary asset");
        std::fs::write(template_root.join("editor.swp"), [0_u8, 1, 2, 3])
            .expect("write editor artifact");

        let mut project = crate::project::Project::discover(Some(workspace.root.clone()), None)
            .expect("discover fixture");
        project.config.report_templates.root = Some("templates".into());
        project.config.report_templates.template = Some("templates/report.html".into());

        let output = configured_html(&report(), &project)
            .expect("render configured template")
            .expect("configured HTML");
        assert_eq!(output, "FAIL");
    }

    #[test]
    fn optional_html_failure_preserves_base_reports() {
        let workspace = crate::test_support::TestWorkspace::new("report-base-on-html-failure");
        crate::preset::init(&workspace.root, "generic", false).expect("initialize fixture");
        workspace.init_git();
        let template_root = workspace.root.join("templates");
        std::fs::create_dir_all(&template_root).expect("create template root");
        std::fs::write(template_root.join("report.html"), "{{")
            .expect("write malformed report template");

        let mut project = crate::project::Project::discover(Some(workspace.root.clone()), None)
            .expect("discover fixture");
        project.config.report_templates.root = Some("templates".into());
        project.config.report_templates.template = Some("templates/report.html".into());

        let error = super::write(&report(), &project).expect_err("malformed template");
        assert!(format!("{error:#}").contains("HTML"));
        assert!(project.reports.join("test_result.json").is_file());
        assert!(project.reports.join("test_result.md").is_file());
        assert!(!project.reports.join("test_result.html").exists());
    }

    #[test]
    fn configured_html_rejects_template_outside_root() {
        let workspace = crate::test_support::TestWorkspace::new("report-template-boundary");
        crate::preset::init(&workspace.root, "generic", false).expect("initialize fixture");
        workspace.init_git();
        std::fs::create_dir_all(workspace.root.join("templates")).expect("create template root");
        std::fs::write(workspace.root.join("outside.html"), "outside")
            .expect("write outside template");
        let mut project = crate::project::Project::discover(Some(workspace.root.clone()), None)
            .expect("discover fixture");
        project.config.report_templates.root = Some("templates".into());
        project.config.report_templates.template = Some("outside.html".into());

        let error = configured_html(&report(), &project).expect_err("template boundary");
        assert!(error
            .to_string()
            .contains("below the configured template root"));
    }

    #[cfg(unix)]
    #[test]
    fn configured_html_rejects_external_symlink_templates() {
        let workspace = crate::test_support::TestWorkspace::new("report-template-symlink");
        crate::preset::init(&workspace.root, "generic", false).expect("initialize fixture");
        workspace.init_git();
        let template_root = workspace.root.join("templates");
        std::fs::create_dir_all(&template_root).expect("create template root");
        let outside = std::env::temp_dir().join(format!(
            "harness-gate-template-outside-{}",
            std::process::id()
        ));
        std::fs::write(&outside, "outside").expect("write outside template");
        std::os::unix::fs::symlink(&outside, template_root.join("outside.html"))
            .expect("create external template symlink");
        std::fs::write(template_root.join("report.html"), "report").expect("write report template");
        let mut project = crate::project::Project::discover(Some(workspace.root.clone()), None)
            .expect("discover fixture");
        project.config.report_templates.root = Some("templates".into());
        project.config.report_templates.template = Some("templates/report.html".into());

        let error = configured_html(&report(), &project).expect_err("external symlink");
        assert!(error.to_string().contains("escapes configured root"));
        let _ = std::fs::remove_file(outside);
    }

    #[test]
    fn report_target_rejects_existing_symlink_escape() {
        let workspace = crate::test_support::TestWorkspace::new("report-target");
        crate::preset::init(&workspace.root, "generic", false).expect("initialize fixture");
        workspace.init_git();
        let project = crate::project::Project::discover(Some(workspace.root.clone()), None)
            .expect("discover fixture");
        let reports = project.reports.clone();
        let outside = workspace.root.join("outside.txt");
        std::fs::create_dir_all(&reports).expect("create reports");
        std::fs::write(&outside, "outside").expect("create outside file");
        #[cfg(unix)]
        std::os::unix::fs::symlink(&outside, reports.join("junit.xml"))
            .expect("create report symlink");
        #[cfg(unix)]
        assert!(report_target(&project, "junit.xml").is_err());
    }

    #[test]
    fn report_target_rejects_windows_style_traversal() {
        let workspace = crate::test_support::TestWorkspace::new("report-target-windows");
        crate::preset::init(&workspace.root, "generic", false).expect("initialize fixture");
        workspace.init_git();
        let project = crate::project::Project::discover(Some(workspace.root.clone()), None)
            .expect("discover fixture");
        for path in [
            "..\\outside.xml",
            "C:\\outside.xml",
            "\\\\server\\share.xml",
        ] {
            assert!(
                report_target(&project, path).is_err(),
                "unsafe path: {path}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn report_target_rejects_missing_directory_through_symlink_escape() {
        let workspace = crate::test_support::TestWorkspace::new("report-target-missing");
        crate::preset::init(&workspace.root, "generic", false).expect("initialize fixture");
        workspace.init_git();
        let mut project = crate::project::Project::discover(Some(workspace.root.clone()), None)
            .expect("discover fixture");
        let outside = std::env::temp_dir().join(format!(
            "harness-gate-report-target-outside-{}",
            std::process::id()
        ));
        std::fs::create_dir_all(&outside).expect("create outside directory");
        let link = workspace.root.join("report-link");
        std::os::unix::fs::symlink(&outside, &link).expect("create report symlink");
        project.reports = link.join("new-reports");

        let error = report_target(&project, "junit.xml").expect_err("symlink escape");
        assert!(error.to_string().contains("report directory escapes"));
        assert!(!outside.join("new-reports").exists());
        let _ = std::fs::remove_dir_all(outside);
    }

    fn retention_child_exit_diagnostic(
        control: &std::path::Path,
        status: &std::process::ExitStatus,
    ) -> String {
        fn read_log(control: &std::path::Path, name: &str) -> String {
            let path = control.join(name);
            match std::fs::read(&path) {
                Ok(bytes) => match std::str::from_utf8(&bytes) {
                    Ok(text) => format!("{} ({} bytes):\n{text}", path.display(), bytes.len()),
                    Err(error) => format!(
                        "{} ({} bytes; invalid UTF-8: {error}); complete bytes: {bytes:?}",
                        path.display(),
                        bytes.len()
                    ),
                },
                Err(error) => format!("{} read failed: {error:?}", path.display()),
            }
        }

        format!(
            "child status: {status:?}; success: {}; code: {:?}\n{}\n{}",
            status.success(),
            status.code(),
            read_log(control, "stdout.log"),
            read_log(control, "stderr.log")
        )
    }
    #[test]
    fn offline_html_template_is_published_escaped_and_manifest_verified() {
        let (workspace, _project, invocation, mut project, mut current) =
            complete_invocation_fixture("offline-html-preview");
        let templates = workspace.root.join("templates");
        std::fs::create_dir_all(&templates).unwrap();
        std::fs::write(
            templates.join("verification.html"),
            include_str!("../../templates/verification.html"),
        )
        .unwrap();
        project.config.report_templates.root = Some("templates".into());
        project.config.report_templates.template = Some("templates/verification.html".into());
        current.steps[0].label = "成功 café <script>window.pwned=1</script> \"".into();
        current.steps[0].detail =
            Some("token=synthetic-secret </script><img src=x onerror=window.pwned=2>".into());
        let mut failed = current.steps[0].clone();
        failed.step_id = Some("unit.failed".into());
        failed.label = "Failed API".into();
        failed.passed = false;
        failed.log = "logs/failed.log".into();
        failed.detail = Some("Expected response did not match".into());
        std::fs::write(invocation.root.join(&failed.log), "failure\n").unwrap();
        let mut waived = failed.clone();
        waived.step_id = Some("unit.waived".into());
        waived.label = "Waived review".into();
        waived.waived = true;
        waived.passed = true;
        waived.log = "logs/waived.log".into();
        std::fs::write(invocation.root.join(&waived.log), "waived\n").unwrap();
        let mut cancelled = failed.clone();
        cancelled.step_id = Some("unit.cancelled".into());
        cancelled.label = "Cancelled worker".into();
        cancelled.cancelled = true;
        cancelled.log = "logs/cancelled.log".into();
        std::fs::write(invocation.root.join(&cancelled.log), "cancelled\n").unwrap();
        current.steps.extend([failed, waived, cancelled]);
        current.skipped_steps.push(SkippedStep {
            id: "blocked.step".into(),
            label: "Skipped dependent".into(),
            reason: "Prerequisite failed <b>not markup</b>".into(),
            cancelled: false,
        });
        current.passed = false;
        write(&current, &project).expect("publish real offline HTML artifact");
        verify_manifest(&project).expect("published HTML has valid manifest binding");
        let html_path = invocation.root.join("test_result.html");
        let html = std::fs::read_to_string(&html_path).unwrap();
        for status in ["PASS", "FAIL", "WAIVED", "CANCELLED", "SKIPPED"] {
            assert!(
                html.contains(&format!("data-status=\"{status}\"")),
                "{status}"
            );
        }
        assert_eq!(html.matches("<script>").count(), 1);
        assert!(!html.contains("<img src=x") && !html.contains("<b>not markup</b>"));
        assert!(!html.contains("synthetic-secret"));
        assert!(html.contains("[REDACTED]"));
        assert!(html.contains("&lt;script&gt;") && html.contains("成功 café"));
        assert!(html.contains(&current.invocation_id));
        assert!(!html.contains("innerHTML") && !html.contains("fetch("));
        if let Some(path_file) = std::env::var_os("HG_HTML_PREVIEW_PATH") {
            std::fs::write(path_file, html_path.to_string_lossy().as_bytes()).unwrap();
            std::mem::forget(workspace); // Explicit browser-review retention after successful publication validation.
        }
    }

    #[test]
    fn offline_html_template_preserves_empty_sections() {
        let (workspace, _project, invocation, mut project, mut current) =
            complete_invocation_fixture("offline-html-empty");
        let templates = workspace.root.join("templates");
        std::fs::create_dir_all(&templates).unwrap();
        std::fs::write(
            templates.join("verification.html"),
            include_str!("../../templates/verification.html"),
        )
        .unwrap();
        project.config.report_templates.root = Some("templates".into());
        project.config.report_templates.template = Some("templates/verification.html".into());
        current.steps.clear();
        std::fs::remove_file(invocation.root.join("logs/unit.log")).unwrap();
        write(&current, &project).expect("publish empty report");
        verify_manifest(&project).expect("empty report manifest");
        let html = std::fs::read_to_string(invocation.root.join("test_result.html")).unwrap();
        assert!(html.contains("No executed steps were reported."));
        assert!(html.contains("No skipped steps were reported."));
        assert!(
            html.contains("Quality was not collected in this report. No quality pass is claimed.")
        );
        assert!(!html.contains("<tr data-row"));
    }
    #[test]
    fn offline_html_quality_view_publishes_supplied_states_and_typed_metrics() {
        let mut retained = serde_json::Map::new();
        for case in [
            "pass",
            "fail",
            "measurement_error",
            "not_collected",
            "unknown_quality_schema",
            "unknown_project_schema",
        ] {
            let status = if case.starts_with("unknown_") {
                "pass"
            } else {
                case
            };
            let (workspace, _project, invocation, mut project, mut current) =
                complete_invocation_fixture("offline-quality-preview");
            let templates = workspace.root.join("templates");
            std::fs::create_dir_all(&templates).unwrap();
            std::fs::write(
                templates.join("verification.html"),
                include_str!("../../templates/verification.html"),
            )
            .unwrap();
            project.config.report_templates.root = Some("templates".into());
            project.config.report_templates.template = Some("templates/verification.html".into());
            let mut gates = serde_json::Map::new();
            for (index, metric) in [
                serde_json::json!({"type":"count","value":0}),
                serde_json::json!({"type":"boolean","value":false}),
                serde_json::json!({"type":"ratio","covered":0,"total":10}),
                serde_json::json!({"type":"rational","numerator":1,"denominator":3}),
                serde_json::json!({"type":"decimal","value":"0.125"}),
                serde_json::json!({"type":"duration","value":7,"unit":"nanoseconds"}),
                serde_json::json!({"type":"size","value":9,"unit":"bytes"}),
                serde_json::json!({"type":"future","payload":"DO-NOT-DUMP"}),
            ]
            .into_iter()
            .enumerate()
            {
                gates.insert(format!("gate-{index}"), serde_json::json!({"policy":format!("optional-{index}"),"subject":"函数 café <img src=x onerror=window.pwned=1>","state":"fail","reason":"token=quality-secret </script><script>window.pwned=2</script>","record":{"metric":"example.metric","base":null,"head":metric,"policy":{"limit":metric},"evidence_links":{"secret":"DO-NOT-DUMP"}}}));
            }
            gates.insert("missing".into(), serde_json::json!({"policy":"missing","subject":null,"state":"measurement_error","reason":"measurement unavailable","record":{"metric":{"secret":"DO-NOT-DUMP"},"head":null,"base":null,"policy":{"limit":null}}}));
            let blockers = if status == "fail" {
                serde_json::json!([{"policy":"required","subject":"subject","state":"fail"},{"state":"measurement_error","reason":"invalid exception metadata","errors":["DO-NOT-DUMP"]}])
            } else {
                serde_json::json!([])
            };
            let mut project_report = if matches!(status, "not_collected" | "measurement_error") {
                serde_json::Value::Null
            } else {
                serde_json::json!({"schema":"harness-project-report/v1","aggregate":{"state":status,"blockers":blockers},"gates":gates})
            };
            if case == "unknown_project_schema" {
                project_report["schema"] = serde_json::json!("future-project-report/v9");
            }
            current.passed = matches!(status, "pass" | "not_collected");
            current.quality = Some(crate::verify::quality::QualityResult {
                schema: if case == "unknown_quality_schema" {
                    "future-quality/v9"
                } else {
                    "quality-verification/v1"
                },
                status,
                phase: if status == "measurement_error" {
                    "preparation"
                } else {
                    "complete"
                },
                error: (status == "measurement_error")
                    .then(|| "token=quality-secret <unavailable>".into()),
                selection: serde_json::Value::Null,
                inputs: serde_json::Value::Null,
                evidence: serde_json::json!([]),
                baseline: serde_json::Value::Null,
                project_report,
                project_report_path: None,
                output: None,
                formats: Default::default(),
                evaluation_time: None,
                participation: serde_json::Value::Null,
                full_quality_status: if status == "pass" {
                    "not_collected"
                } else {
                    status
                },
                producers: serde_json::Value::Null,
                runtime: serde_json::Value::Null,
            });
            write(&current, &project).expect("publish quality HTML");
            verify_manifest(&project).expect("quality HTML manifest");
            let html_path = invocation.root.join("test_result.html");
            let html = std::fs::read_to_string(&html_path).unwrap();
            assert!(html.contains(&format!("<dt>Quality status</dt><dd>{status}</dd>")));
            if status == "pass" {
                assert!(html.contains("<dt>Full quality status</dt><dd>not_collected</dd>"));
            }
            assert!(!html.contains("quality-secret") && !html.contains("DO-NOT-DUMP"));
            assert_eq!(html.matches("<script>").count(), 1);
            if matches!(status, "pass" | "fail") && !case.starts_with("unknown_") {
                for value in [
                    "count: 0",
                    "boolean: false",
                    "ratio: 0 / 10",
                    "rational: 1 / 3",
                    "decimal: 0.125",
                    "duration: 7 nanoseconds",
                    "size: 9 bytes",
                    "unsupported metric type",
                    "not available",
                ] {
                    assert!(html.contains(value), "missing {value}");
                }
                assert!(html.contains("[REDACTED]") && html.contains("&lt;img"));
                let count = if status == "pass" { 0 } else { 2 };
                assert!(html.contains(&format!("Authoritative aggregate blockers: {count}.")));
            } else {
                assert!(html.contains("Quality gate details: not available"));
            }
            if std::env::var_os("HG_HTML_QUALITY_PREVIEW_PATHS").is_some() {
                retained.insert(case.into(), serde_json::json!(html_path));
                std::mem::forget(workspace);
            }
        }
        if let Some(path) = std::env::var_os("HG_HTML_QUALITY_PREVIEW_PATHS") {
            std::fs::write(path, serde_json::to_vec_pretty(&retained).unwrap()).unwrap();
        }
    }
    #[test]
    fn completed_history_preserves_values_and_breaks_incompatible_series() {
        use serde_json::json;
        let (workspace, project, first, mut invocation_project, mut current) =
            complete_invocation_fixture("history-publication");
        let mut subject = json!({"id":format!("subject-identity/v1:{}", "0".repeat(64)), "identity_version":"subject-identity/v1", "component":"core", "target":"linux", "boundary":"src", "kind":"function/v1", "path":"src/lib.rs", "discriminator":"example", "source_sha256":"a".repeat(64), "metadata":{}});
        // Canonical subject identity includes the source fingerprint: changed subjects are gaps.
        subject["id"] =
            json!(harness_gate::quality::project::subject_id("demo", &subject).unwrap());
        let subject_id = subject["id"].as_str().unwrap().to_owned();
        let version = json!({"name":"test", "version":"1"});
        let mut series = json!({"id":"placeholder", "name":"coverage", "collector":version, "tool":version, "rule":version, "runtime":version, "target":"linux", "source_identity":version, "normalization":version, "metrics":[{"name":"coverage.line","type":"ratio"}]});
        series["id"] = json!(harness_gate::quality::evidence::series_id(&series).unwrap());
        let mut samples = Vec::new();
        let mut keep = vec![first];
        for index in 0..4 {
            if index > 0 {
                let invocation = allocate_invocation(&project).unwrap();
                write_invocation_metadata(&invocation, &project, "full", false).unwrap();
                invocation_project.reports = invocation.root.clone();
                current.invocation_id = invocation.id.clone();
                current.report_directory = invocation.root.to_string_lossy().into_owned();
                current.steps[0].invocation_id = Some(invocation.id.clone());
                std::fs::write(invocation.root.join("logs/unit.log"), "complete\n").unwrap();
                keep.push(invocation);
            }
            let mut sample_series = series.clone();
            if index == 2 {
                sample_series["tool"]["version"] = json!("2");
                sample_series["id"] =
                    json!(harness_gate::quality::evidence::series_id(&sample_series).unwrap());
            }
            let value =
                json!({"type":"ratio", "covered":index * 2, "total":if index==3 {0} else {10}});
            let context = json!({"commit":format!("{index:040x}"),"base_commit":"0".repeat(40),"target":"linux","run":current.invocation_id});
            let rule = json!({"id":"coverage"});
            let quality_project = json!({"id":"demo","subjects":[subject]});
            let record = json!({"component":"core","subject":subject,"metric":"coverage.line","head":value,"context":context,"policy":rule,"measurement_series":{"head":sample_series["id"]},"evidence_links":{"head":{"evidence_id":"e1"}}});
            current.quality = Some(crate::verify::quality::QualityResult {
                schema: "quality-verification/v1",
                status: "pass",
                phase: "complete",
                error: None,
                selection: json!({}),
                inputs: json!({"project":quality_project,"policy":{"rules":[rule]}}),
                evidence: json!([{"id":"e1","project":"demo","component":"core","collector":sample_series["collector"],"series":sample_series,"subject":subject,"context":context,"metrics":[{"name":"coverage.line","value":value}]}]),
                baseline: json!({}),
                project_report: json!({"schema":"harness-project-report/v1","aggregate":{"state":"pass","blockers":[]},"gates":{"g":{"policy":"coverage","subject":subject_id,"state":"pass","reason":"<img src=x> token=history-secret","record":record}}}),
                project_report_path: None,
                output: None,
                formats: Default::default(),
                evaluation_time: None,
                participation: json!({}),
                full_quality_status: "pass",
                producers: json!({}),
                runtime: serde_json::Value::Null,
            });
            write(&current, &invocation_project).unwrap();
            verify_manifest(&invocation_project).unwrap();
            samples.push(json!({"directory":invocation_project.reports.strip_prefix(&project.reports).unwrap().to_string_lossy().replace('\\', "/"),"machine_sha256":super::sha256_file(&invocation_project.reports.join(MACHINE_RESULT_FILE)).unwrap(),"manifest_sha256":super::sha256_file(&invocation_project.reports.join(MANIFEST_FILE)).unwrap()}));
        }
        let input = project.reports.join("history-index.json");
        std::fs::write(
            &input,
            serde_json::to_vec(&json!({"schema":"harness-report-history/v1","samples":samples}))
                .unwrap(),
        )
        .unwrap();
        let output = workspace.root.join("history-display");
        assert!(crate::report_history::run(
            &input,
            &output,
            "coverage",
            &subject_id,
            "coverage.line"
        )
        .unwrap());
        let html = std::fs::read_to_string(output.join("history.html")).unwrap();
        assert_eq!(html.matches("<circle ").count(), 2);
        assert!(html.contains("comparison break") && html.contains("zero total"));
        assert!(html.contains("&quot;covered&quot;:0") && html.contains("&quot;total&quot;:10"));
        assert!(!html.contains("history-secret") && !html.contains("<script"));
        let provenance: serde_json::Value =
            serde_json::from_slice(&std::fs::read(output.join("provenance.json")).unwrap())
                .unwrap();
        assert_eq!(provenance["samples"].as_array().unwrap().len(), 4);
        assert_eq!(
            provenance["html_sha256"],
            super::sha256_file(&output.join("history.html")).unwrap()
        );
        assert!(crate::report_history::run(
            &input,
            &output,
            "coverage",
            &subject_id,
            "coverage.line"
        )
        .is_err());
        // The machine result is not self-hashed by its manifest: the explicit caller pin catches edits.
        let original_machine = std::fs::read(keep[0].root.join(MACHINE_RESULT_FILE)).unwrap();
        std::fs::write(keep[0].root.join(MACHINE_RESULT_FILE), b"{}").unwrap();
        let refused = workspace.root.join("refused-history");
        assert!(crate::report_history::run(
            &input,
            &refused,
            "coverage",
            &subject_id,
            "coverage.line"
        )
        .is_err());
        assert!(!refused.exists());
        std::fs::write(keep[0].root.join(MACHINE_RESULT_FILE), &original_machine).unwrap();
        let manifest_path = keep[0].root.join(MANIFEST_FILE);
        let original_manifest = std::fs::read(&manifest_path).unwrap();
        std::fs::write(&manifest_path, b"{}").unwrap();
        assert!(crate::report_history::run(
            &input,
            &refused,
            "coverage",
            &subject_id,
            "coverage.line"
        )
        .is_err());
        assert!(!refused.exists());
        std::fs::write(&manifest_path, original_manifest).unwrap();
        let original_index = std::fs::read(&input).unwrap();
        // Even a freshly supplied machine pin cannot override the manifested quality artifact.
        let mut changed: serde_json::Value = serde_json::from_slice(&original_machine).unwrap();
        changed["quality"]["project_report"]["gates"]["g"]["state"] = json!("fail");
        std::fs::write(
            keep[0].root.join(MACHINE_RESULT_FILE),
            serde_json::to_vec(&changed).unwrap(),
        )
        .unwrap();
        let mut changed_index: serde_json::Value = serde_json::from_slice(&original_index).unwrap();
        changed_index["samples"][0]["machine_sha256"] =
            json!(super::sha256_file(&keep[0].root.join(MACHINE_RESULT_FILE)).unwrap());
        std::fs::write(&input, serde_json::to_vec(&changed_index).unwrap()).unwrap();
        let mismatch =
            crate::report_history::run(&input, &refused, "coverage", &subject_id, "coverage.line")
                .unwrap_err();
        assert!(format!("{mismatch:#}").contains("manifested project report"));
        assert!(!refused.exists());
        std::fs::write(keep[0].root.join(MACHINE_RESULT_FILE), original_machine).unwrap();
        std::fs::write(&input, original_index).unwrap();
        if let Some(path) = std::env::var_os("HG_HISTORY_PREVIEW_PATH") {
            std::fs::write(
                path,
                output.join("history.html").to_string_lossy().as_bytes(),
            )
            .unwrap();
            std::mem::forget(workspace);
        }
    }
    #[test]
    fn coverage_map_publishes_thousand_subjects_without_external_assets() {
        let (workspace, _project, _invocation, mut project, mut current) =
            complete_invocation_fixture("coverage-map");
        let templates = project.root.join("templates");
        std::fs::create_dir_all(&templates).unwrap();
        std::fs::write(
            templates.join("verification.html"),
            include_str!("../../templates/verification.html"),
        )
        .unwrap();
        project.config.report_templates.root = Some("templates".into());
        project.config.report_templates.template = Some("templates/verification.html".into());
        let mut quality = super::quality_view::tests::fixture(1000);
        quality.project_report["gates"]["g0000"]["record"]["subject"]["discriminator"] =
            serde_json::json!("<img src=x onerror=alert(1)> token=map-secret");
        current.quality = Some(quality);
        let render_started = std::time::Instant::now();
        super::configured_html(&current, &project).unwrap().unwrap();
        let render_elapsed = render_started.elapsed().as_secs_f64();
        let started = std::time::Instant::now();
        write(&current, &project).unwrap();
        verify_manifest(&project).unwrap();
        let elapsed = started.elapsed().as_secs_f64();
        let html_path = project.reports.join("test_result.html");
        let html = std::fs::read_to_string(&html_path).unwrap();
        assert_eq!(html.matches("data-component=").count(), 1000);
        assert_eq!(html.matches("class=\"coverage-cell\"").count(), 999);
        assert!(html.contains("&lt;img") && html.contains("[REDACTED]"));
        assert!(!html.contains("<img") && !html.contains("map-secret"));
        assert!(html.contains("Authoritative aggregate blockers: 0."));
        assert!(html.contains("file0.rs") && html.contains("function_999"));
        eprintln!(
            "coverage-map: 1000 subjects, {:.3}s real publication+manifest, {} HTML bytes",
            elapsed,
            html.len()
        );
        if let Some(path) = std::env::var_os("HG_COVERAGE_MAP_PREVIEW") {
            std::fs::write(path,serde_json::to_vec_pretty(&serde_json::json!({"html":html_path,"subjects":1000,"publication_seconds":elapsed,"render_seconds":render_elapsed,"html_bytes":html.len()})).unwrap()).unwrap();
            std::mem::forget(workspace);
        }
    }
    #[test]
    fn complexity_ranking_publishes_exact_integer_values() {
        let (workspace, _project, _invocation, mut project, mut current) =
            complete_invocation_fixture("complexity-ranking");
        let templates = project.root.join("templates");
        std::fs::create_dir_all(&templates).unwrap();
        std::fs::write(
            templates.join("verification.html"),
            include_str!("../../templates/verification.html"),
        )
        .unwrap();
        project.config.report_templates.root = Some("templates".into());
        project.config.report_templates.template = Some("templates/verification.html".into());
        current.quality = Some(super::quality_view::tests::ranking_fixture());
        let started = std::time::Instant::now();
        write(&current, &project).unwrap();
        verify_manifest(&project).unwrap();
        let elapsed = started.elapsed().as_secs_f64();
        let html_path = project.reports.join("test_result.html");
        let html = std::fs::read_to_string(&html_path).unwrap();
        assert_eq!(html.matches("data-component=").count(), 121);
        assert_eq!(html.matches("data-integer=").count(), 118);
        for value in [
            "9007199254740992",
            "9007199254740993",
            "18446744073709551615",
            "18446744073709551616",
            "99999999999999999999999999999999999999999999999999",
        ] {
            assert!(html.contains(&format!("data-integer=\"{value}\"")));
            assert!(html.contains(&format!("count: {value}")));
        }
        assert!(html.contains("Authoritative aggregate blockers: 0."));
        assert!(html.contains("duplicate-policy"));
        eprintln!(
            "complexity-ranking:121 gates,{elapsed:.3}s publication+manifest,{} HTMLbytes",
            html.len()
        );
        if let Some(path) = std::env::var_os("HG_RANKING_PREVIEW") {
            std::fs::write(path,serde_json::to_vec_pretty(&serde_json::json!({"html":html_path,"gates":121,"eligible":118,"publication_seconds_debug":elapsed,"html_bytes":html.len()})).unwrap()).unwrap();
            std::mem::forget(workspace);
        }
    }
    #[test]
    fn crap_distribution_publishes_exact_bins_and_supplied_debt() {
        let (workspace, _project, _invocation, mut project, mut current) =
            complete_invocation_fixture("crap-distribution");
        let templates = project.root.join("templates");
        std::fs::create_dir_all(&templates).unwrap();
        std::fs::write(
            templates.join("verification.html"),
            include_str!("../../templates/verification.html"),
        )
        .unwrap();
        project.config.report_templates.root = Some("templates".into());
        project.config.report_templates.template = Some("templates/verification.html".into());
        current.quality = Some(super::quality_view::tests::distribution_fixture());
        let started = std::time::Instant::now();
        write(&current, &project).unwrap();
        verify_manifest(&project).unwrap();
        let elapsed = started.elapsed().as_secs_f64();
        let html_path = project.reports.join("test_result.html");
        let html = std::fs::read_to_string(&html_path).unwrap();
        assert_eq!(html.matches("data-crap-bin=").count(), 24);
        assert_eq!(html.matches("data-crap-bin=\"5\"").count(), 4);
        assert!(html.contains("Authoritative aggregate blockers: 0."));
        for state in [
            "none",
            "new",
            "improved",
            "regressed",
            "unchanged",
            "resolved",
        ] {
            assert!(html.contains(&format!("debt {state};")));
        }
        assert!(html.contains("debt not available;"));
        for status in ["measurement_error", "not_collected"] {
            current.quality.as_mut().unwrap().status = status;
            let unavailable = configured_html(&current, &project).unwrap().unwrap();
            assert_eq!(unavailable.matches("data-crap-bin=\"5\"").count(), 24);
            assert_eq!(
                unavailable
                    .matches("Not plotted: quality measurement unavailable")
                    .count(),
                24
            );
            assert!(unavailable.contains("debt resolved;"));
        }
        eprintln!("CRAP publication: {elapsed:.3}s, {} bytes", html.len());
        if let Some(path) = std::env::var_os("HG_DISTRIBUTION_PREVIEW") {
            std::fs::write(path, serde_json::to_vec_pretty(&serde_json::json!({"html":html_path,"gates":121,"crap_gates":24,"publication_seconds_debug":elapsed,"html_bytes":html.len()})).unwrap()).unwrap();
            std::mem::forget(workspace);
        }
    }
    #[test]
    fn debt_categories_publish_manifested_counts_with_inert_annotations() {
        let (workspace, _project, _invocation, mut project, mut current) =
            complete_invocation_fixture("debt-categories");
        let templates = project.root.join("templates");
        std::fs::create_dir_all(&templates).unwrap();
        std::fs::write(
            templates.join("verification.html"),
            include_str!("../../templates/verification.html"),
        )
        .unwrap();
        project.config.report_templates.root = Some("templates".into());
        project.config.report_templates.template = Some("templates/verification.html".into());
        current.quality = Some(super::quality_view::debt::tests::fixture());
        let started = std::time::Instant::now();
        write(&current, &project).unwrap();
        verify_manifest(&project).unwrap();
        let elapsed = started.elapsed().as_secs_f64();
        let html_path = project.reports.join("test_result.html");
        let html = std::fs::read_to_string(&html_path).unwrap();
        assert_eq!(html.matches("data-debt-category=").count(), 11);
        assert_eq!(html.matches("data-debt-category=\"6\"").count(), 2);
        assert_eq!(html.matches("data-debt-category=\"7\"").count(), 2);
        assert!(html.contains("Authoritative aggregate blockers: 1."));
        assert!(html.contains("visible-blocker"));
        assert!(html.contains("&lt;script&gt;alert(1)&lt;&#x2F;script&gt;"));
        assert!(html.contains("[REDACTED]") && !html.contains("debt-secret"));
        assert!(!html.contains("<script>alert(1)</script>"));
        assert!(html.contains("debt resolved;") && html.contains("debt none;"));
        if let Some(path) = std::env::var_os("HG_DEBT_PREVIEW") {
            std::fs::write(path, serde_json::to_vec_pretty(&serde_json::json!({"html":html_path,"gates":11,"publication_seconds_debug":elapsed,"html_bytes":html.len()})).unwrap()).unwrap();
            std::mem::forget(workspace);
        }
    }
    #[test]
    fn html_export_combined_thousand_subjects_preserves_fail_and_rejects_tampering() {
        use serde_json::json;
        let (workspace, mut project, _old_invocation, mut publication, mut current) =
            complete_invocation_fixture("html-export-combined");
        let commit = std::env::var("HG_HTML_ACCEPTANCE_COMMIT").unwrap_or_else(|_| "a".repeat(40));
        project.invocation_input.commit = commit.clone();
        let invocation = allocate_invocation(&project).unwrap();
        write_invocation_metadata(&invocation, &project, "full", false).unwrap();
        publication.reports = invocation.root.clone();
        current.invocation_id = invocation.id.clone();
        current.report_directory = invocation.root.to_string_lossy().into_owned();
        current.steps[0].invocation_id = Some(invocation.id.clone());
        current.passed = false;
        current.profile = "synthetic-report-acceptance".into();
        std::fs::write(
            invocation.root.join("logs/unit.log"),
            b"raw-fixture-log-not-for-export",
        )
        .unwrap();
        let templates = project.root.join("templates");
        std::fs::create_dir_all(&templates).unwrap();
        std::fs::write(
            templates.join("verification.html"),
            include_str!("../../templates/verification.html"),
        )
        .unwrap();
        publication.config.report_templates.root = Some("templates".into());
        publication.config.report_templates.template = Some("templates/verification.html".into());
        current.quality = Some(super::quality_view::tests::combined_fixture(1000, &commit));
        let started = std::time::Instant::now();
        write(&current, &publication).unwrap();
        verify_manifest(&publication).unwrap();
        let publication_seconds = started.elapsed().as_secs_f64();
        let input = project.reports.join("html-export-index.json");
        let sample = json!({"directory":invocation.root.strip_prefix(&project.reports).unwrap().to_string_lossy().replace('\\',"/"),"machine_sha256":super::sha256_file(&invocation.root.join(MACHINE_RESULT_FILE)).unwrap(),"manifest_sha256":super::sha256_file(&invocation.root.join(MANIFEST_FILE)).unwrap()});
        std::fs::write(
            &input,
            serde_json::to_vec(&json!({"schema":"harness-report-history/v1","samples":[sample]}))
                .unwrap(),
        )
        .unwrap();
        let destination = std::env::var_os("HG_HTML_ACCEPTANCE_DIR")
            .map(std::path::PathBuf::from)
            .unwrap_or_else(|| workspace.root.join("html-export"));
        let started = std::time::Instant::now();
        crate::report_history::export_html(&input, &destination, &commit).unwrap();
        let export_seconds = started.elapsed().as_secs_f64();
        let bytes = std::fs::read(destination.join("test_result.html")).unwrap();
        assert_eq!(
            bytes,
            std::fs::read(invocation.root.join("test_result.html")).unwrap()
        );
        let html = std::str::from_utf8(&bytes).unwrap();
        assert_eq!(html.matches("data-debt-category=").count(), 1000);
        assert_eq!(html.matches("class=\"coverage-cell\"").count(), 334);
        assert_eq!(html.matches("data-integer=").count(), 333);
        assert_eq!(html.matches("data-crap-bin=").count(), 333);
        assert!(bytes.len() < 2_000_000);
        assert!(!html.contains("raw-fixture-log-not-for-export"));
        assert_eq!(std::fs::read_dir(&destination).unwrap().count(), 2);
        let provenance: serde_json::Value =
            serde_json::from_slice(&std::fs::read(destination.join("provenance.json")).unwrap())
                .unwrap();
        assert_eq!(provenance["core_status"], "FAIL");
        assert_eq!(provenance["commit"], commit);
        assert!(crate::report_history::export_html(&input, &destination, &commit).is_err());
        let bad = workspace.root.join("bad-export");
        for wrong in ["unknown".to_string(), "b".repeat(40)] {
            assert!(crate::report_history::export_html(&input, &bad, &wrong).is_err());
            assert!(!bad.exists());
        }
        assert!(crate::report_history::export_html(
            &input,
            &project.reports.join("nested"),
            &commit
        )
        .is_err());
        std::fs::write(invocation.root.join("test_result.html"), b"tampered").unwrap();
        assert!(crate::report_history::export_html(&input, &bad, &commit).is_err());
        assert!(!bad.exists());
        std::fs::write(invocation.root.join("test_result.html"), &bytes).unwrap();
        std::fs::write(
            &input,
            serde_json::to_vec(&json!({"schema":"harness-report-history/v2","samples":[sample]}))
                .unwrap(),
        )
        .unwrap();
        assert!(crate::report_history::export_html(&input, &bad, &commit).is_err());
        assert!(!bad.exists());
        std::fs::write(
            &input,
            serde_json::to_vec(&json!({"schema":"harness-report-history/v1","samples":[sample]}))
                .unwrap(),
        )
        .unwrap();
        eprintln!("combined HTML: 1000 subjects, {} bytes, publication+manifest {publication_seconds:.3}s, verified export {export_seconds:.3}s",bytes.len());
        if let Some(path) = std::env::var_os("HG_COMBINED_PREVIEW") {
            std::fs::write(path,serde_json::to_vec_pretty(&json!({"html":destination.join("test_result.html"),"subjects":1000,"html_bytes":bytes.len(),"publication_seconds":publication_seconds,"export_seconds":export_seconds,"input":input,"commit":commit,"provenance":destination.join("provenance.json")})).unwrap()).unwrap();
            std::mem::forget(workspace);
        }
    }
    #[test]
    fn history_query_selects_verified_archive_and_rejects_excluded_tampering() {
        use serde_json::json;
        let started = std::time::Instant::now();
        let (workspace, mut project, _first, mut invocation_project, mut current) =
            complete_invocation_fixture("history-query");
        let mut samples = Vec::new();
        let mut keep = Vec::new();
        let mut subject_id = String::new();
        for index in 0..31 {
            project.invocation_input.commit = format!("{index:040x}");
            let invocation = allocate_invocation(&project).unwrap();
            write_invocation_metadata(&invocation, &project, "full", false).unwrap();
            invocation_project.reports = invocation.root.clone();
            current.invocation_id = invocation.id.clone();
            current.report_directory = invocation.root.to_string_lossy().into_owned();
            current.steps[0].invocation_id = Some(invocation.id.clone());
            current.timestamp = format!("2026-01-{:02}T00:00:00Z", index + 1);
            std::fs::write(invocation.root.join("logs/unit.log"), "complete\n").unwrap();
            let mut quality = super::quality_view::tests::fixture(1);
            let commit = if index == 29 {
                "f".repeat(40)
            } else {
                project.invocation_input.commit.clone()
            };
            quality.evidence[0]["context"]["commit"] = json!(commit);
            quality.project_report["gates"]["g0000"]["record"]["context"]["commit"] = json!(commit);
            subject_id = quality.project_report["gates"]["g0000"]["subject"]
                .as_str()
                .unwrap()
                .into();
            current.quality = if index == 30 { None } else { Some(quality) };
            current.passed = index != 30;
            write(&current, &invocation_project).unwrap();
            verify_manifest(&invocation_project).unwrap();
            samples.push(json!({"directory":invocation.root.strip_prefix(&project.reports).unwrap().to_string_lossy().replace('\\',"/"),"machine_sha256":super::sha256_file(&invocation.root.join(MACHINE_RESULT_FILE)).unwrap(),"manifest_sha256":super::sha256_file(&invocation.root.join(MANIFEST_FILE)).unwrap()}));
            keep.push(invocation);
        }
        let input = project.reports.join("query-index.json");
        // Deliberately reversed: timestamps, not input ordering, determine the query.
        samples.reverse();
        std::fs::write(
            &input,
            serde_json::to_vec(&json!({"schema":"harness-report-history/v2","samples":samples}))
                .unwrap(),
        )
        .unwrap();
        let query = crate::report_history::Query {
            last_commits: Some(30),
            ..Default::default()
        };
        let output = workspace.root.join("queried-display");
        let query_started = std::time::Instant::now();
        crate::report_history::run_query(
            &input,
            &output,
            "required",
            &subject_id,
            "coverage.line",
            &query,
        )
        .unwrap();
        let query_seconds = query_started.elapsed().as_secs_f64();
        let html = std::fs::read_to_string(output.join("history.html")).unwrap();
        let provenance: serde_json::Value =
            serde_json::from_slice(&std::fs::read(output.join("provenance.json")).unwrap())
                .unwrap();
        assert_eq!(provenance["query"]["indexed_invocations"], 31);
        assert_eq!(provenance["samples"].as_array().unwrap().len(), 30);
        assert_eq!(provenance["samples"][0]["commit"], format!("{:040x}", 1));
        assert_eq!(provenance["samples"][29]["commit"], format!("{:040x}", 30));
        assert_eq!(
            provenance["index_sha256"],
            super::sha256_file(&input).unwrap()
        );
        assert_eq!(
            provenance["html_sha256"],
            super::sha256_file(&output.join("history.html")).unwrap()
        );
        assert!(
            html.contains("quality was not collected") && html.contains("quality context commit")
        );
        assert!(html.contains("FAIL"));
        let refused = workspace.root.join("refused-query");
        let all = crate::report_history::Query {
            last_days: Some(30),
            ..Default::default()
        };
        assert!(crate::report_history::run_query(
            &input,
            &refused,
            "required",
            &subject_id,
            "coverage.line",
            &all
        )
        .unwrap_err()
        .to_string()
        .contains("exceeds 30"));
        assert!(!refused.exists());
        let original = std::fs::read(keep[0].root.join(MACHINE_RESULT_FILE)).unwrap();
        std::fs::write(keep[0].root.join(MACHINE_RESULT_FILE), b"{}").unwrap();
        assert!(crate::report_history::run_query(
            &input,
            &refused,
            "required",
            &subject_id,
            "coverage.line",
            &query
        )
        .is_err());
        assert!(!refused.exists());
        std::fs::write(keep[0].root.join(MACHINE_RESULT_FILE), original).unwrap();
        let original_index = std::fs::read(&input).unwrap();
        let mut duplicate: serde_json::Value = serde_json::from_slice(&original_index).unwrap();
        duplicate["samples"]
            .as_array_mut()
            .unwrap()
            .push(samples.last().unwrap().clone());
        std::fs::write(&input, serde_json::to_vec(&duplicate).unwrap()).unwrap();
        assert!(crate::report_history::run_query(
            &input,
            &refused,
            "required",
            &subject_id,
            "coverage.line",
            &query
        )
        .is_err());
        assert!(!refused.exists());
        std::fs::write(&input, original_index).unwrap();
        eprintln!(
            "history-query:31 real publications {:.3}s; query {:.3}s; HTML {} bytes",
            started.elapsed().as_secs_f64(),
            query_seconds,
            html.len()
        );
        if let Some(path) = std::env::var_os("HG_HISTORY_QUERY_PREVIEW") {
            std::fs::write(path,serde_json::to_vec_pretty(&json!({"html":output.join("history.html"),"input":input,"subject":subject_id,"query_seconds_debug":query_seconds,"html_bytes":html.len(),"published_inputs":31,"selected":30})).unwrap()).unwrap();
            std::mem::forget(workspace);
        }
    }
    fn crap_history_quality(index: usize, commit: &str) -> crate::verify::quality::QualityResult {
        use serde_json::json;
        let mut quality = super::quality_view::tests::fixture(1);
        let pairs = [
            ("0", "10"),
            ("40", "10"),
            ("40", "50"),
            ("50", "40"),
            ("40", "40"),
            ("10", "40"),
        ];
        let (head, base) = if index == 6 {
            ("2000000000", "4000000000")
        } else {
            pairs[index % 6]
        };
        let kind = if index >= 11 { "rational" } else { "decimal" };
        let typed = |value: &str| {
            if kind == "decimal" {
                json!({"type":kind,"value":value})
            } else {
                json!({"type":kind,"numerator":value.parse::<u64>().unwrap(),"denominator":1})
            }
        };
        let mut value = typed(head);
        if index == 12 {
            value = json!({"type":"rational","numerator":1,"denominator":3});
        }
        let limit = if index == 6 { "3000000000" } else { "30" };
        let rule = json!({"id":"required","operator":"le","limit":typed(limit),"ratchet":{"allow_legacy_debt":true,"deny_regression":true},"on_violation":"fail"});
        let (_, mut annotation) =
            harness_gate::quality::ratchet::decision(&rule, &value, Some(&typed(base))).unwrap();
        if matches!(index, 7 | 8 | 10) {
            annotation =
                harness_gate::quality::ratchet::decision(&rule, &typed("10"), Some(&typed("40")))
                    .unwrap()
                    .1;
            value = typed("10");
        }
        if index == 9 {
            value = json!({"type":"decimal","value":"9".repeat(4097)});
        }
        if index == 11 {
            value = json!({"type":"rational","numerator":1,"denominator":0});
        }
        let evidence = &mut quality.evidence[0];
        evidence["series"]["metrics"] = json!([{"name":"risk.crap","type":kind}]);
        if index == 14 {
            evidence["series"]["tool"]["version"] = json!("different");
        }
        evidence["series"]["id"] =
            json!(harness_gate::quality::evidence::series_id(&evidence["series"]).unwrap());
        evidence["metrics"] = json!([{"name":"risk.crap","value":value}]);
        evidence["context"]["commit"] = json!(if index == 8 {
            "f".repeat(40)
        } else {
            commit.into()
        });
        let gate = &mut quality.project_report["gates"]["g0000"];
        gate["record"]["context"] = evidence["context"].clone();
        gate["record"]["metric"] = json!("risk.crap");
        gate["record"]["head"] = value;
        gate["record"]["policy"] = rule;
        gate["record"]["ratchet"] = annotation;
        gate["record"]["measurement_series"]["head"] = evidence["series"]["id"].clone();
        if index == 7 {
            quality.status = "not_collected";
        }
        if index == 10 {
            gate["record"]["head"] = serde_json::Value::Null;
            gate["record"]["evidence_links"]["head"] = serde_json::Value::Null;
        }
        quality
    }
    #[test]
    fn crap_history_publishes_exact_trends_and_supplied_states() {
        use serde_json::json;
        let started = std::time::Instant::now();
        let (workspace, mut project, _first, mut invocation_project, mut current) =
            complete_invocation_fixture("crap-history");
        let mut samples = Vec::new();
        let mut keep = Vec::new();
        let mut subject = String::new();
        for index in 0..15 {
            project.invocation_input.commit = format!("{index:040x}");
            let invocation = allocate_invocation(&project).unwrap();
            write_invocation_metadata(&invocation, &project, "full", false).unwrap();
            invocation_project.reports = invocation.root.clone();
            current.invocation_id = invocation.id.clone();
            current.report_directory = invocation.root.to_string_lossy().into_owned();
            current.steps[0].invocation_id = Some(invocation.id.clone());
            current.timestamp = format!("2026-02-{:02}T00:00:00Z", index + 1);
            std::fs::write(invocation.root.join("logs/unit.log"), "complete\n").unwrap();
            let quality = crap_history_quality(index, &project.invocation_input.commit);
            subject = quality.project_report["gates"]["g0000"]["subject"]
                .as_str()
                .unwrap()
                .into();
            current.quality = Some(quality);
            write(&current, &invocation_project).unwrap();
            verify_manifest(&invocation_project).unwrap();
            samples.push(json!({"directory":invocation.root.strip_prefix(&project.reports).unwrap().to_string_lossy().replace('\\',"/"),"machine_sha256":super::sha256_file(&invocation.root.join(MACHINE_RESULT_FILE)).unwrap(),"manifest_sha256":super::sha256_file(&invocation.root.join(MANIFEST_FILE)).unwrap()}));
            keep.push(invocation);
        }
        let input = project.reports.join("crap-index.json");
        std::fs::write(
            &input,
            serde_json::to_vec(&json!({"schema":"harness-report-history/v2","samples":samples}))
                .unwrap(),
        )
        .unwrap();
        let mut previews = serde_json::Map::new();
        for (name, query, expected) in [
            (
                "decimal",
                crate::report_history::Query {
                    last_commits: Some(30),
                    ..Default::default()
                },
                6,
            ),
            (
                "rational",
                crate::report_history::Query {
                    since: Some("2026-02-13T00:00:00Z".into()),
                    ..Default::default()
                },
                2,
            ),
        ] {
            let output = workspace.root.join(format!("crap-{name}"));
            let began = std::time::Instant::now();
            crate::report_history::run_query(
                &input,
                &output,
                "required",
                &subject,
                "risk.crap",
                &query,
            )
            .unwrap();
            let html = std::fs::read_to_string(output.join("history.html")).unwrap();
            assert_eq!(html.matches("<circle ").count(), expected);
            assert!(
                html.contains("floor-quantized") && html.contains("Supplied debt states by sample")
            );
            if name == "decimal" {
                assert!(html.contains("CRAP display scale: 0 to 50,"));
                for state in [
                    "none",
                    "new",
                    "improved",
                    "regressed",
                    "unchanged",
                    "resolved",
                ] {
                    assert!(html.contains(&format!("<dd>{state}</dd>")));
                }
                for note in [
                    "chart ceiling of 1000000000",
                    "4096-character",
                    "quality context commit",
                    "quality unavailable",
                    "invalid exact CRAP",
                ] {
                    assert!(html.contains(note), "missing {note}");
                }
                assert!(html.contains(&"9".repeat(4097)));
                for sample in [7, 8, 9, 11] {
                    let entry = html
                        .split(&format!("data-ratchet-sample=\"{sample}\""))
                        .nth(1)
                        .unwrap()
                        .split("</li>")
                        .next()
                        .unwrap();
                    assert!(entry.contains("<dd>resolved</dd>"), "sample{sample}");
                }
            }
            previews.insert(name.into(),json!({"html":output.join("history.html"),"query_seconds_debug":began.elapsed().as_secs_f64(),"html_bytes":html.len()}));
        }
        // A field too large for numeric parsing still requires exact evidence agreement.
        let invocation = allocate_invocation(&project).unwrap();
        write_invocation_metadata(&invocation, &project, "full", false).unwrap();
        invocation_project.reports = invocation.root.clone();
        current.invocation_id = invocation.id.clone();
        current.report_directory = invocation.root.to_string_lossy().into_owned();
        current.steps[0].invocation_id = Some(invocation.id.clone());
        std::fs::write(invocation.root.join("logs/unit.log"), "complete\n").unwrap();
        let mut bad = crap_history_quality(9, &project.invocation_input.commit);
        bad.evidence[0]["metrics"][0]["value"]["value"] = json!("1");
        current.quality = Some(bad);
        write(&current, &invocation_project).unwrap();
        verify_manifest(&invocation_project).unwrap();
        let bad_input = project.reports.join("bad-crap-index.json");
        std::fs::write(&bad_input,serde_json::to_vec(&json!({"schema":"harness-report-history/v1","samples":[{"directory":invocation.root.strip_prefix(&project.reports).unwrap().to_string_lossy().replace('\\',"/"),"machine_sha256":super::sha256_file(&invocation.root.join(MACHINE_RESULT_FILE)).unwrap(),"manifest_sha256":super::sha256_file(&invocation.root.join(MANIFEST_FILE)).unwrap()}]})).unwrap()).unwrap();
        let refused = workspace.root.join("refused-crap");
        let error =
            crate::report_history::run(&bad_input, &refused, "required", &subject, "risk.crap")
                .unwrap_err();
        assert!(error.to_string().contains("gate value differs"), "{error}");
        assert!(!refused.exists());
        eprintln!(
            "CRAP15 publication+two queries {:.3}s",
            started.elapsed().as_secs_f64()
        );
        if let Some(path) = std::env::var_os("HG_CRAP_HISTORY_PREVIEW") {
            std::fs::write(path,serde_json::to_vec_pretty(&json!({"views":previews,"input":input,"subject":subject,"total_seconds_debug":started.elapsed().as_secs_f64()})).unwrap()).unwrap();
            std::mem::forget(workspace);
        }
    }
    #[test]
    fn retired_platform_navigation_keeps_local_locations_without_urls() {
        use serde_json::json;
        use sha2::{Digest, Sha256};
        let (workspace, _project, _invocation, mut project, mut current) =
            complete_invocation_fixture("retired-source-navigation-html");
        let source = b"fn example() {\n}\n";
        std::fs::create_dir_all(workspace.join("src")).unwrap();
        std::fs::write(workspace.join("src/file0.rs"), source).unwrap();
        for args in [
            vec!["add", "src"],
            vec!["commit", "-qm", "committed source"],
        ] {
            assert!(std::process::Command::new("git")
                .args(args)
                .current_dir(&workspace.root)
                .status()
                .unwrap()
                .success());
        }
        let commit =
            crate::utils::git::capture_readonly(&workspace.root, ["rev-parse", "HEAD"]).unwrap();
        let commit = String::from_utf8(commit.stdout).unwrap().trim().to_owned();
        project.invocation_input.commit = commit.clone();
        let templates = workspace.child("templates");
        std::fs::write(
            templates.join("verification.html"),
            include_str!("../../templates/verification.html"),
        )
        .unwrap();
        project.config.report_templates.root = Some("templates".into());
        project.config.report_templates.template = Some("templates/verification.html".into());
        // A retired non-GitHub value is accepted for compatibility. Rendering
        // must keep local locations and never construct platform navigation.
        project.config.report_templates.source_repository =
            Some("https://gitlab.example/example/project".into());
        let mut quality = super::quality_view::tests::fixture(1);
        let mut subject = quality.inputs["project"]["subjects"][0].clone();
        subject["source_sha256"] = json!(format!("{:x}", Sha256::digest(source)));
        subject["span"]["end_line"] = json!(2);
        let span = format!(
            "{}:{}–{}:{}",
            subject["span"]["start_line"],
            subject["span"]["start_column"],
            subject["span"]["end_line"],
            subject["span"]["end_column"]
        );
        let bind = |quality: &mut crate::verify::quality::QualityResult,
                    mut subject: serde_json::Value| {
            subject["id"] =
                json!(harness_gate::quality::project::subject_id("demo", &subject).unwrap());
            quality.inputs["project"]["subjects"][0] = subject.clone();
            quality.evidence[0]["subject"] = subject.clone();
            quality.project_report["gates"]["g0000"]["subject"] = subject["id"].clone();
            quality.project_report["gates"]["g0000"]["record"]["subject"] = subject;
        };
        bind(&mut quality, subject.clone());
        quality.evidence[0]["context"]["commit"] = json!(commit);
        quality.project_report["gates"]["g0000"]["record"]["context"]["commit"] = json!(commit);
        current.passed = false;
        let copy = |quality: &crate::verify::quality::QualityResult| {
            let mut result = super::quality_view::tests::fixture(1);
            result.inputs = quality.inputs.clone();
            result.evidence = quality.evidence.clone();
            result.project_report = quality.project_report.clone();
            result
        };
        current.quality = Some(copy(&quality));
        // Later worktree edits do not change the retained local location.
        std::fs::write(workspace.join("src/file0.rs"), b"dirty\n").unwrap();
        write(&current, &project).unwrap();
        verify_manifest(&project).unwrap();
        let html_path = project.reports.join("test_result.html");
        let html = std::fs::read_to_string(&html_path).unwrap();
        let readable = html.replace("&#x2F;", "/");
        assert!(readable.contains("data-path=\"src/file0.rs\""));
        assert!(readable.contains(&span), "missing local span {span}");
        assert!(!html.contains("class=\"source-link\""));
        assert!(!readable.contains("/blob/"));
        assert!(!html.contains("gitlab.example") && !html.contains("github.com"));
        let machine: serde_json::Value = serde_json::from_slice(
            &std::fs::read(project.reports.join(MACHINE_RESULT_FILE)).unwrap(),
        )
        .unwrap();
        assert_eq!(machine["passed"], false);
        assert_eq!(machine["evidence_complete"], true);
        // Retained tamper/edge coverage: malformed or inconsistent evidence
        // still renders the supplied outcome and never invents navigation.
        for case in 0..9 {
            let mut bad = copy(&quality);
            match case {
                0 => bad.status = "measurement_error",
                1 => bad.status = "not_collected",
                2 => {
                    bad.project_report["gates"]["g0000"]["record"]["context"]["commit"] =
                        json!("b".repeat(40))
                }
                3 => {
                    bad.evidence[0]["context"]["commit"] = json!("b".repeat(40));
                    bad.project_report["gates"]["g0000"]["record"]["context"]["commit"] =
                        json!("b".repeat(40));
                }
                4 => {
                    let mut s = subject.clone();
                    s["source_sha256"] = json!("a".repeat(64));
                    bind(&mut bad, s);
                }
                5 => {
                    let mut s = subject.clone();
                    s["span"]["end_line"] = json!(999);
                    bind(&mut bad, s);
                }
                6 => {
                    let mut s = subject.clone();
                    s.as_object_mut().unwrap().remove("span");
                    bind(&mut bad, s);
                }
                7 => {
                    let duplicate = bad.evidence[0].clone();
                    bad.evidence.as_array_mut().unwrap().push(duplicate);
                }
                _ => {
                    bad.project_report["gates"]["g0000"]["record"]["subject"]["path"] =
                        json!("javascript:alert(1)")
                }
            }
            current.quality = Some(bad);
            let refused = configured_html(&current, &project).unwrap().unwrap();
            assert!(!refused.contains("class=\"source-link\""), "case {case}");
            assert!(
                !refused.replace("&#x2F;", "/").contains("/blob/"),
                "case {case}"
            );
            assert!(refused.contains("data-component=") && refused.contains("supplied outcome"));
        }
        // Clearing the retired setting changes nothing about local locations.
        current.quality = Some(quality);
        project.config.report_templates.source_repository = None;
        let without = configured_html(&current, &project).unwrap().unwrap();
        assert!(without
            .replace("&#x2F;", "/")
            .contains("data-path=\"src/file0.rs\""));
        assert!(!without.contains("class=\"source-link\""));
        if let Some(path) = std::env::var_os("HG_SOURCE_LINK_PREVIEW") {
            std::fs::write(
                path,
                serde_json::to_vec_pretty(
                    &json!({"html":html_path,"commit":commit,"platform_links":0,"passed":false}),
                )
                .unwrap(),
            )
            .unwrap();
            std::mem::forget(workspace);
        }
    }
    #[test]
    fn automatic_history_archive_survives_original_retention_and_recovers_index() {
        use serde_json::json;
        let (workspace, mut project, invocation, mut publication, mut current) =
            complete_invocation_fixture("automatic-history");
        project.config.report_history.archive = Some(".harness-gate/history".into());
        publication.config.report_history = project.config.report_history.clone();
        project.invocation_input.commit = "a".repeat(40);
        publication.invocation_input.commit = project.invocation_input.commit.clone();
        let metadata_path = invocation.root.join("invocation.json");
        let mut metadata: serde_json::Value =
            serde_json::from_slice(&std::fs::read(&metadata_path).unwrap()).unwrap();
        metadata["commit"] = json!(project.invocation_input.commit);
        std::fs::write(&metadata_path, serde_json::to_vec(&metadata).unwrap()).unwrap();
        current.passed = false;
        current.quality = Some(super::quality_view::tests::fixture(1));
        let subject = current.quality.as_ref().unwrap().project_report["gates"]["g0000"]["subject"]
            .as_str()
            .unwrap()
            .to_owned();
        write(&current, &publication).unwrap();
        let archive = workspace.join(".harness-gate/history");
        let index = archive.join("index.json");
        let original_index = std::fs::read(&index).unwrap();
        let ignored = crate::utils::git::capture_readonly(
            &workspace.root,
            ["check-ignore", ".harness-gate/history/index.json"],
        )
        .unwrap();
        assert!(ignored.status.success());
        crate::report_history::record(&publication).unwrap();
        assert_eq!(std::fs::read(&index).unwrap(), original_index);
        let entries: serde_json::Value = serde_json::from_slice(&original_index).unwrap();
        assert_eq!(entries["samples"].as_array().unwrap().len(), 1);
        let copy = archive.join(entries["samples"][0]["directory"].as_str().unwrap());
        assert_eq!(
            std::fs::read(copy.join(MACHINE_RESULT_FILE)).unwrap(),
            std::fs::read(publication.reports.join(MACHINE_RESULT_FILE)).unwrap()
        );
        let archived: serde_json::Value =
            serde_json::from_slice(&std::fs::read(copy.join(MACHINE_RESULT_FILE)).unwrap())
                .unwrap();
        assert_eq!(archived["passed"], false);
        assert_eq!(archived["evidence_complete"], true);
        // Simulate the original invocation being removed by its normal retention owner.
        std::fs::remove_dir_all(&invocation.root).unwrap();
        let next = allocate_invocation(&project).unwrap();
        write_invocation_metadata(&next, &project, "full", false).unwrap();
        publication.reports = next.root.clone();
        current.invocation_id = next.id.clone();
        current.report_directory = next.root.to_string_lossy().into_owned();
        current.steps[0].invocation_id = Some(next.id.clone());
        std::fs::write(next.root.join("logs/unit.log"), b"second\n").unwrap();
        write(&current, &publication).unwrap();
        let both = std::fs::read(&index).unwrap();
        assert_eq!(
            serde_json::from_slice::<serde_json::Value>(&both).unwrap()["samples"]
                .as_array()
                .unwrap()
                .len(),
            2
        );
        // A complete snapshot published before an index interruption is recovered.
        std::fs::write(&index, &original_index).unwrap();
        crate::report_history::record(&publication).unwrap();
        assert_eq!(std::fs::read(&index).unwrap(), both);
        let output = workspace.join("archive-view");
        crate::report_history::run_query(
            &index,
            &output,
            "required",
            &subject,
            "coverage.line",
            &crate::report_history::Query {
                last_commits: Some(30),
                ..Default::default()
            },
        )
        .unwrap();
        assert!(std::fs::read_to_string(output.join("history.html"))
            .unwrap()
            .contains("<td>fail</td>"));
        let dashboard = workspace.join("archive-dashboard");
        crate::report_history::dashboard(
            &index,
            &dashboard,
            &crate::report_history::SelectionFilter::default(),
            &crate::report_history::Query::default(),
        )
        .unwrap();
        let html = std::fs::read_to_string(dashboard.join("dashboard.html")).unwrap();
        assert!(html.contains("<dd>FAIL</dd>"));
        assert_eq!(html.matches("class=\"history-series\"").count(), 1);
        assert!(!html.contains("class=\"source-link\""));
        let provenance: serde_json::Value =
            serde_json::from_slice(&std::fs::read(dashboard.join("provenance.json")).unwrap())
                .unwrap();
        // Repeated invocations of one exact commit select the latest observation.
        assert_eq!(provenance["samples"].as_array().unwrap().len(), 1);
        assert_eq!(provenance["latest_core_status"], "FAIL");
        assert_eq!(std::fs::read(&index).unwrap(), both);
        // A corrupt prior snapshot cannot be silently re-pinned or dropped.
        std::fs::write(copy.join("logs/unit.log"), b"tampered").unwrap();
        assert!(crate::report_history::record(&publication).is_err());
        assert_eq!(std::fs::read(&index).unwrap(), both);
        std::fs::write(copy.join("logs/unit.log"), b"complete\n").unwrap();
        // Rewriting a previously indexed invocation is a conflict, even if complete.
        current.passed = true;
        let error = write(&current, &publication).unwrap_err();
        assert!(format!("{error:#}").contains("invocation changed"));
        assert_eq!(std::fs::read(&index).unwrap(), both);
        verify_manifest(&publication).unwrap();
        if let Some(path) = std::env::var_os("HG_ARCHIVE_PREVIEW") {
            std::fs::write(
                path,
                serde_json::to_vec_pretty(
                    &json!({"index":index,"html":output.join("history.html"),"dashboard":dashboard.join("dashboard.html"),"snapshots":2}),
                )
                .unwrap(),
            )
            .unwrap();
            std::mem::forget(workspace);
        }
    }
    #[test]
    fn dashboard_combines_current_hotspots_trends_and_preserved_fail() {
        use serde_json::json;
        let (workspace, mut project, _first, mut publication, mut current) =
            complete_invocation_fixture("dashboard");
        let mut samples = Vec::new();
        let mut keep = Vec::new();
        current.passed = false;
        for i in 0..3 {
            project.invocation_input.commit = format!("{i:040x}");
            let invocation = allocate_invocation(&project).unwrap();
            write_invocation_metadata(&invocation, &project, "full", false).unwrap();
            publication.reports = invocation.root.clone();
            current.invocation_id = invocation.id.clone();
            current.report_directory = invocation.root.to_string_lossy().into_owned();
            current.steps[0].invocation_id = Some(invocation.id.clone());
            current.timestamp = format!("2026-01-{:02}T00:00:00Z", i + 1);
            std::fs::write(invocation.root.join("logs/unit.log"), b"complete\n").unwrap();
            let mut quality =
                super::quality_view::tests::combined_fixture(3, &project.invocation_input.commit);
            if i == 1 {
                quality.status = "measurement_error";
            }
            current.quality = Some(quality);
            write(&current, &publication).unwrap();
            samples.push(json!({"directory":invocation.root.strip_prefix(&project.reports).unwrap().to_string_lossy().replace('\\',"/"),"machine_sha256":super::sha256_file(&invocation.root.join(MACHINE_RESULT_FILE)).unwrap(),"manifest_sha256":super::sha256_file(&invocation.root.join(MANIFEST_FILE)).unwrap()}));
            keep.push(invocation);
        }
        let input = project.reports.join("dashboard-index.json");
        let original =
            serde_json::to_vec(&json!({"schema":"harness-report-history/v2","samples":samples}))
                .unwrap();
        std::fs::write(&input, &original).unwrap();
        let output = workspace.join("dashboard-view");
        let filter = crate::report_history::SelectionFilter::default();
        let query = crate::report_history::Query::default();
        use clap::Parser;
        let cli = crate::cli::Cli::try_parse_from([
            "harness-gate",
            "report-dashboard",
            "--input",
            input.to_str().unwrap(),
            "--output",
            output.to_str().unwrap(),
            "--last-commits",
            "3",
        ])
        .unwrap();
        crate::app::run_cli(cli).unwrap();
        let html = std::fs::read_to_string(output.join("dashboard.html")).unwrap();
        assert_eq!(html.matches("class=\"history-series\"").count(), 3);
        assert!(html.contains("Quality dashboard") && html.contains("Not comparable"));
        assert!(html.contains("quality unavailable or not collected"));
        assert!(html.contains("hotspot-panel") && html.contains("Highest reported CRAP"));
        assert_eq!(html.matches("<!doctype html>").count(), 1);
        assert!(html.contains("<dd>FAIL</dd>"));
        let provenance: serde_json::Value =
            serde_json::from_slice(&std::fs::read(output.join("provenance.json")).unwrap())
                .unwrap();
        assert_eq!(provenance["latest_core_status"], "FAIL");
        assert_eq!(provenance["samples"].as_array().unwrap().len(), 3);
        assert_eq!(
            provenance["html"]["sha256"],
            super::sha256_file(&output.join("dashboard.html")).unwrap()
        );
        assert_eq!(std::fs::read_dir(&output).unwrap().count(), 2);
        assert!(crate::report_history::dashboard(&input, &output, &filter, &query).is_err());
        assert_eq!(std::fs::read(&input).unwrap(), original);
        let machine = keep[0].root.join(MACHINE_RESULT_FILE);
        let before = std::fs::read(&machine).unwrap();
        std::fs::write(&machine, b"{}").unwrap();
        let refused = workspace.join("refused-dashboard");
        assert!(crate::report_history::dashboard(
            &input,
            &refused,
            &filter,
            &crate::report_history::Query {
                last_commits: Some(2),
                ..Default::default()
            }
        )
        .is_err());
        assert!(!refused.exists());
        std::fs::write(&machine, before).unwrap();
        if let Some(path) = std::env::var_os("HG_DASHBOARD_PREVIEW") {
            std::fs::write(path,serde_json::to_vec_pretty(&json!({"html":output.join("dashboard.html"),"input":input,"provenance":output.join("provenance.json"),"series":3,"reports":3})).unwrap()).unwrap();
            std::mem::forget(workspace);
        }
    }

    #[test]
    fn two_phase_publication_never_leaves_pass_presentations_when_evidence_or_control_fails() {
        // Case 1: missing required log on a PASS report with HTML + JUnit configured.
        let (workspace, _project, invocation, mut project, current) =
            complete_invocation_fixture("two-phase-missing-log");
        let templates = workspace.root.join("templates");
        std::fs::create_dir_all(&templates).unwrap();
        std::fs::write(templates.join("report.html"), "<p>{{ summary }}</p>").unwrap();
        project.config.report_templates.root = Some("templates".into());
        project.config.report_templates.template = Some("templates/report.html".into());
        project.config.report_templates.junit = Some("junit.xml".into());
        std::fs::remove_file(invocation.root.join("logs/unit.log")).unwrap();

        let err = write(&current, &project).expect_err("missing log must fail publication");
        assert!(format!("{err:#}").contains("EVIDENCE_MISSING"), "{err:#}");
        assert_incomplete_result(&project);
        assert!(!invocation.root.join("test_result.html").exists());
        assert!(!invocation.root.join("junit.xml").exists());
        assert!(!invocation.root.join(MANIFEST_FILE).exists());
        let md = std::fs::read_to_string(invocation.root.join("test_result.md")).unwrap();
        assert!(md.contains("TEST_SUMMARY: FAIL"), "{md}");
        assert!(!md.contains("TEST_SUMMARY: PASS"), "{md}");

        // Case 2: malformed HTML on a PASS report must NOT leave TEST_SUMMARY: PASS in markdown.
        let (workspace2, _project2, invocation2, mut project2, current2) =
            complete_invocation_fixture("two-phase-bad-html-pass");
        let templates2 = workspace2.root.join("templates");
        std::fs::create_dir_all(&templates2).unwrap();
        std::fs::write(templates2.join("report.html"), "{{").unwrap();
        project2.config.report_templates.root = Some("templates".into());
        project2.config.report_templates.template = Some("templates/report.html".into());
        project2.config.report_templates.junit = Some("junit.xml".into());

        let err2 = write(&current2, &project2).expect_err("bad template must fail");
        assert!(format!("{err2:#}").contains("HTML"), "{err2:#}");
        assert_incomplete_result(&project2);
        assert!(!invocation2.root.join("test_result.html").exists());
        assert!(!invocation2.root.join("junit.xml").exists());
        let md2 = std::fs::read_to_string(invocation2.root.join("test_result.md")).unwrap();
        assert!(md2.contains("TEST_SUMMARY: FAIL"), "{md2}");
        assert!(!md2.contains("TEST_SUMMARY: PASS"), "{md2}");

        // Case 3: control-file failure during Phase 2 rolls back misleading PASS HTML/JUnit/MD.
        let (workspace3, _project3, invocation3, mut project3, current3) =
            complete_invocation_fixture("two-phase-control-fail");
        let templates3 = workspace3.root.join("templates");
        std::fs::create_dir_all(&templates3).unwrap();
        std::fs::write(templates3.join("report.html"), "<p>{{ summary }}</p>").unwrap();
        project3.config.report_templates.root = Some("templates".into());
        project3.config.report_templates.template = Some("templates/report.html".into());
        project3.config.report_templates.junit = Some("junit.xml".into());
        std::fs::create_dir(invocation3.root.join(MANIFEST_FILE)).unwrap();

        assert!(write(&current3, &project3).is_err());
        assert_incomplete_result(&project3);
        assert!(!invocation3.root.join("test_result.html").exists());
        assert!(!invocation3.root.join("junit.xml").exists());
        let md3 = std::fs::read_to_string(invocation3.root.join("test_result.md")).unwrap();
        assert!(md3.contains("TEST_SUMMARY: FAIL"), "{md3}");
        assert!(!md3.contains("TEST_SUMMARY: PASS"), "{md3}");
    }

    #[test]
    fn frozen_late_cancellation_and_quality_block_project_consistently_across_all_formats() {
        let (workspace, _project, invocation, mut project, mut current) =
            complete_invocation_fixture("frozen-late-cancel-all-formats");
        let templates = workspace.root.join("templates");
        std::fs::create_dir_all(&templates).unwrap();
        std::fs::write(
            templates.join("report.html"),
            "<status>{{ report.status }}</status><summary>{{ summary }}</summary>",
        )
        .unwrap();
        project.config.report_templates.root = Some("templates".into());
        project.config.report_templates.template = Some("templates/report.html".into());
        project.config.report_templates.junit = Some("junit.xml".into());

        // Last step passed, quality present, late cancellation frozen at decision boundary.
        current.passed = false;
        current.verdict = Some(crate::verify::VerdictFacts {
            all_required_satisfied: false,
            any_waived: false,
            any_cancelled: true,
        });
        current.quality = Some(crate::verify::quality::QualityResult {
            schema: "quality-verification/v1",
            status: "pass",
            phase: "complete",
            error: None,
            selection: serde_json::Value::Null,
            inputs: serde_json::Value::Null,
            evidence: serde_json::Value::Null,
            baseline: serde_json::Value::Null,
            project_report: serde_json::Value::Null,
            project_report_path: None,
            output: None,
            formats: Default::default(),
            evaluation_time: None,
            participation: serde_json::json!({"profile": "full"}),
            full_quality_status: "pass",
            producers: serde_json::Value::Null,
            runtime: serde_json::Value::Null,
        });

        let outcome =
            write(&current, &project).expect("late cancel with complete evidence publishes");
        assert_eq!(outcome.status, "CANCELLED");
        assert!(outcome.evidence_complete);
        verify_manifest(&project).expect("late cancel manifest verifies");

        let json: serde_json::Value = serde_json::from_slice(
            &std::fs::read(invocation.root.join(MACHINE_RESULT_FILE)).unwrap(),
        )
        .unwrap();
        assert_eq!(json["status"], "CANCELLED");
        assert_eq!(json["passed"], false);
        assert_eq!(json["evidence_complete"], true);

        let md = std::fs::read_to_string(invocation.root.join("test_result.md")).unwrap();
        assert!(md.contains("TEST_SUMMARY: CANCELLED"), "{md}");
        assert!(
            md.contains("- PASS: unit tests"),
            "must not forge failed step: {md}"
        );

        let html = std::fs::read_to_string(invocation.root.join("test_result.html")).unwrap();
        assert_eq!(
            html,
            "<status>CANCELLED</status><summary>CANCELLED</summary>"
        );

        let junit_xml = std::fs::read_to_string(invocation.root.join("junit.xml")).unwrap();
        assert!(junit_xml.contains("status=\"CANCELLED\""), "{junit_xml}");
        assert!(
            junit_xml.contains("failures=\"0\""),
            "must not fabricate failed steps: {junit_xml}"
        );
        assert!(
            junit_xml.contains("<property name=\"harness-gate.status\" value=\"CANCELLED\"/>"),
            "{junit_xml}"
        );

        // Hard fail + cancelled step: complete evidence -> CANCELLED, real failure kept, STEP_CANCELLED stripped.
        let mut mixed = current;
        mixed.verdict = Some(crate::verify::VerdictFacts {
            all_required_satisfied: false,
            any_waived: false,
            any_cancelled: true,
        });
        mixed.steps[0].passed = false;
        mixed.steps[0].detail = Some("exit code 2".into());
        mixed.steps[0].failure_code = Some(crate::failure::FailureCode::StepFailed);
        let mut cancelled_step = mixed.steps[0].clone();
        cancelled_step.step_id = Some("unit.cancelled".into());
        cancelled_step.label = "cancelled worker".into();
        cancelled_step.cancelled = true;
        cancelled_step.detail = Some("cancelled by signal".into());
        cancelled_step.failure_code = Some(crate::failure::FailureCode::StepCancelled);
        mixed.steps.push(cancelled_step);
        let mixed_json = serde_json::to_value(machine_result(&mixed)).unwrap();
        assert_eq!(mixed_json["status"], "CANCELLED");
        assert_eq!(mixed_json["failures"].as_array().unwrap().len(), 1);
        assert_eq!(mixed_json["failures"][0]["code"], "STEP_FAILED");
        let mixed_md = markdown(&mixed);
        assert!(
            mixed_md.contains("- CANCELLED: cancelled worker"),
            "{mixed_md}"
        );
        assert!(mixed_md.contains("TEST_SUMMARY: CANCELLED"), "{mixed_md}");
        let mixed_junit = junit(&mixed);
        assert!(
            mixed_junit.contains("status=\"CANCELLED\""),
            "{mixed_junit}"
        );
        assert!(mixed_junit.contains("type=\"CANCELLED\""), "{mixed_junit}");

        // Quality-only block: steps pass, top-level FAIL expressed via suite attribute + property.
        let mut quality_only = report();
        quality_only.passed = false;
        quality_only.steps[0].passed = true;
        quality_only.steps[0].step_id = Some("unit.tests".into());
        quality_only.steps[0].detail = None;
        quality_only.verdict = Some(crate::verify::VerdictFacts {
            all_required_satisfied: false,
            any_waived: false,
            any_cancelled: false,
        });
        let q_junit = junit(&quality_only);
        assert!(
            q_junit.contains("tests=\"1\" failures=\"0\" skipped=\"0\" status=\"FAIL\""),
            "{q_junit}"
        );
        assert!(
            q_junit.contains("<property name=\"harness-gate.status\" value=\"FAIL\"/>"),
            "{q_junit}"
        );
    }

    #[test]
    fn post_finalization_archive_and_mirror_failures_preserve_verified_evidence() {
        // Inject post-finalization history archive failure: configure an archive path backed by a regular file.
        let (_workspace, legacy_project, invocation, mut invocation_project, current) =
            complete_invocation_fixture("post-finalization-archive-fail");
        invocation_project.config.report_history.archive = Some("blocked-history".into());
        std::fs::write(
            legacy_project.root.join("blocked-history"),
            b"not-a-directory",
        )
        .unwrap();

        let err = write(&current, &invocation_project)
            .expect_err("history archive failure must be reported");
        assert!(
            format!("{err:#}").contains("completed report preserved (status=PASS)"),
            "{err:#}"
        );
        // The completed invocation evidence remains intact and verifiable!
        super::verify_manifest_at(&invocation.root)
            .expect("verified invocation evidence must survive history archive failure");
        let machine: serde_json::Value = serde_json::from_slice(
            &std::fs::read(invocation.root.join(MACHINE_RESULT_FILE)).unwrap(),
        )
        .unwrap();
        assert_eq!(machine["status"], "PASS");
        assert_eq!(machine["evidence_complete"], true);

        // Inject legacy mirror failure: pre-create legacy `test_result.json` as a directory.
        std::fs::create_dir_all(legacy_project.reports.join("test_result.json")).unwrap();
        let mirror_err = super::mirror_legacy_outputs(&invocation_project, &legacy_project)
            .expect_err("mirror failure must fail");
        assert!(
            format!("{mirror_err:#}").contains("mirror legacy report"),
            "{mirror_err:#}"
        );
        super::verify_manifest_at(&invocation.root)
            .expect("verified invocation evidence must survive mirror failure");
    }

    #[test]
    fn publish_report_and_compat_serialization_preserve_incomplete_and_mirror_failure_semantics() {
        // Case 1: failed run with missing required log returns Ok(()), marks both on-disk
        // and compat-serialized JSON as evidence_complete=false, and avoids completed wording.
        let (_workspace, legacy_project, invocation, invocation_project, mut current) =
            complete_invocation_fixture("publish-incomplete-failed-compat");
        current.passed = false;
        current.steps[0].passed = false;
        current.steps[0].detail = Some("exit code 1".into());
        std::fs::remove_file(invocation.root.join("logs/unit.log")).unwrap();

        let mut progress = crate::ui::Progress::new(1);
        super::super::publish_report(
            &mut current,
            &invocation_project,
            &legacy_project,
            &mut progress,
        )
        .expect("already failed run with missing log does not raise a second error");
        assert!(!current.passed);
        assert!(!invocation.root.join(MANIFEST_FILE).exists());

        let disk_json: serde_json::Value = serde_json::from_slice(
            &std::fs::read(invocation.root.join(MACHINE_RESULT_FILE)).unwrap(),
        )
        .unwrap();
        let compat_bytes =
            serde_json::to_vec_pretty(&current).expect("serialize report like compat.rs");
        let compat_json: serde_json::Value = serde_json::from_slice(&compat_bytes).unwrap();
        assert_eq!(disk_json["evidence_complete"], false);
        assert_eq!(disk_json["status"], "FAIL");
        assert_eq!(compat_json["evidence_complete"], false);
        assert_eq!(compat_json["status"], "FAIL");
        assert_eq!(compat_json, disk_json);

        // Case 2: mirror failure after an incomplete failed run must NOT claim "completed invocation".
        let (_ws2, legacy2, inv2, inv_proj2, mut current2) =
            complete_invocation_fixture("publish-incomplete-mirror-fail");
        current2.passed = false;
        current2.steps[0].passed = false;
        std::fs::remove_file(inv2.root.join("logs/unit.log")).unwrap();
        std::fs::create_dir_all(legacy2.reports.join("test_result.json")).unwrap();
        let mut progress2 = crate::ui::Progress::new(1);
        let err = super::super::publish_report(&mut current2, &inv_proj2, &legacy2, &mut progress2)
            .expect_err("legacy mirror failure must surface");
        let message = format!("{err:#}");
        assert!(message.contains("incomplete invocation"), "{message}");
        assert!(!message.contains("completed invocation"), "{message}");
        let compat2: serde_json::Value = serde_json::to_value(&current2).unwrap();
        assert_eq!(compat2["evidence_complete"], false);

        // Case 3: mirror failure after a complete run retains "completed invocation" and verified manifest.
        let (_ws3, legacy3, inv3, inv_proj3, mut current3) =
            complete_invocation_fixture("publish-complete-mirror-fail");
        std::fs::create_dir_all(legacy3.reports.join("test_result.json")).unwrap();
        let mut progress3 = crate::ui::Progress::new(1);
        let err3 =
            super::super::publish_report(&mut current3, &inv_proj3, &legacy3, &mut progress3)
                .expect_err("legacy mirror failure must surface");
        let message3 = format!("{err3:#}");
        assert!(
            message3.contains("completed invocation") && message3.contains("status=PASS"),
            "{message3}"
        );
        super::verify_manifest_at(&inv3.root)
            .expect("complete invocation remains verifiable after mirror failure");
        let compat3: serde_json::Value = serde_json::to_value(&current3).unwrap();
        assert_eq!(compat3["evidence_complete"], true);
        assert_eq!(compat3["status"], "PASS");
    }
}
