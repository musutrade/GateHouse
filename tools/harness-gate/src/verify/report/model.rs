use super::*;
use gatehouse_verified_kernels::evidence::{
    combine_evidence_verdict, evidence_is_complete, EvidenceVerdict,
};

#[derive(Debug, Serialize)]
pub(super) struct MachineResult {
    pub(super) schema_version: &'static str,
    pub(super) invocation_id: String,
    pub(super) executor_version: String,
    pub(super) report_directory: String,
    pub(super) timestamp: String,
    pub(super) profile: String,
    pub(super) input_mode: String,
    pub(super) project_identity: String,
    pub(super) source_identity: String,
    pub(super) execution_root: String,
    pub(super) configuration_digest: String,
    pub(super) identities: serde_json::Value,
    pub(super) scope: crate::scope::ScopeResult,
    pub(super) services: Vec<MachineService>,
    pub(super) steps: Vec<MachineStep>,
    pub(super) skipped_steps: Vec<MachineSkippedStep>,
    pub(super) warnings: Vec<MachineWarning>,
    pub(super) failures: Vec<MachineFailure>,
    pub(super) artifacts: Vec<MachineArtifact>,
    pub(super) evidence_complete: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) quality: Option<serde_json::Value>,
    /// Kept for consumers of the pre-schema report while `status` is adopted.
    pub(super) passed: bool,
    pub(super) status: &'static str,
}

#[derive(Debug, Serialize)]
pub(super) struct MachineStep {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) cache: Option<crate::process::CacheEvidence>,
    pub(super) step_id: Option<String>,
    pub(super) invocation_id: Option<String>,
    pub(super) label: String,
    pub(super) passed: bool,
    pub(super) status: &'static str,
    pub(super) timed_out: bool,
    pub(super) cancelled: bool,
    pub(super) duration_ms: u128,
    pub(super) log: String,
    pub(super) detail: Option<String>,
    pub(super) failure_code: Option<String>,
    pub(super) waived: bool,
    pub(super) waiver: Option<crate::process::WaiverEvidence>,
    pub(super) runner: Option<crate::process::RunnerExecution>,
    pub(super) attempts: Vec<MachineAttempt>,
    pub(super) retry_count: u32,
    pub(super) flaky: bool,
    pub(super) retry_class: Option<String>,
    pub(super) parser: Option<MachineParser>,
}

#[derive(Debug, Serialize)]
pub(super) struct MachineParser {
    pub(super) mode: String,
    pub(super) version: u32,
    pub(super) observed: usize,
    pub(super) minimum: usize,
    pub(super) complete: bool,
}

#[derive(Debug, Serialize)]
pub(super) struct MachineAttempt {
    pub(super) attempt: u32,
    pub(super) status: &'static str,
    pub(super) started_at: Option<String>,
    pub(super) finished_at: Option<String>,
    pub(super) duration_ms: u128,
    pub(super) timed_out: bool,
    pub(super) cancelled: bool,
    pub(super) log: String,
    pub(super) detail: Option<String>,
}

#[derive(Debug, Serialize)]
pub(super) struct MachineSkippedStep {
    pub(super) id: String,
    pub(super) label: String,
    pub(super) status: &'static str,
    pub(super) reason: String,
}

#[derive(Debug, Serialize)]
pub(super) struct MachineWarning {
    pub(super) code: String,
    pub(super) message: String,
}

#[derive(Debug, Clone, Serialize)]
pub(super) struct MachineFailure {
    pub(super) step_id: Option<String>,
    pub(super) code: String,
    pub(super) message: String,
}

#[derive(Debug, Serialize)]
pub(super) struct MachineArtifact {
    pub(super) path: String,
    pub(super) kind: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) invocation_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) step_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) size_bytes: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) sha256: Option<String>,
}

#[derive(Debug, Serialize)]
pub(super) struct MachineService {
    pub(super) id: String,
    pub(super) status: &'static str,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) struct ArtifactManifest {
    pub(super) schema_version: String,
    pub(super) invocation_id: String,
    pub(super) generated_at: String,
    pub(super) artifacts: Vec<ManifestArtifact>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) struct ArtifactRegistry {
    pub(super) schema_version: String,
    pub(super) invocation_id: String,
    pub(super) artifacts: Vec<ArtifactBinding>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub(super) struct ArtifactBinding {
    pub(super) invocation_id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) step_id: Option<String>,
    pub(super) kind: String,
    pub(super) path: String,
    pub(super) size_bytes: u64,
    pub(super) sha256: String,
}

#[derive(Debug, Clone)]
pub(super) struct EvidenceAssessment {
    pub(super) bindings: Vec<ArtifactBinding>,
    pub(super) failures: Vec<MachineFailure>,
    pub(super) complete_verdict: bool,
}

impl EvidenceAssessment {
    pub(super) fn from_verdict(
        bindings: Vec<ArtifactBinding>,
        failures: Vec<MachineFailure>,
        verdict: EvidenceVerdict,
    ) -> Self {
        Self {
            bindings,
            failures,
            complete_verdict: evidence_is_complete(verdict),
        }
    }

    pub(super) fn incomplete(
        bindings: Vec<ArtifactBinding>,
        failures: Vec<MachineFailure>,
    ) -> Self {
        Self::from_verdict(bindings, failures, EvidenceVerdict::Incomplete)
    }

    pub(super) fn complete(&self) -> bool {
        let assessed = if self.complete_verdict {
            EvidenceVerdict::Complete
        } else {
            EvidenceVerdict::Incomplete
        };
        let failures_verdict = if self.failures.is_empty() {
            EvidenceVerdict::Complete
        } else {
            EvidenceVerdict::Incomplete
        };
        evidence_is_complete(combine_evidence_verdict(assessed, failures_verdict))
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub(super) struct ManifestArtifact {
    pub(super) path: String,
    pub(super) kind: String,
    pub(super) size_bytes: u64,
    pub(super) sha256: String,
}

#[derive(Debug, Deserialize)]
pub(super) struct MachineResultHeader {
    pub(super) schema_version: String,
}

#[derive(Debug, Deserialize)]
pub(super) struct InvocationMetadataRecord {
    pub(super) invocation_id: String,
    pub(super) input_mode: String,
    pub(super) project_identity: String,
    pub(super) source_identity: String,
    pub(super) execution_root: String,
    pub(super) configuration_digest: String,
}

#[derive(Debug, Deserialize)]
pub(super) struct MachineResultEvidence {
    pub(super) schema_version: String,
    pub(super) invocation_id: String,
    pub(super) evidence_complete: bool,
    pub(super) status: String,
    pub(super) artifacts: Vec<MachineArtifactEvidence>,
}

#[derive(Debug, Deserialize)]
pub(super) struct MachineArtifactEvidence {
    pub(super) path: String,
    pub(super) kind: String,
    pub(super) invocation_id: Option<String>,
    pub(super) step_id: Option<String>,
    pub(super) size_bytes: Option<u64>,
    pub(super) sha256: Option<String>,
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
pub(in crate::verify) struct PublicationOutcome {
    pub status: &'static str,
    pub evidence_complete: bool,
    pub machine_result: serde_json::Value,
    pub verified_artifacts: BTreeMap<String, VerifiedArtifact>,
}

#[derive(Debug)]
pub(in crate::verify) enum WriteOutcome {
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
pub(super) struct WriteCoreError {
    pub(super) machine_result: Option<serde_json::Value>,
    pub(super) error: anyhow::Error,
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

pub(super) fn machine_result(report: &VerificationReport) -> MachineResult {
    let mut artifacts = Vec::new();
    let mut evidence_complete = true;
    let mut failures = Vec::new();
    if let Some(quality) = &report.quality {
        if !quality.passed() {
            failures.push(MachineFailure {
                step_id: None,
                code: FailureCode::QualityBlocked.to_string(),
                message: crate::verify::quality::diagnostics(quality),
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

pub(super) fn machine_result_with_assessment(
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

pub(super) fn ensure_supported_machine_result(raw: &[u8]) -> Result<()> {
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

pub(super) fn validate_wire_failure_code(value: Option<&Value>, path: &str) -> Result<()> {
    match value {
        None | Some(Value::Null) => Ok(()),
        Some(Value::String(code)) if FailureCode::try_from(code.as_str()).is_ok() => Ok(()),
        Some(Value::String(code)) => bail!("unknown failure code at {path}: {code:?}"),
        Some(_) => bail!("failure code at {path} must be a string or null"),
    }
}

pub(super) fn validate_wire_retry_class(value: Option<&Value>, path: &str) -> Result<()> {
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

pub(super) fn task_status(step: &crate::process::TaskResult) -> &'static str {
    step_outcome_label(&step_outcome(step))
}

pub(super) fn failure_code(step: &crate::process::TaskResult) -> FailureCode {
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

pub(super) fn format_failures(failures: &[MachineFailure]) -> String {
    failures
        .iter()
        .map(|failure| format!("{}: {}", failure.code, redact_text(&failure.message)))
        .collect::<Vec<_>>()
        .join("; ")
}
