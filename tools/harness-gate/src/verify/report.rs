mod evidence;
mod model;
mod presentation;
mod quality_view;
mod rendering;
mod retention;
mod storage;

pub(crate) use evidence::verify_manifest_at;
use evidence::*;
pub(crate) use model::VerifiedArtifact;
use model::*;
pub(super) use model::{PublicationOutcome, WriteOutcome};
pub(crate) use presentation::dashboard_document;
use presentation::*;
pub(super) use presentation::{
    allocate_invocation, invocation_relative_path, mirror_legacy_outputs,
    write_invocation_metadata, write_invocation_metadata_with_request, Invocation,
};
use retention::*;
use storage::*;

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
use gatehouse_verified_kernels::evidence::{decide_evidence_complete, evidence_is_complete};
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
    if !evidence_is_complete(decide_evidence_complete(
        assessment.complete(),
        assessment.complete(),
        assessment.failures.is_empty(),
        assessment.failures.is_empty(),
        assessment.complete(),
        assessment.complete(),
        assessment.failures.is_empty(),
    )) {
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
    let preliminary = EvidenceAssessment::incomplete(
        Vec::new(),
        vec![MachineFailure {
            step_id: None,
            code: FailureCode::EvidencePending.to_string(),
            message: "invocation evidence has not been finalized".into(),
        }],
    );
    let json = redacted_json_bytes(&machine_result_with_assessment(report, &preliminary))
        .context("serialize verification report as JSON")?;
    ensure_supported_machine_result(&json)?;
    write_generated_json(project, MACHINE_RESULT_FILE, json, generated)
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
    let failure = EvidenceAssessment::incomplete(
        bindings.to_vec(),
        vec![MachineFailure {
            step_id: None,
            code: FailureCode::EvidenceFinalizationFailure.to_string(),
            message: redact_text(&format!("{error:#}")),
        }],
    );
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
    let assessment = EvidenceAssessment::incomplete(
        Vec::new(),
        vec![MachineFailure {
            step_id: None,
            code: FailureCode::EvidencePublicationFailure.to_string(),
            message: details.clone(),
        }],
    );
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

    struct ExclusiveDirGuard {
        path: Option<std::path::PathBuf>,
    }

    impl Drop for ExclusiveDirGuard {
        fn drop(&mut self) {
            if let Some(ref p) = self.path {
                let _ = std::fs::remove_dir_all(p);
            }
        }
    }

    fn create_exclusive_equiv_root(path: &std::path::Path) -> std::io::Result<ExclusiveDirGuard> {
        std::fs::create_dir(path)?;
        Ok(ExclusiveDirGuard {
            path: Some(path.to_path_buf()),
        })
    }

    #[test]
    fn exclusive_equiv_root_refuses_preexisting_dir_without_deletion() {
        let parent = tempfile::tempdir().unwrap();
        let existing = parent.path().join("fixed-root");
        std::fs::create_dir(&existing).unwrap();
        let sentinel = existing.join("preexisting.txt");
        std::fs::write(&sentinel, b"must-survive").unwrap();

        let err = create_exclusive_equiv_root(&existing)
            .err()
            .expect("pre-existing fixed equivalence root must be rejected");
        assert_eq!(err.kind(), std::io::ErrorKind::AlreadyExists);
        assert_eq!(std::fs::read(&sentinel).unwrap(), b"must-survive");
    }

    #[test]
    fn report_split_equivalence_snapshot() {
        let out_dir = std::env::var_os("HARNESS_GATE_EQUIV_OUT_DIR").map(std::path::PathBuf::from);
        let temp = tempfile::tempdir().unwrap();
        // Use a deterministic workspace root path when capturing cross-version byte equivalence,
        // refusing to touch or delete any pre-existing directory at that path.
        let (_exclusive_guard, fixed_root) = if out_dir.is_some() {
            let p = std::env::var_os("HARNESS_GATE_EQUIV_FIXED_ROOT")
                .map(std::path::PathBuf::from)
                .unwrap_or_else(|| std::path::PathBuf::from("/tmp/gh207-report-equiv-fixed-root"));
            let guard = create_exclusive_equiv_root(&p).unwrap_or_else(|e| {
                panic!(
                    "refusing to reuse or delete pre-existing equivalence root {}: {e}",
                    p.display()
                )
            });
            (Some(guard), p)
        } else {
            (None, temp.path().to_path_buf())
        };
        crate::preset::init(&fixed_root, "generic", false).unwrap();
        std::fs::create_dir_all(fixed_root.join(".harness-gate/templates")).unwrap();
        std::fs::write(
            fixed_root.join(".harness-gate/templates/report.html.tera"),
            "<!doctype html><html><body><h1>{{ summary }}</h1><p>{{ report.invocation_id }}</p></body></html>\n",
        )
        .unwrap();
        assert!(std::process::Command::new("git")
            .args(["init", "--quiet"])
            .current_dir(&fixed_root)
            .status()
            .unwrap()
            .success());

        let mut project =
            crate::project::Project::discover(Some(fixed_root.clone()), None).unwrap();
        project.config.report_templates.root = Some(".harness-gate/templates".into());
        project.config.report_templates.template =
            Some(".harness-gate/templates/report.html.tera".into());
        project.config.report_templates.junit = Some("junit.xml".into());
        let inv_id = "inv-equiv-fixed-001";
        let inv_root = project.reports.join("invocations").join(inv_id);
        std::fs::create_dir_all(inv_root.join("logs")).unwrap();
        let inv_meta = serde_json::json!({
            "metadata_version": 2,
            "invocation_id": inv_id,
            "executor_version": "0.14.1",
            "profile": "full",
            "input_mode": "working-tree",
            "project_identity": fixed_root.to_string_lossy(),
            "source_identity": "working-tree:fixed-equiv",
            "execution_root": fixed_root.to_string_lossy(),
            "configuration_digest": format!("sha256:{}", "1".repeat(64)),
            "commit": "a".repeat(40),
            "toolchain": "unknown",
            "timestamp": "2026-12-28T00:00:00Z"
        });
        std::fs::write(
            inv_root.join("invocation.json"),
            serde_json::to_vec_pretty(&inv_meta).unwrap(),
        )
        .unwrap();
        std::fs::write(
            inv_root.join("logs/unit.log"),
            b"running unit tests\ntoken=ghp_1234567890abcdef1234567890abcdef1234\nall green\n",
        )
        .unwrap();

        let mut inv_project = project.clone();
        inv_project.reports = inv_root.clone();
        let mut current = report();
        current.invocation_id = inv_id.into();
        current.executor_version = "0.14.1".into();
        current.report_directory = inv_root.to_string_lossy().into_owned();
        current.timestamp = "2026-12-28T00:00:00Z".into();
        current.input_mode = "working-tree".into();
        current.project_identity = fixed_root.to_string_lossy().into_owned();
        current.source_identity = "working-tree:fixed-equiv".into();
        current.execution_root = fixed_root.to_string_lossy().into_owned();
        current.configuration_digest = format!("sha256:{}", "1".repeat(64));
        current.passed = true;
        current.steps[0].passed = true;
        current.steps[0].detail = None;
        current.steps[0].step_id = Some("unit.tests".into());
        current.steps[0].invocation_id = Some(inv_id.into());

        let outcome = super::write_with_outcome(&current, &inv_project);
        let pub_outcome = match outcome {
            super::WriteOutcome::Finalized(ok) => ok,
            super::WriteOutcome::FinalizedWithPostError { error, .. }
            | super::WriteOutcome::Failed { error, .. } => {
                panic!("unexpected failure: {error:#}")
            }
        };
        assert!(pub_outcome.evidence_complete);
        assert_eq!(pub_outcome.status, "PASS");
        super::verify_manifest_at(&inv_root).unwrap();
        super::mirror_legacy_outputs(&inv_project, &project).unwrap();
        current.published_machine_result = Some(pub_outcome.machine_result.clone());
        current.verified_artifacts = pub_outcome.verified_artifacts.clone();
        let compat_bytes = serde_json::to_vec_pretty(&current).unwrap();
        let summary_value = crate::verify::terminal::build_execution_summary(
            crate::verify::terminal::SummaryCommand::Verify,
            Some(&project),
            Some(&current),
            Some(inv_id),
            crate::verify::InvocationState::Completed,
            Some("full".into()),
            Some("working-tree".into()),
            None,
            0,
        );
        let summary_bytes = serde_json::to_vec_pretty(&summary_value).unwrap();

        if let Some(dest) = out_dir {
            std::fs::create_dir_all(&dest).unwrap();
            let mut hashes = serde_json::Map::new();
            let files: [(&str, std::path::PathBuf); 10] = [
                ("test_result.json", inv_root.join("test_result.json")),
                ("test_result.md", inv_root.join("test_result.md")),
                ("test_result.html", inv_root.join("test_result.html")),
                ("junit.xml", inv_root.join("junit.xml")),
                ("logs/unit.log", inv_root.join("logs/unit.log")),
                (
                    "artifact-registry.json",
                    inv_root.join("artifact-registry.json"),
                ),
                ("manifest.json", inv_root.join("manifest.json")),
                ("invocation.json", inv_root.join("invocation.json")),
                (
                    "mirror/test_result.json",
                    project.reports.join("test_result.json"),
                ),
                (
                    "mirror/test_result.md",
                    project.reports.join("test_result.md"),
                ),
            ];
            for (label, src_path) in files {
                let bytes = std::fs::read(&src_path).unwrap();
                let out_path = dest.join(label);
                std::fs::create_dir_all(out_path.parent().unwrap()).unwrap();
                std::fs::write(&out_path, &bytes).unwrap();
                let sha = super::sha256_file(&src_path).unwrap();
                hashes.insert(
                    label.into(),
                    serde_json::json!({"bytes": bytes.len(), "sha256": sha}),
                );
            }
            std::fs::write(dest.join("compat_serialized.json"), &compat_bytes).unwrap();
            hashes.insert(
                "compat_serialized.json".into(),
                serde_json::json!({
                    "bytes": compat_bytes.len(),
                    "sha256": format!("{:x}", <sha2::Sha256 as sha2::Digest>::digest(&compat_bytes))
                }),
            );
            std::fs::write(dest.join("summary_v1.json"), &summary_bytes).unwrap();
            hashes.insert(
                "summary_v1.json".into(),
                serde_json::json!({
                    "bytes": summary_bytes.len(),
                    "sha256": format!("{:x}", <sha2::Sha256 as sha2::Digest>::digest(&summary_bytes))
                }),
            );
            std::fs::write(
                dest.join("hashes.json"),
                serde_json::to_vec_pretty(&serde_json::Value::Object(hashes)).unwrap(),
            )
            .unwrap();
        }
    }

    #[test]
    fn invocation_metadata_validation_rejects_symlink_dir_and_malformed_json() {
        let dir = crate::test_support::TestWorkspace::new("inv-meta-edge");
        let rep = report();

        // Missing invocation.json produces no failures here (handled by declared-missing check).
        let mut failures = Vec::new();
        super::evidence::validate_invocation_metadata(&dir.root, &rep, &mut failures);
        assert!(failures.is_empty());

        // Directory instead of regular file fails with EvidenceInvalidType.
        let meta_path = dir.root.join("invocation.json");
        std::fs::create_dir(&meta_path).unwrap();
        let mut failures = Vec::new();
        super::evidence::validate_invocation_metadata(&dir.root, &rep, &mut failures);
        assert_eq!(failures.len(), 1);
        assert_eq!(failures[0].code, "EVIDENCE_INVALID_TYPE");
        std::fs::remove_dir(&meta_path).unwrap();

        // Symlink fails with EvidenceSymlink.
        #[cfg(unix)]
        {
            let target = dir.root.join("target.json");
            std::fs::write(&target, "{}").unwrap();
            std::os::unix::fs::symlink(&target, &meta_path).unwrap();
            let mut failures = Vec::new();
            super::evidence::validate_invocation_metadata(&dir.root, &rep, &mut failures);
            assert_eq!(failures.len(), 1);
            assert_eq!(failures[0].code, "EVIDENCE_SYMLINK");
            std::fs::remove_file(&meta_path).unwrap();
        }

        // Malformed JSON fails with EvidenceInvalidMetadata.
        std::fs::write(&meta_path, b"{not-json").unwrap();
        let mut failures = Vec::new();
        super::evidence::validate_invocation_metadata(&dir.root, &rep, &mut failures);
        assert_eq!(failures.len(), 1);
        assert_eq!(failures[0].code, "EVIDENCE_INVALID_METADATA");
    }
}
