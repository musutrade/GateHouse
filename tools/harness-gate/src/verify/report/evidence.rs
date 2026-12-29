use super::*;
use gatehouse_verified_kernels::evidence::{
    classify_declaration_merge, classify_path_membership, combine_evidence_verdict,
    decide_evidence_complete, evidence_is_complete, path_membership_ok, verify_artifact_binding,
    verify_manifest_consistency, BindingVerdict, DeclarationMerge, EvidenceVerdict, PathMembership,
};

pub(super) fn write_registry(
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

pub(super) fn write_manifest(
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

pub(super) fn manifest_kind(path: &str) -> String {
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

fn merge_existing_artifact_declaration(
    declarations: &mut BTreeMap<String, (String, Option<String>, bool)>,
    failures: &mut Vec<MachineFailure>,
    relative: String,
    kind: &str,
    step_id: Option<String>,
    required: bool,
) {
    let (old_kind, old_step, old_required) = declarations[&relative].clone();
    match classify_declaration_merge(
        old_kind == kind,
        old_kind == "step-log",
        kind == "step-log",
        old_step.is_some(),
        step_id.is_some(),
        old_step == step_id,
    ) {
        DeclarationMerge::ConflictKind => {
            failures.push(MachineFailure {
                step_id,
                code: FailureCode::EvidenceDuplicatePath.to_string(),
                message: format!("artifact path has conflicting declarations: {relative}"),
            });
        }
        DeclarationMerge::ConflictStepBinding => {
            failures.push(MachineFailure {
                step_id,
                code: FailureCode::EvidenceDuplicatePath.to_string(),
                message: format!("artifact path has conflicting step bindings: {relative}"),
            });
        }
        DeclarationMerge::PromoteToStepLog => {
            declarations.insert(relative, (kind.into(), step_id, required || old_required));
        }
        DeclarationMerge::BindStep => {
            declarations.insert(relative, (old_kind, step_id, required || old_required));
        }
        DeclarationMerge::KeepExisting => {
            if required && !old_required {
                declarations.insert(relative, (old_kind, old_step, true));
            }
        }
    }
}

pub(super) fn declare_artifact(
    root: &Path,
    declarations: &mut BTreeMap<String, (String, Option<String>, bool)>,
    failures: &mut Vec<MachineFailure>,
    path: &str,
    kind: &str,
    step_id: Option<String>,
    required: bool,
) {
    match invocation_relative_path(&root.to_string_lossy(), path) {
        Some(relative) if declarations.contains_key(&relative) => {
            merge_existing_artifact_declaration(
                declarations,
                failures,
                relative,
                kind,
                step_id,
                required,
            );
        }
        Some(relative) => {
            declarations.insert(relative, (kind.into(), step_id, required));
        }
        None => failures.push(MachineFailure {
            step_id,
            code: FailureCode::EvidencePathEscape.to_string(),
            message: format!("artifact path is outside invocation directory: {path}"),
        }),
    }
}

/// Bind step and retry logs to the current invocation before publication.
pub(super) fn declare_step_evidence(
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
pub(super) fn declare_report_outputs(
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

pub(super) fn binding_for_staged(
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

pub(super) fn assess_evidence_with_staged(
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
    let universe = declared_paths
        .union(&available)
        .cloned()
        .collect::<BTreeSet<_>>();
    let mut required_subset_actual = true;
    let mut actual_subset_declared = true;
    let mut universe_verdict = EvidenceVerdict::Complete;
    for path in &universe {
        let in_allowed = declared_paths.contains(path);
        let in_required = declarations
            .get(path)
            .is_some_and(|(_, _, required)| *required);
        let in_actual = available.contains(path);
        let membership = classify_path_membership(in_required, in_allowed, in_actual);
        let step_verdict = if path_membership_ok(in_required, in_allowed, in_actual) {
            EvidenceVerdict::Complete
        } else {
            EvidenceVerdict::Incomplete
        };
        universe_verdict = combine_evidence_verdict(universe_verdict, step_verdict);
        match membership {
            PathMembership::MissingRequired | PathMembership::InvalidDeclaration => {
                required_subset_actual = false;
                failures.push(MachineFailure {
                    step_id: declarations.get(path).and_then(|(_, step, _)| step.clone()),
                    code: FailureCode::EvidenceMissing.to_string(),
                    message: format!("declared artifact is missing: {path}"),
                });
            }
            PathMembership::UndeclaredActual => {
                actual_subset_declared = false;
                failures.push(MachineFailure {
                    step_id: None,
                    code: FailureCode::EvidenceUndeclaredFile.to_string(),
                    message: format!("publishable file has no declaration: {path}"),
                });
            }
            PathMembership::CompleteRequired
            | PathMembership::CompleteOptional
            | PathMembership::AbsentOptional
            | PathMembership::NotInUniverse => {}
        }
    }

    let mut bindings = Vec::new();
    let mut digests_match = true;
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
                Err(failure) => {
                    digests_match = false;
                    failures.push(failure);
                }
            }
            continue;
        }
        if !disk.contains(&path) {
            continue;
        }
        match binding_for(&root, &path, &kind, step_id.clone(), &report.invocation_id) {
            Ok(binding) => bindings.push(binding),
            Err(failure) => {
                digests_match = false;
                failures.push(failure);
            }
        }
    }
    bindings.sort_by(|left, right| left.path.cmp(&right.path));
    let no_binding_conflict = !failures
        .iter()
        .any(|f| f.code == FailureCode::EvidenceDuplicatePath.to_string());
    let identity_consistent = !failures.iter().any(|f| {
        f.code == FailureCode::EvidenceInvocationMismatch.to_string()
            || f.code == FailureCode::EvidenceStepUnbound.to_string()
    });
    let paths_in_bounds = !failures
        .iter()
        .any(|f| f.code == FailureCode::EvidencePathEscape.to_string());
    let decided = combine_evidence_verdict(
        universe_verdict,
        decide_evidence_complete(
            required_subset_actual,
            actual_subset_declared,
            no_binding_conflict,
            identity_consistent,
            paths_in_bounds,
            digests_match,
            failures.is_empty(),
        ),
    );
    Ok(EvidenceAssessment::from_verdict(
        bindings, failures, decided,
    ))
}

pub(super) fn audit_report_names(project: &Project) -> Vec<String> {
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

fn check_invocation_metadata_file(path: &Path, failures: &mut Vec<MachineFailure>) -> bool {
    match fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_symlink() => {
            failures.push(MachineFailure {
                step_id: None,
                code: FailureCode::EvidenceSymlink.to_string(),
                message: "invocation metadata is a symbolic link".into(),
            });
            false
        }
        Ok(metadata) if !metadata.is_file() => {
            failures.push(MachineFailure {
                step_id: None,
                code: FailureCode::EvidenceInvalidType.to_string(),
                message: "invocation metadata is not a regular file".into(),
            });
            false
        }
        Ok(_) => true,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
        Err(error) => {
            failures.push(MachineFailure {
                step_id: None,
                code: FailureCode::EvidenceReadFailure.to_string(),
                message: format!("inspect invocation metadata: {error}"),
            });
            false
        }
    }
}

fn read_invocation_metadata_record(
    path: &Path,
    failures: &mut Vec<MachineFailure>,
) -> Option<InvocationMetadataRecord> {
    if !check_invocation_metadata_file(path, failures) {
        return None;
    }
    let bytes = match fs::read(path) {
        Ok(bytes) => bytes,
        Err(error) => {
            failures.push(MachineFailure {
                step_id: None,
                code: FailureCode::EvidenceReadFailure.to_string(),
                message: format!("read invocation metadata: {error}"),
            });
            return None;
        }
    };
    match serde_json::from_slice(&bytes) {
        Ok(record) => Some(record),
        Err(error) => {
            failures.push(MachineFailure {
                step_id: None,
                code: FailureCode::EvidenceInvalidMetadata.to_string(),
                message: format!("parse invocation metadata: {error}"),
            });
            None
        }
    }
}

pub(super) fn validate_invocation_metadata(
    root: &Path,
    report: &VerificationReport,
    failures: &mut Vec<MachineFailure>,
) {
    let Some(record) = read_invocation_metadata_record(&root.join("invocation.json"), failures)
    else {
        return;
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

fn collect_publishable_entry(
    root: &Path,
    path: &Path,
    files: &mut BTreeSet<String>,
    failures: &mut Vec<MachineFailure>,
) -> Result<()> {
    let metadata = fs::symlink_metadata(path)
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
        return Ok(());
    }
    if metadata.is_dir() {
        let relative = path
            .strip_prefix(root)
            .with_context(|| format!("resolve invocation evidence path {}", path.display()))?
            .to_string_lossy()
            .replace('\\', "/");
        if !is_internal_directory(&relative) {
            files.extend(collect_publishable_files(root, path, failures)?);
        }
        return Ok(());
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
        return Ok(());
    }
    let relative = path
        .strip_prefix(root)
        .with_context(|| format!("resolve invocation evidence path {}", path.display()))?
        .to_string_lossy()
        .replace('\\', "/");
    // Control files are finalized separately. A leftover temporary is
    // deliberately *not* ignored: it indicates an incomplete publication
    // and must be reported as undeclared evidence.
    if !is_control_file(&relative) {
        files.insert(relative);
    }
    Ok(())
}

pub(super) fn collect_publishable_files(
    root: &Path,
    directory: &Path,
    failures: &mut Vec<MachineFailure>,
) -> Result<BTreeSet<String>> {
    let mut files = BTreeSet::new();
    for entry in fs::read_dir(directory)
        .with_context(|| format!("read invocation evidence directory {}", directory.display()))?
    {
        let entry = entry.context("read invocation evidence entry")?;
        collect_publishable_entry(root, &entry.path(), &mut files, failures)?;
    }
    Ok(files)
}

pub(super) fn is_control_file(relative: &str) -> bool {
    matches!(
        relative,
        MACHINE_RESULT_FILE | ARTIFACT_REGISTRY_FILE | MANIFEST_FILE
    )
}

pub(super) fn is_internal_directory(relative: &str) -> bool {
    relative == "isolation"
}

pub(super) fn binding_for(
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

pub(super) fn sha256_file(path: &Path) -> Result<String> {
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

pub(super) fn verify_manifest_without_result(project: &Project) -> Result<()> {
    verify_manifest_without_result_at(&project.reports)
}

fn load_and_match_manifest_and_registry(
    reports: &Path,
) -> Result<(ArtifactManifest, ArtifactRegistry)> {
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
    Ok((manifest, registry))
}

fn check_manifest_disk_paths(report_root: &Path, manifest: &ArtifactManifest) -> Result<()> {
    let mut failures = Vec::new();
    let disk = collect_publishable_files(report_root, report_root, &mut failures)?;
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
    Ok(())
}

fn unexpected_binding_error(path: &str, verdict: BindingVerdict) -> anyhow::Error {
    match verdict {
        BindingVerdict::Valid => anyhow::anyhow!("unexpected valid artifact binding: {path}"),
        BindingVerdict::IdentityMismatch => {
            anyhow::anyhow!("artifact invocation binding differs: {path}")
        }
        BindingVerdict::PathOutOfBounds => {
            anyhow::anyhow!("artifact path escapes invocation root: {path}")
        }
        BindingVerdict::SymlinkRejected | BindingVerdict::InvalidFileType => {
            anyhow::anyhow!("artifact filesystem type is invalid: {path}")
        }
        BindingVerdict::DigestOrSizeMismatch => {
            anyhow::anyhow!("artifact digest or size changed: {path}")
        }
    }
}

pub(super) fn verify_manifest_without_result_at(reports: &Path) -> Result<()> {
    let (manifest, registry) = load_and_match_manifest_and_registry(reports)?;
    let report_root = reports
        .canonicalize()
        .with_context(|| format!("resolve invocation directory {}", reports.display()))?;
    check_manifest_disk_paths(&report_root, &manifest)?;
    for artifact in &manifest.artifacts {
        let binding = registry
            .artifacts
            .iter()
            .find(|binding| binding.path == artifact.path)
            .ok_or_else(|| {
                anyhow::anyhow!("artifact registry entry is missing: {}", artifact.path)
            })?;
        let invocation_matches = binding.invocation_id == manifest.invocation_id;
        let path_in_bounds =
            invocation_relative_path(&report_root.to_string_lossy(), &artifact.path).is_some();
        let actual = binding_for(
            &report_root,
            &artifact.path,
            &artifact.kind,
            binding.step_id.clone(),
            &manifest.invocation_id,
        )
        .map_err(|failure| anyhow::anyhow!("{}: {}", failure.code, failure.message))?;
        match verify_artifact_binding(
            invocation_matches,
            path_in_bounds,
            true,
            true,
            actual.size_bytes == artifact.size_bytes,
            actual.sha256 == artifact.sha256,
        ) {
            BindingVerdict::Valid => {}
            BindingVerdict::DigestOrSizeMismatch => {
                bail!("artifact digest or size changed: {}", artifact.path);
            }
            verdict => return Err(unexpected_binding_error(&artifact.path, verdict)),
        }
    }
    let manifest_verdict = verify_manifest_consistency(
        manifest.schema_version == ARTIFACT_MANIFEST_SCHEMA_VERSION
            && registry.schema_version == ARTIFACT_REGISTRY_SCHEMA_VERSION,
        registry.invocation_id == manifest.invocation_id,
        !manifest.artifacts.is_empty(),
        true,
        true,
        true,
        true,
    );
    if !evidence_is_complete(manifest_verdict) {
        bail!("manifest consistency verification failed closed");
    }
    Ok(())
}

pub(super) fn verify_manifest(project: &Project) -> Result<()> {
    verify_manifest_at(&project.reports)
}

fn project_machine_result_artifact(
    result_invocation_id: &str,
    artifact: &MachineArtifactEvidence,
) -> Result<ManifestArtifact> {
    let invocation_id = artifact.invocation_id.as_deref().ok_or_else(|| {
        anyhow::anyhow!(
            "machine artifact has no invocation binding: {}",
            artifact.path
        )
    })?;
    let size_bytes = artifact
        .size_bytes
        .ok_or_else(|| anyhow::anyhow!("machine artifact has no size: {}", artifact.path))?;
    let sha256 = artifact
        .sha256
        .as_deref()
        .ok_or_else(|| anyhow::anyhow!("machine artifact has no digest: {}", artifact.path))?;
    if invocation_id != result_invocation_id {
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
}

fn load_and_check_machine_result(
    reports: &Path,
) -> Result<(MachineResultEvidence, ArtifactManifest)> {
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
    Ok((result, manifest))
}

pub(crate) fn verify_manifest_at(reports: &Path) -> Result<()> {
    verify_manifest_without_result_at(reports)?;
    let (result, manifest) = load_and_check_machine_result(reports)?;
    if !result.evidence_complete {
        bail!("final machine result does not claim complete evidence");
    }
    let result_artifacts = result
        .artifacts
        .iter()
        .map(|artifact| project_machine_result_artifact(&result.invocation_id, artifact))
        .collect::<Result<Vec<_>>>()?;
    if result_artifacts != manifest.artifacts {
        bail!("machine result and manifest artifact entries differ");
    }
    if matches!(result.status.as_str(), "PASS" | "WAIVED") && !result.evidence_complete {
        bail!("successful machine result cannot omit complete evidence");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{
        unexpected_binding_error, verify_manifest_without_result_at, ArtifactManifest,
        ArtifactRegistry, ARTIFACT_MANIFEST_SCHEMA_VERSION, ARTIFACT_REGISTRY_FILE,
        ARTIFACT_REGISTRY_SCHEMA_VERSION, MANIFEST_FILE,
    };
    use crate::test_support::TestWorkspace;
    use gatehouse_verified_kernels::evidence::BindingVerdict;
    use std::fs;

    #[test]
    fn unexpected_binding_error_formats_every_verdict() {
        let cases = [
            (BindingVerdict::Valid, "unexpected valid artifact binding"),
            (
                BindingVerdict::IdentityMismatch,
                "artifact invocation binding differs",
            ),
            (
                BindingVerdict::PathOutOfBounds,
                "artifact path escapes invocation root",
            ),
            (
                BindingVerdict::SymlinkRejected,
                "artifact filesystem type is invalid",
            ),
            (
                BindingVerdict::InvalidFileType,
                "artifact filesystem type is invalid",
            ),
            (
                BindingVerdict::DigestOrSizeMismatch,
                "artifact digest or size changed",
            ),
        ];
        for (verdict, expected) in cases {
            let msg = unexpected_binding_error("logs/unit.log", verdict).to_string();
            assert!(msg.contains(expected), "unexpected message: {msg}");
            assert!(msg.contains("logs/unit.log"));
        }
    }

    #[test]
    fn verify_manifest_without_result_rejects_empty_artifact_set() {
        let workspace = TestWorkspace::new("verify-empty-manifest");
        let reports = workspace.root.join("reports");
        fs::create_dir_all(&reports).expect("create reports dir");
        let manifest = ArtifactManifest {
            schema_version: ARTIFACT_MANIFEST_SCHEMA_VERSION.into(),
            invocation_id: "inv-empty".into(),
            generated_at: "2026-01-01T00:00:00Z".into(),
            artifacts: Vec::new(),
        };
        let registry = ArtifactRegistry {
            schema_version: ARTIFACT_REGISTRY_SCHEMA_VERSION.into(),
            invocation_id: "inv-empty".into(),
            artifacts: Vec::new(),
        };
        fs::write(
            reports.join(MANIFEST_FILE),
            serde_json::to_vec(&manifest).expect("serialize manifest"),
        )
        .expect("write manifest");
        fs::write(
            reports.join(ARTIFACT_REGISTRY_FILE),
            serde_json::to_vec(&registry).expect("serialize registry"),
        )
        .expect("write registry");

        let err = verify_manifest_without_result_at(&reports)
            .expect_err("empty manifest must fail closed");
        assert!(
            err.to_string()
                .contains("artifact manifest contains no invocation artifacts"),
            "unexpected error: {err}"
        );
    }
}
