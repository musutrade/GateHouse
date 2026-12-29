use super::*;

pub(super) fn confined_input_path(
    repository: &Path,
    relative: &str,
    label: &str,
) -> Result<PathBuf> {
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

pub(super) fn unsafe_relative_path(value: &str) -> bool {
    value.contains('\0')
        || value.starts_with("\\\\")
        || value.starts_with("//")
        || value
            .as_bytes()
            .get(1)
            .is_some_and(|character| *character == b':')
        || value.split(['/', '\\']).any(|component| component == "..")
}

fn resolve_nearest_existing_ancestor<'a>(mut path: &'a Path, label: &str) -> Result<&'a Path> {
    while fs::symlink_metadata(path).is_err() {
        path = path
            .parent()
            .ok_or_else(|| anyhow::anyhow!("{label} has no resolvable parent"))?;
    }
    Ok(path)
}

fn ensure_confined_report_root(project: &Project, repository: &Path) -> Result<PathBuf> {
    let reports = if fs::symlink_metadata(&project.reports).is_ok() {
        project
            .reports
            .canonicalize()
            .with_context(|| format!("resolve report directory {}", project.reports.display()))?
    } else {
        let ancestor = resolve_nearest_existing_ancestor(&project.reports, "report directory")?;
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

fn ensure_confined_target_parent(reports: &Path, target: &Path, relative: &str) -> Result<()> {
    let parent = target
        .parent()
        .ok_or_else(|| anyhow::anyhow!("report output has no parent directory"))?;
    let existing = resolve_nearest_existing_ancestor(parent, "report output")?;
    let resolved_existing = existing
        .canonicalize()
        .with_context(|| format!("resolve report directory {}", existing.display()))?;
    if !resolved_existing.starts_with(reports) {
        bail!("report output path escapes report directory: {relative:?}");
    }
    fs::create_dir_all(parent)
        .with_context(|| format!("create report directory {}", parent.display()))?;
    let resolved_parent = parent
        .canonicalize()
        .with_context(|| format!("resolve report directory {}", parent.display()))?;
    if !resolved_parent.starts_with(reports) {
        bail!("report output path escapes report directory: {relative:?}");
    }
    Ok(())
}

fn validate_report_relative_path(relative: &str) -> Result<&Path> {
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
    Ok(path)
}

/// Resolve a report-relative output while protecting the report root from
/// traversal and pre-existing symlink escapes. Configuration validation
/// rejects traversal lexically, but this runtime check also covers callers
/// that construct a `Project` directly in tests or libraries.
pub(super) fn report_target(project: &Project, relative: &str) -> Result<PathBuf> {
    let path = validate_report_relative_path(relative)?;

    let repository = project
        .root
        .canonicalize()
        .with_context(|| format!("resolve project root {}", project.root.display()))?;
    let reports = ensure_confined_report_root(project, &repository)?;
    let target = project.reports.join(path);
    ensure_confined_target_parent(&reports, &target, relative)?;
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
pub(super) fn redact_json(value: &mut Value) -> Result<()> {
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

pub(super) fn redacted_json_bytes(value: &impl Serialize) -> Result<Vec<u8>> {
    let mut value = serde_json::to_value(value).context("serialize Core JSON model")?;
    redact_json(&mut value)?;
    let bytes = serde_json::to_vec_pretty(&value)?;
    if bytes.len() as u64 > MAX_INVOCATION_EVIDENCE_BYTES {
        bail!("generated JSON exceeds invocation evidence budget");
    }
    Ok(bytes)
}

pub(super) fn write_generated_json(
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

pub(super) fn write_report_file(
    project: &Project,
    relative: &str,
    contents: impl AsRef<[u8]>,
) -> Result<()> {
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

pub(super) fn redacted_machine_result(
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

pub(super) fn write_machine_result(
    report: &VerificationReport,
    project: &Project,
    assessment: &EvidenceAssessment,
    _final: bool,
) -> Result<serde_json::Value> {
    let (contents, parsed) = redacted_machine_result(report, assessment)?;
    write_report_file(project, MACHINE_RESULT_FILE, contents)?;
    Ok(parsed)
}

#[cfg(test)]
pub(super) fn redact_invocation_files(project: &Project) -> Result<()> {
    redact_invocation_files_with_generated(project, &BTreeMap::new()).map(|_| ())
}

pub(super) fn redact_invocation_files_with_generated(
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

pub(super) fn redact_directory(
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

pub(super) fn account_evidence_bytes(total_bytes: &mut u64, size: u64) -> Result<()> {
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

pub(super) fn is_skipped_redaction_entry(path: &Path) -> bool {
    path.file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| name == "manifest.json" || name.ends_with(".tmp"))
}

pub(super) fn redact_evidence_file(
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
    if let Some(reason) = crate::verify::terminal::detect_unsafe_excerpt_reason(&bytes) {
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

pub(super) fn redact_runner(
    mut runner: crate::process::RunnerExecution,
) -> crate::process::RunnerExecution {
    runner.environment = runner
        .environment
        .into_iter()
        .map(|(key, value)| (key, redact_text(&value)))
        .collect();
    runner
}

pub(super) fn redact_waiver(
    mut waiver: crate::process::WaiverEvidence,
) -> crate::process::WaiverEvidence {
    waiver.id = redact_text(&waiver.id);
    waiver.risk = redact_text(&waiver.risk);
    waiver.owner = redact_text(&waiver.owner);
    waiver.approved_by = redact_text(&waiver.approved_by);
    waiver.created_at = redact_text(&waiver.created_at);
    waiver.expires_at = redact_text(&waiver.expires_at);
    waiver.compensating_control = redact_text(&waiver.compensating_control);
    waiver
}
