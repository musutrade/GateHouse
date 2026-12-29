use super::*;

pub(in crate::verify) fn invocation_relative_path(
    report_directory: &str,
    path: &str,
) -> Option<String> {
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
pub(in crate::verify) struct Invocation {
    pub(in crate::verify) id: String,
    pub(in crate::verify) root: PathBuf,
    pub(super) _lease: ResourceLease,
}

#[derive(Debug, Serialize)]
pub(super) struct InvocationMetadata<'a> {
    pub(super) metadata_version: u32,
    pub(super) candidate_manifest: &'a Option<crate::project::content::ContentManifest>,
    pub(super) invocation_id: &'a str,
    pub(super) created_at: String,
    pub(super) profile: &'a str,
    pub(super) staged: bool,
    pub(super) input_mode: &'a str,
    pub(super) project_identity: &'a str,
    pub(super) source_identity: &'a str,
    pub(super) execution_root: String,
    pub(super) configuration_digest: &'a str,
    pub(super) executor_version: &'static str,
    pub(super) commit: String,
    pub(super) platform: String,
    pub(super) toolchain: String,
    pub(super) request_id: Option<String>,
}

fn try_create_invocation_slot(project: &Project, invocations: &Path) -> Result<Option<Invocation>> {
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
            Ok(Some(Invocation {
                id,
                root,
                _lease: lease,
            }))
        }
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => Ok(None),
        Err(error) => {
            Err(error).with_context(|| format!("create invocation root {}", root.display()))
        }
    }
}

pub(in crate::verify) fn allocate_invocation(project: &Project) -> Result<Invocation> {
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
        if let Some(invocation) = try_create_invocation_slot(project, &invocations)? {
            return Ok(invocation);
        }
    }
    bail!("could not allocate a collision-free invocation id")
}

pub(in crate::verify) fn write_invocation_metadata(
    invocation: &Invocation,
    project: &Project,
    profile: &str,
    staged: bool,
) -> Result<()> {
    write_invocation_metadata_with_request(invocation, project, profile, staged, None)
}

pub(in crate::verify) fn write_invocation_metadata_with_request(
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

fn mirror_invocation_logs(invocation_project: &Project, legacy_project: &Project) -> Result<()> {
    let invocation_logs = invocation_project.reports.join("logs");
    if !invocation_logs.is_dir() {
        return Ok(());
    }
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
        let contents =
            fs::read(&path).with_context(|| format!("read invocation log {}", path.display()))?;
        crate::utils::fs::confined_atomic_write(
            &legacy_project.reports,
            Path::new(&relative),
            &contents,
            true,
        )
        .with_context(|| format!("mirror legacy log {relative}"))?;
    }
    Ok(())
}

pub(in crate::verify) fn mirror_legacy_outputs(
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
    mirror_invocation_logs(invocation_project, legacy_project)
}

pub(super) fn next_invocation_id() -> String {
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
        include_str!("../../../templates/verification.html"),
        &context,
        true,
    )
    .context("render completed report dashboard")
}

pub(super) fn redact_staged_text(relative: &str, text: String) -> Result<Vec<u8>> {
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
pub(super) fn stage_report_presentations(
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

pub(super) fn publish_staged_presentations(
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
pub(super) fn publish_failure_fallback_presentations(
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

#[cfg(test)]
pub(super) fn configured_html(
    report: &VerificationReport,
    project: &Project,
) -> Result<Option<String>> {
    configured_html_with_verdict(report, project, &report.gate_verdict(true))
}

pub(super) fn configured_html_with_verdict(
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
pub(super) fn load_templates(root: &Path) -> Result<tera::Tera> {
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

fn register_template_entry(
    root: &Path,
    path: PathBuf,
    files: &mut Vec<(PathBuf, String)>,
) -> Result<()> {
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
        return Ok(());
    }
    let name = path
        .strip_prefix(root)
        .with_context(|| format!("resolve report template name {}", path.display()))?
        .to_string_lossy()
        .replace('\\', "/");
    let supported = Path::new(&name)
        .extension()
        .and_then(|extension| extension.to_str())
        .is_some_and(|extension| matches!(extension, "html" | "htm" | "tera"));
    if supported && !name.is_empty() {
        files.push((path, name));
    }
    Ok(())
}

fn collect_template_subdir(
    root: &Path,
    path: &Path,
    files: &mut Vec<(PathBuf, String)>,
) -> Result<()> {
    let resolved = path
        .canonicalize()
        .with_context(|| format!("resolve report template directory {}", path.display()))?;
    if !resolved.starts_with(root) {
        bail!(
            "report template path escapes configured root: {}",
            path.display()
        );
    }
    collect_template_files(root, path, files)
}

pub(super) fn collect_template_files(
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
            collect_template_subdir(root, &path, files)?;
        } else if file_type.is_file() || file_type.is_symlink() {
            register_template_entry(root, path, files)?;
        }
    }
    Ok(())
}
