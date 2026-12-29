use super::*;

pub(super) fn prune_old_invocations(project: &Project, current_id: &str) -> Result<()> {
    prune_old_invocations_with(project, current_id, |_| {})
}

pub(super) fn prune_old_invocations_with(
    project: &Project,
    current_id: &str,
    before_delete: impl FnMut(&Path),
) -> Result<()> {
    prune_old_invocations_with_age(project, current_id, before_delete, |entry| {
        entry.metadata().and_then(|metadata| metadata.modified())
    })
}

pub(super) fn prune_old_invocations_with_age(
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

pub(super) fn retention_completion_is_bound(
    project: &Project,
    root: &Path,
    id: &str,
) -> Result<bool> {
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

pub(super) fn resolve_report_root(project: &Project, repository: &Path) -> Result<PathBuf> {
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
