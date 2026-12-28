//! Previewable, interactive, idempotent managed-block generator for
//! root-level `AGENTS.md` or `CLAUDE.md` agent guidance files.
//!
//! Safety boundaries:
//! - Only `AGENTS.md` or `CLAUDE.md` directly inside the canonicalized project root.
//! - Uses only vetted static guidance plus profiles/commands actually declared
//!   in the project's validated configuration (no arbitrary config values or secrets).
//! - Previews the target path and exact diff; requires explicit interactive
//!   confirmation before writing (`--dry-run` previews without prompting/writing).
//! - Preserves all bytes outside the single managed block and preserves existing
//!   permissions and line endings; rejects malformed, nested, duplicate, or
//!   hand-edited managed blocks, symlinks, non-regular files, and concurrent writes.
//! - Uses a cooperative lockfile to serialize concurrent `agent-guidance` runs
//!   (cooperative only; does not exclude arbitrary third-party writers; final
//!   publication always re-verifies original bytes / non-existence atomically).
use crate::cli::{AgentGuidanceTarget, Cli};
use crate::config::quality::QualityConfig;
use crate::error::CliError;
use crate::project::Project;
use anyhow::{bail, ensure, Context, Result};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::fs::{self, OpenOptions};
use std::io::{self, BufRead, IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

const BEGIN_PREFIX: &str = "<!-- harness-gate:agent-guidance:begin ";
const END_MARKER: &str = "<!-- harness-gate:agent-guidance:end -->";
const MAX_GUIDANCE_BYTES: u64 = 1024 * 1024;

pub(super) fn run(cli: &Cli, target: AgentGuidanceTarget, dry_run: bool) -> Result<bool, CliError> {
    let raw_root = match &cli.project_root {
        Some(path) => path.clone(),
        None => std::env::current_dir().context("read current directory")?,
    };
    let root = raw_root
        .canonicalize()
        .with_context(|| format!("resolve project root {}", raw_root.display()))?;
    let is_tty = io::stdin().is_terminal() && io::stderr().is_terminal();
    run_with_io(
        &root,
        cli.config.clone(),
        &cli.plugins,
        target,
        dry_run,
        is_tty,
        &mut io::stdin().lock(),
        &mut io::stdout().lock(),
        &mut io::stderr().lock(),
    )
    .map_err(Into::into)
}

#[allow(clippy::too_many_arguments)]
fn run_with_io(
    root: &Path,
    config_override: Option<PathBuf>,
    plugins: &crate::plugins::HostOptions,
    target: AgentGuidanceTarget,
    dry_run: bool,
    is_tty: bool,
    reader: &mut impl BufRead,
    stdout: &mut impl Write,
    stderr: &mut impl Write,
) -> Result<bool> {
    if !dry_run {
        ensure!(
            is_tty,
            "interactive agent guidance update requires terminal input and stderr; pass --dry-run to preview without writing"
        );
    }
    let project = Project::discover_for_plan(Some(root.to_path_buf()), config_override)?;
    crate::plugins::check_readonly(&project.execution_root, plugins)?;
    let quality_configured =
        QualityConfig::load_optional(&project.execution_root, &project.config)?.is_some();

    let filename = target_filename(target);
    let target_path = root.join(filename);
    let original = read_existing_target(&target_path)?;
    let line_ending = detect_line_ending(original.as_deref());
    let block = render_managed_block(&project, quality_configured, line_ending)?;
    let candidate = merge_managed_block(original.as_deref(), &block, line_ending)?;
    ensure!(
        candidate.len() as u64 <= MAX_GUIDANCE_BYTES,
        "updated guidance file would exceed {} byte limit ({} bytes); refusing to write an unreadable file",
        MAX_GUIDANCE_BYTES,
        candidate.len()
    );

    if original.as_deref() == Some(candidate.as_str()) {
        writeln!(
            stdout,
            "Managed guidance block in {} is already up to date; no changes written.",
            target_path.display().to_string().escape_debug()
        )?;
        return Ok(true);
    }

    let diff = render_diff(filename, original.as_deref(), &candidate);
    if dry_run {
        writeln!(
            stdout,
            "Preview target (dry-run; no files written): {}",
            target_path.display().to_string().escape_debug()
        )?;
        write!(stdout, "{diff}")?;
        stdout.flush()?;
        return Ok(true);
    }

    writeln!(
        stderr,
        "Target guidance file: {}",
        target_path.display().to_string().escape_debug()
    )?;
    write!(stderr, "{diff}")?;
    write!(
        stderr,
        "Apply managed guidance update to {filename}? [y/N]: "
    )?;
    stderr.flush()?;
    if !confirm(reader)? {
        writeln!(stderr, "No changes applied.")?;
        return Ok(false);
    }

    let _lock = GuidanceLock::acquire(&target_path)?;
    publish_guidance(root, &target_path, original.as_deref(), &candidate)?;
    writeln!(
        stdout,
        "Updated managed guidance block in {}.",
        target_path.display().to_string().escape_debug()
    )?;
    Ok(true)
}

fn target_filename(target: AgentGuidanceTarget) -> &'static str {
    match target {
        AgentGuidanceTarget::AgentsMd => "AGENTS.md",
        AgentGuidanceTarget::ClaudeMd => "CLAUDE.md",
    }
}

fn read_existing_target(path: &Path) -> Result<Option<String>> {
    match fs::symlink_metadata(path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => {
            Err(error).with_context(|| format!("inspect target guidance file {}", path.display()))
        }
        Ok(meta) => {
            ensure!(
                !meta.file_type().is_symlink(),
                "target guidance file must not be a symbolic link: {}",
                path.display()
            );
            ensure!(
                meta.file_type().is_file(),
                "target guidance file must be a regular file: {}",
                path.display()
            );
            ensure!(
                meta.len() <= MAX_GUIDANCE_BYTES,
                "target guidance file exceeds {} bytes: {}",
                MAX_GUIDANCE_BYTES,
                path.display()
            );
            let mut bytes = Vec::new();
            fs::File::open(path)
                .with_context(|| format!("open target guidance file {}", path.display()))?
                .take(MAX_GUIDANCE_BYTES + 1)
                .read_to_end(&mut bytes)?;
            ensure!(
                bytes.len() as u64 <= MAX_GUIDANCE_BYTES,
                "target guidance file exceeds {} bytes",
                MAX_GUIDANCE_BYTES
            );
            let text = String::from_utf8(bytes).with_context(|| {
                format!(
                    "target guidance file is not valid UTF-8: {}",
                    path.display()
                )
            })?;
            Ok(Some(text))
        }
    }
}

fn detect_line_ending(existing: Option<&str>) -> &'static str {
    match existing {
        Some(text) if text.contains("\r\n") => "\r\n",
        _ => "\n",
    }
}

fn is_safe_profile_id(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && !value.starts_with('-')
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn render_managed_block(
    project: &Project,
    quality_configured: bool,
    line_ending: &str,
) -> Result<String> {
    let declared_profiles: BTreeSet<String> = project
        .config
        .steps
        .iter()
        .flat_map(|step| step.profiles.iter())
        .filter(|profile| is_safe_profile_id(profile))
        .cloned()
        .collect();
    let default_profile = is_safe_profile_id(&project.config.project.default_profile)
        .then_some(project.config.project.default_profile.as_str())
        .filter(|p| declared_profiles.contains(*p));
    let hook_profile = is_safe_profile_id(&project.config.project.hook_profile)
        .then_some(project.config.project.hook_profile.as_str())
        .filter(|p| declared_profiles.contains(*p));

    let mut lines: Vec<String> = vec![
        "## Harness-Gate Agent Guardrails (Managed)".into(),
        String::new(),
        "Use Harness-Gate as the single blocking verification authority for this repository:"
            .into(),
        String::new(),
        "### Approved Commands".into(),
        "- Validate configuration: `harness-gate config check`".into(),
        "- Preview execution plan (read-only): `harness-gate verify --plan --all`".into(),
    ];
    if let Some(profile) = default_profile {
        lines.push(format!(
            "- Run default verification (`{profile}`): `harness-gate verify --all`"
        ));
    } else {
        lines.push("- Run verification: `harness-gate verify --all`".into());
    }
    if declared_profiles.contains("ci") {
        lines.push("- Run full CI verification: `harness-gate verify --profile ci --all`".into());
    }
    if let Some(profile) = hook_profile {
        lines.push(format!(
            "- Run staged pre-commit check (`{profile}`; partial, never replaces CI): `harness-gate hook`"
        ));
    }
    lines.push(
        "- Run fast non-authoritative file diagnostic (partial; never replaces CI): `harness-gate diagnose --file <rel-path> --json`"
            .into(),
    );
    lines.push("- Query read-only MCP stdio server: `harness-gate mcp`".into());
    if !declared_profiles.is_empty() {
        let joined = declared_profiles
            .iter()
            .cloned()
            .collect::<Vec<_>>()
            .join(", ");
        lines.push(format!("- Declared profiles in this project: `{joined}`"));
    }
    lines.push(String::new());
    if quality_configured {
        lines.push(
            "- Quality status: `.harness-gate/quality.toml` is configured; verification requires trusted host inputs and fails closed if any input is missing or unverified."
                .into(),
        );
    } else {
        lines.push(
            "- Quality status: flow-only mode (no `.harness-gate/quality.toml`); execution passes do not establish certified quality PASS."
                .into(),
        );
    }
    lines.push(String::new());
    lines.push("### Normative Engineering Red Lines".into());
    lines.push(
        "- Never lower thresholds (CRAP, coverage, or minimum test counts) or weaken gates to get green CI."
            .into(),
    );
    lines.push("- Never delete, skip, or silence failing tests.".into());
    lines.push("- Never self-approve waivers.".into());
    lines.push("- Never reset baselines to hide regressions.".into());
    lines.push(
        "- Never modify pinned handoff or guarded source files (`docs/quality/ci-plugin-test-handoff.json`)."
            .into(),
    );
    lines.push(
        "- Never treat partial, flow-only, `hook`, or `diagnose --file` green output as a substitute for full CI verification."
            .into(),
    );

    let normalized_body = format!("{}\n", lines.join("\n"));
    let body_digest = format!("{:x}", Sha256::digest(normalized_body.as_bytes()));
    let begin_line = format!("{BEGIN_PREFIX}v1 sha256:{body_digest} -->");
    let mut rendered = String::new();
    rendered.push_str(&begin_line);
    rendered.push_str(line_ending);
    for line in &lines {
        rendered.push_str(line);
        rendered.push_str(line_ending);
    }
    rendered.push_str(END_MARKER);
    rendered.push_str(line_ending);
    Ok(rendered)
}

#[derive(Debug)]
struct BlockSpan {
    start: usize,
    end: usize,
    expected_sha256: String,
    body_start: usize,
    body_end: usize,
}

fn merge_managed_block(existing: Option<&str>, block: &str, line_ending: &str) -> Result<String> {
    let Some(content) = existing else {
        return Ok(block.to_string());
    };
    if let Some(span) = find_managed_block(content)? {
        let raw_body = &content[span.body_start..span.body_end];
        let normalized_body = raw_body.replace("\r\n", "\n");
        let actual_sha256 = format!("{:x}", Sha256::digest(normalized_body.as_bytes()));
        ensure!(
            actual_sha256 == span.expected_sha256,
            "managed guidance block was manually edited (digest mismatch); refusing to overwrite hand-edited content inside the managed markers"
        );
        let mut updated =
            String::with_capacity(content.len() - (span.end - span.start) + block.len());
        updated.push_str(&content[..span.start]);
        updated.push_str(block);
        updated.push_str(&content[span.end..]);
        return Ok(updated);
    }
    let mut updated = content.to_string();
    if !updated.is_empty() {
        if !updated.ends_with('\n') {
            updated.push_str(line_ending);
        }
        if !updated.ends_with("\n\n") && !updated.ends_with("\r\n\r\n") {
            updated.push_str(line_ending);
        }
    }
    updated.push_str(block);
    Ok(updated)
}

fn classify_marker_line(
    trimmed: &str,
    start: usize,
    end: usize,
    begins: &mut Vec<(usize, usize, String)>,
    ends: &mut Vec<(usize, usize)>,
) -> Result<()> {
    if trimmed.contains("harness-gate:agent-guidance:begin") {
        let digest = parse_begin_marker(trimmed)?;
        begins.push((start, end, digest));
    } else if trimmed.contains("harness-gate:agent-guidance:end") {
        ensure!(
            trimmed == END_MARKER,
            "malformed managed guidance end marker line"
        );
        ends.push((start, end));
    }
    Ok(())
}

fn find_managed_block(content: &str) -> Result<Option<BlockSpan>> {
    let mut begins = Vec::new();
    let mut ends = Vec::new();
    let mut offset = 0usize;
    for raw_line in content.split_inclusive('\n') {
        let line_end = offset + raw_line.len();
        let trimmed = raw_line.trim_end_matches(['\r', '\n']);
        classify_marker_line(trimmed, offset, line_end, &mut begins, &mut ends)?;
        offset = line_end;
    }
    if offset < content.len() {
        classify_marker_line(
            &content[offset..],
            offset,
            content.len(),
            &mut begins,
            &mut ends,
        )?;
    }
    match (begins.len(), ends.len()) {
        (0, 0) => Ok(None),
        (1, 1) => {
            let (b_start, b_end, digest) = begins.remove(0);
            let (e_start, e_end) = ends.remove(0);
            ensure!(
                b_end <= e_start,
                "managed guidance end marker appears before begin marker"
            );
            Ok(Some(BlockSpan {
                start: b_start,
                end: e_end,
                expected_sha256: digest,
                body_start: b_end,
                body_end: e_start,
            }))
        }
        _ => bail!(
            "invalid managed guidance markers: found {} begin marker(s) and {} end marker(s); expected 0 or 1 matched pair",
            begins.len(),
            ends.len()
        ),
    }
}

fn parse_begin_marker(line: &str) -> Result<String> {
    let rest = line
        .strip_prefix(BEGIN_PREFIX)
        .and_then(|s| s.strip_suffix(" -->"))
        .context("malformed managed guidance begin marker")?;
    let digest = rest
        .strip_prefix("v1 sha256:")
        .context("unsupported or malformed managed guidance marker version")?;
    ensure!(
        digest.len() == 64
            && digest
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
        "managed guidance begin marker contains an invalid sha256 digest"
    );
    Ok(digest.to_string())
}

fn render_diff(filename: &str, original: Option<&str>, candidate: &str) -> String {
    let old_lines: Vec<&str> = original.map(|s| s.lines().collect()).unwrap_or_default();
    let new_lines: Vec<&str> = candidate.lines().collect();
    let mut prefix = 0usize;
    while prefix < old_lines.len()
        && prefix < new_lines.len()
        && old_lines[prefix] == new_lines[prefix]
    {
        prefix += 1;
    }
    let mut suffix = 0usize;
    while suffix < old_lines.len() - prefix
        && suffix < new_lines.len() - prefix
        && old_lines[old_lines.len() - 1 - suffix] == new_lines[new_lines.len() - 1 - suffix]
    {
        suffix += 1;
    }
    let mut out = String::new();
    out.push_str(&format!(
        "--- {}\n+++ b/{filename}\n",
        if original.is_some() {
            format!("a/{filename}")
        } else {
            "/dev/null".into()
        }
    ));
    let old_changed = &old_lines[prefix..old_lines.len() - suffix];
    let new_changed = &new_lines[prefix..new_lines.len() - suffix];
    out.push_str(&format!(
        "@@ -{},{} +{},{} @@\n",
        prefix + 1,
        old_changed.len(),
        prefix + 1,
        new_changed.len()
    ));
    for line in old_changed {
        out.push('-');
        out.push_str(line);
        out.push('\n');
    }
    for line in new_changed {
        out.push('+');
        out.push_str(line);
        out.push('\n');
    }
    out
}

fn confirm(reader: &mut impl BufRead) -> Result<bool> {
    let mut answer = String::new();
    reader.take(128).read_line(&mut answer)?;
    ensure!(answer.len() < 128, "guidance confirmation is too long");
    Ok(matches!(answer.trim(), "y" | "Y" | "yes" | "YES"))
}

fn publish_guidance(
    root: &Path,
    target: &Path,
    original: Option<&str>,
    candidate: &str,
) -> Result<()> {
    ensure!(
        candidate.len() as u64 <= MAX_GUIDANCE_BYTES,
        "updated guidance file exceeds {} byte limit",
        MAX_GUIDANCE_BYTES
    );
    match original {
        Some(orig) => publish_existing_guidance(root, target, orig, candidate),
        None => publish_new_guidance(root, target, candidate),
    }
}

fn publish_existing_guidance(
    root: &Path,
    target: &Path,
    orig: &str,
    candidate: &str,
) -> Result<()> {
    let current = read_existing_target(target)?;
    ensure!(
        current.as_deref() == Some(orig),
        "target guidance file changed since preview; no edits applied"
    );
    let metadata = fs::symlink_metadata(target)?;
    let mut temporary = tempfile::NamedTempFile::new_in(root)?;
    temporary
        .as_file()
        .set_permissions(metadata.permissions())?;
    temporary.write_all(candidate.as_bytes())?;
    temporary.as_file().sync_all()?;
    let recheck = read_existing_target(target)?;
    ensure!(
        recheck.as_deref() == Some(orig),
        "target guidance file changed before publication; no edits applied"
    );
    temporary
        .persist(target)
        .map_err(|error| error.error)
        .context("publish guidance update")?;
    Ok(())
}

fn publish_new_guidance(root: &Path, target: &Path, candidate: &str) -> Result<()> {
    ensure!(
        fs::symlink_metadata(target).is_err_and(|e| e.kind() == io::ErrorKind::NotFound),
        "target guidance file appeared after preview; refusing to overwrite"
    );
    let mut temporary = tempfile::NamedTempFile::new_in(root)?;
    temporary.write_all(candidate.as_bytes())?;
    temporary.as_file().sync_all()?;
    temporary
        .persist_noclobber(target)
        .map_err(|error| error.error)
        .context("target guidance file appeared before publication; refusing to overwrite")?;
    Ok(())
}

struct GuidanceLock {
    path: PathBuf,
    token: Vec<u8>,
}

impl GuidanceLock {
    fn acquire(target: &Path) -> Result<Self> {
        let name = target
            .file_name()
            .context("guidance target has no filename")?
            .to_string_lossy();
        let path = target.with_file_name(format!(".{name}.guidance.lock"));
        let token = format!(
            "{}:{}",
            std::process::id(),
            SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos()
        )
        .into_bytes();
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .context(
                "guidance cooperative lock already exists or cannot be created; retry after the concurrent run finishes",
            )?;
        let guard = Self { path, token };
        file.write_all(&guard.token)?;
        Ok(guard)
    }
}

impl Drop for GuidanceLock {
    fn drop(&mut self) {
        let regular = fs::symlink_metadata(&self.path).is_ok_and(|m| {
            m.is_file() && !m.file_type().is_symlink() && m.len() == self.token.len() as u64
        });
        let mut value = Vec::new();
        let matches = regular
            && fs::File::open(&self.path)
                .and_then(|file| {
                    file.take(self.token.len() as u64 + 1)
                        .read_to_end(&mut value)
                })
                .is_ok()
            && value == self.token;
        if matches {
            let _ = fs::remove_file(&self.path);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::TestWorkspace;

    #[test]
    fn managed_block_preserves_custom_sections_crlf_and_rejects_anomalies() {
        let ws = TestWorkspace::new("agent-guidance-unit");
        crate::preset::init(&ws.root, "generic", false).unwrap();
        let project = Project::discover_for_plan(Some(ws.root.clone()), None).unwrap();
        let block_crlf = render_managed_block(&project, false, "\r\n").unwrap();
        let initial = "# Custom Team Notes\r\nKeep this untouched.\r\n";
        let merged = merge_managed_block(Some(initial), &block_crlf, "\r\n").unwrap();
        assert!(merged.starts_with("# Custom Team Notes\r\nKeep this untouched.\r\n\r\n"));
        assert!(merged.contains("Never self-approve waivers."));
        assert!(!merged.contains("--profile ci"));
        // Idempotent second run
        let again = merge_managed_block(Some(&merged), &block_crlf, "\r\n").unwrap();
        assert_eq!(again, merged);
        // Hand-edit inside managed block rejected
        let hand_edited = merged.replace("Never self-approve waivers.", "Custom hand edit.");
        assert!(merge_managed_block(Some(&hand_edited), &block_crlf, "\r\n").is_err());
        // Edits outside managed block are allowed and preserved
        let outside_edited = merged.replace("Keep this untouched.", "Updated custom note.");
        let updated = merge_managed_block(Some(&outside_edited), &block_crlf, "\r\n").unwrap();
        assert!(updated.contains("Updated custom note."));
        // Duplicate / dangling / reversed markers rejected
        let dangling = format!("{BEGIN_PREFIX}v1 sha256:{} -->\nhello\n", "a".repeat(64));
        assert!(find_managed_block(&dangling).is_err());
        let reversed = format!(
            "{END_MARKER}\n{BEGIN_PREFIX}v1 sha256:{} -->\n",
            "a".repeat(64)
        );
        assert!(find_managed_block(&reversed).is_err());
        let duplicated = format!("{merged}{block_crlf}");
        assert!(find_managed_block(&duplicated).is_err());
    }

    #[test]
    fn cooperative_lock_and_noclobber_prevent_concurrent_overwrite() {
        let ws = TestWorkspace::new("agent-guidance-lock");
        let target = ws.join("AGENTS.md");
        let guard = GuidanceLock::acquire(&target).unwrap();
        assert!(GuidanceLock::acquire(&target).is_err());
        drop(guard);
        assert!(!ws.join(".AGENTS.md.guidance.lock").exists());
        // If file appears after preview (original = None), publish_guidance refuses to clobber
        fs::write(&target, "appeared concurrently").unwrap();
        assert!(publish_guidance(&ws.root, &target, None, "new content").is_err());
        assert_eq!(
            fs::read_to_string(&target).unwrap(),
            "appeared concurrently"
        );
        // If existing file changed since preview, publish_guidance refuses to overwrite
        assert!(
            publish_guidance(&ws.root, &target, Some("stale original"), "new content").is_err()
        );
        assert_eq!(
            fs::read_to_string(&target).unwrap(),
            "appeared concurrently"
        );
    }
}
