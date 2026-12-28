mod config;
mod matcher;

#[cfg(test)]
mod tests;

use crate::error::CodedError;
use crate::project::Project;
use crate::utils::{fs as output_fs, git};
use anyhow::{Context, Result};
use config::SecretScanner;
use serde::Serialize;
use std::fs;
use std::io::Read;
use std::path::Path;

const MAX_SECRET_SCAN_FILE_BYTES: u64 = 16 * 1024 * 1024;
pub(crate) const MAX_SECRET_FINDING_DETAILS: usize = 1000;

/// Location-only secret finding metadata. Never contains matched values,
/// source snippets, columns, lengths, or reversible digests.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct SecretFindingDetail {
    pub file: String,
    pub line: usize,
    pub rule_id: String,
}

#[derive(Debug, Clone)]
pub(crate) struct SecretScanOutcome {
    pub findings: Vec<String>,
    pub details: Vec<SecretFindingDetail>,
    pub details_truncated: bool,
}

fn reject_oversized_file(file: &str, size: u64) -> Result<()> {
    if size > MAX_SECRET_SCAN_FILE_BYTES {
        anyhow::bail!(
            "secret scan file {file:?} is too large ({} bytes; limit {} bytes)",
            size,
            MAX_SECRET_SCAN_FILE_BYTES
        );
    }
    Ok(())
}

fn read_working_tree_file(path: &Path, file: &str, size: u64) -> Result<Option<Vec<u8>>> {
    reject_oversized_file(file, size)?;
    let source = match fs::File::open(path) {
        Ok(source) => source,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(anyhow::Error::from(error).context(format!("open {file}"))),
    };
    let mut bytes = Vec::with_capacity(size as usize);
    source
        .take(MAX_SECRET_SCAN_FILE_BYTES + 1)
        .read_to_end(&mut bytes)
        .with_context(|| format!("read {file}"))?;
    reject_oversized_file(file, bytes.len() as u64)?;
    Ok(Some(bytes))
}

/// Errors emitted by the secret-scan boundary.
#[derive(Debug, thiserror::Error)]
pub enum SecretsError {
    #[error("secret scan configuration failed: {message}")]
    Configuration { message: String },
    #[error("secret scan failed: {message}")]
    Scan { message: String },
}

impl SecretsError {
    fn configuration(error: anyhow::Error) -> Self {
        Self::Configuration {
            message: format!("{error:#}"),
        }
    }

    fn scan(error: anyhow::Error) -> Self {
        Self::Scan {
            message: format!("{error:#}"),
        }
    }
}

impl CodedError for SecretsError {
    fn code(&self) -> &'static str {
        match self {
            Self::Configuration { .. } => "E1201",
            Self::Scan { .. } => "E1202",
        }
    }
}
#[derive(Debug, Clone, Copy)]
pub enum SecretMode {
    WorkingTree,
    Staged,
}

#[derive(Debug, Serialize)]
struct SecretReport<'a> {
    timestamp: String,
    mode: &'a str,
    findings: &'a [String],
}

fn scanner_for_mode(project: &Project, mode: SecretMode) -> Result<SecretScanner> {
    match mode {
        SecretMode::WorkingTree => SecretScanner::load(&project.secrets_config),
        SecretMode::Staged if project.input().is_snapshot() => {
            SecretScanner::load(&project.secrets_config)
        }
        SecretMode::Staged => {
            let relative = project
                .secrets_config
                .strip_prefix(&project.root)
                .context("secret scan configuration must stay inside the project")?;
            let relative = git::index_path(relative)?;
            let size = git::staged_file_size(&project.root, &relative)?.ok_or_else(|| {
                anyhow::anyhow!("staged secret scan configuration is missing: {relative}")
            })?;
            reject_oversized_file(&relative, size)?;
            let bytes = git::staged_file(&project.root, &relative)?.ok_or_else(|| {
                anyhow::anyhow!("staged secret scan configuration is missing: {relative}")
            })?;
            reject_oversized_file(&relative, bytes.len() as u64)?;
            let source = std::str::from_utf8(&bytes)
                .context("staged secret scan configuration must be UTF-8")?;
            SecretScanner::from_source(source)
                .with_context(|| format!("parse staged secret scan configuration {relative}"))
        }
    }
}

fn scan_files(
    project: &Project,
    mode: SecretMode,
) -> std::result::Result<Vec<String>, SecretsError> {
    let files = if let Some(manifest) = &project.input().content {
        manifest
            .files
            .iter()
            .map(|file| file.path.clone())
            .collect()
    } else {
        match mode {
            SecretMode::WorkingTree => git::null_terminated_paths(
                &project.root,
                [
                    "ls-files",
                    "--cached",
                    "--others",
                    "--exclude-standard",
                    "-z",
                ],
            )
            .map_err(SecretsError::scan)?,
            SecretMode::Staged => git::null_terminated_paths(
                &project.root,
                [
                    "diff",
                    "--cached",
                    "--diff-filter=ACMR",
                    "--name-only",
                    "-z",
                ],
            )
            .map_err(SecretsError::scan)?,
        }
    };
    Ok(files)
}

fn read_working_scan_file(
    project: &Project,
    file: &str,
) -> std::result::Result<Option<Vec<u8>>, SecretsError> {
    let path = project.execution_root.join(file);
    let metadata = match fs::symlink_metadata(&path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(SecretsError::scan(
                anyhow::Error::from(error).context(format!("inspect {file}")),
            ));
        }
    };
    if metadata.file_type().is_symlink() || !metadata.file_type().is_file() {
        return Ok(None);
    }
    let size = fs::metadata(&path)
        .map_err(|error| SecretsError::scan(anyhow::Error::from(error)))?
        .len();
    read_working_tree_file(&path, file, size).map_err(SecretsError::scan)
}

fn read_snapshot_scan_file(
    project: &Project,
    file: &str,
) -> std::result::Result<Option<Vec<u8>>, SecretsError> {
    let path = project.execution_root.join(file);
    let metadata = match fs::symlink_metadata(&path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(SecretsError::scan(
                anyhow::Error::from(error).context(format!("inspect {file}")),
            ));
        }
    };
    if metadata.file_type().is_symlink() || !metadata.is_file() {
        return Ok(None);
    }
    read_working_tree_file(&path, file, metadata.len()).map_err(SecretsError::scan)
}

fn read_staged_scan_file(
    project: &Project,
    file: &str,
) -> std::result::Result<Option<Vec<u8>>, SecretsError> {
    let Some(size) = git::staged_file_size(&project.root, file).map_err(SecretsError::scan)? else {
        return Ok(None);
    };
    reject_oversized_file(file, size).map_err(SecretsError::scan)?;
    git::staged_file(&project.root, file).map_err(SecretsError::scan)
}

pub fn scan(project: &Project, mode: SecretMode) -> std::result::Result<Vec<String>, SecretsError> {
    scan_with_options(project, mode, None).map(|outcome| outcome.findings)
}

pub(crate) fn scan_detailed(
    project: &Project,
    mode: SecretMode,
) -> std::result::Result<SecretScanOutcome, SecretsError> {
    scan_detailed_with_limit(project, mode, MAX_SECRET_FINDING_DETAILS)
}

pub(crate) fn scan_detailed_with_limit(
    project: &Project,
    mode: SecretMode,
    detail_limit: usize,
) -> std::result::Result<SecretScanOutcome, SecretsError> {
    scan_with_options(project, mode, Some(detail_limit))
}

fn scan_with_options(
    project: &Project,
    mode: SecretMode,
    detail_limit: Option<usize>,
) -> std::result::Result<SecretScanOutcome, SecretsError> {
    let files = scan_files(project, mode)?;
    let patterns = scanner_for_mode(project, mode).map_err(SecretsError::configuration)?;
    let mut findings = Vec::new();
    let mut details = Vec::new();
    let mut details_truncated = false;

    for file in files {
        if crate::process::cancelled() {
            return Err(SecretsError::scan(anyhow::anyhow!("secret scan cancelled")));
        }
        let bytes = match mode {
            SecretMode::WorkingTree => read_working_scan_file(project, &file)?,
            SecretMode::Staged if project.input().is_snapshot() => {
                read_snapshot_scan_file(project, &file)?
            }
            SecretMode::Staged => read_staged_scan_file(project, &file)?,
        };
        let Some(bytes) = bytes else { continue };
        reject_oversized_file(&file, bytes.len() as u64).map_err(SecretsError::scan)?;
        if let Some(limit) = detail_limit {
            let remaining = limit.saturating_sub(details.len());
            let (matched, file_details, file_truncated) =
                patterns.scan_file_details(&file, &bytes, remaining);
            if matched {
                findings.push(file);
            }
            details.extend(file_details);
            if file_truncated {
                details_truncated = true;
            }
        } else if patterns.is_match(&bytes) {
            findings.push(file);
        }
    }
    if detail_limit.is_some() {
        details.sort();
        details.dedup();
    }

    let mode_label = match mode {
        SecretMode::WorkingTree => "working-tree",
        SecretMode::Staged => "staged",
    };
    output_fs::confined_write_json(
        &project.reports,
        Path::new("secret_scan.json"),
        &SecretReport {
            timestamp: chrono::Utc::now().to_rfc3339(),
            mode: mode_label,
            findings: &findings,
        },
        true,
    )
    .map_err(SecretsError::scan)?;
    Ok(SecretScanOutcome {
        findings,
        details,
        details_truncated,
    })
}

#[cfg(test)]
mod detail_tests {
    use super::config::{line_number_at_offset, SecretScanner};
    use super::*;
    use crate::test_support::TestWorkspace;

    fn default_scanner() -> SecretScanner {
        SecretScanner::from_source(include_str!("../../presets/default.secrets.toml"))
            .expect("default secret config")
    }

    #[test]
    fn line_numbers_handle_lf_crlf_multiline_and_invalid_utf8_bytes() {
        assert_eq!(line_number_at_offset(b"abc", 0), 1);
        assert_eq!(line_number_at_offset(b"line1\nline2", 6), 2);
        assert_eq!(line_number_at_offset(b"line1\r\nline2", 7), 2);
        assert_eq!(line_number_at_offset(b"\xff\xfe\nbad\xff\r\nmatch", 10), 3);

        let scanner = default_scanner();
        let ghp = ["gh", "p_abcdefghijklmnopqrstuvwxyz123456"].concat();
        let jwt_secret = ["JWT_", "SECRET=correct-horse-battery-staple"].concat();
        let pg = [
            "DATABASE_URL=postgresql://app:",
            "m4pL9vQ2sR7x@db.internal/arc_admin",
        ]
        .concat();
        let webhook_query = [
            "WEBHOOK_URL=https://hooks.internal.example/notify?key=",
            "8fbf86b6-4f96-4b69-a97c-6ec55f845db1",
        ]
        .concat();
        let webhook_path = [
            "ALERT_WEBHOOK_URL=https://hooks.internal.example/notify/",
            "c51d43d18e6046e0b4ae192c187a44c7",
        ]
        .concat();

        let mut payload = Vec::new();
        payload.extend_from_slice(b"\xff\xfe invalid utf8 header\r\n");
        payload.extend_from_slice(format!("{ghp} and {ghp}\r\n").as_bytes()); // line 2 (duplicate same rule)
        payload.extend_from_slice(format!("{jwt_secret}\n").as_bytes()); // line 3
        payload.extend_from_slice(format!("{pg}\r\n").as_bytes()); // line 4
        payload.extend_from_slice(format!("{webhook_query}\n").as_bytes()); // line 5
        payload.extend_from_slice(format!("{webhook_path}\n").as_bytes()); // line 6
                                                                           // Local test DB placeholder must NOT match.
        payload.extend_from_slice(
            b"DATABASE_URL=postgresql://postgres:postgres@localhost/arc_admin_test\n",
        );

        let (matched, details, truncated) = scanner.scan_file_details("app.env", &payload, 100);
        assert!(matched);
        assert!(!truncated);
        assert_eq!(
            details,
            vec![
                SecretFindingDetail {
                    file: "app.env".into(),
                    line: 2,
                    rule_id: "provider-token".into(),
                },
                SecretFindingDetail {
                    file: "app.env".into(),
                    line: 3,
                    rule_id: "named-secret".into(),
                },
                SecretFindingDetail {
                    file: "app.env".into(),
                    line: 4,
                    rule_id: "postgres-credentials".into(),
                },
                SecretFindingDetail {
                    file: "app.env".into(),
                    line: 5,
                    rule_id: "secret-bearing-webhook-url".into(),
                },
                SecretFindingDetail {
                    file: "app.env".into(),
                    line: 6,
                    rule_id: "secret-bearing-webhook-url".into(),
                },
            ]
        );

        // Zero plaintext leakage: serialized JSON has only file, line, rule_id.
        let serialized = serde_json::to_string(&details).unwrap();
        for forbidden in [
            &ghp,
            "correct-horse-battery-staple",
            "m4pL9vQ2sR7x",
            "8fbf86b6-4f96-4b69-a97c-6ec55f845db1",
            "c51d43d18e6046e0b4ae192c187a44c7",
        ] {
            assert!(
                !serialized.contains(forbidden),
                "leaked secret: {forbidden}"
            );
        }

        // Single rule matching across multiple lines reports the 1-based starting line.
        let multiline_scanner = SecretScanner::from_source(
            r#"
version = 2
[placeholders]
minimum_unique_characters = 4
maximum_nonalphanumeric_characters = 2
prefixes = []
markers = []
exact = []
[[rules]]
id = "multiline-token"
kind = "direct"
pattern = 'BEGIN_MULTILINE_SECRET\r?\n[A-Za-z0-9]{16,}\r?\nEND_MULTILINE_SECRET'
"#,
        )
        .expect("multiline scanner");
        let multiline_payload = b"\xff\xfe header\r\nline2\nBEGIN_MULTILINE_SECRET\r\nSECRETBODY1234567890\nEND_MULTILINE_SECRET\ntail\n";
        let (ml_matched, ml_details, ml_truncated) =
            multiline_scanner.scan_file_details("multi.txt", multiline_payload, 100);
        assert!(ml_matched);
        assert!(!ml_truncated);
        assert_eq!(
            ml_details,
            vec![SecretFindingDetail {
                file: "multi.txt".into(),
                line: 3,
                rule_id: "multiline-token".into(),
            }]
        );
        let ml_json = serde_json::to_string(&ml_details).unwrap();
        assert!(!ml_json.contains("SECRETBODY1234567890"));
    }

    #[test]
    fn detail_budget_truncates_details_without_dropping_affected_files() {
        let workspace = TestWorkspace::new("secrets-detail-budget");
        crate::preset::init(&workspace.root, "generic", false).expect("init");
        workspace.init_git();
        let ghp = ["gh", "p_abcdefghijklmnopqrstuvwxyz123456"].concat();
        let aws = ["AK", "IAIOSFODNN7EXAMPLE"].concat();
        fs::write(workspace.root.join("a.txt"), format!("{ghp}\n{aws}\n")).unwrap();
        fs::write(workspace.root.join("b.txt"), format!("ok\n{ghp}\n")).unwrap();
        let project = Project::discover(Some(workspace.root.clone()), None).unwrap();

        let outcome = scan_detailed_with_limit(&project, SecretMode::WorkingTree, 1).expect("scan");
        assert_eq!(outcome.findings, vec!["a.txt", "b.txt"]);
        assert_eq!(outcome.details.len(), 1);
        assert!(outcome.details_truncated);
        assert_eq!(outcome.details[0].file, "a.txt");
        assert_eq!(outcome.details[0].line, 1);
        assert_eq!(outcome.details[0].rule_id, "provider-token");

        let full = scan_detailed(&project, SecretMode::WorkingTree).expect("full scan");
        assert_eq!(full.findings, vec!["a.txt", "b.txt"]);
        assert!(!full.details_truncated);
        assert_eq!(full.details.len(), 3);
        assert_eq!(
            full.details
                .iter()
                .map(|d| (d.file.as_str(), d.line, d.rule_id.as_str()))
                .collect::<Vec<_>>(),
            vec![
                ("a.txt", 1, "provider-token"),
                ("a.txt", 2, "provider-token"),
                ("b.txt", 2, "provider-token"),
            ]
        );
    }

    #[test]
    fn scanner_config_validation_rejects_bad_version_ids_and_rule_shapes() {
        let base_placeholders = "[placeholders]\nminimum_unique_characters = 4\nmaximum_nonalphanumeric_characters = 2\nprefixes = [\"${\"]\nmarkers = [\"change-me\"]\nexact = [\"password\"]\n";
        for bad in [
            format!("version = 1\n{base_placeholders}\n[[rules]]\nid='a'\nkind='direct'\npattern='x'\n"),
            "version = 2\n[placeholders]\nminimum_unique_characters = 0\nmaximum_nonalphanumeric_characters = 2\nprefixes = []\nmarkers = []\nexact = []\n[[rules]]\nid='a'\nkind='direct'\npattern='x'\n".to_string(),
            format!("version = 2\n{base_placeholders}\n[[rules]]\nid='bad id!'\nkind='direct'\npattern='x'\n"),
            format!("version = 2\n{base_placeholders}\n[[rules]]\nid='dup'\nkind='direct'\npattern='x'\n[[rules]]\nid='dup'\nkind='direct'\npattern='y'\n"),
            format!("version = 2\n{base_placeholders}\n[[rules]]\nid='pg'\nkind='postgres-url'\npattern='(a)(b)(c)(d)'\nusername_capture=1\npassword_capture=1\nhost_capture=3\ndatabase_capture=4\nminimum_length=8\n"),
            format!("version = 2\n{base_placeholders}\n[[rules]]\nid='wh'\nkind='webhook-url'\npattern='(https://x)'\ncapture=1\nquery_parameters=[]\nquery_minimum_length=8\npath_minimum_length=8\n"),
        ] {
            assert!(SecretScanner::from_source(&bad).is_err(), "{bad}");
        }
    }
}
