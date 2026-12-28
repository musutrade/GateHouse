//! Pure in-memory file path validation and scope classification.
//! Never spawns Git or writes reports; shared by read-only MCP and `diagnose`.
use super::{ScopeError, ScopeResult};
use crate::config::UnmatchedScope;
use crate::project::Project;
use anyhow::{bail, ensure, Context, Result};
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Component, Path};

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ValidatedFilePath {
    pub normalized: String,
    pub exists_on_disk: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct FileMatchDetail {
    pub path: String,
    pub matched: bool,
    pub rules: Vec<usize>,
    pub direct_components: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PureClassification {
    pub scope: ScopeResult,
    pub file_matches: Vec<FileMatchDetail>,
    pub direct_components: BTreeSet<String>,
    pub impact_chains: BTreeMap<String, Vec<String>>,
    pub expanded_by_unmatched: bool,
}

/// Validate a caller-supplied repository-relative file path without following
/// symlinks. Rejects empty, NUL, absolute, Windows-prefix/backslash, parent
/// traversal, symlinked ancestors, symlinks, and non-regular files.
/// When `allow_missing` is true, a missing leaf returns `exists_on_disk = false`
/// so callers with Git context can detect tracked deletions.
pub(crate) fn validate_relative_file_path(
    root: &Path,
    raw: &str,
    allow_missing: bool,
) -> Result<ValidatedFilePath> {
    ensure!(!raw.is_empty(), "file path must not be empty");
    ensure!(
        !raw.contains('\0') && !raw.contains('\\') && !raw.contains(':'),
        "file path contains forbidden characters or path separators"
    );
    ensure!(
        !raw.starts_with('/'),
        "file path must be relative to the project root"
    );
    let candidate = Path::new(raw);
    let mut parts = Vec::new();
    for component in candidate.components() {
        match component {
            Component::Normal(part) => {
                let segment = part.to_str().context("file path must be valid UTF-8")?;
                ensure!(!segment.is_empty(), "file path contains an empty segment");
                parts.push(segment.to_owned());
            }
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                bail!("file path must stay inside the project root without parent traversal");
            }
        }
    }
    ensure!(
        !parts.is_empty(),
        "file path must name a file inside the project root"
    );
    let normalized = parts.join("/");
    let mut current = root.to_path_buf();
    for (index, segment) in parts.iter().enumerate() {
        current.push(segment);
        let is_last = index + 1 == parts.len();
        match fs::symlink_metadata(&current) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    bail!("symbolic links are not allowed in file path: {normalized}");
                }
                if is_last {
                    ensure!(
                        meta.file_type().is_file(),
                        "target path is not a regular file: {normalized}"
                    );
                    return Ok(ValidatedFilePath {
                        normalized,
                        exists_on_disk: true,
                    });
                }
                ensure!(
                    meta.file_type().is_dir(),
                    "parent component is not a directory: {normalized}"
                );
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                if allow_missing {
                    return Ok(ValidatedFilePath {
                        normalized,
                        exists_on_disk: false,
                    });
                }
                bail!("file does not exist inside project root: {normalized}");
            }
            Err(error) => {
                return Err(error).with_context(|| format!("inspect file path {normalized}"));
            }
        }
    }
    unreachable!("non-empty parts always return on last segment")
}

/// Pure in-memory scope classification for an explicit, deduplicated list of
/// normalized repository-relative paths. Zero Git subprocesses and zero writes.
pub(crate) fn classify_files_pure(
    project: &Project,
    paths: &[String],
    mode_label: &str,
    enforce_unmatched_fail: bool,
) -> std::result::Result<PureClassification, ScopeError> {
    project
        .config
        .validate_impact_inputs(&project.execution_root)
        .map_err(ScopeError::configuration)?;
    let changed_files: Vec<String> = paths
        .iter()
        .cloned()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let mut file_matches = Vec::with_capacity(changed_files.len());
    let mut direct_components = BTreeSet::new();
    let mut unmatched_files = Vec::new();
    for path in &changed_files {
        let rules = project.scope_rules.matching_rules(path);
        let mut path_components = BTreeSet::new();
        for index in &rules {
            path_components.extend(
                project.config.scope.rules[*index]
                    .components
                    .iter()
                    .cloned(),
            );
        }
        let matched = !rules.is_empty();
        if matched {
            direct_components.extend(path_components.iter().cloned());
        } else {
            unmatched_files.push(path.clone());
        }
        file_matches.push(FileMatchDetail {
            path: path.clone(),
            matched,
            rules,
            direct_components: path_components.into_iter().collect(),
        });
    }
    let parents = project.config.impact_parents(&direct_components);
    let mut impact_chains = BTreeMap::new();
    for consumer in parents.keys() {
        let mut chain = vec![consumer.clone()];
        while let Some(parent) = parents.get(chain.last().expect("nonempty chain")) {
            chain.push(parent.clone());
        }
        chain.reverse();
        impact_chains.insert(consumer.clone(), chain);
    }
    let mut components = direct_components.clone();
    components.extend(parents.into_keys());
    let mut expanded_by_unmatched = false;
    match project.config.scope.unmatched {
        UnmatchedScope::Fail if !unmatched_files.is_empty() && enforce_unmatched_fail => {
            return Err(ScopeError::UnmatchedFiles {
                count: unmatched_files.len(),
                files: unmatched_files.join(", "),
            });
        }
        UnmatchedScope::All if !unmatched_files.is_empty() => {
            components.extend(project.config.components());
            expanded_by_unmatched = true;
        }
        UnmatchedScope::Fail | UnmatchedScope::All | UnmatchedScope::Ignore => {}
    }
    Ok(PureClassification {
        scope: ScopeResult {
            mode: mode_label.to_string(),
            changed_files,
            components,
            unmatched_files,
        },
        file_matches,
        direct_components,
        impact_chains,
        expanded_by_unmatched,
    })
}

/// Pure in-memory component selection without Git or report writes.
pub(crate) fn select_explicit_components_pure(
    project: &Project,
    components: &[String],
) -> Result<ScopeResult> {
    project
        .config
        .validate_impact_inputs(&project.execution_root)?;
    let known = project.config.components();
    let mut selected = BTreeSet::new();
    for component in components {
        ensure!(known.contains(component), "unknown component {component:?}");
        selected.insert(component.clone());
    }
    Ok(ScopeResult {
        mode: "components".to_string(),
        changed_files: Vec::new(),
        components: selected,
        unmatched_files: Vec::new(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::TestWorkspace;

    #[test]
    fn relative_path_validation_rejects_escapes_symlinks_and_directories() {
        let workspace = TestWorkspace::new("scope-classify-paths");
        fs::create_dir_all(workspace.join("src")).unwrap();
        fs::write(workspace.join("src/lib.rs"), "fn main() {}\n").unwrap();
        let valid = validate_relative_file_path(&workspace.root, "./src/lib.rs", false).unwrap();
        assert_eq!(valid.normalized, "src/lib.rs");
        assert!(valid.exists_on_disk);
        let missing = validate_relative_file_path(&workspace.root, "src/gone.rs", true).unwrap();
        assert_eq!(missing.normalized, "src/gone.rs");
        assert!(!missing.exists_on_disk);
        for bad in [
            "",
            "/etc/passwd",
            "../escape.rs",
            "src/../escape.rs",
            "src\\lib.rs",
            "C:lib.rs",
            "src/a\0b.rs",
            ".",
            "src",
            "src/missing.rs",
        ] {
            assert!(
                validate_relative_file_path(&workspace.root, bad, false).is_err(),
                "expected rejection for {bad:?}"
            );
        }
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(workspace.join("src/lib.rs"), workspace.join("link.rs"))
                .unwrap();
            assert!(validate_relative_file_path(&workspace.root, "link.rs", true).is_err());
            std::os::unix::fs::symlink(workspace.join("src"), workspace.join("linked_dir"))
                .unwrap();
            assert!(
                validate_relative_file_path(&workspace.root, "linked_dir/lib.rs", true).is_err()
            );
        }
    }
}
