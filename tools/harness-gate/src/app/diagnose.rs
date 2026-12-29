//! Standalone, non-authoritative, partial file-level incremental diagnostic
//! (`harness-gate diagnose --file <rel-path> --json`).
//!
//! Strictly isolated from formal verification:
//! - Never calls `Project::prepare()`, never writes reports/logs/cache/baselines.
//! - Never executes project commands, services, collectors, or consumes nonces.
//! - Always sets `authoritative = false`, `partial = true`, `ci_eligible = false`,
//!   and `verification_result = null`.
use super::mcp::sanitize_text;
use crate::cli::Cli;
use crate::config::UnmatchedScope;
use crate::error::CliError;
use crate::project::Project;
use crate::scope::{classify_files_pure, validate_relative_file_path, ScopeResult};
use crate::utils::git;
use anyhow::Result;
use serde::Serialize;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

const DIAGNOSTIC_SCHEMA: &str = "file-diagnostic/v1";
const NON_AUTHORITATIVE_NOTICE: &str = "Non-authoritative partial file-level diagnostic only. No gates, commands, services, or quality collectors were executed; this output cannot satisfy CI or establish PASS.";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum DiagnosticStatus {
    Bounded,
    Expanded,
    Undecidable,
    InvalidRequest,
}

#[derive(Debug, Clone, Serialize)]
struct DiagnosticReason {
    code: String,
    message: String,
}

#[derive(Debug, Clone, Serialize)]
struct DiagnosticFileMatch {
    path: String,
    matched: bool,
    rules: Vec<usize>,
    direct_components: Vec<String>,
    status: &'static str,
}

#[derive(Debug, Clone, Serialize)]
struct DiagnosticImpactChain {
    component: String,
    chain: Vec<String>,
}

#[derive(Debug, Clone, Serialize)]
struct DiagnosticStep {
    id: String,
    label: String,
    kind: String,
    component: Option<String>,
    depends_on: Vec<String>,
    reason: String,
}

#[derive(Debug, Serialize)]
struct FileDiagnosticEnvelope {
    schema: &'static str,
    authoritative: bool,
    partial: bool,
    ci_eligible: bool,
    verification_result: Option<()>,
    status: DiagnosticStatus,
    notice: &'static str,
    profile: Option<String>,
    unmatched_policy: Option<&'static str>,
    requested_files: Vec<String>,
    evaluated_files: Vec<String>,
    file_matches: Vec<DiagnosticFileMatch>,
    affected_components: Vec<String>,
    impact_chains: Vec<DiagnosticImpactChain>,
    selected_steps: Vec<DiagnosticStep>,
    not_executed: Vec<String>,
    reasons: Vec<DiagnosticReason>,
    omissions: Vec<DiagnosticReason>,
    recommended_commands: Vec<Vec<String>>,
    diagnostics: Vec<DiagnosticReason>,
}

impl FileDiagnosticEnvelope {
    fn base(status: DiagnosticStatus) -> Self {
        Self {
            schema: DIAGNOSTIC_SCHEMA,
            authoritative: false,
            partial: true,
            ci_eligible: false,
            verification_result: None,
            status,
            notice: NON_AUTHORITATIVE_NOTICE,
            profile: None,
            unmatched_policy: None,
            requested_files: Vec::new(),
            evaluated_files: Vec::new(),
            file_matches: Vec::new(),
            affected_components: Vec::new(),
            impact_chains: Vec::new(),
            selected_steps: Vec::new(),
            not_executed: Vec::new(),
            reasons: Vec::new(),
            omissions: vec![reason(
                "NON_AUTHORITATIVE_NOT_EXECUTED",
                "Static diagnostic only; no built-in gates, commands, or quality collectors ran.",
            )],
            recommended_commands: Vec::new(),
            diagnostics: Vec::new(),
        }
    }
}

fn reason(code: impl Into<String>, message: impl Into<String>) -> DiagnosticReason {
    DiagnosticReason {
        code: code.into(),
        message: sanitize_text(&message.into()),
    }
}

pub(super) fn run(
    cli: &Cli,
    files: &[PathBuf],
    profile: Option<&str>,
    json_output: bool,
) -> Result<bool, CliError> {
    let envelope = compute(cli, files, profile);
    let ok = matches!(
        envelope.status,
        DiagnosticStatus::Bounded | DiagnosticStatus::Expanded
    );
    if json_output {
        println!(
            "{}",
            serde_json::to_string_pretty(&envelope).map_err(anyhow::Error::from)?
        );
    } else {
        print!("{}", render_human(&envelope));
    }
    Ok(ok)
}

fn compute(
    cli: &Cli,
    files: &[PathBuf],
    requested_profile: Option<&str>,
) -> FileDiagnosticEnvelope {
    let root = match resolve_root(cli) {
        Ok(root) => root,
        Err(error) => {
            return invalid_envelope(
                "INVALID_PROJECT_ROOT",
                &format!("{error:#}"),
                Vec::new(),
                Vec::new(),
            );
        }
    };
    let validated = match validate_requested_files(&root, files) {
        Ok(list) => list,
        Err((code, message)) => {
            return invalid_envelope(code, &message, Vec::new(), Vec::new());
        }
    };
    let requested_files: Vec<String> = validated.keys().cloned().collect();

    let project = match Project::discover_for_plan(Some(root.clone()), cli.config.clone()) {
        Ok(project) => project,
        Err(error) => {
            return config_error_envelope(
                DiagnosticStatus::InvalidRequest,
                "CONFIG_INVALID",
                &error,
                requested_files,
            );
        }
    };
    if let Err(error) = crate::plugins::check_readonly(&project.execution_root, &cli.plugins) {
        return config_error_envelope(
            DiagnosticStatus::Undecidable,
            "PLUGIN_LOCK_INVALID",
            &error,
            requested_files,
        );
    }
    if let Err(error) = project
        .config
        .validate_impact_inputs(&project.execution_root)
    {
        return config_error_envelope(
            DiagnosticStatus::Undecidable,
            "IMPACT_INPUT_PIN_STALE",
            &error,
            requested_files,
        );
    }

    let explicit_profile = requested_profile.is_some();
    let profile_name = requested_profile.unwrap_or(&project.config.project.default_profile);
    if !project
        .config
        .steps
        .iter()
        .any(|step| step.profiles.contains(profile_name))
    {
        let mut env = invalid_envelope(
            "UNKNOWN_PROFILE",
            &format!("unknown or empty verification profile {profile_name:?}"),
            requested_files,
            vec![vec!["harness-gate".into(), "config".into(), "check".into()]],
        );
        env.unmatched_policy = Some(unmatched_label(project.config.scope.unmatched));
        return env;
    }

    let git_context = match collect_readonly_git_context(&project.root) {
        Ok(ctx) => ctx,
        Err(message) => {
            return undecidable_git_envelope(&project, profile_name, requested_files, &message);
        }
    };
    evaluate_with_git(
        &project,
        profile_name,
        explicit_profile,
        &validated,
        &git_context,
    )
}

fn resolve_root(cli: &Cli) -> Result<PathBuf> {
    let raw = match &cli.project_root {
        Some(path) => path.clone(),
        None => std::env::current_dir()?,
    };
    let canonical = raw.canonicalize()?;
    anyhow::ensure!(
        canonical.is_dir(),
        "project root is not a directory: {}",
        canonical.display()
    );
    Ok(canonical)
}

fn validate_requested_files(
    root: &Path,
    files: &[PathBuf],
) -> std::result::Result<BTreeMap<String, bool>, (&'static str, String)> {
    if files.is_empty() {
        return Err(("EMPTY_FILES", "at least one --file path is required".into()));
    }
    let mut map = BTreeMap::new();
    for path in files {
        let raw = path
            .to_str()
            .ok_or(("INVALID_FILE_PATH", "file path must be valid UTF-8".into()))?;
        let valid = validate_relative_file_path(root, raw, true)
            .map_err(|error| ("INVALID_FILE_PATH", format!("{error:#}")))?;
        map.insert(valid.normalized, valid.exists_on_disk);
    }
    Ok(map)
}

struct ReadonlyGitContext {
    all_changed: BTreeSet<String>,
    deleted: BTreeSet<String>,
    added_or_untracked: BTreeSet<String>,
    rename_pairs: Vec<(String, String)>,
}

fn collect_git_scope_paths<const N: usize>(
    root: &Path,
    args: [&str; N],
    label: &str,
) -> std::result::Result<Vec<String>, String> {
    git::scope_paths(root, args, true).map_err(|e| format!("read {label} failed: {e:#}"))
}

fn collect_readonly_git_context(root: &Path) -> std::result::Result<ReadonlyGitContext, String> {
    let check = git::capture_readonly(root, ["rev-parse", "--is-inside-work-tree"])
        .map_err(|e| format!("Git context unavailable: {e:#}"))?;
    if !check.status.success() || check.stdout != b"true\n" {
        return Err("project root is not a Git worktree; cannot verify renames, deletions, or rule/lock changes".into());
    }
    let unstaged = collect_git_scope_paths(
        root,
        [
            "diff",
            "--no-ext-diff",
            "--no-textconv",
            "--no-renames",
            "--name-only",
            "-z",
        ],
        "unstaged diff",
    )?;
    let staged = collect_git_scope_paths(
        root,
        [
            "diff",
            "--no-ext-diff",
            "--no-textconv",
            "--cached",
            "--no-renames",
            "--name-only",
            "-z",
        ],
        "staged diff",
    )?;
    let untracked = collect_git_scope_paths(
        root,
        ["ls-files", "--others", "--exclude-standard", "-z"],
        "untracked files",
    )?;
    let deleted_unstaged = collect_git_scope_paths(
        root,
        [
            "diff",
            "--no-ext-diff",
            "--no-textconv",
            "--no-renames",
            "--diff-filter=D",
            "--name-only",
            "-z",
        ],
        "unstaged deletions",
    )?;
    let deleted_staged = collect_git_scope_paths(
        root,
        [
            "diff",
            "--no-ext-diff",
            "--no-textconv",
            "--cached",
            "--no-renames",
            "--diff-filter=D",
            "--name-only",
            "-z",
        ],
        "staged deletions",
    )?;
    let added_staged = collect_git_scope_paths(
        root,
        [
            "diff",
            "--no-ext-diff",
            "--no-textconv",
            "--cached",
            "--no-renames",
            "--diff-filter=A",
            "--name-only",
            "-z",
        ],
        "staged additions",
    )?;
    let added_unstaged = collect_git_scope_paths(
        root,
        [
            "diff",
            "--no-ext-diff",
            "--no-textconv",
            "--no-renames",
            "--diff-filter=A",
            "--name-only",
            "-z",
        ],
        "unstaged additions",
    )?;

    let mut rename_pairs = parse_rename_pairs(
        root,
        [
            "diff",
            "--no-ext-diff",
            "--no-textconv",
            "--cached",
            "--name-status",
            "-z",
            "-M",
        ],
    )?;
    rename_pairs.extend(parse_rename_pairs(
        root,
        [
            "diff",
            "--no-ext-diff",
            "--no-textconv",
            "--name-status",
            "-z",
            "-M",
        ],
    )?);

    let mut all_changed = BTreeSet::new();
    all_changed.extend(unstaged);
    all_changed.extend(staged);
    all_changed.extend(untracked.iter().cloned());

    let mut deleted = BTreeSet::new();
    deleted.extend(deleted_unstaged);
    deleted.extend(deleted_staged);

    let mut added_or_untracked = BTreeSet::new();
    added_or_untracked.extend(untracked);
    added_or_untracked.extend(added_staged);
    added_or_untracked.extend(added_unstaged);

    Ok(ReadonlyGitContext {
        all_changed,
        deleted,
        added_or_untracked,
        rename_pairs,
    })
}

fn parse_rename_pairs<const N: usize>(
    root: &Path,
    args: [&str; N],
) -> std::result::Result<Vec<(String, String)>, String> {
    let output = git::capture_readonly(root, args)
        .map_err(|e| format!("read rename status failed: {e:#}"))?;
    if !output.status.success() {
        return Err("git diff --name-status failed".into());
    }
    let fields: Vec<String> = output
        .stdout
        .split(|&b| b == 0)
        .filter(|slice| !slice.is_empty())
        .map(|slice| String::from_utf8_lossy(slice).into_owned())
        .collect();
    let mut pairs = Vec::new();
    let mut idx = 0usize;
    while idx < fields.len() {
        let status = &fields[idx];
        if status.starts_with('R') || status.starts_with('C') {
            if idx + 2 < fields.len() {
                pairs.push((fields[idx + 1].clone(), fields[idx + 2].clone()));
            }
            idx += 3;
        } else {
            idx += 2;
        }
    }
    Ok(pairs)
}

fn path_exists_in_head(root: &Path, path: &str) -> bool {
    let spec = format!("HEAD:{path}");
    git::capture_readonly(root, ["cat-file", "-e", spec.as_str()])
        .is_ok_and(|output| output.status.success())
}

fn matches_repo_relative(base: &Path, candidate: &Path, path: &str) -> bool {
    candidate
        .strip_prefix(base)
        .is_ok_and(|rel| rel.to_string_lossy().replace('\\', "/") == path)
}

fn is_lockfile_name(path: &str) -> bool {
    let name = Path::new(path)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("");
    name.ends_with(".lock")
        || name.ends_with("-lock.json")
        || name.ends_with("-lock.yaml")
        || name.ends_with("-lock.yml")
        || matches!(name, "go.sum" | "yarn.lock" | "pnpm-lock.yaml")
}

fn is_global_control_or_lock_path(
    project: &Project,
    dep_controls: &BTreeSet<String>,
    path: &str,
) -> bool {
    if path.starts_with(".harness-gate/")
        || matches_repo_relative(&project.execution_root, &project.config_path, path)
        || matches_repo_relative(&project.execution_root, &project.audit_config, path)
        || matches_repo_relative(&project.execution_root, &project.secrets_config, path)
    {
        return true;
    }
    if project
        .config
        .scope
        .impact
        .as_ref()
        .is_some_and(|impact| impact.inputs.contains_key(path))
    {
        return true;
    }
    if dep_controls.contains(path) {
        return true;
    }
    is_lockfile_name(path)
}

fn expand_deleted_requested_paths(
    project: &Project,
    profile_name: &str,
    explicit_profile: bool,
    requested_files: &[String],
    validated: &BTreeMap<String, bool>,
    git_ctx: &ReadonlyGitContext,
    reasons: &mut Vec<DiagnosticReason>,
) -> std::result::Result<bool, Box<FileDiagnosticEnvelope>> {
    let mut expanded = false;
    for (path, &exists_on_disk) in validated {
        if exists_on_disk {
            continue;
        }
        let tracked_deletion = git_ctx.deleted.contains(path)
            || git_ctx
                .rename_pairs
                .iter()
                .any(|(old, new)| old == path || new == path)
            || path_exists_in_head(&project.root, path);
        if !tracked_deletion {
            let mut env = invalid_envelope(
                "MISSING_FILE",
                &format!("requested file does not exist on disk or in Git HEAD: {path}"),
                requested_files.to_vec(),
                recommend_verify(profile_name, explicit_profile),
            );
            env.profile = Some(profile_name.to_string());
            env.unmatched_policy = Some(unmatched_label(project.config.scope.unmatched));
            return Err(Box::new(env));
        }
        expanded = true;
        reasons.push(reason(
            "DELETED_PATH_EXPANDED",
            format!("Requested path {path} was deleted; retaining its historical impact."),
        ));
    }
    Ok(expanded)
}

fn expand_rename_pairs(
    git_ctx: &ReadonlyGitContext,
    evaluated: &mut BTreeSet<String>,
    reasons: &mut Vec<DiagnosticReason>,
) -> bool {
    let mut expanded = false;
    for (old, new) in &git_ctx.rename_pairs {
        if (evaluated.contains(old) || evaluated.contains(new))
            && (evaluated.insert(old.clone()) | evaluated.insert(new.clone()))
        {
            expanded = true;
            reasons.push(reason(
                "RENAME_PAIR_EXPANDED",
                format!("Included both rename endpoints: {old} -> {new}."),
            ));
        }
    }
    expanded
}

fn expand_rewritten_rename_pairs(
    requested_files: &[String],
    git_ctx: &ReadonlyGitContext,
    evaluated: &mut BTreeSet<String>,
    reasons: &mut Vec<DiagnosticReason>,
) -> bool {
    let touches_new = requested_files
        .iter()
        .any(|path| git_ctx.added_or_untracked.contains(path));
    let touches_deleted = requested_files
        .iter()
        .any(|path| git_ctx.deleted.contains(path));
    if (touches_new && !git_ctx.deleted.is_empty())
        || (touches_deleted && !git_ctx.added_or_untracked.is_empty())
    {
        for path in git_ctx
            .deleted
            .iter()
            .chain(git_ctx.added_or_untracked.iter())
        {
            evaluated.insert(path.clone());
        }
        reasons.push(reason(
            "RENAME_OR_DELETE_PAIR_EXPANDED",
            "Index/worktree combines deleted tracked files with added or untracked files; included both sides to avoid missing a rewritten or unstaged rename.",
        ));
        return true;
    }
    false
}

fn expand_control_or_lock_changes(
    project: &Project,
    git_ctx: &ReadonlyGitContext,
    evaluated: &mut BTreeSet<String>,
    reasons: &mut Vec<DiagnosticReason>,
) -> bool {
    let dep_controls = crate::audit::dependency_control_inputs(&project.audit_config);
    let changed_control: Vec<String> = git_ctx
        .all_changed
        .iter()
        .filter(|path| is_global_control_or_lock_path(project, &dep_controls, path))
        .cloned()
        .collect();
    if changed_control.is_empty() {
        return false;
    }
    for path in &changed_control {
        evaluated.insert(path.clone());
    }
    reasons.push(reason(
        "CONTROL_OR_LOCK_CHANGED",
        format!(
            "Configuration, rule, plugin lock, dependency lock, or impact input changed ({}); expanded to all components.",
            changed_control.join(", ")
        ),
    ));
    true
}

fn evaluate_with_git(
    project: &Project,
    profile_name: &str,
    explicit_profile: bool,
    validated: &BTreeMap<String, bool>,
    git_ctx: &ReadonlyGitContext,
) -> FileDiagnosticEnvelope {
    let requested_files: Vec<String> = validated.keys().cloned().collect();
    let mut evaluated: BTreeSet<String> = requested_files.iter().cloned().collect();
    let mut reasons = Vec::new();

    let deleted_expanded = match expand_deleted_requested_paths(
        project,
        profile_name,
        explicit_profile,
        &requested_files,
        validated,
        git_ctx,
        &mut reasons,
    ) {
        Ok(flag) => flag,
        Err(env) => return *env,
    };
    let rename_expanded = expand_rename_pairs(git_ctx, &mut evaluated, &mut reasons);
    let rewrite_expanded =
        expand_rewritten_rename_pairs(&requested_files, git_ctx, &mut evaluated, &mut reasons);
    let force_all_components =
        expand_control_or_lock_changes(project, git_ctx, &mut evaluated, &mut reasons);
    let expanded = deleted_expanded | rename_expanded | rewrite_expanded | force_all_components;

    finalize_classification(
        project,
        profile_name,
        explicit_profile,
        requested_files,
        evaluated.into_iter().collect(),
        reasons,
        expanded,
        force_all_components,
    )
}

#[allow(clippy::too_many_arguments)]
fn finalize_classification(
    project: &Project,
    profile_name: &str,
    explicit_profile: bool,
    requested_files: Vec<String>,
    evaluated_files: Vec<String>,
    mut reasons: Vec<DiagnosticReason>,
    mut expanded: bool,
    force_all_components: bool,
) -> FileDiagnosticEnvelope {
    let classified = match classify_files_pure(project, &evaluated_files, "file-diagnostic", false)
    {
        Ok(result) => result,
        Err(error) => {
            return config_error_envelope(
                DiagnosticStatus::Undecidable,
                "CLASSIFICATION_FAILED",
                &anyhow::anyhow!("{error}"),
                requested_files,
            );
        }
    };

    let unmatched_policy = project.config.scope.unmatched;
    let file_matches: Vec<DiagnosticFileMatch> = classified
        .file_matches
        .iter()
        .map(|item| {
            let status = if item.matched {
                "matched"
            } else {
                match unmatched_policy {
                    UnmatchedScope::Fail => "unmatched_fail",
                    UnmatchedScope::All => "unmatched_all",
                    UnmatchedScope::Ignore => "unmatched_ignored",
                }
            };
            DiagnosticFileMatch {
                path: sanitize_text(&item.path),
                matched: item.matched,
                rules: item.rules.clone(),
                direct_components: item
                    .direct_components
                    .iter()
                    .map(|c| sanitize_text(c))
                    .collect(),
                status,
            }
        })
        .collect();

    let mut env = FileDiagnosticEnvelope::base(DiagnosticStatus::Bounded);
    env.profile = Some(profile_name.to_string());
    env.unmatched_policy = Some(unmatched_label(unmatched_policy));
    env.requested_files = requested_files.iter().map(|f| sanitize_text(f)).collect();
    env.evaluated_files = evaluated_files.iter().map(|f| sanitize_text(f)).collect();
    env.file_matches = file_matches;
    env.impact_chains = classified
        .impact_chains
        .iter()
        .map(|(component, chain)| DiagnosticImpactChain {
            component: sanitize_text(component),
            chain: chain.iter().map(|c| sanitize_text(c)).collect(),
        })
        .collect();

    if !classified.impact_chains.is_empty() {
        expanded = true;
        reasons.push(reason(
            "COMPONENT_IMPACT_EXPANDED",
            "Expanded scope to transitive component consumers from scope.impact.",
        ));
    }

    if !classified.scope.unmatched_files.is_empty() {
        match unmatched_policy {
            UnmatchedScope::Fail => {
                env.status = DiagnosticStatus::Undecidable;
                reasons.push(reason(
                    "UNMATCHED_FAIL",
                    format!(
                        "Unmatched file(s) rejected by scope.unmatched=fail: {}",
                        classified.scope.unmatched_files.join(", ")
                    ),
                ));
                env.reasons = reasons;
                env.recommended_commands = recommend_verify(profile_name, explicit_profile);
                return env;
            }
            UnmatchedScope::All => {
                expanded = true;
                reasons.push(reason(
                    "UNMATCHED_EXPANDED_ALL",
                    format!(
                        "Unmatched file(s) triggered scope.unmatched=all expansion: {}",
                        classified.scope.unmatched_files.join(", ")
                    ),
                ));
            }
            UnmatchedScope::Ignore => {
                env.omissions.push(reason(
                    "UNMATCHED_IGNORED",
                    format!(
                        "Unmatched file(s) ignored by scope.unmatched=ignore and excluded from component selection: {}",
                        classified.scope.unmatched_files.join(", ")
                    ),
                ));
            }
        }
    }

    let mut scope: ScopeResult = classified.scope;
    if force_all_components {
        scope.components = project.config.components();
    }
    env.affected_components = scope.components.iter().map(|c| sanitize_text(c)).collect();

    let plan =
        match crate::verify::inspection::build(project, &scope, profile_name, explicit_profile) {
            Ok(plan) => plan,
            Err(error) => {
                return config_error_envelope(
                    DiagnosticStatus::InvalidRequest,
                    "PLAN_INVALID",
                    &error,
                    requested_files,
                );
            }
        };

    let (selected_steps, has_dep_expansion, not_executed) = extract_selected_steps(&plan);
    if has_dep_expansion {
        expanded = true;
        reasons.push(reason(
            "DEPENDENCY_STEP_EXPANDED",
            "Included cross-component or cross-profile dependency steps required by selected steps.",
        ));
    }
    if plan["quality"]["enabled"].as_bool().unwrap_or(false) {
        env.omissions.push(reason(
            "QUALITY_NOT_COLLECTED",
            "Quality collectors and policy evaluators were not executed; full quality status is unavailable.",
        ));
    }
    if reasons.is_empty() {
        reasons.push(reason(
            "BOUNDED_FILE_MATCH",
            "Specified file(s) mapped deterministically to bounded components and dependent steps.",
        ));
    }

    env.status = if expanded {
        DiagnosticStatus::Expanded
    } else {
        DiagnosticStatus::Bounded
    };
    env.selected_steps = selected_steps;
    env.not_executed = not_executed;
    env.reasons = reasons;
    env.recommended_commands = recommend_verify(profile_name, explicit_profile);
    env
}

fn extract_selected_steps(plan: &Value) -> (Vec<DiagnosticStep>, bool, Vec<String>) {
    let mut selected = Vec::new();
    let mut not_executed = Vec::new();
    let mut dep_expanded = false;
    if let Some(nodes) = plan["nodes"].as_array() {
        for node in nodes {
            if !node["selected"].as_bool().unwrap_or(false) {
                continue;
            }
            let id = sanitize_text(node["id"].as_str().unwrap_or_default());
            let label = sanitize_text(node["label"].as_str().unwrap_or_default());
            let kind = sanitize_text(node["kind"].as_str().unwrap_or_default());
            let component = node["component"].as_str().map(sanitize_text);
            let depends_on = node["depends_on"]
                .as_array()
                .map(|arr| {
                    arr.iter()
                        .filter_map(Value::as_str)
                        .map(sanitize_text)
                        .collect()
                })
                .unwrap_or_default();
            let reason_code = node["reasons"]
                .as_array()
                .and_then(|arr| arr.first())
                .and_then(|r| r["code"].as_str())
                .unwrap_or("SELECTED");
            if reason_code == "DEPENDENCY_REQUIRED" {
                dep_expanded = true;
            }
            not_executed.push(id.clone());
            selected.push(DiagnosticStep {
                id,
                label,
                kind,
                component,
                depends_on,
                reason: sanitize_text(reason_code),
            });
        }
    }
    if plan["quality"]["enabled"].as_bool().unwrap_or(false) {
        not_executed.push("quality-collectors".into());
    }
    (selected, dep_expanded, not_executed)
}

fn recommend_verify(profile: &str, explicit_profile: bool) -> Vec<Vec<String>> {
    let mut cmds = Vec::new();
    if explicit_profile && is_safe_argv_profile(profile) {
        cmds.push(vec![
            "harness-gate".into(),
            "verify".into(),
            "--profile".into(),
            profile.to_string(),
            "--all".into(),
        ]);
    } else {
        cmds.push(vec!["harness-gate".into(), "verify".into(), "--all".into()]);
    }
    cmds
}

fn is_safe_argv_profile(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && !value.starts_with('-')
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn unmatched_label(policy: UnmatchedScope) -> &'static str {
    match policy {
        UnmatchedScope::Fail => "fail",
        UnmatchedScope::All => "all",
        UnmatchedScope::Ignore => "ignore",
    }
}

fn invalid_envelope(
    code: &str,
    message: &str,
    requested_files: Vec<String>,
    recommended: Vec<Vec<String>>,
) -> FileDiagnosticEnvelope {
    let mut env = FileDiagnosticEnvelope::base(DiagnosticStatus::InvalidRequest);
    env.requested_files = requested_files.iter().map(|f| sanitize_text(f)).collect();
    env.reasons.push(reason(code, message));
    env.diagnostics.push(reason(code, message));
    env.recommended_commands = recommended;
    env
}

fn config_error_envelope(
    status: DiagnosticStatus,
    code: &str,
    error: &anyhow::Error,
    requested_files: Vec<String>,
) -> FileDiagnosticEnvelope {
    let mut env = FileDiagnosticEnvelope::base(status);
    env.requested_files = requested_files.iter().map(|f| sanitize_text(f)).collect();
    let msg = sanitize_text(&format!("{error:#}"));
    env.reasons.push(reason(code, msg.clone()));
    let report = crate::config::report_for_error(error);
    if report.diagnostics.is_empty() {
        env.diagnostics.push(reason(code, msg));
    } else {
        for diag in report.diagnostics {
            env.diagnostics.push(reason(
                diag.id(),
                format!("{}: {}", diag.path, diag.message),
            ));
        }
    }
    // Never claim `--all` fixes broken configuration, plugins, or stale pins.
    env.recommended_commands = vec![vec!["harness-gate".into(), "config".into(), "check".into()]];
    env
}

fn undecidable_git_envelope(
    project: &Project,
    profile: &str,
    requested_files: Vec<String>,
    message: &str,
) -> FileDiagnosticEnvelope {
    let mut env = FileDiagnosticEnvelope::base(DiagnosticStatus::Undecidable);
    env.profile = Some(profile.to_string());
    env.unmatched_policy = Some(unmatched_label(project.config.scope.unmatched));
    env.requested_files = requested_files.iter().map(|f| sanitize_text(f)).collect();
    env.reasons.push(reason("GIT_CONTEXT_UNAVAILABLE", message));
    env.diagnostics
        .push(reason("GIT_CONTEXT_UNAVAILABLE", message));
    env.recommended_commands = vec![vec!["harness-gate".into(), "verify".into(), "--all".into()]];
    env
}

fn render_human(env: &FileDiagnosticEnvelope) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "File diagnostic (non-authoritative partial; status={:?})\n",
        env.status
    ));
    out.push_str(&format!("Notice: {}\n", env.notice));
    if let Some(profile) = &env.profile {
        out.push_str(&format!("Profile: {profile}\n"));
    }
    if !env.affected_components.is_empty() {
        out.push_str(&format!(
            "Affected components: {}\n",
            env.affected_components.join(", ")
        ));
    }
    if !env.selected_steps.is_empty() {
        let ids: Vec<&str> = env.selected_steps.iter().map(|s| s.id.as_str()).collect();
        out.push_str(&format!(
            "Selected steps (NOT executed): {}\n",
            ids.join(", ")
        ));
    }
    for r in &env.reasons {
        out.push_str(&format!("  reason [{}]: {}\n", r.code, r.message));
    }
    for o in &env.omissions {
        out.push_str(&format!("  omission [{}]: {}\n", o.code, o.message));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::TestWorkspace;

    #[test]
    fn non_git_workspace_returns_undecidable_without_writing_reports() {
        let ws = TestWorkspace::new("diagnose-unit-nogit");
        crate::preset::init(&ws.root, "generic", false).unwrap();
        std::fs::write(ws.join("sample.txt"), "hello\n").unwrap();
        let cli = Cli {
            plugins: crate::plugins::HostOptions::default(),
            presets_dir: None,
            color: crate::ui::ColorMode::Never,
            project_root: Some(ws.root.clone()),
            config: None,
            replay_state_dir: None,
            step_cache_dir: None,
            command: crate::cli::Commands::Diagnose {
                files: vec![PathBuf::from("sample.txt")],
                profile: None,
                json: true,
            },
        };
        let env = compute(&cli, &[PathBuf::from("sample.txt")], None);
        assert_eq!(env.status, DiagnosticStatus::Undecidable);
        assert!(!env.authoritative);
        assert!(env.partial);
        assert!(!env.ci_eligible);
        assert!(env.verification_result.is_none());
        assert!(!ws.join(".harness-gate/reports").exists());

        let mut full_env = env;
        full_env.affected_components = vec!["core".into()];
        full_env.selected_steps = vec![DiagnosticStep {
            id: "builtin.secret-scan".into(),
            label: "secret scan".into(),
            kind: "builtin-gate".into(),
            component: None,
            depends_on: Vec::new(),
            reason: "MANDATORY_BUILTIN_GATE".into(),
        }];
        let rendered = render_human(&full_env);
        assert!(rendered.contains("non-authoritative partial"));
        assert!(rendered.contains("Affected components: core"));
        assert!(rendered.contains("Selected steps (NOT executed): builtin.secret-scan"));
        assert!(rendered.contains("reason [GIT_CONTEXT_UNAVAILABLE]"));
        assert!(rendered.contains("omission [NON_AUTHORITATIVE_NOT_EXECUTED]"));
        assert_eq!(
            recommend_verify("ci", true),
            vec![vec!["harness-gate", "verify", "--profile", "ci", "--all"]]
        );
        assert_eq!(
            recommend_verify("--bad", true),
            vec![vec!["harness-gate", "verify", "--all"]]
        );
    }
}
