//! Strictly read-only MCP tool schemas, validation, and handlers.
//! Zero disk writes, zero subprocesses, zero network, zero nonce consumption.
use crate::config::quality::QualityConfig;
use crate::config::UnmatchedScope;
use crate::project::Project;
use crate::scope::{
    classify_files_pure, select_explicit_components_pure, validate_relative_file_path, ScopeResult,
};
use anyhow::{anyhow, Result};
use serde::Deserialize;
use serde_json::{json, Map, Value};
use std::collections::BTreeSet;
use std::path::PathBuf;

pub(super) struct McpContext {
    pub root: PathBuf,
    pub config: Option<PathBuf>,
    pub plugins: crate::plugins::HostOptions,
    pub replay_state_dir: Option<PathBuf>,
    pub step_cache_dir: Option<PathBuf>,
    pub exec_auth: Option<super::exec::ExecutionAuth>,
}

#[derive(Debug)]
pub(super) enum ToolCallError {
    InvalidParams(String),
    UnknownTool(String),
}

pub(super) struct ToolOutput {
    pub payload: Value,
    pub is_error: bool,
}

const MAX_STR_LEN: usize = 128;
const MAX_PATH_LEN: usize = 512;
const MAX_COMPONENTS: usize = 64;
const MAX_FILES: usize = 128;

pub(super) fn tool_definitions(ctx: &McpContext) -> Value {
    let mut tools = vec![
        json!({
            "name": "explain",
            "description": "Explain a registered Harness-Gate failure, CLI, or configuration code (read-only; no project required).",
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "code": { "type": "string", "minLength": 1, "maxLength": MAX_STR_LEN },
                    "list": { "type": "boolean" },
                    "search": { "type": "string", "minLength": 1, "maxLength": MAX_STR_LEN }
                }
            }
        }),
        json!({
            "name": "config_check",
            "description": "Validate pinned project flow, impact inputs, locked plugins (in-memory), and optional quality.toml without writes or subprocesses.",
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "properties": {}
            }
        }),
        json!({
            "name": "verify_plan",
            "description": "Inspect the execution plan for pure in-memory scope modes (all, components, files) without running commands, Git, or collectors.",
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "mode": { "type": "string", "enum": ["all", "components", "files"] },
                    "components": {
                        "type": "array",
                        "minItems": 1,
                        "maxItems": MAX_COMPONENTS,
                        "items": { "type": "string", "minLength": 1, "maxLength": MAX_STR_LEN }
                    },
                    "files": {
                        "type": "array",
                        "minItems": 1,
                        "maxItems": MAX_FILES,
                        "items": { "type": "string", "minLength": 1, "maxLength": MAX_PATH_LEN }
                    },
                    "profile": { "type": "string", "minLength": 1, "maxLength": MAX_STR_LEN }
                }
            }
        }),
        json!({
            "name": "config_suggest",
            "description": "Compute read-only workflow repair suggestions bound to current flow.toml bytes without applying edits or acquiring locks.",
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "properties": {}
            }
        }),
        json!({
            "name": "scope_readonly",
            "description": "Classify pure in-memory scope selections (all, components, files) without invoking Git or writing scope reports.",
            "inputSchema": {
                "type": "object",
                "additionalProperties": false,
                "properties": {
                    "mode": { "type": "string", "enum": ["all", "components", "files"] },
                    "components": {
                        "type": "array",
                        "minItems": 1,
                        "maxItems": MAX_COMPONENTS,
                        "items": { "type": "string", "minLength": 1, "maxLength": MAX_STR_LEN }
                    },
                    "files": {
                        "type": "array",
                        "minItems": 1,
                        "maxItems": MAX_FILES,
                        "items": { "type": "string", "minLength": 1, "maxLength": MAX_PATH_LEN }
                    }
                }
            }
        }),
    ];
    if let Some(auth) = &ctx.exec_auth {
        tools.extend(super::exec::exec_tool_definitions(auth));
    }
    json!({ "tools": tools })
}

pub(super) fn call_tool(
    ctx: &McpContext,
    name: &str,
    arguments: Value,
) -> std::result::Result<ToolOutput, ToolCallError> {
    if !arguments.is_object() {
        return Err(ToolCallError::InvalidParams(
            "tool arguments must be a JSON object".into(),
        ));
    }
    match name {
        "explain" => call_explain(arguments),
        "config_check" => call_config_check(ctx, arguments),
        "verify_plan" => call_verify_plan(ctx, arguments),
        "config_suggest" => call_config_suggest(ctx, arguments),
        "scope_readonly" => call_scope_readonly(ctx, arguments),
        "exec_verify" | "exec_step" | "exec_secrets" | "exec_audit" => match &ctx.exec_auth {
            Some(auth) => super::exec::call_exec_tool(ctx, auth, name, arguments),
            None => Err(ToolCallError::UnknownTool(format!(
                "execution tool {} is disabled by default; requires explicit host --allow-authorized-exec --execution-grant",
                sanitize_text(name)
            ))),
        },
        _ => Err(ToolCallError::UnknownTool(format!(
            "unknown tool: {}",
            sanitize_text(name)
        ))),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ExplainArgs {
    code: Option<String>,
    list: Option<bool>,
    search: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EmptyArgs {}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ScopeSelectArgs {
    mode: Option<String>,
    components: Option<Vec<String>>,
    files: Option<Vec<String>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct VerifyPlanArgs {
    mode: Option<String>,
    components: Option<Vec<String>>,
    files: Option<Vec<String>>,
    profile: Option<String>,
}

fn contains_null(value: &Value) -> bool {
    match value {
        Value::Null => true,
        Value::Array(items) => items.iter().any(contains_null),
        Value::Object(map) => map.values().any(contains_null),
        _ => false,
    }
}

pub(super) fn decode_args<T: serde::de::DeserializeOwned>(
    arguments: Value,
) -> std::result::Result<T, ToolCallError> {
    if contains_null(&arguments) {
        return Err(ToolCallError::InvalidParams(
            "explicit null values are not permitted by tool inputSchema".into(),
        ));
    }
    serde_json::from_value(arguments).map_err(|_| {
        ToolCallError::InvalidParams(
            "arguments failed strict schema validation (unknown, missing, or mistyped field)"
                .into(),
        )
    })
}

fn validate_nonempty_bounded(
    value: &str,
    max_len: usize,
    label: &str,
) -> std::result::Result<(), ToolCallError> {
    if value.is_empty() || value.len() > max_len {
        return Err(ToolCallError::InvalidParams(format!(
            "{label} length must be between 1 and {max_len} bytes"
        )));
    }
    Ok(())
}

fn validate_string_list(
    items: &[String],
    max_items: usize,
    max_len: usize,
    label: &str,
) -> std::result::Result<(), ToolCallError> {
    if items.is_empty() || items.len() > max_items {
        return Err(ToolCallError::InvalidParams(format!(
            "{label} must contain between 1 and {max_items} items"
        )));
    }
    for item in items {
        validate_nonempty_bounded(item, max_len, label)?;
    }
    Ok(())
}

fn call_explain(arguments: Value) -> std::result::Result<ToolOutput, ToolCallError> {
    let args: ExplainArgs = decode_args(arguments)?;
    let list_flag = args.list.unwrap_or(false);
    let selected = usize::from(args.code.is_some())
        + usize::from(list_flag)
        + usize::from(args.search.is_some());
    if selected != 1 {
        return Err(ToolCallError::InvalidParams(
            "explain requires exactly one of: code, list=true, or search".into(),
        ));
    }
    if let Some(code) = args.code {
        return explain_by_code(&code);
    }
    if let Some(search) = args.search {
        return explain_by_search(&search);
    }
    explain_list()
}

fn explain_by_code(code: &str) -> std::result::Result<ToolOutput, ToolCallError> {
    validate_nonempty_bounded(code, MAX_STR_LEN, "code")?;
    match crate::failure::lookup_explanation(code) {
        Ok(explanation) => Ok(ToolOutput {
            payload: json!({
                "schema": "mcp-explain/v1",
                "authoritative": false,
                "untrusted_data": false,
                "truncated": false,
                "mode": "code",
                "entries": [explanation],
            }),
            is_error: false,
        }),
        Err(error) => Ok(ToolOutput {
            payload: json!({
                "schema": "mcp-explain/v1",
                "authoritative": false,
                "untrusted_data": false,
                "truncated": false,
                "mode": "code",
                "error": {
                    "code": "UNKNOWN_CODE",
                    "message": sanitize_text(&error.to_string()),
                },
                "entries": [],
            }),
            is_error: true,
        }),
    }
}

fn explain_by_search(search: &str) -> std::result::Result<ToolOutput, ToolCallError> {
    validate_nonempty_bounded(search, MAX_STR_LEN, "search")?;
    if search.trim().is_empty() {
        return Err(ToolCallError::InvalidParams(
            "search text must not be blank".into(),
        ));
    }
    let entries = crate::failure::discover_explanations(Some(search))
        .map_err(|error| ToolCallError::InvalidParams(sanitize_text(&error.to_string())))?;
    Ok(ToolOutput {
        payload: json!({
            "schema": "mcp-explain/v1",
            "authoritative": false,
            "untrusted_data": false,
            "truncated": false,
            "mode": "search",
            "entries": entries,
        }),
        is_error: false,
    })
}

fn explain_list() -> std::result::Result<ToolOutput, ToolCallError> {
    let entries = crate::failure::discover_explanations(None)
        .map_err(|error| ToolCallError::InvalidParams(sanitize_text(&error.to_string())))?;
    Ok(ToolOutput {
        payload: json!({
            "schema": "mcp-explain/v1",
            "authoritative": false,
            "untrusted_data": false,
            "truncated": false,
            "mode": "list",
            "entries": entries,
        }),
        is_error: false,
    })
}

fn load_readonly_project(ctx: &McpContext) -> Result<(Project, bool, bool)> {
    let project = Project::discover_for_plan(Some(ctx.root.clone()), ctx.config.clone())?;
    project
        .config
        .validate_impact_inputs(&project.execution_root)?;
    let plugin_lock_present =
        crate::plugins::check_readonly(&project.execution_root, &ctx.plugins)?;
    let quality_configured =
        QualityConfig::load_optional(&project.execution_root, &project.config)?.is_some();
    Ok((project, plugin_lock_present, quality_configured))
}

fn call_config_check(
    ctx: &McpContext,
    arguments: Value,
) -> std::result::Result<ToolOutput, ToolCallError> {
    let _args: EmptyArgs = decode_args(arguments)?;
    match load_readonly_project(ctx) {
        Ok((project, plugin_lock_present, quality_configured)) => {
            let profiles: Vec<String> = project
                .config
                .steps
                .iter()
                .flat_map(|step| step.profiles.iter())
                .collect::<BTreeSet<_>>()
                .into_iter()
                .map(|profile| sanitize_text(profile))
                .collect();
            let components: Vec<String> = project
                .config
                .components()
                .into_iter()
                .map(|component| sanitize_text(&component))
                .collect();
            Ok(ToolOutput {
                payload: json!({
                    "schema": "mcp-config-check/v1",
                    "authoritative": false,
                    "untrusted_data": true,
                    "valid": true,
                    "truncated": false,
                    "project_name": sanitize_text(&project.config.project.name),
                    "schema_version": project.config.version,
                    "components": components,
                    "profiles": profiles,
                    "step_count": project.config.steps.len(),
                    "plugin_lock_present": plugin_lock_present,
                    "quality_configured": quality_configured,
                    "diagnostics": [],
                }),
                is_error: false,
            })
        }
        Err(error) => {
            let report = crate::config::report_for_error(&error);
            Ok(ToolOutput {
                payload: json!({
                    "schema": "mcp-config-check/v1",
                    "authoritative": false,
                    "untrusted_data": true,
                    "valid": false,
                    "truncated": report.truncated,
                    "diagnostics": sanitize_config_report(&report),
                }),
                is_error: true,
            })
        }
    }
}

enum PureScopeSelection {
    All,
    Components(Vec<String>),
    Files(Vec<String>),
}

fn resolve_scope_mode(
    mode: Option<&str>,
    has_components: bool,
    has_files: bool,
) -> std::result::Result<&'static str, ToolCallError> {
    match mode {
        Some("all") => Ok("all"),
        Some("components") => Ok("components"),
        Some("files") => Ok("files"),
        Some(_) => Err(ToolCallError::InvalidParams(
            "unsupported scope mode; read-only MCP only allows pure in-memory modes: all, components, files (subprocess-backed working-tree/staged/base modes are rejected)".into(),
        )),
        None if has_components => Ok("components"),
        None if has_files => Ok("files"),
        None => Ok("all"),
    }
}

fn parse_pure_scope_selection(
    mode: Option<String>,
    components: Option<Vec<String>>,
    files: Option<Vec<String>>,
) -> std::result::Result<PureScopeSelection, ToolCallError> {
    if components.is_some() && files.is_some() {
        return Err(ToolCallError::InvalidParams(
            "components and files are mutually exclusive".into(),
        ));
    }
    let resolved_mode = resolve_scope_mode(mode.as_deref(), components.is_some(), files.is_some())?;
    match resolved_mode {
        "all" => {
            if components.is_some() || files.is_some() {
                return Err(ToolCallError::InvalidParams(
                    "mode \"all\" does not accept components or files".into(),
                ));
            }
            Ok(PureScopeSelection::All)
        }
        "components" => {
            let list = components.ok_or_else(|| {
                ToolCallError::InvalidParams("mode \"components\" requires components".into())
            })?;
            validate_string_list(&list, MAX_COMPONENTS, MAX_STR_LEN, "components")?;
            Ok(PureScopeSelection::Components(list))
        }
        "files" => {
            let list = files.ok_or_else(|| {
                ToolCallError::InvalidParams("mode \"files\" requires files".into())
            })?;
            validate_string_list(&list, MAX_FILES, MAX_PATH_LEN, "files")?;
            Ok(PureScopeSelection::Files(list))
        }
        _ => unreachable!(),
    }
}

fn resolve_pure_scope(project: &Project, selection: &PureScopeSelection) -> Result<ScopeResult> {
    match selection {
        PureScopeSelection::All => Ok(ScopeResult::all(project)),
        PureScopeSelection::Components(components) => {
            select_explicit_components_pure(project, components)
        }
        PureScopeSelection::Files(files) => {
            let mut normalized = Vec::with_capacity(files.len());
            for raw in files {
                let valid = validate_relative_file_path(&project.execution_root, raw, false)?;
                normalized.push(valid.normalized);
            }
            let classified = classify_files_pure(project, &normalized, "files", true)
                .map_err(|error| anyhow!("{error}"))?;
            Ok(classified.scope)
        }
    }
}

fn call_verify_plan(
    ctx: &McpContext,
    arguments: Value,
) -> std::result::Result<ToolOutput, ToolCallError> {
    let args: VerifyPlanArgs = decode_args(arguments)?;
    if let Some(profile) = &args.profile {
        validate_nonempty_bounded(profile, MAX_STR_LEN, "profile")?;
    }
    let selection = parse_pure_scope_selection(args.mode, args.components, args.files)?;
    let built = (|| -> Result<Value> {
        let (project, _, _) = load_readonly_project(ctx)?;
        let scope = resolve_pure_scope(&project, &selection)?;
        let explicit_profile = args.profile.is_some();
        let profile = args
            .profile
            .as_deref()
            .unwrap_or(&project.config.project.default_profile);
        crate::verify::inspection::build(&project, &scope, profile, explicit_profile)
    })();
    match built {
        Ok(plan) => Ok(ToolOutput {
            payload: project_safe_plan(&plan),
            is_error: false,
        }),
        Err(error) => {
            let report = crate::config::report_for_error(&error);
            Ok(ToolOutput {
                payload: json!({
                    "schema": "mcp-verify-plan/v1",
                    "authoritative": false,
                    "untrusted_data": true,
                    "status": "invalid",
                    "verification_result": null,
                    "runtime_inputs": "not_validated",
                    "truncated": false,
                    "plan": null,
                    "diagnostics": [{
                        "code": "PLAN_INVALID",
                        "message": sanitize_text(&format!("{error:#}")),
                        "configuration": sanitize_config_report(&report),
                    }],
                }),
                is_error: true,
            })
        }
    }
}

/// Whitelist-project plan fields for MCP, explicitly stripping internal
/// workflow/baseline/request/policy file paths and raw command data.
fn project_safe_plan(plan: &Value) -> Value {
    let nodes = plan["nodes"]
        .as_array()
        .map(|items| {
            items
                .iter()
                .map(|node| {
                    json!({
                        "id": sanitize_opt_str(&node["id"]),
                        "label": sanitize_opt_str(&node["label"]),
                        "selected": node["selected"].as_bool().unwrap_or(false),
                        "kind": sanitize_opt_str(&node["kind"]),
                        "component": node["component"].as_str().map(sanitize_text),
                        "profiles": sanitize_str_array(&node["profiles"]),
                        "depends_on": sanitize_str_array(&node["depends_on"]),
                        "required_by": sanitize_str_array(&node["required_by"]),
                        "reasons": sanitize_reasons(&node["reasons"]),
                    })
                })
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    let quality = project_safe_quality(&plan["quality"]);
    json!({
        "schema": "mcp-verify-plan/v1",
        "authoritative": false,
        "untrusted_data": true,
        "status": "planned",
        "verification_result": null,
        "runtime_inputs": "not_validated",
        "truncated": false,
        "project": sanitize_opt_str(&plan["project"]),
        "configuration_digest": sanitize_opt_str(&plan["configuration_digest"]),
        "profile": sanitize_opt_str(&plan["profile"]),
        "scope": {
            "mode": sanitize_opt_str(&plan["scope"]["mode"]),
            "components": sanitize_str_array(&plan["scope"]["components"]),
            "changed_files": sanitize_str_array(&plan["scope"]["changed_files"]),
            "unmatched_files": sanitize_str_array(&plan["scope"]["unmatched_files"]),
        },
        "execution_order": sanitize_str_array(&plan["execution_order"]),
        "nodes": nodes,
        "quality": quality,
        "notice": "Selection plan only. Commands, services, signed requests and quality evidence were not executed or authenticated; no verification result is available.",
    })
}

fn project_safe_quality(quality: &Value) -> Value {
    let enabled = quality["enabled"].as_bool().unwrap_or(false);
    if !enabled {
        return json!({
            "enabled": false,
            "reasons": sanitize_reasons(&quality["reasons"]),
        });
    }
    let collectors = quality["collectors"]
        .as_array()
        .map(|items| {
            items
                .iter()
                .map(|item| {
                    json!({
                        "id": sanitize_opt_str(&item["id"]),
                        "selected": item["selected"].as_bool().unwrap_or(false),
                        "reasons": sanitize_reasons(&item["reasons"]),
                    })
                })
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    let policies = quality["policies"]
        .as_array()
        .map(|items| {
            items
                .iter()
                .map(|item| {
                    json!({
                        "id": sanitize_opt_str(&item["id"]),
                        "selected": item["selected"].as_bool().unwrap_or(false),
                        "expectation": sanitize_json_value(&item["expectation"]),
                        "reasons": sanitize_reasons(&item["reasons"]),
                    })
                })
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    json!({
        "enabled": true,
        "participation": sanitize_json_value(&quality["participation"]),
        "collectors": collectors,
        "policies": policies,
    })
}

pub(super) fn sanitize_json_value(value: &Value) -> Value {
    match value {
        Value::String(text) => Value::String(sanitize_text(text)),
        Value::Array(items) => Value::Array(items.iter().map(sanitize_json_value).collect()),
        Value::Object(map) => Value::Object(
            map.iter()
                .map(|(key, item)| (sanitize_text(key), sanitize_json_value(item)))
                .collect(),
        ),
        other => other.clone(),
    }
}

fn call_config_suggest(
    ctx: &McpContext,
    arguments: Value,
) -> std::result::Result<ToolOutput, ToolCallError> {
    let _args: EmptyArgs = decode_args(arguments)?;
    match crate::config::suggestions::compute_plan_value(&ctx.root, ctx.config.clone()) {
        Ok(raw) => {
            let diagnostics = raw["configuration"]["diagnostics"]
                .as_array()
                .map(|items| {
                    items
                        .iter()
                        .map(sanitize_json_diagnostic)
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default();
            let suggestions = raw["suggestions"]
                .as_array()
                .map(|items| {
                    items
                        .iter()
                        .map(|item| {
                            let mut entry = Map::new();
                            entry.insert(
                                "diagnostic_id".into(),
                                Value::String(sanitize_opt_str(&item["diagnostic_id"])),
                            );
                            entry.insert(
                                "field".into(),
                                Value::String(sanitize_opt_str(&item["field"])),
                            );
                            entry.insert(
                                "message".into(),
                                Value::String(sanitize_opt_str(&item["message"])),
                            );
                            entry.insert(
                                "applicability".into(),
                                Value::String(sanitize_opt_str(&item["applicability"])),
                            );
                            entry.insert(
                                "has_candidate_edit".into(),
                                Value::Bool(item.get("edit").is_some_and(|v| !v.is_null())),
                            );
                            Value::Object(entry)
                        })
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default();
            Ok(ToolOutput {
                payload: json!({
                    "schema": "mcp-config-suggest/v1",
                    "authoritative": false,
                    "untrusted_data": true,
                    "scope": "workflow-only",
                    "read_only": true,
                    "truncated": false,
                    "source_sha256": sanitize_opt_str(&raw["source_sha256"]),
                    "configuration": {
                        "valid": raw["configuration"]["valid"].as_bool().unwrap_or(false),
                        "truncated": raw["configuration"]["truncated"].as_bool().unwrap_or(false),
                        "diagnostics": diagnostics,
                    },
                    "suggestions": suggestions,
                }),
                is_error: false,
            })
        }
        Err(error) => Ok(ToolOutput {
            payload: json!({
                "schema": "mcp-config-suggest/v1",
                "authoritative": false,
                "untrusted_data": true,
                "scope": "workflow-only",
                "read_only": true,
                "truncated": false,
                "error": {
                    "code": "SUGGEST_FAILED",
                    "message": sanitize_text(&format!("{error:#}")),
                },
                "suggestions": [],
            }),
            is_error: true,
        }),
    }
}

fn call_scope_readonly(
    ctx: &McpContext,
    arguments: Value,
) -> std::result::Result<ToolOutput, ToolCallError> {
    let args: ScopeSelectArgs = decode_args(arguments)?;
    let selection = parse_pure_scope_selection(args.mode, args.components, args.files)?;
    let result = (|| -> Result<(ScopeResult, UnmatchedScope)> {
        let (project, _, _) = load_readonly_project(ctx)?;
        let scope = resolve_pure_scope(&project, &selection)?;
        Ok((scope, project.config.scope.unmatched))
    })();
    match result {
        Ok((scope, unmatched_policy)) => {
            let policy_str = match unmatched_policy {
                UnmatchedScope::Fail => "fail",
                UnmatchedScope::All => "all",
                UnmatchedScope::Ignore => "ignore",
            };
            let mut omissions = Vec::new();
            if matches!(unmatched_policy, UnmatchedScope::Ignore)
                && !scope.unmatched_files.is_empty()
            {
                omissions.push(json!({
                    "code": "UNMATCHED_IGNORED",
                    "message": format!("{} unmatched file(s) ignored by scope.unmatched=ignore", scope.unmatched_files.len()),
                }));
            }
            Ok(ToolOutput {
                payload: json!({
                    "schema": "mcp-scope-readonly/v1",
                    "authoritative": false,
                    "untrusted_data": true,
                    "truncated": false,
                    "mode": sanitize_text(&scope.mode),
                    "components": scope.components.into_iter().map(|c| sanitize_text(&c)).collect::<Vec<_>>(),
                    "changed_files": scope.changed_files.into_iter().map(|f| sanitize_text(&f)).collect::<Vec<_>>(),
                    "unmatched_files": scope.unmatched_files.into_iter().map(|f| sanitize_text(&f)).collect::<Vec<_>>(),
                    "unmatched_policy": policy_str,
                    "omissions": omissions,
                }),
                is_error: false,
            })
        }
        Err(error) => Ok(ToolOutput {
            payload: json!({
                "schema": "mcp-scope-readonly/v1",
                "authoritative": false,
                "untrusted_data": true,
                "truncated": false,
                "error": {
                    "code": "SCOPE_INVALID",
                    "message": sanitize_text(&format!("{error:#}")),
                },
            }),
            is_error: true,
        }),
    }
}

pub(crate) fn sanitize_text(input: &str) -> String {
    use regex::Regex;
    use std::borrow::Cow;
    use std::sync::OnceLock;
    static EXTRA_REDACTION: OnceLock<Vec<(Regex, &'static str)>> = OnceLock::new();
    let mut cleaned = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\u{1b}' {
            if chars.peek() == Some(&'[') {
                chars.next();
                for next in chars.by_ref() {
                    if ('@'..='~').contains(&next) {
                        break;
                    }
                }
            }
            continue;
        }
        if ch.is_control() {
            cleaned.push(' ');
        } else {
            cleaned.push(ch);
        }
    }
    let mut text = crate::utils::redaction::redact_text(&cleaned);
    let patterns = EXTRA_REDACTION.get_or_init(|| {
        vec![
            (
                Regex::new(r#"(?i)([A-Za-z0-9_.-]*(?:api[_-]?key|access[_-]?token|refresh[_-]?token|id[_-]?token|client[_-]?secret|webhook[_-]?key|token|password|passwd|secret)\s*[:=]\s*)(?:"(?:\\.|[^"\\])*"?|'(?:\\.|[^'\\])*'?|[^\s"'`,;}\])]+)"#)
                    .expect("named credential regex"),
                "${1}[REDACTED]",
            ),
            (
                Regex::new(r"\b(?:github_pat_[A-Za-z0-9_]{20,}|gh[pousr]_[A-Za-z0-9]{20,}|(?:AKIA|ASIA|AIDA|AROA)[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{10,}|sk-(?:live|test|proj|ant-[A-Za-z0-9]+)-?[A-Za-z0-9_-]{12,}|sk-[A-Za-z0-9_-]{20,}|glpat-[A-Za-z0-9_-]{16,}|npm_[A-Za-z0-9]{20,}|pypi-[A-Za-z0-9_-]{20,}|AIza[0-9A-Za-z_-]{35}|eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,})\b")
                    .expect("bare token regex"),
                "[REDACTED]",
            ),
            (
                Regex::new(r"(?i)-----(?:BEGIN|END) [A-Z0-9 ]*PRIVATE KEY-----")
                    .expect("orphan pem regex"),
                "[REDACTED]",
            ),
        ]
    });
    for (pattern, replacement) in patterns {
        if let Cow::Owned(replaced) = pattern.replace_all(&text, *replacement) {
            text = replaced;
        }
    }
    text
}

fn sanitize_opt_str(value: &Value) -> String {
    value.as_str().map(sanitize_text).unwrap_or_default()
}

fn sanitize_str_array(value: &Value) -> Vec<String> {
    value
        .as_array()
        .map(|items| {
            items
                .iter()
                .filter_map(Value::as_str)
                .map(sanitize_text)
                .collect()
        })
        .unwrap_or_default()
}

fn sanitize_reasons(value: &Value) -> Vec<Value> {
    value
        .as_array()
        .map(|items| {
            items
                .iter()
                .map(|item| {
                    json!({
                        "code": sanitize_opt_str(&item["code"]),
                        "message": sanitize_opt_str(&item["message"]),
                    })
                })
                .collect()
        })
        .unwrap_or_default()
}

fn sanitize_config_report(report: &impl serde::Serialize) -> Vec<Value> {
    serde_json::to_value(report)
        .ok()
        .and_then(|v| v.get("diagnostics").and_then(Value::as_array).cloned())
        .map(|items| items.iter().map(sanitize_json_diagnostic).collect())
        .unwrap_or_default()
}

fn sanitize_json_diagnostic(value: &Value) -> Value {
    json!({
        "id": sanitize_opt_str(&value["id"]),
        "severity": sanitize_opt_str(&value["severity"]),
        "path": sanitize_opt_str(&value["path"]),
        "message": sanitize_opt_str(&value["message"]),
        "help": sanitize_opt_str(&value["help"]),
    })
}
