//! Fail-closed single-relation structural dependency audit (`dependency-graph/v1`).
//!
//! Consumes an externally produced, pinned Cargo workspace direct-normal package
//! dependency graph fact (`cargo-workspace-direct-normal/v1`), verifies raw-byte
//! SHA-256 identity, source/lockfile freshness against the active execution root,
//! resolution-options digest (without circular embedding), GH-196 exclusion
//! non-conflict, size/time bounds, and completeness before enforcing layer
//! direction, same-layer policy, self-loop prohibition, and acyclic DAG rules.

use super::config::{DependencyResolutionConfig, DependencyRule};
use super::model::ArchViolation;
use crate::project::resolve_repo_path;
use anyhow::{bail, Context, Result};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File};
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, Instant};

pub(super) const DEPENDENCY_GRAPH_SCHEMA: &str = "dependency-graph/v1";
pub(super) const CARGO_DIRECT_NORMAL_RELATION: &str = "cargo-workspace-direct-normal/v1";
pub(super) const DEFAULT_MAX_GRAPH_BYTES: usize = 2 * 1024 * 1024;
pub(super) const HARD_MAX_GRAPH_BYTES: usize = 8 * 1024 * 1024;
pub(super) const DEFAULT_MAX_NODES: usize = 1024;
pub(super) const HARD_MAX_NODES: usize = 4096;
pub(super) const DEFAULT_MAX_EDGES: usize = 8192;
pub(super) const HARD_MAX_EDGES: usize = 32768;
pub(super) const DEFAULT_MAX_EVAL_MS: u64 = 5_000;
pub(super) const HARD_MAX_EVAL_MS: u64 = 30_000;
const MAX_SOURCE_INPUTS: usize = 4096;
const MAX_RESOLUTION_FEATURES: usize = 256;
const MAX_REPORTED_CYCLES: usize = 64;
const MAX_CYCLE_WITNESS_BYTES: usize = 64 * 1024;
const MAX_IDENTIFIER_LEN: usize = 128;
const MAX_PATH_LEN: usize = 512;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct DependencyGraphDocument {
    schema: String,
    relation: String,
    generator: GraphGenerator,
    source_identity: GraphSourceIdentity,
    resolution: GraphResolution,
    status: String,
    complete: bool,
    expected_members: Vec<String>,
    resolved_members: Vec<String>,
    unresolved: Vec<UnresolvedMember>,
    nodes: Vec<GraphNode>,
    edges: Vec<GraphEdge>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct GraphGenerator {
    name: String,
    version: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct GraphSourceIdentity {
    workspace_manifest: String,
    lockfile: String,
    inputs: Vec<GraphSourceInput>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct GraphSourceInput {
    path: String,
    sha256: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct GraphResolution {
    target: String,
    features: Vec<String>,
    no_default_features: bool,
    all_features: bool,
    dependency_kind: String,
    options_digest: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct UnresolvedMember {
    member: String,
    reason: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct GraphNode {
    id: String,
    manifest_path: String,
    version: String,
}

#[derive(Debug, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
struct GraphEdge {
    from: String,
    to: String,
    kind: String,
    declared_name: String,
    optional: bool,
    source: GraphEdgeSource,
}

fn deserialize_present_string<'de, D>(
    deserializer: D,
) -> std::result::Result<Option<String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    String::deserialize(deserializer).map(Some)
}

fn deserialize_present_usize<'de, D>(
    deserializer: D,
) -> std::result::Result<Option<usize>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    usize::deserialize(deserializer).map(Some)
}

#[derive(Debug, Deserialize, Clone)]
#[serde(deny_unknown_fields)]
struct GraphEdgeSource {
    file: String,
    start_line: usize,
    end_line: usize,
    #[serde(default, deserialize_with = "deserialize_present_string")]
    column_unit: Option<String>,
    #[serde(default, deserialize_with = "deserialize_present_usize")]
    start_column: Option<usize>,
    #[serde(default, deserialize_with = "deserialize_present_usize")]
    end_column: Option<usize>,
}

/// Computes the canonical SHA-256 digest of a dependency rule's resolution options
/// (intentionally independent of `expected_graph_sha256` to avoid circular embedding).
pub(crate) fn resolution_options_digest(
    relation: &str,
    workspace_manifest: &str,
    lockfile: &str,
    resolution: &DependencyResolutionConfig,
) -> String {
    let mut features = resolution.features.clone();
    features.sort();
    let payload = serde_json::json!({
        "relation": relation,
        "workspace_manifest": normalize_rel(workspace_manifest),
        "lockfile": normalize_rel(lockfile),
        "target": resolution.target,
        "features": features,
        "no_default_features": resolution.no_default_features,
        "all_features": resolution.all_features,
        "dependency_kind": resolution.dependency_kind,
    });
    let bytes = serde_json::to_vec(&payload).unwrap_or_default();
    sha256_hex(&bytes)
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    format!("{:x}", hasher.finalize())
}

fn is_sha256_hex(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn normalize_rel(raw: &str) -> String {
    let replaced = raw.replace('\\', "/");
    let mut parts = Vec::new();
    for comp in Path::new(&replaced).components() {
        match comp {
            Component::Normal(seg) => parts.push(seg.to_string_lossy().into_owned()),
            Component::CurDir => {}
            _ => return replaced,
        }
    }
    if parts.is_empty() {
        replaced
    } else {
        parts.join("/")
    }
}

fn is_safe_relative_path(raw: &str) -> bool {
    if raw.trim().is_empty() || raw.len() > MAX_PATH_LEN || raw.contains('\0') {
        return false;
    }
    let path = Path::new(raw);
    if path.is_absolute() {
        return false;
    }
    let mut has_normal = false;
    for comp in path.components() {
        match comp {
            Component::Normal(_) => has_normal = true,
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => return false,
        }
    }
    has_normal
}

fn is_valid_rule_identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_IDENTIFIER_LEN
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_' || b == b'-')
}

fn is_wildcard_token(value: &str) -> bool {
    let trimmed = value.trim();
    trimmed == "*" || trimmed.eq_ignore_ascii_case("any") || trimmed.contains('*')
}

fn path_hits_exclude(project_root: &Path, relative: &str, exclude_dirs: &[PathBuf]) -> bool {
    let base = project_root
        .canonicalize()
        .unwrap_or_else(|_| project_root.to_path_buf());
    let candidate = base.join(relative);
    exclude_dirs.iter().any(|dir| candidate.starts_with(dir))
}

fn validate_bounds(rule: &DependencyRule) -> Result<()> {
    if rule.max_graph_bytes == 0 || rule.max_graph_bytes > HARD_MAX_GRAPH_BYTES {
        bail!(
            "dependency rule {:?} max_graph_bytes must be in 1..={}",
            rule.id,
            HARD_MAX_GRAPH_BYTES
        );
    }
    if rule.max_nodes == 0 || rule.max_nodes > HARD_MAX_NODES {
        bail!(
            "dependency rule {:?} max_nodes must be in 1..={}",
            rule.id,
            HARD_MAX_NODES
        );
    }
    if rule.max_edges == 0 || rule.max_edges > HARD_MAX_EDGES {
        bail!(
            "dependency rule {:?} max_edges must be in 1..={}",
            rule.id,
            HARD_MAX_EDGES
        );
    }
    if rule.max_eval_ms == 0 || rule.max_eval_ms > HARD_MAX_EVAL_MS {
        bail!(
            "dependency rule {:?} max_eval_ms must be in 1..={}",
            rule.id,
            HARD_MAX_EVAL_MS
        );
    }
    Ok(())
}

fn validate_resolution_features(rule: &DependencyRule) -> Result<()> {
    if rule.resolution.features.len() > MAX_RESOLUTION_FEATURES {
        bail!(
            "dependency rule {:?} resolution.features count {} exceeds maximum {}",
            rule.id,
            rule.resolution.features.len(),
            MAX_RESOLUTION_FEATURES
        );
    }
    let mut seen_features = BTreeSet::new();
    for feat in &rule.resolution.features {
        if feat.trim().is_empty()
            || feat.len() > MAX_IDENTIFIER_LEN
            || !seen_features.insert(feat.as_str())
        {
            bail!(
                "dependency rule {:?} contains empty or duplicate resolution feature {:?}",
                rule.id,
                feat
            );
        }
    }
    Ok(())
}

fn validate_resolution_config(rule: &DependencyRule) -> Result<()> {
    if rule.resolution.target.trim().is_empty() || rule.resolution.target.len() > MAX_IDENTIFIER_LEN
    {
        bail!(
            "dependency rule {:?} requires a non-empty resolution.target",
            rule.id
        );
    }
    if rule.resolution.dependency_kind != "normal" {
        bail!(
            "dependency rule {:?} unsupported dependency_kind {:?}; only \"normal\" is supported",
            rule.id,
            rule.resolution.dependency_kind
        );
    }
    if rule.resolution.all_features && rule.resolution.no_default_features {
        bail!(
            "dependency rule {:?} cannot set both all_features and no_default_features",
            rule.id
        );
    }
    validate_resolution_features(rule)
}

fn validate_member_layer_entries(rule: &DependencyRule) -> Result<BTreeSet<&str>> {
    if rule.member_layers.is_empty() {
        bail!(
            "dependency rule {:?} requires a non-empty member_layers mapping",
            rule.id
        );
    }
    let mut known_layers = BTreeSet::new();
    for (member, layer) in &rule.member_layers {
        if member.trim().is_empty()
            || member.len() > MAX_IDENTIFIER_LEN
            || is_wildcard_token(member)
        {
            bail!(
                "dependency rule {:?} has invalid or wildcard member {:?}",
                rule.id,
                member
            );
        }
        if layer.trim().is_empty() || layer.len() > MAX_IDENTIFIER_LEN || is_wildcard_token(layer) {
            bail!(
                "dependency rule {:?} has invalid or wildcard layer {:?}",
                rule.id,
                layer
            );
        }
        known_layers.insert(layer.as_str());
    }
    Ok(known_layers)
}

fn validate_layer_policy(rule: &DependencyRule) -> Result<()> {
    let known_layers = validate_member_layer_entries(rule)?;
    let mut seen_pairs = BTreeSet::new();
    for pair in &rule.allowed_edges {
        if is_wildcard_token(&pair.from) || is_wildcard_token(&pair.to) {
            bail!(
                "dependency rule {:?} forbids wildcard allowed_edges ({:?} -> {:?})",
                rule.id,
                pair.from,
                pair.to
            );
        }
        if !known_layers.contains(pair.from.as_str()) || !known_layers.contains(pair.to.as_str()) {
            bail!(
                "dependency rule {:?} allowed_edges references unknown layer ({:?} -> {:?})",
                rule.id,
                pair.from,
                pair.to
            );
        }
        if !seen_pairs.insert((pair.from.as_str(), pair.to.as_str())) {
            bail!(
                "dependency rule {:?} contains duplicate allowed_edges entry ({:?} -> {:?})",
                rule.id,
                pair.from,
                pair.to
            );
        }
    }
    Ok(())
}

fn validate_single_rule_path(
    project_root: &Path,
    rule_id: &str,
    label: &str,
    rel: &str,
    exclude_dirs: &[PathBuf],
) -> Result<()> {
    if !is_safe_relative_path(rel) {
        bail!(
            "dependency rule {:?} has invalid {label} {:?}",
            rule_id,
            rel
        );
    }
    resolve_repo_path(
        project_root,
        Path::new(rel),
        &format!("dependency rule {:?} {label}", rule_id),
        false,
    )?;
    if path_hits_exclude(project_root, rel, exclude_dirs) {
        bail!(
            "dependency rule {:?} coverage conflict: {label} {:?} is excluded by paths.exclude",
            rule_id,
            rel
        );
    }
    Ok(())
}

fn validate_rule_paths(
    project_root: &Path,
    rule: &DependencyRule,
    exclude_dirs: &[PathBuf],
) -> Result<()> {
    for (label, rel) in [
        ("graph_path", rule.graph_path.as_str()),
        ("workspace_manifest", rule.workspace_manifest.as_str()),
        ("lockfile", rule.lockfile.as_str()),
    ] {
        validate_single_rule_path(project_root, &rule.id, label, rel, exclude_dirs)?;
    }
    if rule.source_inputs.is_empty() || rule.source_inputs.len() > MAX_SOURCE_INPUTS {
        bail!(
            "dependency rule {:?} source_inputs count {} outside 1..={}",
            rule.id,
            rule.source_inputs.len(),
            MAX_SOURCE_INPUTS
        );
    }
    let mut seen_inputs = BTreeSet::new();
    for rel in &rule.source_inputs {
        let norm = normalize_rel(rel);
        if !seen_inputs.insert(norm.clone()) {
            bail!(
                "dependency rule {:?} has invalid or duplicate source_inputs entry {:?}",
                rule.id,
                rel
            );
        }
        validate_single_rule_path(project_root, &rule.id, "source_inputs", &norm, exclude_dirs)?;
    }
    if !seen_inputs.contains(&normalize_rel(&rule.workspace_manifest))
        || !seen_inputs.contains(&normalize_rel(&rule.lockfile))
    {
        bail!(
            "dependency rule {:?} source_inputs must include both workspace_manifest and lockfile",
            rule.id
        );
    }
    Ok(())
}

pub(super) fn validate_dependency_rule(
    project_root: &Path,
    rule: &DependencyRule,
    exclude_dirs: &[PathBuf],
) -> Result<()> {
    if !is_valid_rule_identifier(&rule.id) {
        bail!(
            "dependency rule id must be a non-empty identifier ([A-Za-z0-9._-]): {:?}",
            rule.id
        );
    }
    if rule.relation != CARGO_DIRECT_NORMAL_RELATION {
        bail!(
            "dependency rule {:?} unsupported relation {:?}; expected {:?}",
            rule.id,
            rule.relation,
            CARGO_DIRECT_NORMAL_RELATION
        );
    }
    if !rule.forbid_cycles {
        bail!(
            "dependency rule {:?} must enforce forbid_cycles = true in {}",
            rule.id,
            CARGO_DIRECT_NORMAL_RELATION
        );
    }
    if rule.suggestion.trim().is_empty() {
        bail!(
            "dependency rule {:?} requires a non-empty suggestion",
            rule.id
        );
    }
    if !is_sha256_hex(&rule.expected_graph_sha256) {
        bail!(
            "dependency rule {:?} expected_graph_sha256 must be 64 lowercase hex characters",
            rule.id
        );
    }
    validate_bounds(rule)?;
    validate_resolution_config(rule)?;
    validate_layer_policy(rule)?;
    validate_rule_paths(project_root, rule, exclude_dirs)?;
    Ok(())
}

fn read_bounded_regular_file(
    project_root: &Path,
    relative: &str,
    max_bytes: usize,
    label: &str,
) -> Result<Vec<u8>> {
    if !is_safe_relative_path(relative) {
        bail!("{label} path is not repo-relative: {relative:?}");
    }
    let resolved = resolve_repo_path(project_root, Path::new(relative), label, true)?;
    let raw_path = project_root.join(relative);
    let sym_meta = fs::symlink_metadata(&raw_path)
        .with_context(|| format!("inspect {label} {}", raw_path.display()))?;
    if sym_meta.file_type().is_symlink() || !sym_meta.file_type().is_file() {
        bail!("{label} must be a regular non-symlink file: {relative:?}");
    }
    let file =
        File::open(&resolved).with_context(|| format!("open {label} {}", resolved.display()))?;
    let mut buf = Vec::new();
    let limit = (max_bytes as u64).saturating_add(1);
    file.take(limit)
        .read_to_end(&mut buf)
        .with_context(|| format!("read {label} {}", resolved.display()))?;
    if buf.len() > max_bytes {
        bail!("{label} {relative:?} exceeds maximum size of {max_bytes} bytes");
    }
    Ok(buf)
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct CachedSourceDigest {
    byte_len: usize,
    sha256: String,
}

fn read_source_digest_cached(
    project_root: &Path,
    relative: &str,
    max_bytes: usize,
    label: &str,
    cache: &mut BTreeMap<String, CachedSourceDigest>,
) -> Result<String> {
    let key = normalize_rel(relative);
    if let Some(cached) = cache.get(&key) {
        if cached.byte_len > max_bytes {
            bail!("{label} {relative:?} exceeds maximum size of {max_bytes} bytes");
        }
        return Ok(cached.sha256.clone());
    }
    let bytes = read_bounded_regular_file(project_root, relative, max_bytes, label)?;
    let entry = CachedSourceDigest {
        byte_len: bytes.len(),
        sha256: sha256_hex(&bytes),
    };
    drop(bytes);
    let digest = entry.sha256.clone();
    cache.insert(key, entry);
    Ok(digest)
}

fn check_deadline(rule: &DependencyRule, started: Instant) -> Result<()> {
    if started.elapsed() > Duration::from_millis(rule.max_eval_ms) {
        bail!(
            "dependency rule {:?} exceeded evaluation time budget of {} ms",
            rule.id,
            rule.max_eval_ms
        );
    }
    Ok(())
}

fn verify_graph_header(rule: &DependencyRule, doc: &DependencyGraphDocument) -> Result<()> {
    if doc.schema != DEPENDENCY_GRAPH_SCHEMA {
        bail!(
            "dependency rule {:?} unsupported graph schema {:?}; expected {:?}",
            rule.id,
            doc.schema,
            DEPENDENCY_GRAPH_SCHEMA
        );
    }
    if doc.relation != rule.relation {
        bail!(
            "dependency rule {:?} graph relation {:?} does not match {:?}",
            rule.id,
            doc.relation,
            rule.relation
        );
    }
    if doc.generator.name.trim().is_empty()
        || doc.generator.name.len() > MAX_IDENTIFIER_LEN
        || doc.generator.version.trim().is_empty()
        || doc.generator.version.len() > MAX_IDENTIFIER_LEN
    {
        bail!(
            "dependency rule {:?} graph generator identity is invalid",
            rule.id
        );
    }
    if doc.status != "complete" || !doc.complete || !doc.unresolved.is_empty() {
        let first_unresolved = doc
            .unresolved
            .first()
            .map(|item| format!("; first={} ({})", item.member, item.reason))
            .unwrap_or_default();
        bail!(
            "dependency rule {:?} graph is incomplete or unresolved (status={:?}, complete={}, unresolved={}{})",
            rule.id,
            doc.status,
            doc.complete,
            doc.unresolved.len(),
            first_unresolved
        );
    }
    Ok(())
}

fn verify_graph_resolution(rule: &DependencyRule, doc: &DependencyGraphDocument) -> Result<()> {
    if doc.resolution.features.len() > MAX_RESOLUTION_FEATURES {
        bail!(
            "dependency rule {:?} graph resolution.features count {} exceeds maximum {}",
            rule.id,
            doc.resolution.features.len(),
            MAX_RESOLUTION_FEATURES
        );
    }
    let expected_digest = resolution_options_digest(
        &rule.relation,
        &rule.workspace_manifest,
        &rule.lockfile,
        &rule.resolution,
    );
    let mut rule_feats = rule.resolution.features.clone();
    rule_feats.sort();
    let mut doc_feats = doc.resolution.features.clone();
    doc_feats.sort();
    if doc.resolution.target != rule.resolution.target
        || doc_feats != rule_feats
        || doc.resolution.no_default_features != rule.resolution.no_default_features
        || doc.resolution.all_features != rule.resolution.all_features
        || doc.resolution.dependency_kind != rule.resolution.dependency_kind
        || doc.resolution.options_digest != expected_digest
    {
        bail!(
            "dependency rule {:?} graph resolution options drifted from audit.toml",
            rule.id
        );
    }
    Ok(())
}

fn verify_graph_header_and_resolution(
    rule: &DependencyRule,
    doc: &DependencyGraphDocument,
) -> Result<()> {
    verify_graph_header(rule, doc)?;
    verify_graph_resolution(rule, doc)
}

fn collect_doc_source_inputs<'a>(
    rule: &DependencyRule,
    doc: &'a DependencyGraphDocument,
) -> Result<BTreeMap<String, &'a str>> {
    if doc.source_identity.inputs.is_empty() || doc.source_identity.inputs.len() > MAX_SOURCE_INPUTS
    {
        bail!(
            "dependency rule {:?} graph source_identity.inputs count {} outside 1..={}",
            rule.id,
            doc.source_identity.inputs.len(),
            MAX_SOURCE_INPUTS
        );
    }
    let mut doc_inputs = BTreeMap::new();
    for entry in &doc.source_identity.inputs {
        let norm = normalize_rel(&entry.path);
        if !is_safe_relative_path(&norm) || !is_sha256_hex(&entry.sha256) {
            bail!(
                "dependency rule {:?} invalid graph source input {:?}",
                rule.id,
                entry.path
            );
        }
        if doc_inputs
            .insert(norm.clone(), entry.sha256.as_str())
            .is_some()
        {
            bail!(
                "dependency rule {:?} duplicate graph source input {:?}",
                rule.id,
                norm
            );
        }
    }
    Ok(doc_inputs)
}

fn verify_source_identity(
    project_root: &Path,
    rule: &DependencyRule,
    doc: &DependencyGraphDocument,
    exclude_dirs: &[PathBuf],
    started: Instant,
    cache: &mut BTreeMap<String, CachedSourceDigest>,
) -> Result<BTreeSet<String>> {
    if normalize_rel(&doc.source_identity.workspace_manifest)
        != normalize_rel(&rule.workspace_manifest)
        || normalize_rel(&doc.source_identity.lockfile) != normalize_rel(&rule.lockfile)
    {
        bail!(
            "dependency rule {:?} graph workspace_manifest/lockfile identity mismatch",
            rule.id
        );
    }
    let doc_inputs = collect_doc_source_inputs(rule, doc)?;
    let expected_inputs: BTreeSet<String> = rule
        .source_inputs
        .iter()
        .map(|s| normalize_rel(s))
        .collect();
    let actual_inputs: BTreeSet<String> = doc_inputs.keys().cloned().collect();
    if actual_inputs != expected_inputs {
        bail!(
            "dependency rule {:?} graph source_identity inputs do not match configured source_inputs",
            rule.id
        );
    }
    for (rel, expected_sha) in doc_inputs {
        check_deadline(rule, started)?;
        if path_hits_exclude(project_root, &rel, exclude_dirs) {
            bail!(
                "dependency rule {:?} coverage conflict: source input {:?} is excluded",
                rule.id,
                rel
            );
        }
        let actual_sha = read_source_digest_cached(
            project_root,
            &rel,
            rule.max_graph_bytes,
            "dependency source input",
            cache,
        )?;
        if actual_sha != expected_sha {
            bail!(
                "dependency rule {:?} stale graph: source input {:?} digest changed (expected {}, observed {})",
                rule.id,
                rel,
                expected_sha,
                actual_sha
            );
        }
    }
    Ok(actual_inputs)
}

fn validate_graph_node(
    project_root: &Path,
    rule: &DependencyRule,
    node: &GraphNode,
    exclude_dirs: &[PathBuf],
    verified_inputs: &BTreeSet<String>,
    node_ids: &mut BTreeSet<String>,
) -> Result<()> {
    if node.id.trim().is_empty()
        || node.id.len() > MAX_IDENTIFIER_LEN
        || node.version.trim().is_empty()
        || node.version.len() > MAX_IDENTIFIER_LEN
    {
        bail!(
            "dependency rule {:?} invalid node metadata {:?}",
            rule.id,
            node.id
        );
    }
    if !node_ids.insert(node.id.clone()) {
        bail!(
            "dependency rule {:?} duplicate graph node {:?}",
            rule.id,
            node.id
        );
    }
    let manifest_rel = normalize_rel(&node.manifest_path);
    if !is_safe_relative_path(&manifest_rel) {
        bail!(
            "dependency rule {:?} invalid node manifest_path {:?}",
            rule.id,
            node.manifest_path
        );
    }
    resolve_repo_path(
        project_root,
        Path::new(&manifest_rel),
        "dependency node manifest_path",
        true,
    )?;
    if path_hits_exclude(project_root, &manifest_rel, exclude_dirs) {
        bail!(
            "dependency rule {:?} coverage conflict: node {:?} manifest {:?} is excluded",
            rule.id,
            node.id,
            manifest_rel
        );
    }
    if !verified_inputs.contains(&manifest_rel) {
        bail!(
            "dependency rule {:?} node {:?} manifest_path {:?} is not bound in source_inputs",
            rule.id,
            node.id,
            manifest_rel
        );
    }
    Ok(())
}

fn validate_graph_edges(
    project_root: &Path,
    rule: &DependencyRule,
    edges: &[GraphEdge],
    node_ids: &BTreeSet<String>,
    exclude_dirs: &[PathBuf],
    verified_inputs: &BTreeSet<String>,
    started: Instant,
) -> Result<Vec<GraphEdge>> {
    #[derive(PartialEq, Eq, PartialOrd, Ord)]
    struct EdgeDedupKey {
        from: String,
        to: String,
        declared_name: String,
        optional: bool,
        file: String,
        start_line: usize,
        end_line: usize,
    }
    let mut deduped: BTreeMap<EdgeDedupKey, GraphEdge> = BTreeMap::new();
    for edge in edges {
        check_deadline(rule, started)?;
        if edge.kind != "normal" {
            bail!(
                "dependency rule {:?} unsupported edge kind {:?} on {} -> {}",
                rule.id,
                edge.kind,
                edge.from,
                edge.to
            );
        }
        if !node_ids.contains(&edge.from) || !node_ids.contains(&edge.to) {
            bail!(
                "dependency rule {:?} edge references unknown endpoint {} -> {}",
                rule.id,
                edge.from,
                edge.to
            );
        }
        if edge.declared_name.trim().is_empty() || edge.declared_name.len() > MAX_IDENTIFIER_LEN {
            bail!(
                "dependency rule {:?} edge has invalid declared_name",
                rule.id
            );
        }
        validate_edge_source(
            project_root,
            rule,
            &edge.source,
            exclude_dirs,
            verified_inputs,
        )?;
        let key = EdgeDedupKey {
            from: edge.from.clone(),
            to: edge.to.clone(),
            declared_name: edge.declared_name.clone(),
            optional: edge.optional,
            file: normalize_rel(&edge.source.file),
            start_line: edge.source.start_line,
            end_line: edge.source.end_line,
        };
        deduped.entry(key).or_insert_with(|| edge.clone());
    }
    Ok(deduped.into_values().collect())
}

fn validate_graph_bounds_and_members<'a>(
    rule: &DependencyRule,
    doc: &'a DependencyGraphDocument,
) -> Result<BTreeSet<&'a str>> {
    if doc.nodes.is_empty() || doc.nodes.len() > rule.max_nodes {
        bail!(
            "dependency rule {:?} node count {} outside 1..={}",
            rule.id,
            doc.nodes.len(),
            rule.max_nodes
        );
    }
    if doc.edges.len() > rule.max_edges {
        bail!(
            "dependency rule {:?} edge count {} exceeds max_edges {}",
            rule.id,
            doc.edges.len(),
            rule.max_edges
        );
    }
    let expected_members: BTreeSet<&str> =
        doc.expected_members.iter().map(String::as_str).collect();
    let resolved_members: BTreeSet<&str> =
        doc.resolved_members.iter().map(String::as_str).collect();
    if expected_members.len() != doc.expected_members.len()
        || resolved_members.len() != doc.resolved_members.len()
        || expected_members != resolved_members
        || expected_members.is_empty()
    {
        bail!(
            "dependency rule {:?} graph expected_members and resolved_members are incomplete or duplicate",
            rule.id
        );
    }
    Ok(expected_members)
}

fn validate_and_canonicalize_graph(
    project_root: &Path,
    rule: &DependencyRule,
    doc: &DependencyGraphDocument,
    exclude_dirs: &[PathBuf],
    verified_inputs: &BTreeSet<String>,
    started: Instant,
) -> Result<(Vec<String>, Vec<GraphEdge>)> {
    let expected_members = validate_graph_bounds_and_members(rule, doc)?;
    let mut node_ids = BTreeSet::new();
    for node in &doc.nodes {
        check_deadline(rule, started)?;
        validate_graph_node(
            project_root,
            rule,
            node,
            exclude_dirs,
            verified_inputs,
            &mut node_ids,
        )?;
    }

    let configured_members: BTreeSet<&str> =
        rule.member_layers.keys().map(String::as_str).collect();
    let node_ref_set: BTreeSet<&str> = node_ids.iter().map(String::as_str).collect();
    if node_ref_set != expected_members || node_ref_set != configured_members {
        bail!(
            "dependency rule {:?} member set mismatch between graph nodes, expected_members, and member_layers",
            rule.id
        );
    }

    let canonical_edges = validate_graph_edges(
        project_root,
        rule,
        &doc.edges,
        &node_ids,
        exclude_dirs,
        verified_inputs,
        started,
    )?;
    Ok((node_ids.into_iter().collect(), canonical_edges))
}

fn validate_edge_source_columns(rule: &DependencyRule, src: &GraphEdgeSource) -> Result<()> {
    if let Some(unit) = &src.column_unit {
        if !["utf8-byte", "utf16", "char"].contains(&unit.as_str()) {
            bail!(
                "dependency rule {:?} unsupported edge source column_unit {:?}",
                rule.id,
                unit
            );
        }
    }
    if src.start_column == Some(0) || src.end_column == Some(0) {
        bail!(
            "dependency rule {:?} edge source columns must be positive",
            rule.id
        );
    }
    Ok(())
}

fn validate_edge_source(
    project_root: &Path,
    rule: &DependencyRule,
    src: &GraphEdgeSource,
    exclude_dirs: &[PathBuf],
    verified_inputs: &BTreeSet<String>,
) -> Result<()> {
    let rel = normalize_rel(&src.file);
    if !is_safe_relative_path(&rel) {
        bail!(
            "dependency rule {:?} edge source file escapes repo: {:?}",
            rule.id,
            src.file
        );
    }
    resolve_repo_path(
        project_root,
        Path::new(&rel),
        "dependency edge source",
        true,
    )?;
    if path_hits_exclude(project_root, &rel, exclude_dirs) {
        bail!(
            "dependency rule {:?} coverage conflict: edge source {:?} is excluded",
            rule.id,
            rel
        );
    }
    if !verified_inputs.contains(&rel) {
        bail!(
            "dependency rule {:?} edge source {:?} is not bound in source_inputs",
            rule.id,
            rel
        );
    }
    if src.start_line == 0 || src.end_line < src.start_line {
        bail!(
            "dependency rule {:?} invalid edge source lines {}:{}..{}",
            rule.id,
            rel,
            src.start_line,
            src.end_line
        );
    }
    validate_edge_source_columns(rule, src)
}

fn cycle_witness_bytes(cycle: &[String]) -> usize {
    let names_len: usize = cycle.iter().map(String::len).sum();
    let close_len = cycle.first().map_or(0, String::len);
    names_len
        .saturating_add(close_len)
        .saturating_add(cycle.len().saturating_mul(4))
}

#[allow(clippy::too_many_arguments)]
fn record_cycle_witness(
    rule: &DependencyRule,
    path: &[&str],
    next: &str,
    edge: &GraphEdge,
    reported: &mut BTreeSet<Vec<String>>,
    cycles: &mut Vec<(Vec<String>, GraphEdge)>,
    total_witness_bytes: &mut usize,
    max_cycles: usize,
    max_witness_bytes: usize,
) -> Result<()> {
    let Some(pos) = path.iter().position(|n| *n == next) else {
        return Ok(());
    };
    let mut cycle: Vec<String> = path[pos..].iter().map(|s| (*s).to_owned()).collect();
    if let Some((min_idx, _)) = cycle.iter().enumerate().min_by(|a, b| a.1.cmp(b.1)) {
        cycle.rotate_left(min_idx);
    }
    if reported.contains(&cycle) {
        return Ok(());
    }
    if cycles.len() >= max_cycles {
        bail!(
            "dependency rule {:?} exceeded maximum reported cycle count ({})",
            rule.id,
            max_cycles
        );
    }
    let added_bytes = cycle_witness_bytes(&cycle);
    if total_witness_bytes.saturating_add(added_bytes) > max_witness_bytes {
        bail!(
            "dependency rule {:?} exceeded maximum cycle witness output budget ({} bytes)",
            rule.id,
            max_witness_bytes
        );
    }
    *total_witness_bytes = total_witness_bytes.saturating_add(added_bytes);
    reported.insert(cycle.clone());
    cycles.push((cycle, edge.clone()));
    Ok(())
}

fn detect_cycles_bounded(
    rule: &DependencyRule,
    nodes: &[String],
    edges: &[GraphEdge],
    started: Instant,
    max_cycles: usize,
    max_witness_bytes: usize,
) -> Result<Vec<(Vec<String>, GraphEdge)>> {
    let mut adj: BTreeMap<&str, Vec<&GraphEdge>> = BTreeMap::new();
    for node in nodes {
        adj.insert(node.as_str(), Vec::new());
    }
    for edge in edges {
        if edge.from != edge.to {
            adj.entry(edge.from.as_str()).or_default().push(edge);
        }
    }
    // 0 = unvisited, 1 = on active stack, 2 = completed (linear O(V + E) traversal)
    let mut color: BTreeMap<&str, u8> = nodes.iter().map(|n| (n.as_str(), 0u8)).collect();
    let mut reported: BTreeSet<Vec<String>> = BTreeSet::new();
    let mut cycles = Vec::new();
    let mut total_witness_bytes = 0usize;

    for start in nodes {
        check_deadline(rule, started)?;
        if color[start.as_str()] != 0 {
            continue;
        }
        let mut stack: Vec<(&str, usize)> = vec![(start.as_str(), 0)];
        let mut path: Vec<&str> = vec![start.as_str()];
        color.insert(start.as_str(), 1);
        while let Some((node, idx)) = stack.last_mut() {
            check_deadline(rule, started)?;
            let neighbors = &adj[*node];
            if *idx < neighbors.len() {
                let edge = neighbors[*idx];
                *idx += 1;
                let next = edge.to.as_str();
                match color[next] {
                    0 => {
                        color.insert(next, 1);
                        path.push(next);
                        stack.push((next, 0));
                    }
                    1 => {
                        record_cycle_witness(
                            rule,
                            &path,
                            next,
                            edge,
                            &mut reported,
                            &mut cycles,
                            &mut total_witness_bytes,
                            max_cycles,
                            max_witness_bytes,
                        )?;
                    }
                    _ => {}
                }
            } else {
                color.insert(*node, 2);
                stack.pop();
                path.pop();
            }
        }
    }
    Ok(cycles)
}

fn evaluate_single_rule(
    project_root: &Path,
    rule: &DependencyRule,
    exclude_dirs: &[PathBuf],
    cache: &mut BTreeMap<String, CachedSourceDigest>,
) -> Result<Vec<ArchViolation>> {
    let started = Instant::now();
    let raw_bytes = read_bounded_regular_file(
        project_root,
        &rule.graph_path,
        rule.max_graph_bytes,
        "dependency graph fact",
    )?;
    check_deadline(rule, started)?;
    let actual_sha = sha256_hex(&raw_bytes);
    if actual_sha != rule.expected_graph_sha256 {
        bail!(
            "dependency rule {:?} graph digest mismatch for {:?}: expected {}, observed {}",
            rule.id,
            rule.graph_path,
            rule.expected_graph_sha256,
            actual_sha
        );
    }
    let _text = std::str::from_utf8(&raw_bytes)
        .with_context(|| format!("dependency graph {:?} is not valid UTF-8", rule.graph_path))?;
    // Every object in DependencyGraphDocument is a named #[serde(deny_unknown_fields)]
    // struct, so typed serde_json deserialization rejects duplicate keys in a single pass.
    let doc: DependencyGraphDocument = serde_json::from_slice(&raw_bytes)
        .with_context(|| format!("parse dependency graph {:?}", rule.graph_path))?;

    verify_graph_header_and_resolution(rule, &doc)?;
    let verified_inputs =
        verify_source_identity(project_root, rule, &doc, exclude_dirs, started, cache)?;
    let (nodes, edges) = validate_and_canonicalize_graph(
        project_root,
        rule,
        &doc,
        exclude_dirs,
        &verified_inputs,
        started,
    )?;
    check_deadline(rule, started)?;

    let allowed_pairs: BTreeSet<(&str, &str)> = rule
        .allowed_edges
        .iter()
        .map(|e| (e.from.as_str(), e.to.as_str()))
        .collect();
    let mut violations = Vec::new();

    for edge in &edges {
        check_deadline(rule, started)?;
        let from_layer = rule.member_layers[&edge.from].as_str();
        let to_layer = rule.member_layers[&edge.to].as_str();
        if edge.from == edge.to {
            violations.push(ArchViolation {
                file: PathBuf::from(normalize_rel(&edge.source.file)),
                line: edge.source.start_line,
                content: format!(
                    "{} ({}) -> {} ({}) [self-loop dependency forbidden]",
                    edge.from, from_layer, edge.to, to_layer
                ),
                rule_name: rule.id.clone(),
            });
            continue;
        }
        let permitted = (from_layer == to_layer && rule.allow_same_layer)
            || allowed_pairs.contains(&(from_layer, to_layer));
        if !permitted {
            violations.push(ArchViolation {
                file: PathBuf::from(normalize_rel(&edge.source.file)),
                line: edge.source.start_line,
                content: format!(
                    "{} ({}) -> {} ({}) [disallowed dependency]",
                    edge.from, from_layer, edge.to, to_layer
                ),
                rule_name: rule.id.clone(),
            });
        }
    }

    for (cycle, edge) in detect_cycles_bounded(
        rule,
        &nodes,
        &edges,
        started,
        MAX_REPORTED_CYCLES,
        MAX_CYCLE_WITNESS_BYTES,
    )? {
        check_deadline(rule, started)?;
        let mut display = cycle.clone();
        if let Some(first) = cycle.first() {
            display.push(first.clone());
        }
        violations.push(ArchViolation {
            file: PathBuf::from(normalize_rel(&edge.source.file)),
            line: edge.source.start_line,
            content: format!("dependency cycle forbidden: {}", display.join(" -> ")),
            rule_name: rule.id.clone(),
        });
    }

    check_deadline(rule, started)?;
    Ok(violations)
}

pub(super) fn evaluate_dependency_rules(
    project_root: &Path,
    rules: &[DependencyRule],
    exclude_dirs: &[PathBuf],
) -> Result<Vec<ArchViolation>> {
    let mut violations = Vec::new();
    let mut cache: BTreeMap<String, CachedSourceDigest> = BTreeMap::new();
    for rule in rules {
        violations.extend(evaluate_single_rule(
            project_root,
            rule,
            exclude_dirs,
            &mut cache,
        )?);
    }
    Ok(violations)
}

/// Collects repo-relative control/fact input paths declared by `[[dependency_rules]]`
/// in `audit_config` without invoking any subprocess, so non-authoritative file
/// diagnostics (`diagnose --file`) invalidate cached local scope on drift.
pub(crate) fn dependency_control_inputs(audit_config: &Path) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    let Ok(source) = crate::config::read_config_source(audit_config) else {
        return out;
    };
    let Ok(config) = super::config::parse_audit_config(&source) else {
        return out;
    };
    for rule in config.dependency_rules {
        out.insert(normalize_rel(&rule.graph_path));
        out.insert(normalize_rel(&rule.workspace_manifest));
        out.insert(normalize_rel(&rule.lockfile));
        for input in rule.source_inputs {
            out.insert(normalize_rel(&input));
        }
    }
    out
}

#[cfg(test)]
pub(super) fn parse_graph_json_for_test(raw_bytes: &[u8]) -> Result<()> {
    let _doc: DependencyGraphDocument = serde_json::from_slice(raw_bytes)?;
    Ok(())
}

#[cfg(test)]
pub(super) fn exercise_cycle_and_deadline_bounds_for_test(
    expired_started: Instant,
) -> (anyhow::Error, anyhow::Error, anyhow::Error) {
    let rule = DependencyRule {
        id: "cycle-budget-test".into(),
        relation: CARGO_DIRECT_NORMAL_RELATION.into(),
        graph_path: ".harness-gate/graph.json".into(),
        expected_graph_sha256: "a".repeat(64),
        workspace_manifest: "Cargo.toml".into(),
        lockfile: "Cargo.lock".into(),
        source_inputs: vec!["Cargo.toml".into(), "Cargo.lock".into()],
        resolution: DependencyResolutionConfig {
            target: "x86_64-unknown-linux-gnu".into(),
            features: Vec::new(),
            no_default_features: false,
            all_features: false,
            dependency_kind: "normal".into(),
        },
        member_layers: BTreeMap::new(),
        allowed_edges: Vec::new(),
        allow_same_layer: false,
        forbid_cycles: true,
        suggestion: "break cycles".into(),
        max_graph_bytes: DEFAULT_MAX_GRAPH_BYTES,
        max_nodes: DEFAULT_MAX_NODES,
        max_edges: DEFAULT_MAX_EDGES,
        max_eval_ms: 500,
    };
    let nodes: Vec<String> = vec!["a".into(), "b".into(), "c".into(), "d".into()];
    let mk = |from: &str, to: &str| GraphEdge {
        from: from.into(),
        to: to.into(),
        kind: "normal".into(),
        declared_name: to.into(),
        optional: false,
        source: GraphEdgeSource {
            file: "Cargo.toml".into(),
            start_line: 1,
            end_line: 1,
            column_unit: None,
            start_column: None,
            end_column: None,
        },
    };
    let edges = vec![mk("a", "b"), mk("b", "a"), mk("c", "d"), mk("d", "c")];
    let count_err = detect_cycles_bounded(&rule, &nodes, &edges, Instant::now(), 1, 64 * 1024)
        .expect_err("exceeding max_cycles must fail closed");
    let bytes_err = detect_cycles_bounded(&rule, &nodes, &edges, Instant::now(), 64, 4)
        .expect_err("exceeding max_witness_bytes must fail closed");
    let deadline_err = detect_cycles_bounded(&rule, &nodes, &edges, expired_started, 64, 64 * 1024)
        .expect_err("expired evaluation deadline must fail closed");
    (count_err, bytes_err, deadline_err)
}

#[cfg(test)]
pub(super) fn exercise_source_digest_cache_for_test(
    project_root: &Path,
    relative: &str,
) -> Result<(usize, String, String, anyhow::Error)> {
    let mut cache: BTreeMap<String, CachedSourceDigest> = BTreeMap::new();
    let first = read_source_digest_cached(
        project_root,
        relative,
        1024,
        "dependency source input",
        &mut cache,
    )?;
    let entry_len = cache
        .get(&normalize_rel(relative))
        .map(|entry| entry.byte_len)
        .unwrap_or(0);
    // Remove file from disk to prove subsequent rule hits metadata cache without retaining or re-reading bytes.
    fs::remove_file(project_root.join(relative))?;
    let second = read_source_digest_cached(
        project_root,
        &format!("./{relative}"),
        entry_len,
        "dependency source input",
        &mut cache,
    )?;
    let smaller_limit_err = read_source_digest_cached(
        project_root,
        relative,
        entry_len.saturating_sub(1),
        "dependency source input",
        &mut cache,
    )
    .expect_err("cached entry larger than current rule max_bytes must fail closed");
    Ok((entry_len, first, second, smaller_limit_err))
}
