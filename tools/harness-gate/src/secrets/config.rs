#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct SecretConfig {
    version: u32,
    placeholders: PlaceholderConfig,
    rules: Vec<SecretRule>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct PlaceholderConfig {
    pub(super) minimum_unique_characters: usize,
    pub(super) maximum_nonalphanumeric_characters: usize,
    pub(super) markers: Vec<String>,
    pub(super) exact: Vec<String>,
    pub(super) prefixes: Vec<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct LocalTestDatabasePolicy {
    pub(super) hosts: Vec<String>,
    pub(super) database_suffixes: Vec<String>,
    pub(super) require_username_equals_password: bool,
}

#[derive(Debug, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case", deny_unknown_fields)]
enum SecretRule {
    Direct {
        id: String,
        pattern: String,
    },
    Value {
        id: String,
        pattern: String,
        capture: usize,
        minimum_length: usize,
    },
    PostgresUrl {
        id: String,
        pattern: String,
        username_capture: usize,
        password_capture: usize,
        host_capture: usize,
        database_capture: usize,
        minimum_length: usize,
        #[serde(default)]
        local_test_policy: Option<LocalTestDatabasePolicy>,
    },
    WebhookUrl {
        id: String,
        pattern: String,
        capture: usize,
        query_parameters: Vec<String>,
        query_minimum_length: usize,
        path_minimum_length: usize,
    },
}

impl SecretRule {
    fn id(&self) -> &str {
        match self {
            Self::Direct { id, .. }
            | Self::Value { id, .. }
            | Self::PostgresUrl { id, .. }
            | Self::WebhookUrl { id, .. } => id,
        }
    }

    fn pattern(&self) -> &str {
        match self {
            Self::Direct { pattern, .. }
            | Self::Value { pattern, .. }
            | Self::PostgresUrl { pattern, .. }
            | Self::WebhookUrl { pattern, .. } => pattern,
        }
    }
}

pub(super) enum CompiledRule {
    Direct {
        pattern: Regex,
    },
    Value {
        pattern: Regex,
        capture: usize,
        minimum_length: usize,
    },
    PostgresUrl {
        pattern: Regex,
        username_capture: usize,
        password_capture: usize,
        host_capture: usize,
        database_capture: usize,
        minimum_length: usize,
        local_test_policy: Option<CompiledLocalTestDatabasePolicy>,
    },
    WebhookUrl {
        pattern: Regex,
        capture: usize,
        query_parameters: HashSet<String>,
        query_minimum_length: usize,
        path_minimum_length: usize,
    },
}

pub(super) struct CompiledLocalTestDatabasePolicy {
    pub(super) hosts: HashSet<String>,
    pub(super) database_suffixes: Vec<String>,
    pub(super) require_username_equals_password: bool,
}

pub(super) struct CompiledRuleEntry {
    pub(super) id: String,
    pub(super) rule: CompiledRule,
}

pub(super) struct SecretScanner {
    placeholders: PlaceholderConfig,
    rules: Vec<CompiledRuleEntry>,
}

impl SecretScanner {
    pub(super) fn load(path: &Path) -> Result<Self> {
        let source = crate::config::read_config_source(path)
            .with_context(|| format!("read secret scan configuration {}", path.display()))?;
        Self::from_source(&source)
            .with_context(|| format!("parse secret scan configuration {}", path.display()))
    }

    pub(super) fn from_source(source: &str) -> Result<Self> {
        let config: SecretConfig =
            toml::from_str(source).context("parse secret scan configuration")?;
        if config.version != SECRET_CONFIG_VERSION {
            bail!(
                "unsupported secret scan config version {}; expected {}",
                config.version,
                SECRET_CONFIG_VERSION
            );
        }
        if config.rules.is_empty() {
            bail!("secret scan configuration requires at least one rule");
        }
        if config.placeholders.minimum_unique_characters == 0
            || config
                .placeholders
                .markers
                .iter()
                .chain(&config.placeholders.exact)
                .chain(&config.placeholders.prefixes)
                .any(|value| value.trim().is_empty())
        {
            bail!("secret scan placeholder policy contains an invalid value");
        }

        let mut ids = HashSet::new();
        let mut rules = Vec::with_capacity(config.rules.len());
        for rule in config.rules {
            let id = rule.id().to_string();
            if id.is_empty()
                || !id
                    .chars()
                    .all(|character| character.is_ascii_alphanumeric() || ".-_".contains(character))
                || !ids.insert(id.clone())
            {
                bail!("secret scan rule IDs must be non-empty, portable, and unique: {id:?}");
            }
            rules.push(compile_secret_rule(id, rule)?);
        }

        Ok(Self {
            placeholders: config.placeholders,
            rules,
        })
    }

    pub(super) fn is_match(&self, bytes: &[u8]) -> bool {
        self.rules
            .iter()
            .any(|entry| entry.rule.is_match(bytes, &self.placeholders))
    }

    /// Collect bounded, deduplicated `(line, rule_id)` locations for one file
    /// without retaining any matched bytes, snippets, or content digests.
    pub(super) fn scan_file_details(
        &self,
        file: &str,
        bytes: &[u8],
        remaining_budget: usize,
    ) -> (bool, Vec<super::SecretFindingDetail>, bool) {
        let mut matched_any = false;
        let mut truncated = false;
        let mut unique_hits = std::collections::BTreeSet::<(usize, String)>::new();

        for entry in &self.rules {
            if remaining_budget == 0 {
                if entry.rule.is_match(bytes, &self.placeholders) {
                    matched_any = true;
                    truncated = true;
                    break;
                }
                continue;
            }
            let (lines, rule_truncated) =
                collect_rule_match_lines(&entry.rule, bytes, &self.placeholders, remaining_budget);
            if !lines.is_empty() {
                matched_any = true;
            }
            if rule_truncated {
                truncated = true;
            }
            for line in lines {
                unique_hits.insert((line, entry.id.clone()));
            }
        }

        if unique_hits.len() > remaining_budget {
            truncated = true;
        }
        let details = unique_hits
            .into_iter()
            .take(remaining_budget)
            .map(|(line, rule_id)| super::SecretFindingDetail {
                file: file.to_string(),
                line,
                rule_id,
            })
            .collect();
        (matched_any, details, truncated)
    }
}

fn compile_secret_rule(id: String, rule: SecretRule) -> Result<CompiledRuleEntry> {
    let pattern = Regex::new(rule.pattern())
        .with_context(|| format!("secret scan rule {id:?} has an invalid regex"))?;
    let capture_count = pattern.captures_len();
    let compiled = match rule {
        SecretRule::Direct { .. } => CompiledRule::Direct { pattern },
        SecretRule::Value {
            capture,
            minimum_length,
            ..
        } => {
            validate_capture(&id, capture, capture_count)?;
            validate_minimum(&id, minimum_length)?;
            CompiledRule::Value {
                pattern,
                capture,
                minimum_length,
            }
        }
        SecretRule::PostgresUrl {
            username_capture,
            password_capture,
            host_capture,
            database_capture,
            minimum_length,
            local_test_policy,
            ..
        } => compile_postgres_rule(
            &id,
            pattern,
            [
                username_capture,
                password_capture,
                host_capture,
                database_capture,
            ],
            capture_count,
            minimum_length,
            local_test_policy,
        )?,
        SecretRule::WebhookUrl {
            capture,
            query_parameters,
            query_minimum_length,
            path_minimum_length,
            ..
        } => compile_webhook_rule(
            &id,
            pattern,
            capture,
            capture_count,
            query_parameters,
            query_minimum_length,
            path_minimum_length,
        )?,
    };
    Ok(CompiledRuleEntry { id, rule: compiled })
}

fn compile_postgres_rule(
    id: &str,
    pattern: Regex,
    captures: [usize; 4],
    capture_count: usize,
    minimum_length: usize,
    local_test_policy: Option<LocalTestDatabasePolicy>,
) -> Result<CompiledRule> {
    for capture in captures {
        validate_capture(id, capture, capture_count)?;
    }
    if captures.into_iter().collect::<HashSet<_>>().len() != captures.len() {
        bail!("secret scan rule {id:?} requires distinct PostgreSQL captures");
    }
    validate_minimum(id, minimum_length)?;
    let local_test_policy = local_test_policy
        .map(|policy| compile_local_test_policy(id, policy))
        .transpose()?;
    Ok(CompiledRule::PostgresUrl {
        pattern,
        username_capture: captures[0],
        password_capture: captures[1],
        host_capture: captures[2],
        database_capture: captures[3],
        minimum_length,
        local_test_policy,
    })
}

fn compile_webhook_rule(
    id: &str,
    pattern: Regex,
    capture: usize,
    capture_count: usize,
    query_parameters: Vec<String>,
    query_minimum_length: usize,
    path_minimum_length: usize,
) -> Result<CompiledRule> {
    validate_capture(id, capture, capture_count)?;
    validate_minimum(id, query_minimum_length)?;
    validate_minimum(id, path_minimum_length)?;
    if query_parameters.is_empty() || query_parameters.iter().any(|value| value.trim().is_empty()) {
        bail!("secret scan rule {id:?} requires query parameters");
    }
    Ok(CompiledRule::WebhookUrl {
        pattern,
        capture,
        query_parameters: query_parameters
            .into_iter()
            .map(|value| value.to_ascii_lowercase())
            .collect(),
        query_minimum_length,
        path_minimum_length,
    })
}

/// Compute 1-based line number from raw source bytes by counting `0x0A` (`\n`)
/// strictly before `offset`. LF and CRLF produce identical line numbers, and
/// invalid UTF-8 bytes never fail or shift line counting.
#[cfg(test)]
pub(super) fn line_number_at_offset(bytes: &[u8], offset: usize) -> usize {
    let mut counter = LineCounter::new();
    counter.line_at(bytes, offset)
}

/// Monotonic O(N) byte-offset to 1-based line number tracker for sorted regex
/// match streams.
struct LineCounter {
    pos: usize,
    line: usize,
}

impl LineCounter {
    fn new() -> Self {
        Self { pos: 0, line: 1 }
    }

    fn line_at(&mut self, bytes: &[u8], offset: usize) -> usize {
        let end = offset.min(bytes.len());
        if end > self.pos {
            self.line += bytes[self.pos..end]
                .iter()
                .filter(|&&byte| byte == b'\n')
                .count();
            self.pos = end;
        }
        self.line
    }
}

fn push_unique_line(
    lines: &mut std::collections::BTreeSet<usize>,
    counter: &mut LineCounter,
    bytes: &[u8],
    offset: usize,
    limit: usize,
) -> bool {
    let line = counter.line_at(bytes, offset);
    if lines.contains(&line) {
        return false;
    }
    if lines.len() >= limit {
        return true;
    }
    lines.insert(line);
    false
}

fn webhook_url_has_secret(
    value: &[u8],
    query_parameters: &HashSet<String>,
    query_minimum_length: usize,
    path_minimum_length: usize,
    placeholders: &PlaceholderConfig,
) -> bool {
    let Ok(value) = std::str::from_utf8(value) else {
        return false;
    };
    let Ok(url) = url::Url::parse(value) else {
        return false;
    };
    if url.query_pairs().any(|(name, value)| {
        query_parameters.contains(name.to_ascii_lowercase().as_str())
            && looks_like_secret(value.as_bytes(), query_minimum_length, placeholders)
    }) {
        return true;
    }
    url.path_segments()
        .and_then(|mut segments| segments.rfind(|segment| !segment.is_empty()))
        .is_some_and(|segment| {
            looks_like_secret(segment.as_bytes(), path_minimum_length, placeholders)
        })
}

fn collect_rule_match_lines(
    rule: &CompiledRule,
    bytes: &[u8],
    placeholders: &PlaceholderConfig,
    limit: usize,
) -> (std::collections::BTreeSet<usize>, bool) {
    match rule {
        CompiledRule::Direct { pattern } => collect_direct_lines(pattern, bytes, limit),
        CompiledRule::Value {
            pattern,
            capture,
            minimum_length,
        } => collect_value_lines(
            pattern,
            *capture,
            *minimum_length,
            bytes,
            placeholders,
            limit,
        ),
        CompiledRule::PostgresUrl {
            pattern,
            username_capture,
            password_capture,
            host_capture,
            database_capture,
            minimum_length,
            local_test_policy,
        } => collect_postgres_lines(
            pattern,
            [
                *username_capture,
                *password_capture,
                *host_capture,
                *database_capture,
            ],
            *minimum_length,
            local_test_policy.as_ref(),
            bytes,
            placeholders,
            limit,
        ),
        CompiledRule::WebhookUrl {
            pattern,
            capture,
            query_parameters,
            query_minimum_length,
            path_minimum_length,
        } => collect_webhook_lines(
            pattern,
            *capture,
            query_parameters,
            *query_minimum_length,
            *path_minimum_length,
            bytes,
            placeholders,
            limit,
        ),
    }
}

fn collect_direct_lines(
    pattern: &Regex,
    bytes: &[u8],
    limit: usize,
) -> (std::collections::BTreeSet<usize>, bool) {
    let mut lines = std::collections::BTreeSet::new();
    let mut counter = LineCounter::new();
    for matched in pattern.find_iter(bytes) {
        if push_unique_line(&mut lines, &mut counter, bytes, matched.start(), limit) {
            return (lines, true);
        }
    }
    (lines, false)
}

fn collect_value_lines(
    pattern: &Regex,
    capture: usize,
    minimum_length: usize,
    bytes: &[u8],
    placeholders: &PlaceholderConfig,
    limit: usize,
) -> (std::collections::BTreeSet<usize>, bool) {
    let mut lines = std::collections::BTreeSet::new();
    let mut counter = LineCounter::new();
    for captures in pattern.captures_iter(bytes) {
        let Some(value) = captures.get(capture) else {
            continue;
        };
        if looks_like_secret(value.as_bytes(), minimum_length, placeholders) {
            let offset = captures.get(0).map_or(value.start(), |m| m.start());
            if push_unique_line(&mut lines, &mut counter, bytes, offset, limit) {
                return (lines, true);
            }
        }
    }
    (lines, false)
}

fn collect_postgres_lines(
    pattern: &Regex,
    indices: [usize; 4],
    minimum_length: usize,
    local_test_policy: Option<&CompiledLocalTestDatabasePolicy>,
    bytes: &[u8],
    placeholders: &PlaceholderConfig,
    limit: usize,
) -> (std::collections::BTreeSet<usize>, bool) {
    let mut lines = std::collections::BTreeSet::new();
    let mut counter = LineCounter::new();
    for captures in pattern.captures_iter(bytes) {
        if postgres_captures_match(
            &captures,
            indices,
            minimum_length,
            local_test_policy,
            placeholders,
        ) {
            let offset = captures.get(0).map_or(0, |m| m.start());
            if push_unique_line(&mut lines, &mut counter, bytes, offset, limit) {
                return (lines, true);
            }
        }
    }
    (lines, false)
}

#[allow(clippy::too_many_arguments)]
fn collect_webhook_lines(
    pattern: &Regex,
    capture: usize,
    query_parameters: &HashSet<String>,
    query_minimum_length: usize,
    path_minimum_length: usize,
    bytes: &[u8],
    placeholders: &PlaceholderConfig,
    limit: usize,
) -> (std::collections::BTreeSet<usize>, bool) {
    let mut lines = std::collections::BTreeSet::new();
    let mut counter = LineCounter::new();
    for captures in pattern.captures_iter(bytes) {
        let Some(value) = captures.get(capture) else {
            continue;
        };
        if webhook_url_has_secret(
            value.as_bytes(),
            query_parameters,
            query_minimum_length,
            path_minimum_length,
            placeholders,
        ) {
            let offset = captures.get(0).map_or(value.start(), |m| m.start());
            if push_unique_line(&mut lines, &mut counter, bytes, offset, limit) {
                return (lines, true);
            }
        }
    }
    (lines, false)
}

fn postgres_captures_match(
    captures: &regex::bytes::Captures<'_>,
    indices: [usize; 4],
    minimum_length: usize,
    local_test_policy: Option<&CompiledLocalTestDatabasePolicy>,
    placeholders: &PlaceholderConfig,
) -> bool {
    let values = indices.map(|index| captures.get(index).map(|value| value.as_bytes()));
    let [Some(username), Some(password), Some(host), Some(database)] = values else {
        return false;
    };
    if local_test_policy
        .is_some_and(|policy| is_local_test_database(username, password, host, database, policy))
    {
        return false;
    }
    looks_like_secret(password, minimum_length, placeholders)
}
use super::matcher::{
    compile_local_test_policy, is_local_test_database, looks_like_secret, validate_capture,
    validate_minimum,
};
use anyhow::{bail, Context, Result};
use regex::bytes::Regex;
use serde::Deserialize;
use std::collections::HashSet;
use std::path::Path;

const SECRET_CONFIG_VERSION: u32 = 2;
