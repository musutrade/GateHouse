//! Policy-owned gates and aggregation over validated evidence.
pub use super::comparison::compare;
use super::{
    array, cross_component, error, evidence, index, project, ratchet, require, schema, string,
    Result,
};
use cross_component::{relationship, subjects as contract_subjects};
use gatehouse_verified_kernels::policy::{
    contribution, BlockerContribution, PolicyGate, Violation,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GateState {
    Pass,
    Fail,
    Warning,
    Informational,
    Skipped,
    Unsupported,
    NotApplicable,
    MeasurementError,
    Blocked,
    Cancelled,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
/// An evaluator-owned result. Requiredness is always read from policy at aggregation.
pub struct GateResult {
    pub policy: String,
    pub subject: Option<String>,
    pub state: GateState,
    pub reason: String,
    pub record: Value,
}

fn state(value: &str) -> Result<GateState> {
    serde_json::from_value(json!(value)).map_err(|_| error("unknown gate state"))
}

pub(crate) fn parse_violation(value: &str) -> Result<Violation> {
    match value {
        "fail" => Ok(Violation::Fail),
        "warning" => Ok(Violation::Warning),
        "informational" => Ok(Violation::Informational),
        _ => Err(error("unknown policy on_violation")),
    }
}

pub(crate) fn validate_rule_combination(rule: &Value) -> Result<()> {
    let required = rule["required"]
        .as_bool()
        .ok_or_else(|| error("policy required must be a boolean"))?;
    let violation = parse_violation(string(&rule["on_violation"]))?;
    let valid = super::authority_runtime::policy_combination_valid(required, violation)
        .map_err(|e| error(format!("rattle authority error: {e}")))?;
    require(
        valid,
        format!(
            "policy rule `{}` sets required=true with on_violation=informational; set on_violation to \"fail\" or \"warning\" for required rules, or set required=false for informational rules",
            string(&rule["id"])
        ),
    )
}

fn policy_gate_from_state(state: GateState) -> PolicyGate {
    match state {
        GateState::Pass => PolicyGate::Pass,
        GateState::Fail => PolicyGate::Fail,
        GateState::Warning => PolicyGate::Warning,
        GateState::Informational => PolicyGate::Informational,
        GateState::Skipped => PolicyGate::Skipped,
        GateState::Unsupported => PolicyGate::Unsupported,
        GateState::NotApplicable => PolicyGate::NotApplicable,
        GateState::MeasurementError => PolicyGate::MeasurementError,
        GateState::Blocked => PolicyGate::Blocked,
        GateState::Cancelled => PolicyGate::Cancelled,
    }
}

fn blocker_status_str(contribution: BlockerContribution) -> &'static str {
    match contribution {
        BlockerContribution::NonBlocking => "pass",
        BlockerContribution::Blocked => "blocked",
        BlockerContribution::Fail => "fail",
        BlockerContribution::MeasurementError => "measurement_error",
    }
}

/// Validate policy shape and context-free rules before project inputs are compiled.
pub fn validate_policy_document(policy: &Value) -> Result<()> {
    super::json::domain(policy)?;
    schema::shape(policy, &schema::POLICY, None)?;
    index(&policy["rules"], "id", "policy ID")?;
    for (i, rule) in array(&policy["rules"]).iter().enumerate() {
        let classes = format!("$.rules[{i}].remediation_classes");
        schema::require_unique(&rule["remediation_classes"], &classes)?;
        validate_rule_metric(rule)?;
        validate_rule_combination(rule)?;
        validate_scope(&rule["scope"], false)?;
        if rule["scope"]["kind"] == "relationship" {
            validate_relationship_rule(rule)?;
        }
    }
    Ok(())
}

/// Validate one supported scope branch, without expanding the schema walker.
/// Configuration documents may contain subject aliases until compilation;
/// resolved policies and direct selection require canonical subject identities.
fn validate_scope(scope: &Value, resolved: bool) -> Result<()> {
    super::json::domain(scope)?;
    require(
        scope.is_object() && scope["kind"].is_string(),
        "invalid policy scope",
    )?;
    let mut shape = array(&schema::POLICY["definitions"]["Rule"]["properties"]["scope"]["oneOf"])
        .iter()
        .find(|variant| {
            let kind = &variant["properties"]["kind"];
            kind["const"] == scope["kind"]
                || kind["enum"]
                    .as_array()
                    .is_some_and(|values| values.contains(&scope["kind"]))
        })
        .cloned()
        .ok_or_else(|| error("unknown policy scope kind"))?;
    if !resolved && scope["kind"] == "subject" {
        shape["properties"]["subject"] = json!({"type":"string", "minLength":1});
    }
    schema::shape(scope, &shape, None)
}

fn validate_rule_metric(rule: &Value) -> Result<()> {
    let metric = string(&rule["metric"]);
    let kind = evidence::metric_type(metric);
    require(
        kind.is_some_and(|k| {
            rule["limit"]["type"] == k
                || (metric == "risk.crap" && rule["limit"]["type"] == "rational")
        }),
        "policy metric/limit type mismatch",
    )?;
    if kind == Some("boolean") {
        require(
            matches!(rule["operator"].as_str(), Some("eq" | "ne")),
            "boolean requires eq or ne",
        )?;
    }
    if kind == Some("ratio") {
        // oneOf is not interpreted by the frozen reference schema walker.
        require(
            super::json::integer(&rule["limit"]["covered"])
                && super::json::integer(&rule["limit"]["total"]),
            "policy ratio requires integer counters",
        )?;
        require(
            super::json::integer_cmp(&rule["limit"]["covered"], &rule["limit"]["total"]).is_le(),
            "policy ratio exceeds total",
        )?;
    }
    Ok(())
}

fn validate_relationship_rule(rule: &Value) -> Result<()> {
    let metric = string(&rule["metric"]);
    require(
        metric.starts_with("contract."),
        "relationship scope requires a contract metric",
    )?;
    require(
        rule.get("ratchet").is_none(),
        "contract comparison uses retained baseline provenance, not debt ratchet",
    )?;
    Ok(())
}

pub fn validate_policy(policy: &Value, project: &Value) -> Result<()> {
    super::json::domain(policy)?;
    schema::shape(policy, &schema::POLICY, None)?;
    project::validate_project(project)?;
    index(&policy["rules"], "id", "policy ID")?;
    for (i, rule) in array(&policy["rules"]).iter().enumerate() {
        let classes = format!("$.rules[{i}].remediation_classes");
        schema::require_unique(&rule["remediation_classes"], &classes)?;
        validate_rule_metric(rule)?;
        validate_rule_combination(rule)?;
        let scope = &rule["scope"];
        validate_scope(scope, false)?;
        if scope["kind"] == "subject" {
            require(
                array(&project["subjects"])
                    .iter()
                    .any(|s| s["id"] == scope["subject"]),
                "unknown policy subject",
            )?;
        }
        if scope["kind"] == "relationship" {
            validate_relationship_rule(rule)?;
            contract_subjects(project, &scope["relationship"], None)?;
        }
        if let Some(component) = scope.get("component") {
            let c = array(&project["components"])
                .iter()
                .find(|c| c["id"] == *component)
                .ok_or_else(|| error("unknown policy component"))?;
            if let Some(boundary) = scope.get("boundary") {
                require(
                    array(&c["source_boundaries"])
                        .iter()
                        .any(|b| b["id"] == *boundary),
                    "unknown policy boundary",
                )?;
            }
        } else {
            require(
                scope.get("boundary").is_none(),
                "policy boundary requires component",
            )?;
        }
        // Preserve existing reference diagnostics (including unknown aliases)
        // before requiring resolved canonical identity syntax.
        validate_scope(scope, true)?;
    }
    Ok(())
}

pub fn select<'a>(
    scope: &Value,
    project: &'a Value,
    selection: &Value,
    target: &Value,
) -> Result<Vec<&'a Value>> {
    validate_scope(scope, true)?;
    let subjects: Vec<_> = array(&project["subjects"])
        .iter()
        .filter(|s| s["target"] == *target)
        .collect();
    let kind = scope["kind"]
        .as_str()
        .ok_or_else(|| error("invalid policy scope"))?;
    match kind {
        "subject" => Ok(subjects
            .into_iter()
            .filter(|s| s["id"] == scope["subject"])
            .collect()),
        "relationship" => contract_subjects(project, &scope["relationship"], Some(target)),
        "changed_subject" | "critical_subject" => {
            let ids = selection
                .get(kind)
                .ok_or_else(|| error(format!("missing caller-owned {kind} selection")))?;
            require(
                ids.as_array()
                    .is_some_and(|ids| ids.iter().all(Value::is_string)),
                "subject selection must be a list of IDs",
            )?;
            let unique: BTreeSet<_> = array(ids).iter().map(string).collect();
            require(
                unique.len() == array(ids).len()
                    && unique
                        .iter()
                        .all(|id| subjects.iter().any(|s| s["id"] == *id)),
                "unknown/duplicate selected subject",
            )?;
            Ok(subjects
                .into_iter()
                .filter(|s| unique.contains(string(&s["id"])))
                .collect())
        }
        "project" | "component" | "boundary" => Ok(subjects
            .into_iter()
            .filter(|s| {
                ["component", "boundary"]
                    .iter()
                    .all(|key| scope.get(key).is_none_or(|v| s[key] == *v))
            })
            .collect()),
        _ => Err(error("unknown policy scope kind")),
    }
}

/// Aggregate evaluated gates using policy-owned requiredness and failure precedence.
pub fn aggregate(policy: &Value, results: &[GateResult]) -> Result<Value> {
    super::json::domain(policy)?;
    schema::shape(policy, &schema::POLICY, None)?;
    aggregate_validated(
        policy,
        results
            .iter()
            .map(|r| (r.policy.as_str(), r.subject.as_deref(), r.state)),
    )
}

fn append_missing_required_blockers(
    policy: &Value,
    seen: &BTreeSet<(&str, Option<&str>)>,
    blockers: &mut Vec<Value>,
    contributions: &mut Vec<(bool, PolicyGate)>,
) {
    // Preserve policy order; the lookup index is sorted only for lookup.
    for rule in array(&policy["rules"]) {
        if rule["required"] == true && !seen.iter().any(|(id, _)| rule["id"] == *id) {
            blockers.push(json!({"policy":rule["id"],"subject":null,"state":"blocked"}));
            contributions.push((true, PolicyGate::Blocked));
        }
    }
}

// The public aggregate still validates its complete policy on every call.
fn aggregate_validated<'a>(
    policy: &Value,
    results: impl IntoIterator<Item = (&'a str, Option<&'a str>, GateState)>,
) -> Result<Value> {
    let rules = index(&policy["rules"], "id", "policy ID")?;
    for rule in array(&policy["rules"]) {
        validate_rule_combination(rule)?;
    }
    let mut seen = BTreeSet::new();
    let mut blockers = Vec::new();
    let mut contributions = Vec::new();
    for (policy_id, subject, state) in results {
        let rule = rules
            .get(policy_id)
            .ok_or_else(|| error("unknown result policy"))?;
        require(seen.insert((policy_id, subject)), "duplicate gate result")?;
        let required = rule["required"] == true;
        let contrib = contribution(required, policy_gate_from_state(state));
        if !matches!(contrib, BlockerContribution::NonBlocking) {
            blockers.push(json!({"policy":policy_id,"subject":subject,"state":state}));
        }
        contributions.push((required, policy_gate_from_state(state)));
    }
    append_missing_required_blockers(policy, &seen, &mut blockers, &mut contributions);
    let overall = super::authority_runtime::fold_policy_contributions(&contributions)
        .map_err(|e| error(format!("rattle authority error: {e}")))?;
    let status = blocker_status_str(overall);
    Ok(json!({"state":status,"blockers":blockers}))
}

// A gate is fully deserialized before retaining this aggregation-only header.
// The lossless Value remains in the report; large record/reason clones are freed.
pub(super) struct AggregationGate {
    policy: String,
    subject: Option<String>,
    state: GateState,
}

impl From<GateResult> for AggregationGate {
    fn from(result: GateResult) -> Self {
        Self {
            policy: result.policy,
            subject: result.subject,
            state: result.state,
        }
    }
}

impl AggregationGate {
    pub(super) fn policy(&self) -> &str {
        &self.policy
    }
}

/// Private report-local certificate for precisely the selected policy rules.
/// Omitted rules remain unvalidated, matching the report's original subset API.
pub(super) struct AggregationPolicy {
    subset: Value,
}

impl AggregationPolicy {
    pub(super) fn selected(policy: &Value, ids: &BTreeSet<&str>) -> Result<Self> {
        let mut subset = match policy.as_object() {
            Some(fields) => Value::Object(
                fields
                    .iter()
                    .filter(|(key, _)| key.as_str() != "rules")
                    .map(|(key, value)| (key.clone(), value.clone()))
                    .collect(),
            ),
            None => policy.clone(),
        };
        subset["rules"] = array(&policy["rules"])
            .iter()
            .filter(|rule| ids.contains(string(&rule["id"])))
            .cloned()
            .collect();
        super::json::domain(&subset)?;
        schema::shape(&subset, &schema::POLICY, None)?;
        index(&subset["rules"], "id", "policy ID")?;
        for rule in array(&subset["rules"]) {
            validate_rule_combination(rule)?;
        }
        Ok(Self { subset })
    }

    pub(super) fn aggregate<'a>(
        &self,
        results: impl IntoIterator<Item = &'a AggregationGate>,
    ) -> Result<Value> {
        aggregate_validated(
            &self.subset,
            results
                .into_iter()
                .map(|r| (r.policy.as_str(), r.subject.as_deref(), r.state)),
        )
    }
}

struct MetricEvidence<'a> {
    record: &'a Value,
    capability: &'a Value,
    value: Option<&'a Value>,
}

type EvidenceIndex<'a> = BTreeMap<(&'a str, &'a str), Vec<MetricEvidence<'a>>>;

// Constructed only after evidence/base validation. The vectors preserve input
// order and cardinality: ambiguous evidence is never overwritten by a lookup.
fn evidence_index(records: &Value) -> EvidenceIndex<'_> {
    let mut result: EvidenceIndex<'_> = BTreeMap::new();
    for record in array(records) {
        let metrics: BTreeMap<_, _> = array(&record["metrics"])
            .iter()
            .map(|metric| (string(&metric["name"]), &metric["value"]))
            .collect();
        for capability in array(&record["capabilities"]) {
            let name = string(&capability["metric"]);
            result
                .entry((string(&record["subject"]["id"]), name))
                .or_default()
                .push(MetricEvidence {
                    record,
                    capability,
                    value: metrics.get(name).copied(),
                });
        }
    }
    result
}

fn metric<'a>(record: Option<&'a Value>, name: &Value) -> Option<&'a Value> {
    record.and_then(|r| {
        array(&r["metrics"])
            .iter()
            .find(|m| m["name"] == *name)
            .map(|m| &m["value"])
    })
}

fn result(
    rule: &Value,
    subject: Option<&Value>,
    state: GateState,
    reason: String,
    context: &evidence::ValidationContext<'_>,
    head: Option<&Value>,
    base: Option<&Value>,
) -> Result<GateResult> {
    let subject = subject.or_else(|| {
        if rule["scope"]["kind"] == "subject" {
            array(&context.project["subjects"])
                .iter()
                .find(|s| s["id"] == rule["scope"]["subject"])
        } else {
            None
        }
    });
    let link =
        |r: Option<&Value>| r.map(|r| json!({"evidence_id":r["id"],"artifacts":r["artifacts"]}));
    let remediation = match state {
        GateState::Pass => json!([]),
        GateState::Fail | GateState::Warning | GateState::Informational => {
            rule["remediation_classes"].clone()
        }
        _ => json!(["repair_measurement"]),
    };
    let mut detail = json!({"component":subject.map_or(&rule["scope"]["component"], |s| &s["component"]),"subject":subject,"metric":rule["metric"],"base":metric(base,&rule["metric"]),"head":metric(head,&rule["metric"]),"context":context.expected,"policy":rule,"measurement_series":{"base":base.map(|b| &b["series"]["id"]),"head":head.map(|h| &h["series"]["id"])},"evidence_links":{"base":link(base),"head":link(head)},"remediation_classes":remediation});
    if rule["scope"]["kind"] == "relationship" {
        detail["relationship"] =
            relationship(context.project, &rule["scope"]["relationship"])?.clone();
        detail["contract"] = head.map_or(Value::Null, |h| h["contract"].clone());
    }
    Ok(GateResult {
        policy: string(&rule["id"]).into(),
        subject: subject.map(|s| string(&s["id"]).into()),
        state,
        reason,
        record: detail,
    })
}

fn require_base_inputs<'a>(
    options: &EvaluationOptions<'a>,
) -> Result<(&'a Value, &'a evidence::ValidationContext<'a>)> {
    options
        .base_records
        .zip(options.base_context)
        .ok_or_else(|| error("missing base evidence or validation context"))
}

fn require_supported_value(value: Option<&Value>) -> Result<&Value> {
    value.ok_or_else(|| error("supported metric is missing value"))
}

fn require_base_supported_metric<'a>(base: &'a Value, metric_name: &Value) -> Result<&'a Value> {
    let cap = array(&base["capabilities"])
        .iter()
        .find(|c| c["metric"] == *metric_name)
        .ok_or_else(|| error("base metric capability is missing"))?;
    require(
        cap["state"] == "supported",
        format!("base metric unavailable: {}", string(&cap["state"])),
    )?;
    metric(Some(base), metric_name).ok_or_else(|| error("supported base metric is missing value"))
}

fn append_exception_review_blocker(combined: &mut Value, review: &Value) -> Result<()> {
    if !array(&review["errors"]).is_empty() {
        combined["state"] = json!("measurement_error");
        combined["blockers"]
            .as_array_mut()
            .ok_or_else(|| error("aggregate blockers must be an array"))?
            .push(json!({
                "state": "measurement_error",
                "reason": "invalid exception metadata",
                "errors": review["errors"]
            }));
    }
    Ok(())
}

#[derive(Default)]
pub struct EvaluationOptions<'a> {
    pub selection: Option<&'a Value>,
    pub base_records: Option<&'a Value>,
    pub base_context: Option<&'a evidence::ValidationContext<'a>>,
    pub mappings: Option<&'a Value>,
    pub exceptions: Option<&'a Value>,
    pub now: Option<&'a str>,
}

pub fn evaluate(
    policy: &Value,
    records: &Value,
    context: &evidence::ValidationContext<'_>,
    options: &EvaluationOptions<'_>,
) -> Result<Value> {
    validate_policy(policy, context.project)?;
    let validation = || -> Result<Option<ratchet::Lineage>> {
        if records.as_array().is_some_and(Vec::is_empty) {
        } else {
            evidence::validate_evidence(records, context)?;
        }
        if options.base_records.is_some()
            || options.base_context.is_some()
            || options.mappings.is_some()
        {
            ratchet::validate_base(
                options.base_records,
                options.base_context,
                context,
                options.mappings,
            )
            .map(Some)
        } else {
            Ok(None)
        }
    };
    let mut results = Vec::new();
    match validation() {
        Err(e) => {
            for rule in array(&policy["rules"]) {
                results.push(result(
                    rule,
                    None,
                    GateState::MeasurementError,
                    e.message.clone(),
                    context,
                    None,
                    None,
                )?);
            }
        }
        Ok(lineage) => {
            let head_index = evidence_index(records);
            let base_index = options.base_records.map(evidence_index).unwrap_or_default();
            for rule in array(&policy["rules"]) {
                let subjects = match select(
                    &rule["scope"],
                    context.project,
                    options.selection.unwrap_or(&Value::Null),
                    &context.expected["target"],
                ) {
                    Ok(s) => s,
                    Err(e) => {
                        results.push(result(
                            rule,
                            None,
                            GateState::MeasurementError,
                            e.message,
                            context,
                            None,
                            None,
                        )?);
                        continue;
                    }
                };
                if subjects.is_empty() {
                    results.push(result(
                        rule,
                        None,
                        GateState::NotApplicable,
                        "scope selects no subjects".into(),
                        context,
                        None,
                        None,
                    )?);
                }
                for subject in subjects {
                    let (mut head, mut base, mut baseline, mut assessment) =
                        (None, None, None, None);
                    let mut evaluate_subject = || -> Result<(GateState, String)> {
                        let key = (string(&subject["id"]), string(&rule["metric"]));
                        let candidates: Vec<_> = head_index
                            .get(&key)
                            .into_iter()
                            .flatten()
                            .filter(|entry| {
                                rule["scope"]["kind"] != "relationship"
                                    || entry.record["contract"]
                                        .get("relationship")
                                        .unwrap_or(&rule["scope"]["relationship"])
                                        == &rule["scope"]["relationship"]
                            })
                            .collect();
                        require(
                            candidates.len() == 1,
                            "missing or ambiguous subject metric evidence",
                        )?;
                        let entry = candidates[0];
                        let h = entry.record;
                        head = Some(h);
                        if rule.get("ratchet").is_some() {
                            let lineage = lineage
                                .as_ref()
                                .ok_or_else(|| error("missing base for incremental policy"))?;
                            let (base_records, base_context) = require_base_inputs(options)?;
                            let (b, info) = ratchet::baseline(
                                h,
                                &rule["metric"],
                                base_records,
                                base_context,
                                lineage,
                            )?;
                            base = b;
                            baseline = Some(info);
                        } else if options.base_records.is_some() {
                            let prior: Vec<_> = base_index
                                .get(&key)
                                .into_iter()
                                .flatten()
                                .map(|entry| entry.record)
                                .collect();
                            require(prior.len() <= 1, "ambiguous base evidence")?;
                            base = prior.first().copied();
                            if let Some(b) = base {
                                evidence::require_compatible_series(
                                    Some(&b["series"]),
                                    &h["series"],
                                )?;
                            }
                        }
                        let cap = entry.capability;
                        let unavailable = match string(&cap["state"]) {
                            "unsupported" => Some(GateState::Unsupported),
                            "not_applicable" => Some(GateState::NotApplicable),
                            "not_configured" => Some(GateState::Blocked),
                            "not_collected" => Some(GateState::Skipped),
                            "measurement_error" => Some(GateState::MeasurementError),
                            _ => None,
                        };
                        if let Some(state) = unavailable {
                            return Ok((state, string(&cap["state"]).into()));
                        }
                        let value = require_supported_value(entry.value)?;
                        if rule["scope"]["kind"] == "relationship" {
                            cross_component::validate(h, rule, context.project)?;
                        }
                        if rule.get("ratchet").is_some() {
                            let base_value = match base {
                                Some(b) => Some(require_base_supported_metric(b, &rule["metric"])?),
                                None => None,
                            };
                            let (s, info) = ratchet::decision(rule, value, base_value)?;
                            let reason = format!(
                                "ratchet {}; debt {}",
                                string(&info["trend"]),
                                string(&info["debt"])
                            );
                            assessment = Some(info);
                            Ok((state(&s)?, reason))
                        } else {
                            let passed = compare(value, string(&rule["operator"]), &rule["limit"])?;
                            Ok((
                                if passed {
                                    GateState::Pass
                                } else {
                                    state(string(&rule["on_violation"]))?
                                },
                                if passed {
                                    "comparison satisfied"
                                } else {
                                    "policy limit violated"
                                }
                                .into(),
                            ))
                        }
                    };
                    let (s, reason) = evaluate_subject()
                        .unwrap_or_else(|e| (GateState::MeasurementError, e.message));
                    let mut r = result(rule, Some(subject), s, reason, context, head, base)?;
                    if let Some(info) = baseline {
                        r.record["baseline"] = info;
                    }
                    if let Some(info) = assessment {
                        r.record["ratchet"] = info;
                    }
                    results.push(r);
                }
            }
        }
    }
    let review = ratchet::review_exceptions(
        options.exceptions.unwrap_or(&json!([])),
        policy,
        context.project,
        options.now,
    );
    for r in &mut results {
        let matching: Vec<_> = review["exceptions"]
            .as_array()
            .into_iter()
            .flatten()
            .filter(|e| {
                e.is_object() && e["policy"] == r.policy && e["subject"] == json!(r.subject)
            })
            .cloned()
            .collect();
        r.record["exception_review"] = json!({"state":if matching.is_empty() {json!("none")} else {review["state"].clone()},"exceptions":matching});
    }
    let quality = aggregate(policy, &results)?;
    let mut combined = quality.clone();
    append_exception_review_blocker(&mut combined, &review)?;
    Ok(
        json!({"schema":"harness-policy-results/v1","mode":"shadow","aggregate":combined,"quality_aggregate":quality,"exception_review":review,"results":results,"debt_ledger":results.iter().filter(|r| r.record["ratchet"].get("debt").is_some_and(|d| d != "none")).collect::<Vec<_>>(),"violations":results.iter().filter(|r| r.state != GateState::Pass).collect::<Vec<_>>()}),
    )
}

#[cfg(test)]
mod index_tests {
    use super::super::evidence::optimization_tests::two_subjects_fixture;
    use super::*;

    #[test]
    fn indexed_candidates_keep_project_and_rule_order_and_detect_ambiguity() {
        let mut f = two_subjects_fixture();
        // Subject ID sort order and record order must not choose gate order.
        f.data["project"]["subjects"]
            .as_array_mut()
            .unwrap()
            .sort_by(|a, b| string(&b["id"]).cmp(string(&a["id"])));
        f.data["records"].as_array_mut().unwrap().reverse();
        let mut second_rule = f.data["policy"]["rules"][0].clone();
        second_rule["id"] = json!("app.second");
        f.data["policy"]["rules"]
            .as_array_mut()
            .unwrap()
            .push(second_rule);
        let output = evaluate(
            &f.data["policy"],
            &f.data["records"],
            &f.context(),
            &Default::default(),
        )
        .unwrap();
        let expected: Vec<_> = array(&f.data["policy"]["rules"])
            .iter()
            .flat_map(|rule| {
                array(&f.data["project"]["subjects"])
                    .iter()
                    .map(move |subject| json!({"policy":rule["id"], "subject":subject["id"]}))
            })
            .collect();
        let actual: Vec<_> = array(&output["results"])
            .iter()
            .map(|r| json!({"policy":r["policy"], "subject":r["subject"]}))
            .collect();
        assert_eq!(actual, expected);
        assert!(array(&output["results"])
            .iter()
            .all(|r| r["state"] == "pass"));

        let mut records = f.data["records"].clone();
        let mut other = records[0].clone();
        other["id"] = json!("second-valid-series");
        other["series"]["name"] = json!("distinct-valid-series");
        other["series"]["id"] = json!(evidence::series_id(&other["series"]).unwrap());
        records.as_array_mut().unwrap().push(other);
        evidence::validate_evidence(&records, &f.context()).unwrap();
        let output = evaluate(
            &f.data["policy"],
            &records,
            &f.context(),
            &Default::default(),
        )
        .unwrap();
        for result in array(&output["results"]) {
            if result["subject"] == records[0]["subject"]["id"] {
                assert_eq!(result["state"], "measurement_error");
                assert_eq!(
                    result["reason"],
                    "missing or ambiguous subject metric evidence"
                );
            } else {
                assert_eq!(result["state"], "pass");
            }
        }
    }

    #[test]
    fn indexes_do_not_replace_validation_errors_or_missing_evidence() {
        let f = two_subjects_fixture();
        let mut records = f.data["records"].clone();
        let cap = records[1]["capabilities"][0].clone();
        records[1]["capabilities"].as_array_mut().unwrap().push(cap);
        let output = evaluate(
            &f.data["policy"],
            &records,
            &f.context(),
            &Default::default(),
        )
        .unwrap();
        assert_eq!(output["results"][0]["state"], "measurement_error");
        assert_eq!(
            output["results"][0]["reason"],
            "duplicate capability: coverage.line"
        );
        let output = evaluate(
            &f.data["policy"],
            &json!([]),
            &f.context(),
            &Default::default(),
        )
        .unwrap();
        assert_eq!(array(&output["results"]).len(), 2);
        assert!(array(&output["results"])
            .iter()
            .all(|r| r["state"] == "measurement_error"
                && r["reason"] == "missing or ambiguous subject metric evidence"));
    }
    #[test]
    fn indexed_base_preserves_ambiguous_base_error_after_real_validation() {
        let f = two_subjects_fixture();
        let mut expected = f.data["expected"].clone();
        expected["commit"] = f.data["expected"]["base_commit"].clone();
        let mut records = f.data["records"].clone();
        for record in records.as_array_mut().unwrap() {
            record["context"] = expected.clone();
            for artifact in record["artifacts"].as_array_mut().unwrap() {
                artifact["context"] = expected.clone();
            }
        }
        let mut other = records[0].clone();
        other["id"] = json!("other-valid-base-series");
        other["series"]["name"] = json!("other-valid-base-series");
        other["series"]["id"] = json!(evidence::series_id(&other["series"]).unwrap());
        records.as_array_mut().unwrap().push(other);
        let base_context = evidence::ValidationContext {
            expected: &expected,
            ..f.context()
        };
        evidence::validate_evidence(&records, &base_context).unwrap();
        let output = evaluate(
            &f.data["policy"],
            &f.data["records"],
            &f.context(),
            &EvaluationOptions {
                base_records: Some(&records),
                base_context: Some(&base_context),
                ..Default::default()
            },
        )
        .unwrap();
        for result in array(&output["results"]) {
            if result["subject"] == records[0]["subject"]["id"] {
                assert_eq!(result["state"], "measurement_error");
                assert_eq!(result["reason"], "ambiguous base evidence");
            } else {
                assert_eq!(result["state"], "pass");
            }
        }
    }

    #[test]
    fn fail_closed_helpers_and_incomplete_base_or_exception_inputs_never_panic() {
        let f = two_subjects_fixture();
        // Missing relationship in result() fails closed without panicking.
        let mut rel_rule = f.data["policy"]["rules"][0].clone();
        rel_rule["scope"] = json!({"kind": "relationship", "relationship": "missing.rel"});
        assert!(result(
            &rel_rule,
            None,
            GateState::Fail,
            "missing".into(),
            &f.context(),
            None,
            None,
        )
        .is_err());

        // Partial base options (only base_records, only base_context, or only mappings).
        let base_expected = {
            let mut e = f.data["expected"].clone();
            e["commit"] = f.data["expected"]["base_commit"].clone();
            e
        };
        let base_context = evidence::ValidationContext {
            expected: &base_expected,
            ..f.context()
        };
        let only_mappings = json!({
            "schema": "subject-mappings/v1",
            "project": f.data["project"]["id"],
            "mappings": []
        });
        for opts in [
            EvaluationOptions {
                base_records: Some(&f.data["records"]),
                ..Default::default()
            },
            EvaluationOptions {
                base_context: Some(&base_context),
                ..Default::default()
            },
            EvaluationOptions {
                mappings: Some(&only_mappings),
                ..Default::default()
            },
        ] {
            assert!(require_base_inputs(&opts).is_err());
            let output = evaluate(&f.data["policy"], &f.data["records"], &f.context(), &opts)
                .expect("incomplete base surfaces as measurement_error");
            assert_eq!(output["aggregate"]["state"], "measurement_error");
            assert!(array(&output["results"])
                .iter()
                .all(|r| r["state"] == "measurement_error"));
        }

        // Helper unit boundaries for missing supported value, missing base cap/value, bad blockers.
        assert!(require_supported_value(None).is_err());
        let supported_val = json!({"type": "count", "value": 1});
        assert_eq!(
            require_supported_value(Some(&supported_val)).unwrap(),
            &supported_val
        );

        let missing_cap_base = json!({"capabilities": [], "metrics": []});
        assert!(require_base_supported_metric(&missing_cap_base, &json!("coverage.line")).is_err());
        let unsupported_base = json!({
            "capabilities": [{"metric": "coverage.line", "state": "unsupported"}],
            "metrics": []
        });
        assert!(require_base_supported_metric(&unsupported_base, &json!("coverage.line")).is_err());
        let missing_metric_base = json!({
            "capabilities": [{"metric": "coverage.line", "state": "supported"}],
            "metrics": []
        });
        assert!(
            require_base_supported_metric(&missing_metric_base, &json!("coverage.line")).is_err()
        );
        let good_base = json!({
            "capabilities": [{"metric": "coverage.line", "state": "supported"}],
            "metrics": [{"name": "coverage.line", "value": {"type": "ratio", "covered": 4, "total": 5}}]
        });
        assert!(require_base_supported_metric(&good_base, &json!("coverage.line")).is_ok());

        let mut malformed_combined = json!({"state": "pass", "blockers": "not-an-array"});
        let bad_review = json!({"state": "invalid", "errors": ["bad exception"]});
        assert!(append_exception_review_blocker(&mut malformed_combined, &bad_review).is_err());

        // Malformed exception keeps quality_aggregate independent while marking aggregate measurement_error.
        let bad_exceptions = json!(["not-an-object"]);
        let output = evaluate(
            &f.data["policy"],
            &f.data["records"],
            &f.context(),
            &EvaluationOptions {
                exceptions: Some(&bad_exceptions),
                now: Some("2026-12-28T00:00:00Z"),
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(output["quality_aggregate"]["state"], "pass");
        assert_eq!(output["aggregate"]["state"], "measurement_error");
        assert_eq!(output["exception_review"]["state"], "invalid");
        assert!(!array(&output["aggregate"]["blockers"]).is_empty());
    }
}
