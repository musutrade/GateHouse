//! Baseline identity, debt and review metadata. Exceptions never waive quality.
use super::{
    array, comparison, error, evidence, index, policy::compare, project, require, schema, string,
    ReasonClass, Result,
};
use chrono::{DateTime, FixedOffset, NaiveDate, Utc};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Debug, Default)]
pub struct Lineage {
    resolved: BTreeMap<String, String>,
    kinds: BTreeMap<String, String>,
}

pub fn validate_mappings(base: &Value, head: &Value, mappings: &Value) -> Result<Lineage> {
    let validate = || -> Result<Lineage> {
        project::validate_project(base)?;
        project::validate_project(head)?;
        schema::shape(mappings, &schema::MAPPINGS, None)?;
        project::metadata(mappings)?;
        require(
            base["id"] == head["id"] && head["id"] == mappings["project"],
            "mapping project mismatch",
        )?;
        let old = index(&base["subjects"], "id", "base subject")?;
        let new = index(&head["subjects"], "id", "head subject")?;
        let mut result = Lineage::default();
        let mut used = BTreeSet::new();
        for mapping in array(&mappings["mappings"]) {
            let source = string(&mapping["from"]);
            let destinations = array(&mapping["to"]);
            require(old.contains_key(source), "unknown mapping base identity")?;
            require(used.insert(source), "ambiguous mapping source")?;
            require(
                !new.contains_key(source),
                "mapping source still exists at head",
            )?;
            let kind = string(&mapping["kind"]);
            require(
                if kind == "split" {
                    destinations.len() >= 2
                } else {
                    destinations.len() == 1
                },
                "invalid mapping cardinality",
            )?;
            for destination in destinations {
                let destination = string(destination);
                require(
                    new.contains_key(destination),
                    "unknown mapping head identity",
                )?;
                require(
                    !result.resolved.contains_key(destination) && !old.contains_key(destination),
                    "ambiguous mapping destination",
                )?;
                let before = old[source];
                let after = new[destination];
                require(
                    before["kind"] == after["kind"],
                    "mapping changes subject kind",
                )?;
                require(
                    before["target"] == after["target"],
                    "mapping changes target",
                )?;
                let same_location =
                    before["component"] == after["component"] && before["path"] == after["path"];
                match kind {
                    "modify" => require(
                        [
                            "component",
                            "target",
                            "boundary",
                            "kind",
                            "path",
                            "discriminator",
                        ]
                        .iter()
                        .all(|k| before[k] == after[k]),
                        "modification changes subject locator",
                    )?,
                    "rename" => require(
                        same_location && before["discriminator"] != after["discriminator"],
                        "invalid rename",
                    )?,
                    "move" => require(
                        !same_location && before["discriminator"] == after["discriminator"],
                        "invalid move",
                    )?,
                    _ => (),
                }
                result.resolved.insert(destination.into(), source.into());
                result.kinds.insert(destination.into(), kind.into());
            }
        }
        Ok(result)
    };
    validate().map_err(|mut e| {
        e.class = ReasonClass::ModelError;
        e
    })
}

pub fn validate_base(
    records: Option<&Value>,
    context: Option<&evidence::ValidationContext<'_>>,
    head: &evidence::ValidationContext<'_>,
    mappings: Option<&Value>,
) -> Result<Lineage> {
    let (records, context) = records
        .zip(context)
        .ok_or_else(|| error("missing base evidence or validation context"))?;
    require(
        context.project["id"] == head.project["id"],
        "base/head project mismatch",
    )?;
    require(
        context.expected["commit"] == head.expected["base_commit"],
        "base commit does not match head provenance",
    )?;
    require(
        context.expected["target"] == head.expected["target"],
        "base/head target mismatch",
    )?;
    evidence::validate_evidence(records, context)?;
    let default =
        json!({"schema":"subject-mappings/v1", "project":context.project["id"], "mappings":[]});
    validate_mappings(context.project, head.project, mappings.unwrap_or(&default))
}

pub fn metric_record<'a>(
    records: &'a [Value],
    identity: &Value,
    metric: &Value,
) -> Result<&'a Value> {
    let matching: Vec<_> = records
        .iter()
        .filter(|r| {
            r["subject"]["id"] == *identity
                && array(&r["capabilities"])
                    .iter()
                    .any(|c| c["metric"] == *metric)
        })
        .collect();
    require(
        matching.len() == 1,
        "missing or ambiguous subject metric evidence",
    )?;
    Ok(matching[0])
}

pub fn baseline<'a>(
    head: &Value,
    metric: &Value,
    records: &'a Value,
    context: &evidence::ValidationContext<'_>,
    lineage: &Lineage,
) -> Result<(Option<&'a Value>, Value)> {
    let identity = string(&head["subject"]["id"]);
    let unchanged = array(&context.project["subjects"])
        .iter()
        .any(|s| s["id"] == identity);
    let prior_id = if unchanged {
        Some(identity)
    } else {
        lineage.resolved.get(identity).map(String::as_str)
    };
    let kind = lineage.kinds.get(identity).map(String::as_str);
    let classification = if unchanged {
        "unchanged"
    } else if prior_id.is_some() && kind != Some("split") {
        "modified"
    } else {
        "new"
    };
    let prior = prior_id
        .map(|id| metric_record(array(records), &json!(id), metric))
        .transpose()?;
    if let Some(prior) = prior {
        evidence::require_compatible_series(Some(&prior["series"]), &head["series"])?;
    } else {
        require(
            array(records)
                .iter()
                .any(|r| r["component"] == head["component"] && r["series"] == head["series"]),
            "missing compatible base series for new subject",
        )?;
    }
    Ok((
        prior.filter(|_| kind != Some("split")),
        json!({"classification":classification, "lineage_kind":kind, "lineage_base_subject":prior_id, "inherits_history":prior.is_some() && kind != Some("split")}),
    ))
}

use gatehouse_verified_kernels::comparison::{CmpOp, CmpOrder};
use gatehouse_verified_kernels::ratchet::{Prior, RatchetAction, RatchetDebt, RatchetTrend};

fn trend_str(trend: RatchetTrend) -> &'static str {
    match trend {
        RatchetTrend::New => "new",
        RatchetTrend::Unchanged => "unchanged",
        RatchetTrend::Improved => "improved",
        RatchetTrend::Regressed => "regressed",
    }
}

fn debt_str(debt: RatchetDebt) -> &'static str {
    match debt {
        RatchetDebt::None => "none",
        RatchetDebt::New => "new",
        RatchetDebt::Resolved => "resolved",
        RatchetDebt::Unchanged => "unchanged",
        RatchetDebt::Improved => "improved",
        RatchetDebt::Regressed => "regressed",
    }
}

fn resolve_prior(
    op: &CmpOp,
    head: &Value,
    base: Option<&Value>,
    base_pass: Option<bool>,
) -> Result<Prior> {
    let (Some(base_val), Some(bp)) = (base, base_pass) else {
        return Ok(Prior::New);
    };
    let ord = if matches!(op, CmpOp::Eq | CmpOp::Ne) {
        if compare(head, "eq", base_val)? {
            CmpOrder::Equal
        } else {
            CmpOrder::Greater
        }
    } else {
        comparison::order(head, base_val)?
    };
    Ok(Prior::Existing {
        base_pass: bp,
        order: ord,
    })
}

pub fn decision(rule: &Value, head: &Value, base: Option<&Value>) -> Result<(String, Value)> {
    if rule.get("required").is_some() {
        super::policy::validate_rule_combination(rule)?;
    } else {
        super::policy::parse_violation(string(&rule["on_violation"]))?;
    }
    let op_str = string(&rule["operator"]);
    let absolute = compare(head, op_str, &rule["limit"])?;
    let base_pass = base
        .map(|b| compare(b, op_str, &rule["limit"]))
        .transpose()?;
    let op =
        comparison::parse_cmp_op(op_str).ok_or_else(|| error("unknown comparison operator"))?;
    let prior = resolve_prior(&op, head, base, base_pass)?;
    let decision = super::authority_runtime::ratchet_decision(
        op,
        absolute,
        prior,
        rule["ratchet"]["allow_legacy_debt"] == true,
        rule["ratchet"]["deny_regression"] == true,
    )
    .map_err(|e| error(format!("rattle authority error: {e}")))?;
    let state = match decision.action {
        RatchetAction::Violation => string(&rule["on_violation"]),
        RatchetAction::LegacyInfo => "informational",
        RatchetAction::Pass => "pass",
    };
    Ok((
        state.into(),
        json!({
            "absolute_compliant": absolute,
            "base_absolute_compliant": base_pass,
            "trend": trend_str(decision.trend),
            "debt": debt_str(decision.debt),
            "remaining_debt": decision.remaining_debt,
            "regression": decision.regression,
            "legacy_debt_allowed": decision.legacy_debt_allowed,
        }),
    ))
}

fn expiry(value: &str) -> Result<DateTime<FixedOffset>> {
    // Python accepts date-only/naive ISO values, then rejects their missing timezone.
    let normalized = value.replace('Z', "+00:00");
    if NaiveDate::parse_from_str(value, "%Y-%m-%d").is_ok()
        || chrono::NaiveDateTime::parse_from_str(value, "%Y-%m-%dT%H:%M:%S%.f").is_ok()
    {
        return Err(error("exception expiry must have timezone"));
    }
    DateTime::parse_from_rfc3339(&normalized)
        .map_err(|_| error(format!("Invalid isoformat string: '{value}'")))
}

pub fn review_exceptions(
    exceptions: &Value,
    policy: &Value,
    project: &Value,
    now: Option<&str>,
) -> Value {
    let review = || -> Result<()> {
        super::json::domain(exceptions)?;
        schema::shape(exceptions, &schema::EXCEPTIONS, None)?;
        let now = match now {
            Some(now) => expiry(now).map_err(|e| {
                if e.message == "exception expiry must have timezone" {
                    error("exception clock must have timezone")
                } else {
                    e
                }
            })?,
            None => Utc::now().fixed_offset(),
        };
        let mut seen = BTreeSet::new();
        for item in array(exceptions) {
            let object = item
                .as_object()
                .ok_or_else(|| error("exception entry must be an object"))?;
            require(
                object.values().all(|v| !string(v).trim().is_empty()),
                "empty exception metadata",
            )?;
            require(
                seen.insert((string(&item["policy"]), string(&item["subject"]))),
                "duplicate policy/subject exception",
            )?;
            require(
                array(&policy["rules"])
                    .iter()
                    .any(|r| r["id"] == item["policy"])
                    && array(&project["subjects"])
                        .iter()
                        .any(|s| s["id"] == item["subject"]),
                "unknown exception policy or subject",
            )?;
            require(expiry(string(&item["expiry"]))? > now, "expired exception")?;
        }
        Ok(())
    };
    let errors: Vec<_> = review().err().map(|e| e.message).into_iter().collect();
    json!({"state":if !errors.is_empty() {"invalid"} else if array(exceptions).is_empty() {"none"} else {"documented"}, "exceptions":exceptions, "errors":errors})
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture_policy_and_project() -> (Value, Value) {
        let policy = json!({"rules": [{"id": "app.coverage"}]});
        let project = json!({"subjects": [{"id": "subject.a"}]});
        (policy, project)
    }

    #[test]
    fn review_exceptions_rejects_malformed_empty_duplicate_unknown_and_expired_entries() {
        let (policy, project) = fixture_policy_and_project();
        let now = Some("2026-12-28T00:00:00Z");

        let none = review_exceptions(&json!([]), &policy, &project, now);
        assert_eq!(none["state"], "none");
        assert!(array(&none["errors"]).is_empty());

        let valid_entry = json!({
            "policy": "app.coverage",
            "subject": "subject.a",
            "owner": "alice",
            "issue": "#203",
            "reason": "reviewed migration",
            "expiry": "2027-01-01T00:00:00Z",
            "compensating_control": "integration test"
        });
        let documented = review_exceptions(&json!([valid_entry]), &policy, &project, now);
        assert_eq!(documented["state"], "documented");
        assert!(array(&documented["errors"]).is_empty());

        for bad in [
            json!(["not-an-object"]),
            json!([{
                "policy": "app.coverage",
                "subject": "subject.a",
                "owner": "   ",
                "issue": "#203",
                "reason": "reviewed",
                "expiry": "2027-01-01T00:00:00Z",
                "compensating_control": "test"
            }]),
            json!([valid_entry, valid_entry]),
            json!([{
                "policy": "unknown.policy",
                "subject": "subject.a",
                "owner": "alice",
                "issue": "#203",
                "reason": "reviewed",
                "expiry": "2027-01-01T00:00:00Z",
                "compensating_control": "test"
            }]),
            json!([{
                "policy": "app.coverage",
                "subject": "subject.a",
                "owner": "alice",
                "issue": "#203",
                "reason": "reviewed",
                "expiry": "2026-12-28T00:00:00Z",
                "compensating_control": "test"
            }]),
        ] {
            let reviewed = review_exceptions(&bad, &policy, &project, now);
            assert_eq!(reviewed["state"], "invalid", "{bad}");
            assert!(!array(&reviewed["errors"]).is_empty(), "{bad}");
        }
    }
}
