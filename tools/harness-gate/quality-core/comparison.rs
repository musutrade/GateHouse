//! Exact nonnegative fractions using decimal digits, never machine floats.
//!
//! Core ordering and threshold evaluation delegates to the Lean 4 formally
//! verified `gatehouse_verified_kernels::comparison` crate.
use super::{error, json, require, schema, string, Result};
use gatehouse_verified_kernels::comparison::{
    check_fraction_threshold, compare_fraction_u64, eval_cmp_op, order_from_len_and_lex,
    ratio_within_total, CmpOp, CmpOrder,
};
use serde_json::Value;

fn multiply(a: &str, b: &str) -> Vec<u8> {
    let mut out = vec![0u8; a.len() + b.len()];
    for (i, x) in a.bytes().rev().enumerate() {
        let mut carry = 0u16;
        for (j, y) in b.bytes().rev().enumerate() {
            let n = u16::from(out[i + j]) + u16::from(x - b'0') * u16::from(y - b'0') + carry;
            out[i + j] = (n % 10) as u8;
            carry = n / 10;
        }
        out[i + b.len()] = carry as u8;
    }
    while out.len() > 1 && out.last() == Some(&0) {
        out.pop();
    }
    out.reverse();
    out
}

fn fraction(v: &Value) -> (String, String) {
    match string(&v["type"]) {
        "ratio" => (v["covered"].to_string(), v["total"].to_string()),
        "rational" => (v["numerator"].to_string(), v["denominator"].to_string()),
        "boolean" => (
            if v["value"] == true { "1" } else { "0" }.into(),
            "1".into(),
        ),
        "decimal" => {
            let value = string(&v["value"]).trim_end_matches('\n');
            let places = value.split_once('.').map_or(0, |(_, tail)| tail.len());
            (value.replace('.', ""), format!("1{}", "0".repeat(places)))
        }
        _ => (v["value"].to_string(), "1".into()),
    }
}

pub(super) fn validate(v: &Value) -> Result<()> {
    let definition = match v["type"].as_str() {
        Some("ratio") => "Ratio",
        Some("count") => "Count",
        Some("boolean") => "Boolean",
        Some("decimal") => "Decimal",
        Some("duration") => "Duration",
        Some("size") => "Size",
        Some("rational") => "Rational",
        _ => return Err(error("unknown value type")),
    };
    json::domain(v)?;
    schema::shape(v, &schema::EVIDENCE, Some(definition))?;
    if definition == "Ratio" {
        let within = match (
            v["covered"].to_string().parse::<u64>(),
            v["total"].to_string().parse::<u64>(),
        ) {
            (Ok(covered), Ok(total)) => ratio_within_total(covered, total),
            _ => json::integer_cmp(&v["covered"], &v["total"]).is_le(),
        };
        require(within, "ratio exceeds total")?;
    }
    Ok(())
}

pub(super) fn parse_cmp_op(operator: &str) -> Option<CmpOp> {
    match operator {
        "lt" => Some(CmpOp::Lt),
        "le" => Some(CmpOp::Le),
        "eq" => Some(CmpOp::Eq),
        "ne" => Some(CmpOp::Ne),
        "ge" => Some(CmpOp::Ge),
        "gt" => Some(CmpOp::Gt),
        _ => None,
    }
}

fn cmp_order_from_std(order: std::cmp::Ordering) -> CmpOrder {
    match order {
        std::cmp::Ordering::Less => CmpOrder::Less,
        std::cmp::Ordering::Equal => CmpOrder::Equal,
        std::cmp::Ordering::Greater => CmpOrder::Greater,
    }
}

pub(super) fn order(lhs: &Value, rhs: &Value) -> Result<CmpOrder> {
    validate(lhs)?;
    validate(rhs)?;
    require(lhs["type"] == rhs["type"], "comparison type mismatch")?;
    require(lhs["type"] != "boolean", "boolean requires eq or ne")?;
    let (a, b) = fraction(lhs);
    let (c, d) = fraction(rhs);
    if let (Ok(obs_num), Ok(obs_den), Ok(lim_num), Ok(lim_den)) = (
        a.parse::<u64>(),
        b.parse::<u64>(),
        c.parse::<u64>(),
        d.parse::<u64>(),
    ) {
        return compare_fraction_u64(obs_num, obs_den, lim_num, lim_den)
            .ok_or_else(|| error("fraction denominator must be positive"));
    }
    let left = multiply(&a, &d);
    let right = multiply(&c, &b);
    Ok(order_from_len_and_lex(
        left.len() as u64,
        right.len() as u64,
        cmp_order_from_std(left.cmp(&right)),
    ))
}

pub fn compare(observed: &Value, operator: &str, limit: &Value) -> Result<bool> {
    validate(observed)?;
    validate(limit)?;
    require(
        observed["type"] == limit["type"],
        "comparison type mismatch",
    )?;
    if observed["type"] == "boolean" {
        require(matches!(operator, "eq" | "ne"), "boolean requires eq or ne")?;
    }
    let op = parse_cmp_op(operator).ok_or_else(|| error("unknown comparison operator"))?;
    let (a, b) = fraction(observed);
    let (c, d) = fraction(limit);
    if let (Ok(obs_num), Ok(obs_den), Ok(lim_num), Ok(lim_den)) = (
        a.parse::<u64>(),
        b.parse::<u64>(),
        c.parse::<u64>(),
        d.parse::<u64>(),
    ) {
        return check_fraction_threshold(obs_num, obs_den, op, lim_num, lim_den)
            .ok_or_else(|| error("fraction denominator must be positive"));
    }
    let left = multiply(&a, &d);
    let right = multiply(&c, &b);
    let order = order_from_len_and_lex(
        left.len() as u64,
        right.len() as u64,
        cmp_order_from_std(left.cmp(&right)),
    );
    Ok(eval_cmp_op(order, op))
}
