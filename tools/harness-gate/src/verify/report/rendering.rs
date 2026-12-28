//! Pure report formatting. Publication, evidence validation and path safety remain
//! in the parent module. Keep output bytes compatible with existing consumers.

use super::super::{
    gate_verdict_label, quality, step_outcome, step_outcome_label, VerificationReport,
};
use crate::utils::redaction::redact_text;
use gatehouse_verified_kernels::verdict::{GateVerdict, StepOutcome};

#[cfg(test)]
pub(super) fn markdown(report: &VerificationReport) -> String {
    markdown_with_verdict(report, &report.gate_verdict(true))
}

pub(super) fn markdown_with_verdict(report: &VerificationReport, verdict: &GateVerdict) -> String {
    let mut output = String::from("=== Verification report ===\n");
    output.push_str(&format!("Timestamp: {}\n", report.timestamp));
    output.push_str(&format!("Profile: {}\n", report.profile));
    output.push_str(&format!(
        "Components: {}\n\n",
        report
            .scope
            .components
            .iter()
            .cloned()
            .collect::<Vec<_>>()
            .join(",")
    ));
    for step in &report.steps {
        let outcome = step_outcome(step);
        let status = step_outcome_label(&outcome);
        output.push_str(&format!(
            "- {status}: {} ({} ms)",
            redact_text(&step.label),
            step.duration_ms
        ));
        if let Some(detail) = &step.detail {
            output.push_str(&format!(" - {}", redact_text(detail)));
        }
        if matches!(outcome, StepOutcome::Fail | StepOutcome::Cancelled) {
            output.push_str(&format!("; log: {}", redact_text(&step.log)));
        }
        output.push('\n');
    }
    for step in &report.skipped_steps {
        output.push_str(&format!(
            "- SKIPPED: {} - {}\n",
            redact_text(&step.label),
            redact_text(&step.reason)
        ));
    }
    if let Some(quality) = &report.quality {
        output.push_str(&quality::diagnostics(quality));
    }
    output.push_str(&format!(
        "\nTEST_SUMMARY: {}\n",
        gate_verdict_label(verdict)
    ));
    output
}

#[cfg(test)]
pub(super) fn junit(report: &VerificationReport) -> String {
    junit_with_verdict(report, &report.gate_verdict(true))
}

pub(super) fn junit_with_verdict(report: &VerificationReport, verdict: &GateVerdict) -> String {
    let status = gate_verdict_label(verdict);
    let failures = report
        .steps
        .iter()
        .filter(|step| {
            matches!(
                step_outcome(step),
                StepOutcome::Fail | StepOutcome::Cancelled
            )
        })
        .count();
    let waived_count = report
        .steps
        .iter()
        .filter(|step| matches!(step_outcome(step), StepOutcome::Waived))
        .count();
    let skipped = waived_count + report.skipped_steps.len();
    let total = report.steps.len() + report.skipped_steps.len();
    let mut output = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<testsuite name=\"harness-gate\" tests=\"{total}\" failures=\"{failures}\" skipped=\"{skipped}\" status=\"{status}\">\n  <properties><property name=\"harness-gate.status\" value=\"{status}\"/></properties>\n"
    );
    for step in &report.steps {
        output.push_str(&format!(
            "  <testcase name=\"{}\" time=\"{:.3}\">",
            escape(&redact_text(&step.label)),
            step.duration_ms as f64 / 1000.0
        ));
        match step_outcome(step) {
            StepOutcome::Pass => {}
            StepOutcome::Waived => {
                output.push_str("<skipped type=\"WAIVED\" message=\"WAIVED\"/>");
            }
            StepOutcome::Cancelled => {
                let message = match step.detail.as_deref() {
                    Some(detail) if !detail.is_empty() => {
                        format!("CANCELLED: {}", redact_text(detail))
                    }
                    _ => "CANCELLED".into(),
                };
                output.push_str(&format!(
                    "<failure type=\"CANCELLED\" message=\"{}\"/>",
                    escape(&message)
                ));
            }
            StepOutcome::Fail => {
                output.push_str(&format!(
                    "<failure message=\"{}\"/>",
                    escape(&redact_text(step.detail.as_deref().unwrap_or("failed")))
                ));
            }
        }
        output.push_str("</testcase>\n");
    }
    for step in &report.skipped_steps {
        if step.cancelled {
            output.push_str(&format!(
                "  <testcase name=\"{}\" time=\"0.000\"><skipped type=\"CANCELLED\" message=\"{}\"/></testcase>\n",
                escape(&redact_text(&step.label)),
                escape(&redact_text(&step.reason))
            ));
        } else {
            output.push_str(&format!(
                "  <testcase name=\"{}\" time=\"0.000\"><skipped message=\"{}\"/></testcase>\n",
                escape(&redact_text(&step.label)),
                escape(&redact_text(&step.reason))
            ));
        }
    }
    output.push_str("</testsuite>\n");
    output
}

pub(super) fn escape(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}
