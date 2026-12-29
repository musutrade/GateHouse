#!/usr/bin/env python3
"""Deterministic, fail-closed Rust -> Lean 4 verification gate for GateHouse kernels.

Extracts fresh Lean 4 from `tools/harness-gate/quality-core/verified-kernels` using
`cargo hax into lean`, runs Lean 4.36.0 against contract-declared specs, enforces
the pure Lean 4 kernel axiom allowlist `{propext, Classical.choice, Quot.sound}`,
optionally audits against an independent protected baseline contract, runs a strict
single-point boundary mutant check confirming original contract theorem
`waiver_rejects_expired` fails with an executable witness replay, and emits
structured JSON on stdout (and optional `--output`).
"""

from __future__ import annotations

import argparse
import difflib
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import tomllib
from typing import Any


REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_CRATE_DIR = REPO_ROOT / "tools" / "harness-gate" / "quality-core" / "verified-kernels"
CRATE_REL_PATH = "tools/harness-gate/quality-core/verified-kernels"

ALLOWED_KERNEL_AXIOMS = frozenset({"propext", "Classical.choice", "Quot.sound"})

AXIOM_PRINT_RE = re.compile(
    r"'([^']+)'\s+depends on axioms:\s*\[([^\]]*)\]",
    re.MULTILINE | re.DOTALL,
)
NO_AXIOM_PRINT_RE = re.compile(
    r"'([^']+)'\s+does not depend on any axioms",
    re.MULTILINE,
)
LEAN_ERROR_LINE_RE = re.compile(r"^[^:\s]+:(\d+):(\d+):\s+error:\s*(.*)$")

MUTANT_TARGET = "now_secs < expires_secs"
MUTANT_REPLACEMENT = "now_secs <= expires_secs"
MUTANT_TARGET_THEOREM = "waiver_rejects_expired"

TARGETED_MUTANT_SPECS: tuple[dict[str, Any], ...] = (
    {
        "id": "policy_required_informational",
        "rust_rel": "src/policy.rs",
        "target": "Violation::Informational => false,",
        "replacement": "Violation::Informational => true,",
        "extracted_def": "policy.policy_combination_valid",
        "spec_rel": "proofs/PolicySpec.lean",
        "target_theorem": "policy_combination_valid_exact",
        "witness_input": {"required": True, "violation": "Informational"},
        "witness_snippet": """
section PolicyCombWitnessReplay
open gatehouse_verified_kernels

def policyCombWitnessLabel : RustM Bool → String
  | .ok true => "true"
  | .ok false => "false"
  | .error () => "Error"

#eval IO.println ("WITNESS_VALUE=" ++ policyCombWitnessLabel
  (policy.policy_combination_valid true policy.Violation.Informational))

end PolicyCombWitnessReplay
""",
        "expected_unmutated": "false",
        "expected_mutated": "true",
    },
    {
        "id": "policy_required_warning_nonblocking",
        "rust_rel": "src/policy.rs",
        "target": (
            "PolicyGate::Pass | PolicyGate::Informational => BlockerContribution::NonBlocking,\n"
            "        PolicyGate::MeasurementError => BlockerContribution::MeasurementError,\n"
            "        PolicyGate::Fail => BlockerContribution::Fail,\n"
            "        PolicyGate::Warning\n"
            "        | PolicyGate::Skipped"
        ),
        "replacement": (
            "PolicyGate::Pass | PolicyGate::Informational | PolicyGate::Warning => {\n"
            "            BlockerContribution::NonBlocking\n"
            "        }\n"
            "        PolicyGate::MeasurementError => BlockerContribution::MeasurementError,\n"
            "        PolicyGate::Fail => BlockerContribution::Fail,\n"
            "        PolicyGate::Skipped"
        ),
        "extracted_def": "policy.contribution",
        "spec_rel": "proofs/PolicySpec.lean",
        "target_theorem": "contribution_exact",
        "witness_input": {"required": True, "state": "Warning"},
        "witness_snippet": """
section PolicyWarnWitnessReplay
open gatehouse_verified_kernels

def policyWarnWitnessLabel : RustM policy.BlockerContribution → String
  | .ok policy.BlockerContribution.NonBlocking => "NonBlocking"
  | .ok policy.BlockerContribution.Blocked => "Blocked"
  | .ok policy.BlockerContribution.Fail => "Fail"
  | .ok policy.BlockerContribution.MeasurementError => "MeasurementError"
  | .error () => "Error"

#eval IO.println ("WITNESS_VALUE=" ++ policyWarnWitnessLabel
  (policy.contribution true policy.PolicyGate.Warning))

end PolicyWarnWitnessReplay
""",
        "expected_unmutated": "Blocked",
        "expected_mutated": "NonBlocking",
    },
    {
        "id": "policy_join_fail_measurement_error",
        "rust_rel": "src/policy.rs",
        "target": (
            "BlockerContribution::Fail => match right {\n"
            "            BlockerContribution::MeasurementError => BlockerContribution::MeasurementError,"
        ),
        "replacement": (
            "BlockerContribution::Fail => match right {\n"
            "            BlockerContribution::MeasurementError => BlockerContribution::Fail,"
        ),
        "extracted_def": "policy.join_blockers",
        "spec_rel": "proofs/PolicySpec.lean",
        "target_theorem": "join_blockers_exact",
        "witness_input": {"left": "Fail", "right": "MeasurementError"},
        "witness_snippet": """
section PolicyJoinWitnessReplay
open gatehouse_verified_kernels

def policyJoinWitnessLabel : RustM policy.BlockerContribution → String
  | .ok policy.BlockerContribution.NonBlocking => "NonBlocking"
  | .ok policy.BlockerContribution.Blocked => "Blocked"
  | .ok policy.BlockerContribution.Fail => "Fail"
  | .ok policy.BlockerContribution.MeasurementError => "MeasurementError"
  | .error () => "Error"

#eval IO.println ("WITNESS_VALUE=" ++ policyJoinWitnessLabel
  (policy.join_blockers policy.BlockerContribution.Fail policy.BlockerContribution.MeasurementError))

end PolicyJoinWitnessReplay
""",
        "expected_unmutated": "MeasurementError",
        "expected_mutated": "Fail",
    },
    {
        "id": "ratchet_trend_direction_flip",
        "rust_rel": "src/ratchet.rs",
        "target": (
            "CmpOrder::Less => match op {\n"
            "                CmpOp::Lt | CmpOp::Le => RatchetTrend::Improved,\n"
            "                CmpOp::Gt | CmpOp::Ge => RatchetTrend::Regressed,"
        ),
        "replacement": (
            "CmpOrder::Less => match op {\n"
            "                CmpOp::Lt | CmpOp::Le => RatchetTrend::Regressed,\n"
            "                CmpOp::Gt | CmpOp::Ge => RatchetTrend::Improved,"
        ),
        "extracted_def": "ratchet.ratchet_trend",
        "spec_rel": "proofs/RatchetSpec.lean",
        "target_theorem": "trend_exact",
        "witness_input": {
            "op": "Le",
            "head_pass": False,
            "base_pass": False,
            "order": "Less",
        },
        "witness_snippet": """
section RatchetTrendWitnessReplay
open gatehouse_verified_kernels

def ratchetTrendWitnessLabel : RustM ratchet.RatchetTrend → String
  | .ok ratchet.RatchetTrend.New => "New"
  | .ok ratchet.RatchetTrend.Unchanged => "Unchanged"
  | .ok ratchet.RatchetTrend.Improved => "Improved"
  | .ok ratchet.RatchetTrend.Regressed => "Regressed"
  | .error () => "Error"

#eval IO.println ("WITNESS_VALUE=" ++ ratchetTrendWitnessLabel
  (ratchet.ratchet_trend comparison.CmpOp.Le false
    (ratchet.Prior.Existing false comparison.CmpOrder.Less)))

end RatchetTrendWitnessReplay
""",
        "expected_unmutated": "Improved",
        "expected_mutated": "Regressed",
    },
    {
        "id": "ratchet_legacy_regression",
        "rust_rel": "src/ratchet.rs",
        "target": "!head_pass && base_failed && !regression && allow_legacy",
        "replacement": "!head_pass && base_failed && allow_legacy",
        "extracted_def": "ratchet.ratchet_decision",
        "spec_rel": "proofs/RatchetSpec.lean",
        "target_theorem": "legacy_iff",
        "witness_input": {
            "op": "Le",
            "head_pass": False,
            "base_pass": False,
            "order": "Greater",
            "allow_legacy": True,
            "deny_regression": False,
        },
        "witness_snippet": """
section RatchetLegacyWitnessReplay
open gatehouse_verified_kernels

def ratchetLegacyWitnessLabel : RustM ratchet.RatchetDecision → String
  | .ok d =>
    let act := match d.action with
      | ratchet.RatchetAction.Pass => "Pass"
      | ratchet.RatchetAction.LegacyInfo => "LegacyInfo"
      | ratchet.RatchetAction.Violation => "Violation"
    (if d.legacy_debt_allowed then "true" else "false") ++ "/" ++ act
  | .error () => "Error"

#eval IO.println ("WITNESS_VALUE=" ++ ratchetLegacyWitnessLabel
  (ratchet.ratchet_decision comparison.CmpOp.Le false
    (ratchet.Prior.Existing false comparison.CmpOrder.Greater) true false))

end RatchetLegacyWitnessReplay
""",
        "expected_unmutated": "false/Violation",
        "expected_mutated": "true/LegacyInfo",
    },
    {
        "id": "ratchet_deny_regression",
        "rust_rel": "src/ratchet.rs",
        "target": "(!head_pass && !legacy_debt_allowed) || (regression && deny_regression)",
        "replacement": "!head_pass && !legacy_debt_allowed",
        "extracted_def": "ratchet.ratchet_decision",
        "spec_rel": "proofs/RatchetSpec.lean",
        "target_theorem": "violation_iff",
        "witness_input": {
            "op": "Le",
            "head_pass": True,
            "base_pass": True,
            "order": "Greater",
            "allow_legacy": True,
            "deny_regression": True,
        },
        "witness_snippet": """
section RatchetDenyWitnessReplay
open gatehouse_verified_kernels

def ratchetDenyWitnessLabel : RustM ratchet.RatchetDecision → String
  | .ok d =>
    match d.action with
    | ratchet.RatchetAction.Pass => "Pass"
    | ratchet.RatchetAction.LegacyInfo => "LegacyInfo"
    | ratchet.RatchetAction.Violation => "Violation"
  | .error () => "Error"

#eval IO.println ("WITNESS_VALUE=" ++ ratchetDenyWitnessLabel
  (ratchet.ratchet_decision comparison.CmpOp.Le true
    (ratchet.Prior.Existing true comparison.CmpOrder.Greater) true true))

end RatchetDenyWitnessReplay
""",
        "expected_unmutated": "Violation",
        "expected_mutated": "Pass",
    },
    {
        "id": "evidence_missing_required_passes",
        "rust_rel": "src/evidence.rs",
        "target": (
            "        } else if !in_actual {\n"
            "            PathMembership::MissingRequired"
        ),
        "replacement": (
            "        } else if !in_actual {\n"
            "            PathMembership::CompleteRequired"
        ),
        "extracted_def": "evidence.classify_path_membership",
        "spec_rel": "proofs/EvidenceSpec.lean",
        "target_theorem": "path_membership_ok_iff",
        "witness_input": {"in_required": True, "in_allowed": True, "in_actual": False},
        "witness_snippet": """
section EvidenceMissingWitnessReplay
open gatehouse_verified_kernels

def evidenceMissingWitnessLabel : RustM Bool → String
  | .ok true => "true"
  | .ok false => "false"
  | .error () => "Error"

#eval IO.println ("WITNESS_VALUE=" ++ evidenceMissingWitnessLabel
  (evidence.path_membership_ok true true false))

end EvidenceMissingWitnessReplay
""",
        "expected_unmutated": "false",
        "expected_mutated": "true",
    },
    {
        "id": "evidence_digest_mismatch_passes",
        "rust_rel": "src/evidence.rs",
        "target": "} else if !size_matches || !digest_matches {",
        "replacement": "} else if !size_matches && !digest_matches {",
        "extracted_def": "evidence.verify_artifact_binding",
        "spec_rel": "proofs/EvidenceSpec.lean",
        "target_theorem": "verify_artifact_binding_valid_iff",
        "witness_input": {
            "invocation_matches": True,
            "path_in_bounds": True,
            "no_symlink": True,
            "regular_file": True,
            "size_matches": True,
            "digest_matches": False,
        },
        "witness_snippet": """
section EvidenceDigestWitnessReplay
open gatehouse_verified_kernels

def evidenceDigestWitnessLabel : RustM evidence.BindingVerdict → String
  | .ok evidence.BindingVerdict.Valid => "Valid"
  | .ok evidence.BindingVerdict.IdentityMismatch => "IdentityMismatch"
  | .ok evidence.BindingVerdict.PathOutOfBounds => "PathOutOfBounds"
  | .ok evidence.BindingVerdict.SymlinkRejected => "SymlinkRejected"
  | .ok evidence.BindingVerdict.InvalidFileType => "InvalidFileType"
  | .ok evidence.BindingVerdict.DigestOrSizeMismatch => "DigestOrSizeMismatch"
  | .error () => "Error"

#eval IO.println ("WITNESS_VALUE=" ++ evidenceDigestWitnessLabel
  (evidence.verify_artifact_binding true true true true true false))

end EvidenceDigestWitnessReplay
""",
        "expected_unmutated": "DigestOrSizeMismatch",
        "expected_mutated": "Valid",
    },
    {
        "id": "plan_self_loop_accepted",
        "rust_rel": "src/plan.rs",
        "target": "else if dep >= node_pos {",
        "replacement": "else if dep > node_pos {",
        "extracted_def": "plan.check_plan_edge",
        "spec_rel": "proofs/PlanSpec.lean",
        "target_theorem": "check_plan_edge_valid_iff",
        "witness_input": {"node_pos": 2, "dep_pos": 2, "plan_len": 3},
        "witness_snippet": """
section PlanSelfLoopWitnessReplay
open gatehouse_verified_kernels

def planSelfLoopWitnessLabel : RustM plan.PlanCertVerdict → String
  | .ok plan.PlanCertVerdict.Valid => "Valid"
  | .ok plan.PlanCertVerdict.NonAcyclicEdge => "NonAcyclicEdge"
  | .ok _ => "OtherError"
  | .error () => "Error"

#eval IO.println ("WITNESS_VALUE=" ++ planSelfLoopWitnessLabel
  (plan.check_plan_edge 2#u64 (core.option.Option.Some 2#u64) 3#u64))

end PlanSelfLoopWitnessReplay
""",
        "expected_unmutated": "NonAcyclicEdge",
        "expected_mutated": "Valid",
    },
    {
        "id": "plan_external_skip_audit_dep",
        "rust_rel": "src/plan.rs",
        "target": "else if !has_audit_dep || dep_count == 0 {",
        "replacement": "else if dep_count == 0 {",
        "extracted_def": "plan.check_plan_node",
        "spec_rel": "proofs/PlanSpec.lean",
        "target_theorem": "check_plan_node_valid_iff",
        "witness_input": {
            "pos": 2,
            "plan_len": 3,
            "kind": "External",
            "dep_count": 1,
            "has_secret_dep": False,
            "has_audit_dep": False,
        },
        "witness_snippet": """
section PlanAuditDepWitnessReplay
open gatehouse_verified_kernels

def planAuditDepWitnessLabel : RustM plan.PlanCertVerdict → String
  | .ok plan.PlanCertVerdict.Valid => "Valid"
  | .ok plan.PlanCertVerdict.MissingMandatoryAuditDependency => "MissingMandatoryAuditDependency"
  | .ok _ => "OtherError"
  | .error () => "Error"

#eval IO.println ("WITNESS_VALUE=" ++ planAuditDepWitnessLabel
  (plan.check_plan_node 2#u64 3#u64 plan.PlanNodeClass.External 1#u64 false false))

end PlanAuditDepWitnessReplay
""",
        "expected_unmutated": "MissingMandatoryAuditDependency",
        "expected_mutated": "Valid",
    },
    {
        "id": "scheduler_concurrency_off_by_one",
        "rust_rel": "src/scheduler.rs",
        "target": "} else if max_parallel == 0 || running_count >= max_parallel {",
        "replacement": "} else if max_parallel == 0 || running_count > max_parallel {",
        "extracted_def": "scheduler.evaluate_dispatch",
        "spec_rel": "proofs/SchedulerSpec.lean",
        "target_theorem": "evaluate_dispatch_allow_iff",
        "witness_input": {
            "state": "Pending",
            "unmet_deps": 0,
            "cancelled": False,
            "running_count": 2,
            "max_parallel": 2,
        },
        "witness_snippet": """
section SchedConcWitnessReplay
open gatehouse_verified_kernels

def schedConcWitnessLabel : RustM scheduler.DispatchVerdict → String
  | .ok scheduler.DispatchVerdict.AllowDispatch => "AllowDispatch"
  | .ok scheduler.DispatchVerdict.RejectConcurrencyLimit => "RejectConcurrencyLimit"
  | .ok _ => "OtherReject"
  | .error () => "Error"

#eval IO.println ("WITNESS_VALUE=" ++ schedConcWitnessLabel
  (scheduler.evaluate_dispatch scheduler.SchedulerNodeState.Pending 0#u64 false 2#u64 2#u64))

end SchedConcWitnessReplay
""",
        "expected_unmutated": "RejectConcurrencyLimit",
        "expected_mutated": "AllowDispatch",
    },
    {
        "id": "scheduler_builtin_waiver_bypass",
        "rust_rel": "src/scheduler.rs",
        "target": (
            "        if total_step_waivers != 0 {\n"
            "            NodeWaiverPolicy::BuiltinWaiverForbidden"
        ),
        "replacement": (
            "        if total_step_waivers != 0 {\n"
            "            NodeWaiverPolicy::ApplyUniqueWaiver"
        ),
        "extracted_def": "scheduler.evaluate_node_waiver_policy",
        "spec_rel": "proofs/SchedulerSpec.lean",
        "target_theorem": "evaluate_node_waiver_policy_exact",
        "witness_input": {
            "is_builtin": True,
            "total_step_waivers": 1,
            "valid_step_waivers": 1,
        },
        "witness_snippet": """
section SchedWaiverWitnessReplay
open gatehouse_verified_kernels

def schedWaiverWitnessLabel : RustM scheduler.NodeWaiverPolicy → String
  | .ok scheduler.NodeWaiverPolicy.NoWaiver => "NoWaiver"
  | .ok scheduler.NodeWaiverPolicy.ApplyUniqueWaiver => "ApplyUniqueWaiver"
  | .ok scheduler.NodeWaiverPolicy.InvalidWaiver => "InvalidWaiver"
  | .ok scheduler.NodeWaiverPolicy.BuiltinWaiverForbidden => "BuiltinWaiverForbidden"
  | .ok scheduler.NodeWaiverPolicy.AmbiguousMultipleWaivers => "AmbiguousMultipleWaivers"
  | .error () => "Error"

#eval IO.println ("WITNESS_VALUE=" ++ schedWaiverWitnessLabel
  (scheduler.evaluate_node_waiver_policy true 1#u64 1#u64))

end SchedWaiverWitnessReplay
""",
        "expected_unmutated": "BuiltinWaiverForbidden",
        "expected_mutated": "ApplyUniqueWaiver",
    },
    {
        "id": "lease_expiry_equality_bug",
        "rust_rel": "src/lease.rs",
        "target": "pub fn lease_is_expired(now: u64, expires_at: u64) -> bool {\n    now > expires_at\n}",
        "replacement": "pub fn lease_is_expired(now: u64, expires_at: u64) -> bool {\n    now >= expires_at\n}",
        "extracted_def": "lease.lease_is_expired",
        "spec_rel": "proofs/LeaseSpec.lean",
        "target_theorem": "lease_not_expired_at_equality",
        "witness_input": {"now": 100, "expires_at": 100},
        "witness_snippet": """
section LeaseExpiryWitnessReplay
open gatehouse_verified_kernels

def leaseExpiryWitnessLabel : RustM Bool → String
  | .ok true => "true"
  | .ok false => "false"
  | .error () => "Error"

#eval IO.println ("WITNESS_VALUE=" ++ leaseExpiryWitnessLabel
  (lease.lease_is_expired 100#u64 100#u64))

end LeaseExpiryWitnessReplay
""",
        "expected_unmutated": "false",
        "expected_mutated": "true",
    },
    {
        "id": "lease_unknown_identity_stale",
        "rust_rel": "src/lease.rs",
        "target": "ProcessObservation::AliveIdentityUnknown => LeaseState::AliveIdentityUnknown,",
        "replacement": "ProcessObservation::AliveIdentityUnknown => LeaseState::Stale,",
        "extracted_def": "lease.classify_lease_state",
        "spec_rel": "proofs/LeaseSpec.lean",
        "target_theorem": "classify_live_and_unknown_identity_preserved",
        "witness_input": {
            "now": 200,
            "expires_at": 100,
            "observation": "AliveIdentityUnknown",
        },
        "witness_snippet": """
section LeaseUnknownWitnessReplay
open gatehouse_verified_kernels

def leaseUnknownWitnessLabel : RustM lease.LeaseState → String
  | .ok lease.LeaseState.Active => "Active"
  | .ok lease.LeaseState.Stale => "Stale"
  | .ok lease.LeaseState.AliveIdentityUnknown => "AliveIdentityUnknown"
  | .error () => "Error"

#eval IO.println ("WITNESS_VALUE=" ++ leaseUnknownWitnessLabel
  (lease.classify_lease_state 200#u64 100#u64 lease.ProcessObservation.AliveIdentityUnknown))

end LeaseUnknownWitnessReplay
""",
        "expected_unmutated": "AliveIdentityUnknown",
        "expected_mutated": "Stale",
    },
    {
        "id": "lease_report_acquire_bypass",
        "rust_rel": "src/lease.rs",
        "target": "return AcquireExistingDecision::RejectRetainedReport;",
        "replacement": "return AcquireExistingDecision::ReclaimStale;",
        "extracted_def": "lease.decide_acquire_existing",
        "spec_rel": "proofs/LeaseSpec.lean",
        "target_theorem": "acquire_existing_reclaim_iff",
        "witness_input": {
            "is_report_directory": True,
            "now": 999,
            "expires_at": 0,
            "observation": "Dead",
            "identity_proven": True,
        },
        "witness_snippet": """
section LeaseReportAcquireWitnessReplay
open gatehouse_verified_kernels

def leaseReportAcquireWitnessLabel : RustM lease.AcquireExistingDecision → String
  | .ok lease.AcquireExistingDecision.RejectRetainedReport => "RejectRetainedReport"
  | .ok lease.AcquireExistingDecision.RejectConflict => "RejectConflict"
  | .ok lease.AcquireExistingDecision.RejectOwnershipUncertain => "RejectOwnershipUncertain"
  | .ok lease.AcquireExistingDecision.ReclaimStale => "ReclaimStale"
  | .error () => "Error"

#eval IO.println ("WITNESS_VALUE=" ++ leaseReportAcquireWitnessLabel
  (lease.decide_acquire_existing true 999#u64 0#u64 lease.ProcessObservation.Dead true))

end LeaseReportAcquireWitnessReplay
""",
        "expected_unmutated": "RejectRetainedReport",
        "expected_mutated": "ReclaimStale",
    },
    {
        "id": "adapter_expired_strict_boundary",
        "rust_rel": "src/adapter.rs",
        "target": "if u64_add_u128(expires_at_ms, skew_ms) < (now_ms as u128) {",
        "replacement": "if u64_add_u128(expires_at_ms, skew_ms) <= (now_ms as u128) {",
        "extracted_def": "adapter.evaluate_time_window",
        "spec_rel": "proofs/AdapterSpec.lean",
        "target_theorem": "time_window_accepts_inclusive_boundaries",
        "witness_input": {
            "issued_at_ms": 50,
            "expires_at_ms": 70,
            "now_ms": 100,
            "skew_ms": 30,
            "max_age_ms": 20,
        },
        "witness_snippet": """
section AdapterWindowWitnessReplay
open gatehouse_verified_kernels

def adapterWindowWitnessLabel : RustM adapter.TimeWindowDecision → String
  | .ok adapter.TimeWindowDecision.Valid => "Valid"
  | .ok adapter.TimeWindowDecision.InvalidWindow => "InvalidWindow"
  | .ok adapter.TimeWindowDecision.IssuedInFuture => "IssuedInFuture"
  | .ok adapter.TimeWindowDecision.Expired => "Expired"
  | .ok adapter.TimeWindowDecision.ExceedsMaxAge => "ExceedsMaxAge"
  | .error () => "Error"

#eval IO.println ("WITNESS_VALUE=" ++ adapterWindowWitnessLabel
  (adapter.evaluate_time_window 50#u64 70#u64 100#u64 30#u64 (core.option.Option.Some 20#u64)))

end AdapterWindowWitnessReplay
""",
        "expected_unmutated": "Valid",
        "expected_mutated": "Expired",
    },
    {
        "id": "adapter_nonce_retention_strict_boundary",
        "rust_rel": "src/adapter.rs",
        "target": "pub fn nonce_is_retained(accepted_until_ms: u64, now_ms: u64) -> bool {\n    accepted_until_ms >= now_ms\n}",
        "replacement": "pub fn nonce_is_retained(accepted_until_ms: u64, now_ms: u64) -> bool {\n    accepted_until_ms > now_ms\n}",
        "extracted_def": "adapter.nonce_is_retained",
        "spec_rel": "proofs/AdapterSpec.lean",
        "target_theorem": "nonce_is_retained_exact",
        "witness_input": {"accepted_until_ms": 131000, "now_ms": 131000},
        "witness_snippet": """
section AdapterRetainWitnessReplay
open gatehouse_verified_kernels

def adapterRetainWitnessLabel : RustM Bool → String
  | .ok true => "true"
  | .ok false => "false"
  | .error () => "Error"

#eval IO.println ("WITNESS_VALUE=" ++ adapterRetainWitnessLabel
  (adapter.nonce_is_retained 131000#u64 131000#u64))

end AdapterRetainWitnessReplay
""",
        "expected_unmutated": "true",
        "expected_mutated": "false",
    },
    {
        "id": "adapter_duplicate_nonce_accepted",
        "rust_rel": "src/adapter.rs",
        "target": "if ledger_duplicate {\n        NonceClaimDecision::AlreadyUsed",
        "replacement": "if ledger_duplicate {\n        NonceClaimDecision::Accept",
        "extracted_def": "adapter.evaluate_nonce_claim",
        "spec_rel": "proofs/AdapterSpec.lean",
        "target_theorem": "nonce_claim_accept_iff",
        "witness_input": {
            "scope_matches": True,
            "existing_accepted_until_ms": None,
            "now_ms": 100,
            "ledger_duplicate": True,
        },
        "witness_snippet": """
section AdapterDuplicateWitnessReplay
open gatehouse_verified_kernels

def adapterDuplicateWitnessLabel : RustM adapter.NonceClaimDecision → String
  | .ok adapter.NonceClaimDecision.Accept => "Accept"
  | .ok adapter.NonceClaimDecision.ScopeMismatch => "ScopeMismatch"
  | .ok adapter.NonceClaimDecision.AlreadyUsed => "AlreadyUsed"
  | .error () => "Error"

#eval IO.println ("WITNESS_VALUE=" ++ adapterDuplicateWitnessLabel
  (adapter.evaluate_nonce_claim true core.option.Option.None 100#u64 true))

end AdapterDuplicateWitnessReplay
""",
        "expected_unmutated": "AlreadyUsed",
        "expected_mutated": "Accept",
    },
)

EXPECTED_MUTANT_IDS_BY_SPEC: dict[str, tuple[str, ...]] = {
    "proofs/VerdictSpec.lean": ("waiver_expiry",),
    "proofs/PolicySpec.lean": (
        "policy_required_informational",
        "policy_required_warning_nonblocking",
        "policy_join_fail_measurement_error",
    ),
    "proofs/RatchetSpec.lean": (
        "ratchet_trend_direction_flip",
        "ratchet_legacy_regression",
        "ratchet_deny_regression",
    ),
    "proofs/EvidenceSpec.lean": (
        "evidence_missing_required_passes",
        "evidence_digest_mismatch_passes",
    ),
    "proofs/PlanSpec.lean": (
        "plan_self_loop_accepted",
        "plan_external_skip_audit_dep",
    ),
    "proofs/SchedulerSpec.lean": (
        "scheduler_concurrency_off_by_one",
        "scheduler_builtin_waiver_bypass",
    ),
    "proofs/LeaseSpec.lean": (
        "lease_expiry_equality_bug",
        "lease_unknown_identity_stale",
        "lease_report_acquire_bypass",
    ),
    "proofs/AdapterSpec.lean": (
        "adapter_expired_strict_boundary",
        "adapter_nonce_retention_strict_boundary",
        "adapter_duplicate_nonce_accepted",
    ),
}


def expected_mutant_ids_for_specs(specs_rel: tuple[str, ...] | list[str]) -> list[str]:
    expected: list[str] = []
    for spec_rel in specs_rel:
        for mid in EXPECTED_MUTANT_IDS_BY_SPEC.get(spec_rel, ()):
            if mid not in expected:
                expected.append(mid)
    return expected


def reconcile_mutant_coverage(
    specs_rel: tuple[str, ...] | list[str],
    mutant_checks: list[dict[str, Any]],
) -> tuple[list[str], list[str], list[str]]:
    expected = expected_mutant_ids_for_specs(specs_rel)
    present_by_id = {m.get("id"): m for m in mutant_checks if m.get("id")}
    missing = [mid for mid in expected if mid not in present_by_id]
    errors: list[str] = []
    if not expected:
        errors.append("no expected targeted mutant checks resolved from contract specs")
    for mid in missing:
        errors.append(f"missing required targeted mutant check: {mid}")
    return expected, missing, errors

MUTANT_COUNTEREXAMPLE_PROBE = """
section MutantCounterexampleProbe
open gatehouse_verified_kernels

theorem mutant_waiver_expiry_counterexample
    (now_secs expires_secs : Std.I64) (nanos : Std.U32)
    (hle : expires_secs ≤ now_secs) :
    verdict.evaluate_waiver false true false now_secs nanos expires_secs nanos ≠
      ok verdict.WaiverDecision.Valid := by
  unfold verdict.evaluate_waiver
  simp only [Bool.false_eq_true, ↓reduceIte, ok]
  split
  · rename_i hcond
    intro _
    bv_decide
  · split
    · split
      · rename_i _ hlt
        intro _
        have : nanos.toNat < nanos.toNat := UInt32.lt_iff_toNat_lt.mp hlt
        omega
      · simp
    · simp

end MutantCounterexampleProbe
"""

WITNESS_REPLAY_SNIPPET = """
section WitnessReplay
open gatehouse_verified_kernels

def witnessDecisionLabel : RustM verdict.WaiverDecision → String
  | .ok verdict.WaiverDecision.Valid => "Valid"
  | .ok verdict.WaiverDecision.Revoked => "Revoked"
  | .ok verdict.WaiverDecision.ScopeMismatch => "ScopeMismatch"
  | .ok verdict.WaiverDecision.SelfApproved => "SelfApproved"
  | .ok verdict.WaiverDecision.Expired => "Expired"
  | .error () => "Error"

def witnessBoolLabel : RustM Bool → String
  | .ok true => "true"
  | .ok false => "false"
  | .error () => "Error"

#eval IO.println ("WITNESS_DECISION=" ++ witnessDecisionLabel
  (verdict.evaluate_waiver false true false 100#i64 1#u32 100#i64 1#u32))
#eval IO.println ("WITNESS_VALID=" ++ witnessBoolLabel
  (verdict.waiver_is_valid false true false 100#i64 1#u32 100#i64 1#u32))

end WitnessReplay
"""


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def is_ci_environment(explicit_ci: bool) -> bool:
    if explicit_ci:
        return True
    for key in ("CI", "GITHUB_ACTIONS"):
        val = os.environ.get(key, "").strip().lower()
        if val in {"1", "true", "yes"}:
            return True
    return False


def build_hax_env(tools_dir: Path | None) -> tuple[dict[str, str], dict[str, Any]]:
    """Build explicit tool environment without hardcoded developer paths."""
    env = os.environ.copy()
    resolved_tools_dir: Path | None = tools_dir
    if resolved_tools_dir is None:
        env_dir = env.get("RUST_LEAN_TOOLS_DIR", "").strip()
        if env_dir:
            resolved_tools_dir = Path(env_dir)

    if resolved_tools_dir is not None:
        root = resolved_tools_dir.resolve()
        if not root.is_dir():
            raise RuntimeError(f"configured tools directory does not exist: {root}")
        path_parts = [
            str(root),
            str(root / "lean-4.36.0-linux" / "bin"),
            env.get("PATH", ""),
        ]
        env["PATH"] = ":".join(part for part in path_parts if part)
        env["RUST_LEAN_TOOLS_DIR"] = str(root)
        if (root / "cache").is_dir():
            env.setdefault("HAX_CACHE_DIR", str(root / "cache"))
            env["XDG_CACHE_HOME"] = str(root / "cache")
        if (root / "rustup").is_dir():
            env.setdefault("RUSTUP_HOME", str(root / "rustup"))
        if (root / "cargo").is_dir():
            env["CARGO_HOME"] = str(root / "cargo")
        if (root / "data").is_dir():
            env["XDG_DATA_HOME"] = str(root / "data")

    env.setdefault("CARGO_BUILD_JOBS", "2")
    cargo_hax = shutil.which("cargo-hax", path=env.get("PATH"))
    lean_bin = shutil.which("lean", path=env.get("PATH"))
    cargo_bin = shutil.which("cargo", path=env.get("PATH"))
    tool_info = {
        "tools_dir": str(resolved_tools_dir.resolve()) if resolved_tools_dir else None,
        "cargo": cargo_bin,
        "cargo_hax": cargo_hax,
        "lean": lean_bin,
    }
    missing = [name for name in ("cargo", "cargo_hax", "lean") if not tool_info[name]]
    if missing:
        raise RuntimeError(
            "required formal verification tool(s) not found: "
            + ", ".join(missing)
            + "; pass --tools-dir or set RUST_LEAN_TOOLS_DIR"
        )
    return env, tool_info


def load_contract(contract_path: Path) -> dict[str, Any]:
    if not contract_path.is_file():
        raise RuntimeError(f"formal contract not found: {contract_path}")
    data = tomllib.loads(contract_path.read_text(encoding="utf-8"))
    theorems = data.get("theorems", [])
    obligations = data.get("obligations", [])
    if not isinstance(theorems, list) or not theorems:
        raise RuntimeError(f"formal contract declares no theorems: {contract_path}")
    if not isinstance(obligations, list) or not obligations:
        raise RuntimeError(f"formal contract declares no obligations: {contract_path}")
    return data


def normalize_statement(statement: str) -> str:
    return " ".join(statement.split())


def paths_refer_to_same_target(left: Path, right: Path) -> bool:
    """Return True if two paths refer to the same file/directory (including symlinks)."""
    try:
        if left.resolve() == right.resolve():
            return True
    except OSError:
        pass
    try:
        if left.exists() and right.exists() and os.path.samefile(left, right):
            return True
    except OSError:
        pass
    return False


def resolve_confined_rel_path(crate_dir: Path, raw_rel: Any, label: str) -> tuple[str, Path]:
    """Resolve a crate-relative file path while rejecting traversal or symlink escapes."""
    if not isinstance(raw_rel, str) or not raw_rel.strip():
        raise ValueError(f"invalid empty {label} path")
    rel_obj = Path(raw_rel)
    if rel_obj.is_absolute() or ".." in rel_obj.parts:
        raise ValueError(f"{label} path escapes crate root: {raw_rel!r}")
    crate_root = crate_dir.resolve()
    candidate = crate_root / rel_obj
    resolved = candidate.resolve()
    try:
        norm_rel = resolved.relative_to(crate_root).as_posix()
    except ValueError as exc:
        raise ValueError(f"{label} path escapes crate root via symlink: {raw_rel!r}") from exc
    if not resolved.is_file():
        raise ValueError(f"missing {label} file: {raw_rel!r}")
    return norm_rel, resolved


def resolve_effective_lean_inputs(crate_dir: Path, contract: dict[str, Any]) -> dict[str, Any]:
    """Resolve, confine, and hash the actual effective [lean] inputs declared by a contract."""
    lean_cfg = contract.get("lean")
    if not isinstance(lean_cfg, dict):
        raise ValueError("contract is missing [lean] section")

    prelude_rel, prelude_path = resolve_confined_rel_path(
        crate_dir, lean_cfg.get("prelude"), "[lean].prelude"
    )
    prelude_sha = sha256_file(prelude_path)

    raw_helpers = lean_cfg.get("helpers", [])
    if not isinstance(raw_helpers, list):
        raise ValueError("[lean].helpers must be a list")
    helpers_rel: list[str] = []
    helper_paths: list[Path] = []
    helper_hashes: dict[str, str] = {}
    for entry in raw_helpers:
        rel, path = resolve_confined_rel_path(crate_dir, entry, "[lean].helpers")
        if rel in helper_hashes:
            raise ValueError(f"duplicate [lean].helpers entry: {rel}")
        helpers_rel.append(rel)
        helper_paths.append(path)
        helper_hashes[rel] = sha256_file(path)

    raw_specs = lean_cfg.get("specs", [])
    if not isinstance(raw_specs, list) or not raw_specs:
        raise ValueError("[lean].specs must be a non-empty list")
    specs_rel: list[str] = []
    spec_paths: list[Path] = []
    spec_hashes: dict[str, str] = {}
    for entry in raw_specs:
        rel, path = resolve_confined_rel_path(crate_dir, entry, "[lean].specs")
        if rel in spec_hashes:
            raise ValueError(f"duplicate [lean].specs entry: {rel}")
        specs_rel.append(rel)
        spec_paths.append(path)
        spec_hashes[rel] = sha256_file(path)

    verdict_matches = [
        (rel, path) for rel, path in zip(specs_rel, spec_paths) if Path(rel).name == "VerdictSpec.lean"
    ]
    if len(verdict_matches) != 1:
        raise ValueError(
            f"[lean].specs must declare exactly one VerdictSpec.lean entry, found {[r for r, _ in verdict_matches]}"
        )
    verdict_spec_rel, verdict_spec_path = verdict_matches[0]

    manifest = {
        "prelude": {"path": prelude_rel, "sha256": prelude_sha},
        "helpers": [{"path": rel, "sha256": helper_hashes[rel]} for rel in helpers_rel],
        "specs": [{"path": rel, "sha256": spec_hashes[rel]} for rel in specs_rel],
        "verdict_spec": {
            "path": verdict_spec_rel,
            "sha256": spec_hashes[verdict_spec_rel],
        },
    }
    return {
        "prelude_rel": prelude_rel,
        "prelude_path": prelude_path,
        "prelude_sha256": prelude_sha,
        "helpers_rel": helpers_rel,
        "helper_paths": helper_paths,
        "helper_hashes": helper_hashes,
        "specs_rel": specs_rel,
        "spec_paths": spec_paths,
        "spec_hashes": spec_hashes,
        "verdict_spec_rel": verdict_spec_rel,
        "verdict_spec_path": verdict_spec_path,
        "manifest": manifest,
    }


def audit_contract_against_baseline(
    candidate_crate: Path,
    baseline_crate: Path,
    approved_crate: Path | None = None,
) -> dict[str, Any]:
    """Audit candidate contract/proofs against an independent trusted baseline."""
    violations: list[str] = []
    if paths_refer_to_same_target(candidate_crate, baseline_crate):
        violations.append(
            "baseline crate directory must be independent of candidate crate directory"
        )
    base_contract_path = baseline_crate / "proofs" / "formal-contract.toml"
    cand_contract_path = candidate_crate / "proofs" / "formal-contract.toml"
    base_contract = load_contract(base_contract_path)
    cand_contract = load_contract(cand_contract_path)

    if cand_contract.get("mode") != "critical":
        violations.append(
            f"candidate contract mode must remain 'critical', got {cand_contract.get('mode')!r}"
        )
    cov = cand_contract.get("coverage", {})
    if cov.get("enabled") is not True or cov.get("visibility") != "all":
        violations.append("candidate contract weakened coverage settings")

    cand_axioms = set(cand_contract.get("axioms", {}).get("allowed", []))
    base_axioms = set(base_contract.get("axioms", {}).get("allowed", []))
    if not cand_axioms.issubset(ALLOWED_KERNEL_AXIOMS):
        violations.append(
            f"candidate axioms exceed kernel allowlist: {sorted(cand_axioms - ALLOWED_KERNEL_AXIOMS)}"
        )
    if not cand_axioms.issubset(base_axioms):
        violations.append(
            f"candidate expanded baseline axioms: {sorted(cand_axioms - base_axioms)}"
        )

    if cand_contract.get("waivers"):
        base_waivers = base_contract.get("waivers", [])
        if cand_contract.get("waivers") != base_waivers:
            violations.append("candidate PR cannot self-approve new or modified waivers")

    # Audit actual effective [lean] inputs (paths, order, confinement, and content)
    # against the protected baseline contract instead of hardcoded filenames alone.
    file_hashes: dict[str, dict[str, str]] = {}
    effective_inputs_audit: dict[str, Any] = {}
    try:
        base_lean = resolve_effective_lean_inputs(baseline_crate, base_contract)
    except ValueError as exc:
        base_lean = None
        violations.append(f"invalid baseline [lean] configuration: {exc}")
    try:
        cand_lean = resolve_effective_lean_inputs(candidate_crate, cand_contract)
    except ValueError as exc:
        cand_lean = None
        violations.append(f"invalid candidate [lean] configuration: {exc}")

    if base_lean is not None and cand_lean is not None:
        effective_inputs_audit = {
            "baseline": base_lean["manifest"],
            "candidate": cand_lean["manifest"],
        }
        if cand_lean["prelude_rel"] != base_lean["prelude_rel"]:
            violations.append(
                f"effective [lean].prelude path changed relative to trusted baseline: "
                f"{base_lean['prelude_rel']} -> {cand_lean['prelude_rel']}"
            )
        file_hashes[base_lean["prelude_rel"]] = {
            "baseline_sha256": base_lean["prelude_sha256"],
            "candidate_sha256": cand_lean["prelude_sha256"],
            "candidate_path": cand_lean["prelude_rel"],
        }
        if cand_lean["prelude_sha256"] != base_lean["prelude_sha256"]:
            violations.append(
                f"protected file modified relative to trusted baseline: {base_lean['prelude_rel']}"
            )

        if cand_lean["helpers_rel"] != base_lean["helpers_rel"]:
            violations.append(
                f"effective [lean].helpers paths/order changed relative to trusted baseline: "
                f"{base_lean['helpers_rel']} -> {cand_lean['helpers_rel']}"
            )
        for rel in base_lean["helpers_rel"]:
            b_sha = base_lean["helper_hashes"][rel]
            c_sha = cand_lean["helper_hashes"].get(rel)
            file_hashes[rel] = {
                "baseline_sha256": b_sha,
                "candidate_sha256": c_sha or "",
            }
            if c_sha is None:
                violations.append(f"missing protected helper in effective [lean].helpers: {rel}")
            elif c_sha != b_sha:
                violations.append(f"protected file modified relative to trusted baseline: {rel}")

        # Verify all baseline specs remain present in the same relative order.
        cand_specs = cand_lean["specs_rel"]
        search_from = 0
        ordered_ok = True
        for base_spec in base_lean["specs_rel"]:
            try:
                idx = cand_specs.index(base_spec, search_from)
            except ValueError:
                ordered_ok = False
                break
            search_from = idx + 1
        if not ordered_ok:
            violations.append(
                f"effective [lean].specs dropped or reordered baseline specs: "
                f"expected order containing {base_lean['specs_rel']}, got {cand_specs}"
            )

        base_lean_cfg = base_contract.get("lean", {})
        cand_lean_cfg = cand_contract.get("lean", {})
        if cand_lean_cfg.get("keep_trait_impls") != base_lean_cfg.get("keep_trait_impls"):
            violations.append(
                "candidate [lean].keep_trait_impls differs from trusted baseline"
            )
        if cand_lean_cfg.get("extract_defs", []) != base_lean_cfg.get("extract_defs", []):
            violations.append(
                "candidate [lean].extract_defs differs from trusted baseline"
            )

    base_theorems = {
        t["name"]: normalize_statement(t["statement"]) for t in base_contract["theorems"]
    }
    cand_theorems = {
        t["name"]: normalize_statement(t["statement"]) for t in cand_contract["theorems"]
    }
    for name, base_stmt in base_theorems.items():
        if name not in cand_theorems:
            violations.append(f"baseline theorem removed: {name}")
        elif cand_theorems[name] != base_stmt:
            violations.append(f"baseline theorem statement modified: {name}")

    base_obligations = {
        o["function"]: set(o["theorems"]) for o in base_contract["obligations"]
    }
    cand_obligations = {
        o["function"]: set(o["theorems"]) for o in cand_contract["obligations"]
    }
    for fn_name, base_thms in base_obligations.items():
        if fn_name not in cand_obligations:
            violations.append(f"baseline function obligation removed: {fn_name}")
        else:
            missing = sorted(base_thms - cand_obligations[fn_name])
            if missing:
                violations.append(
                    f"baseline obligation weakened for {fn_name}: missing {missing}"
                )

    added_theorems = sorted(set(cand_theorems) - set(base_theorems))
    added_obligations = {
        fn: sorted(thms - base_obligations.get(fn, set()))
        for fn, thms in cand_obligations.items()
        if thms - base_obligations.get(fn, set())
    }

    approved_delta_match: bool | None = None
    if approved_crate is not None:
        approved_contract_path = approved_crate / "proofs" / "formal-contract.toml"
        if paths_refer_to_same_target(approved_crate, candidate_crate) or paths_refer_to_same_target(
            approved_contract_path, cand_contract_path
        ):
            approved_delta_match = False
            violations.append(
                "approved contract directory must be independent of candidate crate directory (self-approval forbidden)"
            )
        elif not approved_contract_path.is_file():
            approved_delta_match = False
            violations.append(
                f"independently approved contract missing: {approved_contract_path}"
            )
        else:
            approved_sha = sha256_file(approved_contract_path)
            cand_sha = sha256_file(cand_contract_path)
            approved_delta_match = approved_sha == cand_sha
            if not approved_delta_match:
                violations.append(
                    "candidate formal-contract.toml does not match independently approved contract"
                )

    pending_independent_approval = bool(
        (added_theorems or added_obligations) and approved_delta_match is not True
    )

    return {
        "passed": not violations,
        "baseline_contract_sha256": sha256_file(base_contract_path),
        "candidate_contract_sha256": sha256_file(cand_contract_path),
        "protected_files": file_hashes,
        "effective_lean_inputs": effective_inputs_audit,
        "baseline_theorem_count": len(base_theorems),
        "candidate_theorem_count": len(cand_theorems),
        "added_theorems": added_theorems,
        "added_obligations": added_obligations,
        "pending_independent_approval": pending_independent_approval,
        "approved_contract_matched": approved_delta_match,
        "violations": violations,
    }


def extract_git_baseline_crate(repo_root: Path, git_ref: str, dest_dir: Path) -> tuple[Path, str]:
    """Export an independent read-only copy of the verified-kernels crate from a trusted Git ref."""
    sha = subprocess.check_output(
        ["git", "rev-parse", "--verify", f"{git_ref}^{{commit}}"],
        cwd=repo_root,
        text=True,
        timeout=30,
    ).strip()
    archive = subprocess.run(
        ["git", "archive", sha, "--", CRATE_REL_PATH],
        cwd=repo_root,
        capture_output=True,
        timeout=30,
    )
    if archive.returncode != 0:
        raise RuntimeError(
            f"failed to export trusted baseline from git ref {git_ref!r}: "
            + archive.stderr.decode("utf-8", errors="replace").strip()
        )
    import io
    import tarfile

    with tarfile.open(fileobj=io.BytesIO(archive.stdout), mode="r:") as tf:
        tf.extractall(dest_dir, filter="data")
    extracted = dest_dir / CRATE_REL_PATH
    if not (extracted / "proofs" / "formal-contract.toml").is_file():
        raise RuntimeError(
            f"trusted baseline git ref {git_ref!r} ({sha}) lacks {CRATE_REL_PATH}/proofs/formal-contract.toml"
        )
    return extracted, sha


def strip_aeneas_file(path: Path) -> str:
    lines = path.read_text(encoding="utf-8").splitlines()
    start = next((i for i, line in enumerate(lines) if line.startswith("namespace ")), None)
    if start is None:
        raise ValueError(f"extracted file {path.name} missing `namespace` header")
    body = [line for line in lines[start:] if line.strip() != "@[discriminant isize]"]
    return "\n".join(body).rstrip()


def extract_lean_definition(funs_body: str, def_name: str) -> str:
    """Extract a single `def <def_name>` block from extracted Aeneas `Funs.lean`."""
    lines = funs_body.splitlines()
    start = None
    pattern = re.compile(rf"^\s*(?:def|noncomputable def)\s+{re.escape(def_name)}\b")
    for idx, line in enumerate(lines):
        if pattern.match(line):
            start = idx
            break
    if start is None:
        return ""
    out = [lines[start]]
    for line in lines[start + 1 :]:
        if re.match(r"^(?:def|noncomputable def|theorem|end|namespace|/--)\b", line):
            break
        out.append(line)
    return "\n".join(out).strip()


def find_theorem_span(spec_text: str, theorem_name: str) -> tuple[int, int]:
    """Return 1-based inclusive (start_line, end_line) of `theorem <theorem_name>` in a spec file."""
    lines = spec_text.splitlines()
    header_re = re.compile(rf"^\s*theorem\s+{re.escape(theorem_name)}\b")
    next_decl_re = re.compile(r"^\s*(?:theorem|private theorem|def|section|end|#print)\b")
    start = None
    for idx, line in enumerate(lines, start=1):
        if header_re.match(line):
            start = idx
            break
    if start is None:
        raise RuntimeError(f"theorem `{theorem_name}` not found in spec")
    end = len(lines)
    for idx in range(start + 1, len(lines) + 1):
        if next_decl_re.match(lines[idx - 1]):
            end = idx - 1
            break
    return start, end


def parse_printed_axioms(lean_output: str) -> dict[str, list[str]]:
    axioms_by_theorem: dict[str, list[str]] = {}
    for match in NO_AXIOM_PRINT_RE.finditer(lean_output):
        axioms_by_theorem[match.group(1)] = []
    for match in AXIOM_PRINT_RE.finditer(lean_output):
        theorem = match.group(1)
        raw_items = match.group(2)
        axioms = [item.strip() for item in raw_items.split(",") if item.strip()]
        axioms_by_theorem[theorem] = axioms
    return axioms_by_theorem


def extract_error_lines(lean_output: str) -> list[tuple[int, str]]:
    found: list[tuple[int, str]] = []
    for line in lean_output.splitlines():
        m = LEAN_ERROR_LINE_RE.match(line)
        if m:
            found.append((int(m.group(1)), m.group(3).strip()))
    return found


def verify_theorems_and_axioms(
    lean_output: str,
    lean_returncode: int,
    required_theorems: tuple[str, ...],
) -> tuple[list[dict[str, Any]], list[str]]:
    axioms_map = parse_printed_axioms(lean_output)
    records: list[dict[str, Any]] = []
    errors: list[str] = []

    if lean_returncode != 0:
        errors.append(f"lean exited with non-zero code {lean_returncode}")

    for theorem in required_theorems:
        if theorem not in axioms_map:
            errors.append(f"missing `#print axioms {theorem}` output")
            records.append(
                {
                    "theorem": theorem,
                    "axioms": [],
                    "forbidden_axioms": ["<missing-axiom-print>"],
                    "verified": False,
                }
            )
            continue

        used = axioms_map[theorem]
        forbidden = [ax for ax in used if ax not in ALLOWED_KERNEL_AXIOMS]
        if forbidden:
            errors.append(
                f"theorem `{theorem}` depends on forbidden axioms: {forbidden}"
            )
        records.append(
            {
                "theorem": theorem,
                "axioms": used,
                "forbidden_axioms": forbidden,
                "verified": lean_returncode == 0 and not forbidden,
            }
        )

    return records, errors


def apply_single_point_mutation(
    original: str,
    target: str,
    replacement: str,
    source_label: str = "src/verdict.rs",
) -> tuple[str, str]:
    """Mutate a single unique occurrence and return `(mutated, unified_diff)`."""
    hits = original.count(target)
    if hits != 1:
        raise RuntimeError(
            f"mutant target `{target}` must appear exactly once, found {hits}"
        )
    mutated = original.replace(target, replacement, 1)
    diff = "\n".join(
        difflib.unified_diff(
            original.splitlines(),
            mutated.splitlines(),
            fromfile=f"{source_label} (original)",
            tofile=f"{source_label} (mutant)",
            lineterm="",
            n=1,
        )
    )
    return mutated, diff


def extract_crate_to_lean(
    crate_dir: Path,
    work_dir: Path,
    env: dict[str, str],
    *,
    mutate_verdict: bool = False,
    mutation: tuple[str, str, str] | None = None,
) -> tuple[int, str, str, str, str]:
    shutil.copyfile(crate_dir / "Cargo.toml", work_dir / "Cargo.toml")
    shutil.copytree(crate_dir / "src", work_dir / "src")

    mutation_diff = ""
    if mutate_verdict and mutation is None:
        mutation = ("src/verdict.rs", MUTANT_TARGET, MUTANT_REPLACEMENT)
    if mutation is not None:
        rust_rel, target, replacement = mutation
        target_rs = work_dir / rust_rel
        original = target_rs.read_text(encoding="utf-8")
        mutated, mutation_diff = apply_single_point_mutation(
            original, target, replacement, source_label=rust_rel
        )
        target_rs.write_text(mutated, encoding="utf-8")

    run_env = env.copy()
    run_env["CARGO_TARGET_DIR"] = str(work_dir / "target")

    extract = subprocess.run(
        ["cargo", "hax", "into", "lean"],
        cwd=work_dir,
        env=run_env,
        capture_output=True,
        text=True,
        timeout=180,
    )
    diag = (extract.stdout + "\n" + extract.stderr).strip()
    ext_dir = work_dir / "proofs" / "lean" / "GatehouseVerifiedKernels" / "Extraction"
    types_path = ext_dir / "Types.lean"
    funs_path = ext_dir / "Funs.lean"
    if extract.returncode != 0 or not funs_path.is_file():
        return extract.returncode, "", "", diag, mutation_diff

    types_body = strip_aeneas_file(types_path) if types_path.is_file() else ""
    funs_body = strip_aeneas_file(funs_path)
    return extract.returncode, types_body, funs_body, diag, mutation_diff


def run_witness_replay(
    work: Path,
    prelude_text: str,
    types_body: str,
    funs_body: str,
    env: dict[str, str],
    filename: str,
) -> dict[str, Any]:
    parts = [prelude_text.rstrip()]
    if types_body:
        parts.append(types_body)
    parts.append(funs_body)
    parts.append(WITNESS_REPLAY_SNIPPET.strip())
    replay_file = work / filename
    replay_file.write_text("\n\n".join(parts) + "\n", encoding="utf-8")
    proc = subprocess.run(
        ["lean", str(replay_file)],
        cwd=work,
        env=env,
        capture_output=True,
        text=True,
        timeout=120,
    )
    output = (proc.stdout + "\n" + proc.stderr).strip()
    dec_m = re.search(r"WITNESS_DECISION=(\S+)", output)
    val_m = re.search(r"WITNESS_VALID=(\S+)", output)
    return {
        "returncode": proc.returncode,
        "decision": dec_m.group(1) if dec_m else None,
        "waiver_is_valid": val_m.group(1) if val_m else None,
        "output": output[-1000:],
    }


def run_generic_witness_replay(
    work: Path,
    prelude_text: str,
    types_body: str,
    funs_body: str,
    witness_snippet: str,
    env: dict[str, str],
    filename: str,
) -> dict[str, Any]:
    parts = [prelude_text.rstrip()]
    if types_body:
        parts.append(types_body)
    parts.append(funs_body)
    parts.append(witness_snippet.strip())
    replay_file = work / filename
    replay_file.write_text("\n\n".join(parts) + "\n", encoding="utf-8")
    proc = subprocess.run(
        ["lean", str(replay_file)],
        cwd=work,
        env=env,
        capture_output=True,
        text=True,
        timeout=120,
    )
    output = (proc.stdout + "\n" + proc.stderr).strip()
    val_m = re.search(r"WITNESS_VALUE=(\S+)", output)
    return {
        "returncode": proc.returncode,
        "value": val_m.group(1) if val_m else None,
        "output": output[-1000:],
    }


def run_targeted_mutant_verification(
    crate_dir: Path,
    prelude_path: Path,
    helper_paths: list[Path],
    spec_path: Path,
    spec_cfg: dict[str, Any],
    unmutated_funs_body: str,
    unmutated_witness: dict[str, Any] | None,
    env: dict[str, str],
) -> dict[str, Any]:
    rust_rel = spec_cfg["rust_rel"]
    target = spec_cfg["target"]
    replacement = spec_cfg["replacement"]
    extracted_def_name = spec_cfg["extracted_def"]
    target_theorem = spec_cfg["target_theorem"]
    unmutated_def = extract_lean_definition(unmutated_funs_body, extracted_def_name)

    with tempfile.TemporaryDirectory(prefix=f"gh-formal-mut-{spec_cfg['id']}-") as tmp:
        work = Path(tmp)
        try:
            rc, types_body, funs_body, extract_diag, mutation_diff = extract_crate_to_lean(
                crate_dir,
                work,
                env,
                mutation=(rust_rel, target, replacement),
            )
        except (RuntimeError, subprocess.TimeoutExpired) as exc:
            return {
                "id": spec_cfg["id"],
                "passed": False,
                "rust_source": rust_rel,
                "mutation": f"{target} -> {replacement}",
                "target_theorem": target_theorem,
                "extract_returncode": None,
                "lean_returncode": None,
                "errors": [str(exc)],
            }
        if rc != 0 or not funs_body:
            return {
                "id": spec_cfg["id"],
                "passed": False,
                "rust_source": rust_rel,
                "mutation": f"{target} -> {replacement}",
                "target_theorem": target_theorem,
                "extract_returncode": rc,
                "lean_returncode": None,
                "errors": [
                    f"mutant cargo-hax extraction failed (rc={rc}); extraction failure cannot kill mutant"
                ],
                "diagnostics": extract_diag[-4000:],
            }

        mutated_def = extract_lean_definition(funs_body, extracted_def_name)
        errors: list[str] = []
        if not mutated_def or mutated_def == unmutated_def:
            errors.append(
                f"mutated extraction did not change `{extracted_def_name}` definition"
            )

        prelude_text = prelude_path.read_text(encoding="utf-8")
        spec_text = spec_path.read_text(encoding="utf-8")
        thm_start, thm_end = find_theorem_span(spec_text, target_theorem)

        prefix_parts = [prelude_text.rstrip()]
        if types_body:
            prefix_parts.append(types_body)
        prefix_parts.append(funs_body)
        for helper_path in helper_paths:
            prefix_parts.append(helper_path.read_text(encoding="utf-8").rstrip())
        prefix_text = "\n\n".join(prefix_parts) + "\n\n"
        spec_offset = prefix_text.count("\n")
        full_text = prefix_text + spec_text.rstrip() + "\n"

        verify_file = work / "VerifyMutantContract.lean"
        verify_file.write_text(full_text, encoding="utf-8")
        try:
            lean_proc = subprocess.run(
                ["lean", str(verify_file)],
                cwd=work,
                env=env,
                capture_output=True,
                text=True,
                timeout=120,
            )
        except subprocess.TimeoutExpired:
            return {
                "id": spec_cfg["id"],
                "passed": False,
                "rust_source": rust_rel,
                "mutation": f"{target} -> {replacement}",
                "target_theorem": target_theorem,
                "extract_returncode": rc,
                "lean_returncode": None,
                "errors": ["mutant Lean verification timed out; timeout cannot kill mutant"],
            }

        lean_output = (lean_proc.stdout + "\n" + lean_proc.stderr).strip()
        error_lines = extract_error_lines(lean_output)
        target_global_start = spec_offset + thm_start
        target_global_end = spec_offset + thm_end
        target_theorem_errors = [
            {
                "spec_line": line_no - spec_offset,
                "file_line": line_no,
                "message": msg,
            }
            for line_no, msg in error_lines
            if target_global_start <= line_no <= target_global_end
        ]

        if lean_proc.returncode == 0:
            errors.append(
                f"mutant `{spec_cfg['id']}` unexpectedly passed original contract Lean verification"
            )
        if not target_theorem_errors:
            errors.append(
                f"original contract theorem `{target_theorem}` "
                f"({spec_path.name}:{thm_start}-{thm_end}) did not fail under mutant `{spec_cfg['id']}`"
            )

        if (
            not unmutated_witness
            or unmutated_witness.get("returncode") != 0
            or unmutated_witness.get("value") != spec_cfg["expected_unmutated"]
        ):
            errors.append(
                f"unmutated witness for `{spec_cfg['id']}` did not match expected "
                f"{spec_cfg['expected_unmutated']!r}: {unmutated_witness}"
            )

        witness_mutated = run_generic_witness_replay(
            work,
            prelude_text,
            types_body,
            funs_body,
            spec_cfg["witness_snippet"],
            env,
            "WitnessMutated.lean",
        )
        if (
            witness_mutated["returncode"] != 0
            or witness_mutated["value"] != spec_cfg["expected_mutated"]
        ):
            errors.append(
                f"mutated witness for `{spec_cfg['id']}` did not flip to "
                f"{spec_cfg['expected_mutated']!r}: {witness_mutated}"
            )

        return {
            "id": spec_cfg["id"],
            "passed": not errors,
            "rust_source": rust_rel,
            "mutation": f"{target} -> {replacement}",
            "mutation_diff": mutation_diff,
            "extracted_def": extracted_def_name,
            "target_theorem": target_theorem,
            "target_theorem_location": f"{spec_path.name}:{thm_start}-{thm_end}",
            "effective_lean_inputs": {
                "prelude": {
                    "path": str(prelude_path),
                    "sha256": sha256_file(prelude_path),
                },
                "spec": {
                    "path": str(spec_path),
                    "sha256": sha256_file(spec_path),
                },
            },
            "extract_returncode": rc,
            "lean_returncode": lean_proc.returncode,
            "target_theorem_errors": target_theorem_errors,
            "extracted_definition_changed": bool(mutated_def and mutated_def != unmutated_def),
            "unmutated_definition": unmutated_def,
            "mutated_definition": mutated_def,
            "witness_input": spec_cfg["witness_input"],
            "witness_unmutated": unmutated_witness,
            "witness_mutated": witness_mutated,
            "errors": errors,
            "diagnostics": lean_output[-4000:],
        }


def run_positive_verification(
    crate_dir: Path,
    prelude_path: Path,
    spec_paths: list[Path],
    required_theorems: tuple[str, ...],
    env: dict[str, str],
    targeted_specs: tuple[dict[str, Any], ...] = (),
) -> dict[str, Any]:
    with tempfile.TemporaryDirectory(prefix="gh-formal-pos-") as tmp:
        work = Path(tmp)
        rc, types_body, funs_body, extract_diag, _ = extract_crate_to_lean(
            crate_dir, work, env, mutate_verdict=False
        )
        if rc != 0 or not funs_body:
            return {
                "passed": False,
                "extract_returncode": rc,
                "lean_returncode": None,
                "probe_returncode": None,
                "theorems": [],
                "extracted_evaluate_waiver": "",
                "witness_unmutated": None,
                "errors": [f"cargo-hax extraction failed (rc={rc})"],
                "diagnostics": extract_diag[-4000:],
            }

        prelude_text = prelude_path.read_text(encoding="utf-8")
        parts = [prelude_text.rstrip()]
        if types_body:
            parts.append(types_body)
        parts.append(funs_body)
        for spec_path in spec_paths:
            parts.append(spec_path.read_text(encoding="utf-8").rstrip())
        verify_file = work / "VerifyGateHouseKernels.lean"
        verify_file.write_text("\n\n".join(parts) + "\n", encoding="utf-8")

        lean_proc = subprocess.run(
            ["lean", str(verify_file)],
            cwd=work,
            env=env,
            capture_output=True,
            text=True,
            timeout=120,
        )
        lean_output = (lean_proc.stdout + "\n" + lean_proc.stderr).strip()
        theorems, errors = verify_theorems_and_axioms(
            lean_output, lean_proc.returncode, required_theorems
        )

        # Verify the independent counterexample probe ALSO passes on unmutated source.
        probe_parts = [prelude_text.rstrip()]
        if types_body:
            probe_parts.append(types_body)
        probe_parts.append(funs_body)
        probe_parts.append(MUTANT_COUNTEREXAMPLE_PROBE.strip())
        probe_file = work / "VerifyProbeUnmutated.lean"
        probe_file.write_text("\n\n".join(probe_parts) + "\n", encoding="utf-8")
        probe_proc = subprocess.run(
            ["lean", str(probe_file)],
            cwd=work,
            env=env,
            capture_output=True,
            text=True,
            timeout=120,
        )
        if probe_proc.returncode != 0:
            errors.append(
                f"unmutated counterexample probe failed unexpectedly (rc={probe_proc.returncode})"
            )

        witness_unmutated = run_witness_replay(
            work, prelude_text, types_body, funs_body, env, "WitnessUnmutated.lean"
        )
        if (
            witness_unmutated["returncode"] != 0
            or witness_unmutated["decision"] != "Expired"
            or witness_unmutated["waiver_is_valid"] != "false"
        ):
            errors.append(
                f"unmutated witness replay unexpected result: {witness_unmutated}"
            )

        targeted_unmutated_witnesses: dict[str, dict[str, Any]] = {}
        for spec_cfg in targeted_specs:
            tw = run_generic_witness_replay(
                work,
                prelude_text,
                types_body,
                funs_body,
                spec_cfg["witness_snippet"],
                env,
                f"WitnessUnmutated_{spec_cfg['id']}.lean",
            )
            targeted_unmutated_witnesses[spec_cfg["id"]] = tw
            if tw["returncode"] != 0 or tw["value"] != spec_cfg["expected_unmutated"]:
                errors.append(
                    f"unmutated witness replay for `{spec_cfg['id']}` unexpected result: {tw}"
                )

        return {
            "passed": not errors and all(t["verified"] for t in theorems),
            "extract_returncode": rc,
            "lean_returncode": lean_proc.returncode,
            "probe_returncode": probe_proc.returncode,
            "theorems": theorems,
            "extracted_funs_body": funs_body,
            "extracted_evaluate_waiver": extract_lean_definition(
                funs_body, "verdict.evaluate_waiver"
            ),
            "witness_unmutated": witness_unmutated,
            "targeted_unmutated_witnesses": targeted_unmutated_witnesses,
            "errors": errors,
            "diagnostics": lean_output[-4000:],
        }


def run_mutant_verification(
    crate_dir: Path,
    prelude_path: Path,
    verdict_spec_path: Path,
    unmutated_eval_def: str,
    unmutated_witness: dict[str, Any] | None,
    env: dict[str, str],
) -> dict[str, Any]:
    with tempfile.TemporaryDirectory(prefix="gh-formal-mut-") as tmp:
        work = Path(tmp)
        try:
            rc, types_body, funs_body, extract_diag, mutation_diff = extract_crate_to_lean(
                crate_dir, work, env, mutate_verdict=True
            )
        except RuntimeError as exc:
            return {
                "passed": False,
                "mutation": f"{MUTANT_TARGET} -> {MUTANT_REPLACEMENT}",
                "target_theorem": MUTANT_TARGET_THEOREM,
                "extract_returncode": None,
                "lean_returncode": None,
                "errors": [str(exc)],
            }
        if rc != 0 or not funs_body:
            return {
                "passed": False,
                "mutation": f"{MUTANT_TARGET} -> {MUTANT_REPLACEMENT}",
                "target_theorem": MUTANT_TARGET_THEOREM,
                "extract_returncode": rc,
                "lean_returncode": None,
                "errors": [f"mutant cargo-hax extraction failed (rc={rc}); extraction failure cannot kill mutant"],
                "diagnostics": extract_diag[-4000:],
            }

        mutated_eval_def = extract_lean_definition(funs_body, "verdict.evaluate_waiver")
        errors: list[str] = []
        if not mutated_eval_def or mutated_eval_def == unmutated_eval_def:
            errors.append(
                "mutated extraction did not change `verdict.evaluate_waiver` definition"
            )

        prelude_text = prelude_path.read_text(encoding="utf-8")
        verdict_spec_text = verdict_spec_path.read_text(encoding="utf-8")
        thm_start, thm_end = find_theorem_span(verdict_spec_text, MUTANT_TARGET_THEOREM)

        # Assemble unmodified original VerdictSpec.lean (NO extra probe) so failure
        # must come from the original contract theorem itself.
        prefix_parts = [prelude_text.rstrip()]
        if types_body:
            prefix_parts.append(types_body)
        prefix_parts.append(funs_body)
        prefix_text = "\n\n".join(prefix_parts) + "\n\n"
        spec_offset = prefix_text.count("\n")
        full_text = prefix_text + verdict_spec_text.rstrip() + "\n"

        verify_file = work / "VerifyMutantContract.lean"
        verify_file.write_text(full_text, encoding="utf-8")
        lean_proc = subprocess.run(
            ["lean", str(verify_file)],
            cwd=work,
            env=env,
            capture_output=True,
            text=True,
            timeout=120,
        )
        lean_output = (lean_proc.stdout + "\n" + lean_proc.stderr).strip()
        error_lines = extract_error_lines(lean_output)

        target_global_start = spec_offset + thm_start
        target_global_end = spec_offset + thm_end
        target_theorem_errors = [
            {
                "spec_line": line_no - spec_offset,
                "file_line": line_no,
                "message": msg,
            }
            for line_no, msg in error_lines
            if target_global_start <= line_no <= target_global_end
        ]

        if lean_proc.returncode == 0:
            errors.append("mutant unexpectedly passed original contract Lean verification")
        if not target_theorem_errors:
            errors.append(
                f"original contract theorem `{MUTANT_TARGET_THEOREM}` "
                f"(VerdictSpec.lean:{thm_start}-{thm_end}) did not fail under mutant"
            )

        witness_mutated = run_witness_replay(
            work, prelude_text, types_body, funs_body, env, "WitnessMutated.lean"
        )
        if (
            witness_mutated["returncode"] != 0
            or witness_mutated["decision"] != "Valid"
            or witness_mutated["waiver_is_valid"] != "true"
        ):
            errors.append(
                f"mutated witness replay did not exhibit Valid/true divergence: {witness_mutated}"
            )

        return {
            "passed": not errors,
            "mutation": f"{MUTANT_TARGET} -> {MUTANT_REPLACEMENT}",
            "mutation_diff": mutation_diff,
            "target_theorem": MUTANT_TARGET_THEOREM,
            "target_theorem_location": f"{verdict_spec_path.name}:{thm_start}-{thm_end}",
            "effective_lean_inputs": {
                "prelude": {
                    "path": str(prelude_path),
                    "sha256": sha256_file(prelude_path),
                },
                "verdict_spec": {
                    "path": str(verdict_spec_path),
                    "sha256": sha256_file(verdict_spec_path),
                },
            },
            "extract_returncode": rc,
            "lean_returncode": lean_proc.returncode,
            "target_theorem_errors": target_theorem_errors,
            "extracted_definition_changed": bool(
                mutated_eval_def and mutated_eval_def != unmutated_eval_def
            ),
            "unmutated_definition": unmutated_eval_def,
            "mutated_definition": mutated_eval_def,
            "witness_input": {
                "revoked": False,
                "scope_matches": True,
                "self_approved": False,
                "now": [100, 1],
                "expires": [100, 1],
            },
            "witness_unmutated": unmutated_witness,
            "witness_mutated": witness_mutated,
            "replay_command": (
                "python3 tools/formal/verify_gatehouse_kernels.py "
                f"--crate-dir {crate_dir}"
            ),
            "errors": errors,
            "diagnostics": lean_output[-4000:],
        }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--crate-dir",
        type=Path,
        default=DEFAULT_CRATE_DIR,
        help="Path to the verified-kernels Cargo crate directory",
    )
    parser.add_argument(
        "--tools-dir",
        type=Path,
        default=None,
        help="Explicit directory containing cargo-hax and lean-4.36.0-linux (or set RUST_LEAN_TOOLS_DIR)",
    )
    parser.add_argument(
        "--baseline-dir",
        type=Path,
        default=None,
        help="Independent read-only trusted baseline crate directory",
    )
    parser.add_argument(
        "--baseline-git-ref",
        type=str,
        default=None,
        help="Independent trusted Git ref/SHA from which to export the baseline contract",
    )
    parser.add_argument(
        "--approved-contract-dir",
        type=Path,
        default=None,
        help="Optional independently approved contract crate directory for additive obligations",
    )
    parser.add_argument(
        "--ci",
        action="store_true",
        help="Enforce CI fail-closed mode (forbids --skip-mutant-check)",
    )
    parser.add_argument(
        "--skip-mutant-check",
        action="store_true",
        help="Local debugging only: skips mutant check and prevents overall pass",
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=None,
        help="Optional path to write the JSON report",
    )
    args = parser.parse_args(argv)

    ci_mode = is_ci_environment(args.ci)
    if args.skip_mutant_check and ci_mode:
        sys.stderr.write("error: --skip-mutant-check is forbidden in CI mode\n")
        return 2
    if args.baseline_dir is not None and args.baseline_git_ref is not None:
        sys.stderr.write("error: specify at most one of --baseline-dir or --baseline-git-ref\n")
        return 2
    if ci_mode and args.baseline_dir is None and args.baseline_git_ref is None:
        sys.stderr.write(
            "error: independent baseline required in CI mode (--baseline-dir or --baseline-git-ref)\n"
        )
        return 2

    crate_dir = args.crate_dir.resolve()
    if args.approved_contract_dir is not None and paths_refer_to_same_target(
        args.approved_contract_dir, crate_dir
    ):
        sys.stderr.write(
            "error: --approved-contract-dir must be independent of candidate crate directory\n"
        )
        return 2

    proofs_dir = crate_dir / "proofs"
    contract_path = proofs_dir / "formal-contract.toml"
    contract = load_contract(contract_path)
    required_theorems = tuple(t["name"] for t in contract["theorems"])

    effective_lean = resolve_effective_lean_inputs(crate_dir, contract)
    prelude_path = effective_lean["prelude_path"]
    spec_paths = effective_lean["helper_paths"] + effective_lean["spec_paths"]
    verdict_spec = effective_lean["verdict_spec_path"]
    spec_path_by_rel = dict(zip(effective_lean["specs_rel"], effective_lean["spec_paths"]))
    active_targeted_mutants = tuple(
        cfg
        for cfg in TARGETED_MUTANT_SPECS
        if cfg["spec_rel"] in spec_path_by_rel and (crate_dir / cfg["rust_rel"]).is_file()
    )

    env, tool_info = build_hax_env(args.tools_dir)

    baseline_audit: dict[str, Any] | None = None
    baseline_provenance: dict[str, Any] | None = None
    with tempfile.TemporaryDirectory(prefix="gh-formal-base-") as base_tmp:
        baseline_crate: Path | None = None
        if args.baseline_dir is not None:
            baseline_crate = args.baseline_dir.resolve()
            if paths_refer_to_same_target(baseline_crate, crate_dir):
                raise RuntimeError(
                    "baseline directory must be independent of candidate crate directory"
                )
            baseline_provenance = {
                "source": "directory",
                "path": str(baseline_crate),
            }
        elif args.baseline_git_ref is not None:
            baseline_crate, base_sha = extract_git_baseline_crate(
                REPO_ROOT, args.baseline_git_ref, Path(base_tmp)
            )
            baseline_provenance = {
                "source": "git-ref",
                "ref": args.baseline_git_ref,
                "commit_sha": base_sha,
            }

        if baseline_crate is not None:
            baseline_audit = audit_contract_against_baseline(
                crate_dir,
                baseline_crate,
                args.approved_contract_dir.resolve() if args.approved_contract_dir else None,
            )

    pos = run_positive_verification(
        crate_dir,
        prelude_path,
        spec_paths,
        required_theorems,
        env,
        targeted_specs=active_targeted_mutants,
    )
    mutant_checks: list[dict[str, Any]] = []
    if args.skip_mutant_check:
        mutant = {
            "id": "waiver_expiry",
            "passed": False,
            "skipped": True,
            "errors": [
                "mutant check skipped (--skip-mutant-check); overall PASS cannot be issued"
            ],
        }
        mutant_checks.append(mutant)
    elif pos["passed"]:
        mutant = run_mutant_verification(
            crate_dir,
            prelude_path,
            verdict_spec,
            pos["extracted_evaluate_waiver"],
            pos["witness_unmutated"],
            env,
        )
        mutant["id"] = "waiver_expiry"
        mutant_checks.append(mutant)
        for spec_cfg in active_targeted_mutants:
            extra_res = run_targeted_mutant_verification(
                crate_dir,
                prelude_path,
                effective_lean["helper_paths"],
                spec_path_by_rel[spec_cfg["spec_rel"]],
                spec_cfg,
                pos["extracted_funs_body"],
                pos.get("targeted_unmutated_witnesses", {}).get(spec_cfg["id"]),
                env,
            )
            mutant_checks.append(extra_res)
    else:
        mutant = {
            "id": "waiver_expiry",
            "passed": False,
            "skipped": False,
            "errors": [
                "mutant check not executed because unmutated positive verification failed"
            ],
        }
        mutant_checks.append(mutant)

    expected_mutant_ids, missing_mutant_ids, mutant_coverage_errors = reconcile_mutant_coverage(
        effective_lean["specs_rel"], mutant_checks
    )

    all_errors = list(pos["errors"])
    if ci_mode and baseline_audit is None:
        all_errors.append("CI mode requires an independent baseline audit")
    if baseline_audit is not None:
        all_errors.extend(baseline_audit["violations"])
    for m_res in mutant_checks:
        all_errors.extend(m_res["errors"])
    all_errors.extend(mutant_coverage_errors)

    baseline_ok = (
        baseline_audit is not None and baseline_audit["passed"]
        if ci_mode
        else (baseline_audit is None or baseline_audit["passed"])
    )
    all_mutants_passed = (
        bool(mutant_checks)
        and not missing_mutant_ids
        and all(m["passed"] for m in mutant_checks)
    )
    overall_passed = (
        pos["passed"]
        and all_mutants_passed
        and baseline_ok
        and not all_errors
    )
    verified_count = (
        sum(1 for t in pos["theorems"] if t["verified"]) if overall_passed else 0
    )

    spec_helpers_sha = effective_lean["helper_hashes"].get(
        "proofs/SpecHelpers.lean",
        next(iter(effective_lean["helper_hashes"].values()), None),
    )
    comparison_spec_sha = effective_lean["spec_hashes"].get(
        "proofs/ComparisonSpec.lean"
    )
    policy_spec_sha = effective_lean["spec_hashes"].get("proofs/PolicySpec.lean")
    ratchet_spec_sha = effective_lean["spec_hashes"].get("proofs/RatchetSpec.lean")
    lease_spec_sha = effective_lean["spec_hashes"].get("proofs/LeaseSpec.lean")
    adapter_spec_sha = effective_lean["spec_hashes"].get("proofs/AdapterSpec.lean")
    rust_sources = {
        p.relative_to(crate_dir).as_posix(): sha256_file(p)
        for p in sorted((crate_dir / "src").glob("*.rs"))
    }
    payload = {
        "schema": "gatehouse-formal-kernels/v2",
        "passed": overall_passed,
        "ci_mode": ci_mode,
        "crate": "gatehouse-verified-kernels",
        "allowed_kernel_axioms": sorted(ALLOWED_KERNEL_AXIOMS),
        "tools": tool_info,
        "inputs": {
            "contract_sha256": sha256_file(contract_path),
            "cargo_toml_sha256": sha256_file(crate_dir / "Cargo.toml"),
            "lib_rs_sha256": sha256_file(crate_dir / "src" / "lib.rs"),
            "comparison_rs_sha256": sha256_file(crate_dir / "src" / "comparison.rs"),
            "verdict_rs_sha256": sha256_file(crate_dir / "src" / "verdict.rs"),
            "policy_rs_sha256": rust_sources.get("src/policy.rs"),
            "ratchet_rs_sha256": rust_sources.get("src/ratchet.rs"),
            "lease_rs_sha256": rust_sources.get("src/lease.rs"),
            "adapter_rs_sha256": rust_sources.get("src/adapter.rs"),
            "rust_sources": rust_sources,
            "prelude_lean_sha256": effective_lean["prelude_sha256"],
            "spec_helpers_lean_sha256": spec_helpers_sha,
            "comparison_spec_lean_sha256": comparison_spec_sha,
            "verdict_spec_lean_sha256": effective_lean["spec_hashes"][
                effective_lean["verdict_spec_rel"]
            ],
            "policy_spec_lean_sha256": policy_spec_sha,
            "ratchet_spec_lean_sha256": ratchet_spec_sha,
            "lease_spec_lean_sha256": lease_spec_sha,
            "adapter_spec_lean_sha256": adapter_spec_sha,
            "effective_lean_inputs": effective_lean["manifest"],
        },
        "baseline_provenance": baseline_provenance,
        "baseline_audit": baseline_audit,
        "summary": {
            "required_theorems": len(required_theorems),
            "verified_theorems": verified_count,
            "mutant_blocked": all_mutants_passed,
            "expected_mutant_ids": expected_mutant_ids,
            "missing_mutant_ids": missing_mutant_ids,
            "mutants_total": len(mutant_checks),
            "mutants_killed": sum(1 for m in mutant_checks if m["passed"]),
            "error_count": len(all_errors),
        },
        "theorems": pos["theorems"],
        "mutant_check": mutant,
        "mutant_checks": mutant_checks,
        "errors": all_errors,
    }

    rendered = json.dumps(payload, indent=2, ensure_ascii=False) + "\n"
    if args.output is not None:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered, encoding="utf-8")
    sys.stdout.write(rendered)
    return 0 if overall_passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
