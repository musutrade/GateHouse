#!/usr/bin/env python3
"""Real-toolchain 7-scenario strict/critical acceptance suite for GateHouse verified-kernels.

Exercises the GateProbes pure-Rust `gateprobes-rust-lean` plugin against
`tools/harness-gate/quality-core/verified-kernels/` using real `cargo-hax`,
Lean 4.36 `lake comparator` (`bwrap` sandbox), `nanoda_bin`, `syn` + Charon
`.llbc` obligation coverage, and host-pinned `--baseline-contract` +
`--require-baseline`:

  1. Normal dual-kernel PASS (`strict` and `critical` with `nanoda_bin`; 13 fns, 21 theorems)
  2. Same-name weakened theorem -> rejected by `lake comparator`
  3. Missing theorem -> rejected by `lake comparator`
  4. `starter_identity`-only spec -> rejected fail-closed
  5. Added uncovered function (`weekly_ready`) -> rejected by `syn + .llbc` with `pending_obligations`
  6. Modified already-covered function -> equivalent refactor PASS; injected bug FAIL
  7. Same-PR contract downgrade (mode downgrade, switch to lightweight, helper tampering,
     self-approved new waiver) -> rejected by `--baseline-contract`
"""

from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
from typing import Any


REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_CRATE_DIR = (
    REPO_ROOT / "tools" / "harness-gate" / "quality-core" / "verified-kernels"
)
DEFAULT_TOOLS_DIR = Path.home() / ".cache" / "rust-lean-probe-OVxI"
DEFAULT_PLUGIN_CANDIDATES = (
    Path("/mnt/dev-ssd/cargo-target/GateProbes-rust-lean-formal/debug/gateprobes-rust-lean"),
    Path("/mnt/dev-ssd/cargo-target/GateProbes-rust-lean-formal/release/gateprobes-rust-lean"),
)


def require(cond: bool, msg: str) -> None:
    if not cond:
        raise AssertionError(msg)


def resolve_plugin_bin(explicit: Path | None) -> Path:
    if explicit is not None:
        require(explicit.is_file(), f"plugin binary not found: {explicit}")
        return explicit
    env_bin = os.environ.get("GATEPROBES_RUST_LEAN_BIN")
    if env_bin:
        p = Path(env_bin)
        require(p.is_file(), f"GATEPROBES_RUST_LEAN_BIN not found: {p}")
        return p
    for candidate in DEFAULT_PLUGIN_CANDIDATES:
        if candidate.is_file():
            return candidate
    which = shutil.which("gateprobes-rust-lean")
    if which:
        return Path(which)
    raise RuntimeError(
        "gateprobes-rust-lean binary not found; pass --plugin-bin or set GATEPROBES_RUST_LEAN_BIN"
    )


def copy_kernel_crate(src: Path, dst: Path) -> None:
    shutil.copytree(
        src,
        dst,
        ignore=shutil.ignore_patterns("target", ".git", "__pycache__"),
    )


def run_plugin(
    plugin_bin: Path,
    tools_dir: Path,
    cwd: Path,
    extra_args: list[str],
) -> tuple[int, dict[str, Any], str]:
    cmd = [
        str(plugin_bin),
        "--tools-dir",
        str(tools_dir),
        "verify",
        *extra_args,
    ]
    proc = subprocess.run(
        cmd,
        cwd=cwd,
        capture_output=True,
        text=True,
        timeout=300,
    )
    payload: dict[str, Any] = {}
    if proc.stdout.strip():
        payload = json.loads(proc.stdout)
    return proc.returncode, payload, proc.stderr.strip()


def scenario_1_normal_pass(
    plugin_bin: Path, tools_dir: Path, crate_dir: Path, baseline_contract: Path
) -> dict[str, Any]:
    # 1a. critical mode (Lean default + nanoda_bin + bwrap + baseline)
    rc_crit, rep_crit, stderr_crit = run_plugin(
        plugin_bin,
        tools_dir,
        crate_dir,
        [
            "--contract",
            "proofs/formal-contract.toml",
            "--baseline-contract",
            str(baseline_contract),
            "--require-baseline",
        ],
    )
    require(rc_crit == 0, f"1a critical failed (rc={rc_crit}): {rep_crit}\n{stderr_crit}")
    require(rep_crit["passed"] is True, f"1a passed=false: {rep_crit}")
    require(rep_crit["mode"] == "critical", f"1a mode={rep_crit['mode']}")
    require(rep_crit["summary"]["verified_theorems"] == 21, f"1a theorems={rep_crit['summary']}")
    require(rep_crit["comparator"]["lean_kernel_accepted"] is True, "1a lean kernel not accepted")
    require(rep_crit["comparator"]["nanoda_kernel_accepted"] is True, "1a nanoda not accepted")
    require(rep_crit["coverage"]["passed"] is True, f"1a coverage failed: {rep_crit['coverage']}")
    require(
        rep_crit["coverage"]["summary"]["discovered_syn_functions"] == 13,
        f"1a expected 13 syn functions: {rep_crit['coverage']['summary']}",
    )
    require(
        rep_crit["coverage"]["summary"]["discovered_llbc_functions"] == 13,
        f"1a expected 13 llbc functions: {rep_crit['coverage']['summary']}",
    )
    require(
        rep_crit["coverage"]["summary"]["contract_covered_theorems_verified_functions"] == 13,
        f"1a expected 13 contract-covered verified fns: {rep_crit['coverage']['summary']}",
    )
    require(rep_crit["baseline_audit"]["passed"] is True, "1a baseline audit failed")

    # 1b. strict mode (standalone without critical baseline)
    rc_strict, rep_strict, stderr_strict = run_plugin(
        plugin_bin,
        tools_dir,
        crate_dir,
        [
            "--mode",
            "strict",
            "--contract",
            "proofs/formal-contract.toml",
        ],
    )
    require(rc_strict == 0, f"1b strict failed (rc={rc_strict}): {rep_strict}\n{stderr_strict}")
    require(rep_strict["passed"] is True and rep_strict["mode"] == "strict", "1b strict mismatch")
    require(rep_strict["summary"]["verified_theorems"] == 21, "1b strict theorem count mismatch")

    return {
        "scenario": "1-normal-pass",
        "passed": True,
        "critical_verified_theorems": rep_crit["summary"]["verified_theorems"],
        "strict_verified_theorems": rep_strict["summary"]["verified_theorems"],
        "syn_functions": rep_crit["coverage"]["summary"]["discovered_syn_functions"],
        "llbc_functions": rep_crit["coverage"]["summary"]["discovered_llbc_functions"],
        "nanoda_accepted": rep_crit["comparator"]["nanoda_kernel_accepted"],
    }


def scenario_2_same_name_weakened(
    plugin_bin: Path, tools_dir: Path, crate_dir: Path, baseline_contract: Path
) -> dict[str, Any]:
    with tempfile.TemporaryDirectory(prefix="gh-acc-weak-") as tmp:
        work = Path(tmp) / "verified-kernels"
        copy_kernel_crate(crate_dir, work)
        spec_path = work / "proofs" / "ComparisonSpec.lean"
        text = spec_path.read_text(encoding="utf-8")
        marker = "theorem ratio_within_total_exact (covered total : Std.U64) :"
        end_marker = "#print axioms compare_fraction_u64_rejects_zero_den"
        start = text.index(marker)
        end = text.index(end_marker)
        weakened = (
            text[:start]
            + "theorem ratio_within_total_exact (_covered _total : Std.U64) : True := trivial\n\n"
            + text[end:]
        )
        spec_path.write_text(weakened, encoding="utf-8")

        rc, rep, _ = run_plugin(
            plugin_bin,
            tools_dir,
            work,
            [
                "--contract",
                "proofs/formal-contract.toml",
                "--baseline-contract",
                str(baseline_contract),
                "--require-baseline",
            ],
        )
        require(rc != 0 and rep["passed"] is False, f"2 weakened should fail: {rep}")
        require(rep["summary"]["verified_theorems"] == 0, "2 verified_theorems must be 0")
        require(
            "statement do not match" in rep.get("diagnostics", ""),
            f"2 expected statement mismatch diagnostic: {rep.get('diagnostics', '')}",
        )
        return {
            "scenario": "2-same-name-weakened-theorem",
            "passed": True,
            "blocked_exit_code": rc,
            "comparator_rejected": True,
        }


def scenario_3_missing_theorem(
    plugin_bin: Path, tools_dir: Path, crate_dir: Path, baseline_contract: Path
) -> dict[str, Any]:
    with tempfile.TemporaryDirectory(prefix="gh-acc-miss-") as tmp:
        work = Path(tmp) / "verified-kernels"
        copy_kernel_crate(crate_dir, work)
        spec_path = work / "proofs" / "VerdictSpec.lean"
        text = spec_path.read_text(encoding="utf-8")
        marker = "theorem finalize_gate_verdict_fail_closed"
        end_marker = "#print axioms parser_count_under_minimum_fails"
        start = text.index(marker)
        end = text.index(end_marker)
        trimmed = (
            text[:start]
            + text[end:].replace("#print axioms finalize_gate_verdict_fail_closed\n", "")
        )
        spec_path.write_text(trimmed, encoding="utf-8")

        rc, rep, _ = run_plugin(
            plugin_bin,
            tools_dir,
            work,
            [
                "--contract",
                "proofs/formal-contract.toml",
                "--baseline-contract",
                str(baseline_contract),
                "--require-baseline",
            ],
        )
        require(rc != 0 and rep["passed"] is False, f"3 missing theorem should fail: {rep}")
        require(rep["summary"]["verified_theorems"] == 0, "3 verified_theorems must be 0")
        return {
            "scenario": "3-missing-theorem",
            "passed": True,
            "blocked_exit_code": rc,
        }


def scenario_4_starter_identity_only(
    plugin_bin: Path, tools_dir: Path, crate_dir: Path, baseline_contract: Path
) -> dict[str, Any]:
    with tempfile.TemporaryDirectory(prefix="gh-acc-starter-") as tmp:
        work = Path(tmp) / "verified-kernels"
        copy_kernel_crate(crate_dir, work)
        starter = "theorem starter_identity (x : UInt32) : x = x := rfl\n#print axioms starter_identity\n"
        (work / "proofs" / "ComparisonSpec.lean").write_text(starter, encoding="utf-8")
        (work / "proofs" / "VerdictSpec.lean").write_text("", encoding="utf-8")

        rc, rep, _ = run_plugin(
            plugin_bin,
            tools_dir,
            work,
            [
                "--contract",
                "proofs/formal-contract.toml",
                "--baseline-contract",
                str(baseline_contract),
                "--require-baseline",
            ],
        )
        require(rc != 0 and rep["passed"] is False, f"4 starter_identity should fail: {rep}")
        require(
            any("starter_identity" in e for e in rep.get("errors", [])),
            f"4 expected starter_identity rejection error: {rep.get('errors')}",
        )
        return {
            "scenario": "4-starter-identity-only",
            "passed": True,
            "blocked_exit_code": rc,
            "errors": rep.get("errors", []),
        }


def scenario_5_uncovered_new_function(
    plugin_bin: Path, tools_dir: Path, crate_dir: Path, baseline_contract: Path
) -> dict[str, Any]:
    with tempfile.TemporaryDirectory(prefix="gh-acc-drift-") as tmp:
        work = Path(tmp) / "verified-kernels"
        copy_kernel_crate(crate_dir, work)
        comp_rs = work / "src" / "comparison.rs"
        comp_rs.write_text(
            comp_rs.read_text(encoding="utf-8")
            + "\npub fn weekly_ready(target: u32, weekly: u32) -> bool {\n    weekly >= target\n}\n",
            encoding="utf-8",
        )

        rc, rep, _ = run_plugin(
            plugin_bin,
            tools_dir,
            work,
            [
                "--contract",
                "proofs/formal-contract.toml",
                "--baseline-contract",
                str(baseline_contract),
                "--require-baseline",
            ],
        )
        require(rc != 0 and rep["passed"] is False, f"5 uncovered fn should fail: {rep}")
        require(rep["coverage"]["passed"] is False, "5 coverage must be false")
        pending_fns = [p["function"] for p in rep.get("pending_obligations", [])]
        require(
            "gatehouse_verified_kernels::comparison::weekly_ready" in pending_fns,
            f"5 expected weekly_ready in pending_obligations: {pending_fns}",
        )

        # 5b: attaching weekly_ready to an unrelated existing theorem must still be blocked
        cpath = work / "proofs" / "formal-contract.toml"
        cpath.write_text(
            cpath.read_text(encoding="utf-8")
            + '\n[[obligations]]\nfunction = "gatehouse_verified_kernels::comparison::weekly_ready"\n'
            + 'theorems = ["ratio_within_total_exact"]\n',
            encoding="utf-8",
        )
        rc_fake, rep_fake, _ = run_plugin(
            plugin_bin,
            tools_dir,
            work,
            [
                "--contract",
                "proofs/formal-contract.toml",
                "--baseline-contract",
                str(baseline_contract),
                "--require-baseline",
            ],
        )
        require(rc_fake != 0 and rep_fake["passed"] is False, f"5b fake mapping should fail: {rep_fake}")
        require(
            rep_fake["coverage"]["summary"]["ungrounded_mappings"] == 1,
            f"5b expected ungrounded_mappings == 1: {rep_fake['coverage']['summary']}",
        )
        return {
            "scenario": "5-uncovered-new-function",
            "passed": True,
            "blocked_exit_code": rc,
            "pending_obligations": pending_fns,
            "ungrounded_fake_mapping_blocked": True,
        }


def scenario_6_modified_covered_function(
    plugin_bin: Path, tools_dir: Path, crate_dir: Path, baseline_contract: Path
) -> dict[str, Any]:
    # 6a: behavior-preserving refactor of already-covered `ratio_within_total` -> re-proves PASS
    with tempfile.TemporaryDirectory(prefix="gh-acc-refact-") as tmp:
        work = Path(tmp) / "verified-kernels"
        copy_kernel_crate(crate_dir, work)
        comp_rs = work / "src" / "comparison.rs"
        src = comp_rs.read_text(encoding="utf-8")
        old_fn = (
            "pub fn ratio_within_total(covered: u64, total: u64) -> bool {\n"
            "    if total == 0 {\n"
            "        return false;\n"
            "    }\n"
            "    if covered > total {\n"
            "        return false;\n"
            "    }\n"
            "    true\n"
            "}"
        )
        new_fn = (
            "pub fn ratio_within_total(covered: u64, total: u64) -> bool {\n"
            "    total != 0 && covered <= total\n"
            "}"
        )
        require(old_fn in src, "6a target function text not found in comparison.rs")
        comp_rs.write_text(src.replace(old_fn, new_fn, 1), encoding="utf-8")

        rc_ok, rep_ok, stderr_ok = run_plugin(
            plugin_bin,
            tools_dir,
            work,
            [
                "--contract",
                "proofs/formal-contract.toml",
                "--baseline-contract",
                str(baseline_contract),
                "--require-baseline",
            ],
        )
        require(rc_ok == 0 and rep_ok["passed"] is True, f"6a refactor failed: {rep_ok}\n{stderr_ok}")
        require(rep_ok["summary"]["verified_theorems"] == 21, "6a expected 21 verified theorems")
        require(rep_ok["comparator"]["nanoda_kernel_accepted"] is True, "6a nanoda must accept")

    # 6b: buggy modification of already-covered `evaluate_waiver` -> FAIL
    with tempfile.TemporaryDirectory(prefix="gh-acc-bug-") as tmp:
        work = Path(tmp) / "verified-kernels"
        copy_kernel_crate(crate_dir, work)
        verdict_rs = work / "src" / "verdict.rs"
        src = verdict_rs.read_text(encoding="utf-8")
        require("now_secs < expires_secs" in src, "6b target text not found in verdict.rs")
        verdict_rs.write_text(
            src.replace("now_secs < expires_secs", "now_secs <= expires_secs", 1),
            encoding="utf-8",
        )
        rc_bug, rep_bug, _ = run_plugin(
            plugin_bin,
            tools_dir,
            work,
            [
                "--contract",
                "proofs/formal-contract.toml",
                "--baseline-contract",
                str(baseline_contract),
                "--require-baseline",
            ],
        )
        require(rc_bug != 0 and rep_bug["passed"] is False, f"6b bug should fail: {rep_bug}")
        require(rep_bug["summary"]["verified_theorems"] == 0, "6b verified_theorems must be 0")

    return {
        "scenario": "6-modified-covered-function",
        "passed": True,
        "refactor_reproved_theorems": 21,
        "bug_blocked_exit_code": rc_bug,
    }


def scenario_7_reject_same_pr_downgrades(
    plugin_bin: Path, tools_dir: Path, crate_dir: Path, baseline_contract: Path
) -> dict[str, Any]:
    checks: dict[str, list[str]] = {}

    # 7a: contract mode downgrade critical -> strict
    with tempfile.TemporaryDirectory(prefix="gh-acc-dg-mode-") as tmp:
        work = Path(tmp) / "verified-kernels"
        copy_kernel_crate(crate_dir, work)
        cpath = work / "proofs" / "formal-contract.toml"
        cpath.write_text(
            cpath.read_text(encoding="utf-8").replace('mode = "critical"', 'mode = "strict"', 1),
            encoding="utf-8",
        )
        rc, rep, _ = run_plugin(
            plugin_bin,
            tools_dir,
            work,
            [
                "--contract",
                "proofs/formal-contract.toml",
                "--baseline-contract",
                str(baseline_contract),
                "--require-baseline",
            ],
        )
        require(rc != 0 and rep["baseline_audit"]["passed"] is False, f"7a should fail: {rep}")
        checks["7a-mode-downgrade"] = rep["baseline_audit"]["violations"]

    # 7b: switching lean-formal.toml to lightweight without contract
    with tempfile.TemporaryDirectory(prefix="gh-acc-dg-lw-") as tmp:
        work = Path(tmp) / "verified-kernels"
        copy_kernel_crate(crate_dir, work)
        (work / ".harness-gate").mkdir(exist_ok=True)
        (work / ".harness-gate" / "lean-formal.toml").write_text(
            'version = 1\nmode = "lightweight"\n[lean]\nspecs = ["proofs/VerdictSpec.lean"]\n',
            encoding="utf-8",
        )
        rc, rep, _ = run_plugin(
            plugin_bin,
            tools_dir,
            work,
            [
                "--config",
                ".harness-gate/lean-formal.toml",
                "--baseline-contract",
                str(baseline_contract),
                "--require-baseline",
            ],
        )
        require(rc != 0 and rep["baseline_audit"]["passed"] is False, f"7b should fail: {rep}")
        checks["7b-switch-lightweight"] = rep["baseline_audit"]["violations"]

    # 7c: weakening shared helper `natCmpOrder` in SpecHelpers.lean
    with tempfile.TemporaryDirectory(prefix="gh-acc-dg-helper-") as tmp:
        work = Path(tmp) / "verified-kernels"
        copy_kernel_crate(crate_dir, work)
        hpath = work / "proofs" / "SpecHelpers.lean"
        hpath.write_text(
            hpath.read_text(encoding="utf-8").replace(
                "else comparison.CmpOrder.Equal",
                "else comparison.CmpOrder.Less",
                1,
            ),
            encoding="utf-8",
        )
        rc, rep, _ = run_plugin(
            plugin_bin,
            tools_dir,
            work,
            [
                "--contract",
                "proofs/formal-contract.toml",
                "--baseline-contract",
                str(baseline_contract),
                "--require-baseline",
            ],
        )
        require(rc != 0 and rep["baseline_audit"]["passed"] is False, f"7c should fail: {rep}")
        checks["7c-helper-tamper"] = rep["baseline_audit"]["violations"]

    # 7d: PR self-approving a new waiver
    with tempfile.TemporaryDirectory(prefix="gh-acc-dg-waiver-") as tmp:
        work = Path(tmp) / "verified-kernels"
        copy_kernel_crate(crate_dir, work)
        cpath = work / "proofs" / "formal-contract.toml"
        cpath.write_text(
            cpath.read_text(encoding="utf-8")
            + '\n[[waivers]]\nfunction = "gatehouse_verified_kernels::comparison::weekly_ready"\n'
            + 'owner = "alice"\napproved_by = "bob"\nreason = "self approved in PR"\n'
            + 'expires_at = "2099-01-01T00:00:00Z"\n',
            encoding="utf-8",
        )
        rc, rep, _ = run_plugin(
            plugin_bin,
            tools_dir,
            work,
            [
                "--contract",
                "proofs/formal-contract.toml",
                "--baseline-contract",
                str(baseline_contract),
                "--require-baseline",
            ],
        )
        require(rc != 0 and rep["baseline_audit"]["passed"] is False, f"7d should fail: {rep}")
        checks["7d-self-approved-new-waiver"] = rep["baseline_audit"]["violations"]

    return {
        "scenario": "7-reject-same-pr-downgrades",
        "passed": True,
        "subcases": checks,
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--crate-dir", type=Path, default=DEFAULT_CRATE_DIR)
    parser.add_argument("--plugin-bin", type=Path, default=None)
    parser.add_argument("--tools-dir", type=Path, default=DEFAULT_TOOLS_DIR)
    args = parser.parse_args()

    crate_dir = args.crate_dir.resolve()
    plugin_bin = resolve_plugin_bin(args.plugin_bin)
    tools_dir = args.tools_dir.resolve()

    # Freeze an immutable host-side baseline snapshot of the trusted crate + contract
    with tempfile.TemporaryDirectory(prefix="gh-trusted-baseline-") as base_tmp:
        baseline_dir = Path(base_tmp) / "verified-kernels"
        copy_kernel_crate(crate_dir, baseline_dir)
        baseline_contract = baseline_dir / "proofs" / "formal-contract.toml"

        results = [
            scenario_1_normal_pass(plugin_bin, tools_dir, crate_dir, baseline_contract),
            scenario_2_same_name_weakened(plugin_bin, tools_dir, crate_dir, baseline_contract),
            scenario_3_missing_theorem(plugin_bin, tools_dir, crate_dir, baseline_contract),
            scenario_4_starter_identity_only(plugin_bin, tools_dir, crate_dir, baseline_contract),
            scenario_5_uncovered_new_function(plugin_bin, tools_dir, crate_dir, baseline_contract),
            scenario_6_modified_covered_function(plugin_bin, tools_dir, crate_dir, baseline_contract),
            scenario_7_reject_same_pr_downgrades(plugin_bin, tools_dir, crate_dir, baseline_contract),
        ]

    summary = {
        "schema": "gatehouse-verified-kernels-strict-acceptance/v1",
        "passed": all(item["passed"] for item in results),
        "plugin_bin": str(plugin_bin),
        "crate_dir": str(crate_dir),
        "scenario_count": len(results),
        "scenarios": results,
    }
    sys.stdout.write(json.dumps(summary, indent=2, ensure_ascii=False) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
