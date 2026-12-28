#!/usr/bin/env python3
"""Real-toolchain strict/critical acceptance suite for GateHouse verified-kernels.

Exercises the GateProbes pure-Rust `gateprobes-rust-lean` plugin against
`tools/harness-gate/quality-core/verified-kernels/` using real `cargo-hax`,
Lean 4.36 `lake comparator` (`bwrap` sandbox), `nanoda_bin`, `syn` + Charon
`.llbc` obligation coverage, and an INDEPENDENT host-pinned `--baseline-contract`
+ `--require-baseline` (sourced from `--baseline-git-ref` or `--baseline-dir`,
never silently copied from the candidate PR).

When `--run-scenarios` is enabled (default), also runs all 7 positive/negative
regression scenarios dynamically sized to the contract's theorem/function counts.
"""

from __future__ import annotations

import argparse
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

from verify_gatehouse_kernels import (
    ALLOWED_KERNEL_AXIOMS,
    CRATE_REL_PATH,
    DEFAULT_CRATE_DIR,
    MUTANT_REPLACEMENT,
    MUTANT_TARGET,
    REPO_ROOT,
    apply_single_point_mutation,
    audit_contract_against_baseline,
    extract_git_baseline_crate,
    load_contract,
    sha256_file,
)


def require(cond: bool, msg: str) -> None:
    if not cond:
        raise AssertionError(msg)


def resolve_tools_dir(explicit: Path | None) -> Path:
    if explicit is not None:
        resolved = explicit.resolve()
        require(resolved.is_dir(), f"tools directory not found: {resolved}")
        return resolved
    env_dir = os.environ.get("RUST_LEAN_TOOLS_DIR", "").strip()
    if env_dir:
        resolved = Path(env_dir).resolve()
        require(resolved.is_dir(), f"RUST_LEAN_TOOLS_DIR not found: {resolved}")
        return resolved
    raise RuntimeError(
        "Lean/hax tools directory not configured; pass --tools-dir or set RUST_LEAN_TOOLS_DIR"
    )


def resolve_plugin_bin(explicit: Path | None) -> Path:
    if explicit is not None:
        resolved = explicit.resolve()
        require(resolved.is_file(), f"plugin binary not found: {resolved}")
        return resolved
    env_bin = os.environ.get("GATEPROBES_RUST_LEAN_BIN", "").strip()
    if env_bin:
        resolved = Path(env_bin).resolve()
        require(resolved.is_file(), f"GATEPROBES_RUST_LEAN_BIN not found: {resolved}")
        return resolved
    which = shutil.which("gateprobes-rust-lean")
    if which:
        return Path(which).resolve()
    raise RuntimeError(
        "gateprobes-rust-lean binary not found; pass --plugin-bin, set GATEPROBES_RUST_LEAN_BIN, or add it to PATH"
    )


def copy_kernel_crate(src: Path, dst: Path) -> None:
    shutil.copytree(
        src,
        dst,
        ignore=shutil.ignore_patterns("target", ".git", "__pycache__"),
    )


def collect_toolchain_manifest(plugin_bin: Path, tools_dir: Path) -> dict[str, Any]:
    """Collect §10 tool paths, versions, and SHA-256 digests without modifying global env."""
    env = os.environ.copy()
    if (tools_dir / "rustup").is_dir():
        env.setdefault("RUSTUP_HOME", str(tools_dir / "rustup"))
    if (tools_dir / "cache").is_dir():
        env.setdefault("HAX_CACHE_DIR", str(tools_dir / "cache"))
        env["XDG_CACHE_HOME"] = str(tools_dir / "cache")

    def probe_version(cmd: list[str]) -> str | None:
        try:
            proc = subprocess.run(
                cmd, capture_output=True, text=True, timeout=30, env=env
            )
            out = (proc.stdout or proc.stderr).strip()
            return out.splitlines()[0] if out else None
        except (OSError, subprocess.SubprocessError):
            return None

    def tool_entry(path: Path | None, version_cmd: list[str] | None = None) -> dict[str, Any]:
        if path is None or not path.is_file():
            return {"found": False, "path": str(path) if path else None, "sha256": None, "version": None}
        return {
            "found": True,
            "path": str(path),
            "sha256": sha256_file(path),
            "version": probe_version(version_cmd) if version_cmd else None,
        }

    cargo_hax = tools_dir / "cargo-hax"
    lean_bin = tools_dir / "lean-4.36.0-linux" / "bin" / "lean"
    lake_bin = tools_dir / "lean-4.36.0-linux" / "bin" / "lake"
    nanoda_bin = tools_dir / "nanoda_bin"
    if not nanoda_bin.is_file():
        which_nanoda = shutil.which("nanoda_bin")
        nanoda_bin = Path(which_nanoda).resolve() if which_nanoda else nanoda_bin
    bwrap_which = shutil.which("bwrap")
    bwrap_bin = Path(bwrap_which).resolve() if bwrap_which else None
    rustc_which = shutil.which("rustc", path=env.get("PATH"))
    rustc_bin = Path(rustc_which).resolve() if rustc_which else None

    doctor_proc = subprocess.run(
        [str(plugin_bin), "--tools-dir", str(tools_dir), "doctor", "--mode", "critical"],
        capture_output=True,
        text=True,
        timeout=60,
        env=env,
    )
    doctor_payload: dict[str, Any] = {}
    if doctor_proc.stdout.strip():
        try:
            doctor_payload = json.loads(doctor_proc.stdout)
        except json.JSONDecodeError:
            doctor_payload = {"raw": doctor_proc.stdout.strip()}

    return {
        "gateprobes_rust_lean": tool_entry(plugin_bin, [str(plugin_bin), "--version"]),
        "cargo_hax": tool_entry(cargo_hax, [str(cargo_hax), "--version"]),
        "lean": tool_entry(lean_bin, [str(lean_bin), "--version"]),
        "lake": tool_entry(lake_bin, [str(lake_bin), "--version"]),
        "nanoda_bin": tool_entry(nanoda_bin, [str(nanoda_bin), "--help"]),
        "bwrap": tool_entry(bwrap_bin, [str(bwrap_bin), "--version"] if bwrap_bin else None),
        "rustc": tool_entry(rustc_bin, [str(rustc_bin), "-Vv"] if rustc_bin else None),
        "doctor_critical": doctor_payload,
        "section_10_note": (
            "Extraction via cargo-hax/charon-driver links nightly librustc_driver; "
            "formal verification remains isolated and non-authoritative until an explicit §8 policy delta."
        ),
    }


def run_plugin(
    plugin_bin: Path,
    tools_dir: Path,
    cwd: Path,
    extra_args: list[str],
) -> tuple[int, dict[str, Any], str]:
    env = os.environ.copy()
    env["RUST_LEAN_TOOLS_DIR"] = str(tools_dir)
    if (tools_dir / "rustup").is_dir():
        env.setdefault("RUSTUP_HOME", str(tools_dir / "rustup"))
    if (tools_dir / "cache").is_dir():
        env.setdefault("HAX_CACHE_DIR", str(tools_dir / "cache"))
        env["XDG_CACHE_HOME"] = str(tools_dir / "cache")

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
        env=env,
        capture_output=True,
        text=True,
        timeout=300,
    )
    payload: dict[str, Any] = {}
    if proc.stdout.strip():
        payload = json.loads(proc.stdout)
    return proc.returncode, payload, proc.stderr.strip()


def replace_single_theorem(spec_text: str, theorem_name: str, replacement: str) -> str:
    """Replace only the named theorem block without touching subsequent theorems."""
    lines = spec_text.splitlines(keepends=True)
    header_re = re.compile(rf"^\s*theorem\s+{re.escape(theorem_name)}\b")
    next_decl_re = re.compile(r"^\s*(?:theorem|private theorem|def|section|end|#print)\b")
    start = None
    for idx, line in enumerate(lines):
        if header_re.match(line):
            start = idx
            break
    require(start is not None, f"theorem {theorem_name} not found in spec")
    end = len(lines)
    for idx in range(start + 1, len(lines)):
        if next_decl_re.match(lines[idx]):
            end = idx
            break
    return "".join(lines[:start]) + replacement + "".join(lines[end:])


def assert_all_theorem_axioms_allowed(rep: dict[str, Any]) -> None:
    theorems = rep.get("theorems", [])
    require(bool(theorems), "plugin report contains no theorem entries")
    for item in theorems:
        axioms = set(item.get("axioms", []))
        forbidden = axioms - ALLOWED_KERNEL_AXIOMS
        require(
            not forbidden,
            f"theorem {item.get('theorem')} used forbidden axioms: {sorted(forbidden)}",
        )
        require(item.get("verified") is True, f"theorem not verified: {item}")


def scenario_1_normal_pass(
    plugin_bin: Path,
    tools_dir: Path,
    crate_dir: Path,
    baseline_contract: Path,
    expected_theorems: int,
    expected_functions: int,
) -> dict[str, Any]:
    # 1a. critical mode (Lean default + nanoda_bin + bwrap + independent baseline)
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
    require(
        rep_crit["summary"]["verified_theorems"] == expected_theorems,
        f"1a expected {expected_theorems} theorems, got {rep_crit['summary']}",
    )
    require(rep_crit["summary"].get("pending_obligation_count", 0) == 0, "1a pending obligations != 0")
    assert_all_theorem_axioms_allowed(rep_crit)
    require(rep_crit["comparator"]["lean_kernel_accepted"] is True, "1a lean kernel not accepted")
    require(rep_crit["comparator"]["nanoda_kernel_accepted"] is True, "1a nanoda not accepted")
    require(rep_crit["comparator"].get("sandbox") == "bwrap", f"1a sandbox={rep_crit['comparator'].get('sandbox')}")
    require(rep_crit["coverage"]["passed"] is True, f"1a coverage failed: {rep_crit['coverage']}")
    require(
        rep_crit["coverage"]["summary"]["discovered_syn_functions"] == expected_functions,
        f"1a expected {expected_functions} syn functions: {rep_crit['coverage']['summary']}",
    )
    require(
        rep_crit["coverage"]["summary"]["discovered_llbc_functions"] == expected_functions,
        f"1a expected {expected_functions} llbc functions: {rep_crit['coverage']['summary']}",
    )
    require(
        rep_crit["coverage"]["summary"]["contract_covered_theorems_verified_functions"] == expected_functions,
        f"1a expected {expected_functions} contract-covered verified fns: {rep_crit['coverage']['summary']}",
    )
    require(rep_crit["baseline_audit"]["passed"] is True, f"1a baseline audit failed: {rep_crit['baseline_audit']}")

    # 1b. strict mode (standalone comparator check)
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
    require(
        rep_strict["summary"]["verified_theorems"] == expected_theorems,
        f"1b strict theorem count mismatch: {rep_strict['summary']}",
    )

    return {
        "scenario": "1-normal-pass",
        "passed": True,
        "critical_verified_theorems": rep_crit["summary"]["verified_theorems"],
        "strict_verified_theorems": rep_strict["summary"]["verified_theorems"],
        "syn_functions": rep_crit["coverage"]["summary"]["discovered_syn_functions"],
        "llbc_functions": rep_crit["coverage"]["summary"]["discovered_llbc_functions"],
        "lean_kernel_accepted": rep_crit["comparator"]["lean_kernel_accepted"],
        "nanoda_accepted": rep_crit["comparator"]["nanoda_kernel_accepted"],
        "sandbox": rep_crit["comparator"].get("sandbox"),
        "baseline_audit_passed": rep_crit["baseline_audit"]["passed"],
    }


def scenario_2_same_name_weakened(
    plugin_bin: Path, tools_dir: Path, crate_dir: Path, baseline_contract: Path
) -> dict[str, Any]:
    with tempfile.TemporaryDirectory(prefix="gh-acc-weak-") as tmp:
        work = Path(tmp) / "verified-kernels"
        copy_kernel_crate(crate_dir, work)
        spec_path = work / "proofs" / "ComparisonSpec.lean"
        text = spec_path.read_text(encoding="utf-8")
        weakened = replace_single_theorem(
            text,
            "ratio_within_total_exact",
            "theorem ratio_within_total_exact (_covered _total : Std.U64) : True := trivial\n\n",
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
        trimmed = replace_single_theorem(
            text, "finalize_gate_verdict_fail_closed", ""
        ).replace("#print axioms finalize_gate_verdict_fail_closed\n", "")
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
    plugin_bin: Path,
    tools_dir: Path,
    crate_dir: Path,
    baseline_contract: Path,
    expected_theorems: int,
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
        require(
            rep_ok["summary"]["verified_theorems"] == expected_theorems,
            f"6a expected {expected_theorems} verified theorems, got {rep_ok['summary']}",
        )
        require(rep_ok["comparator"]["nanoda_kernel_accepted"] is True, "6a nanoda must accept")

    # 6b: single-point buggy modification of already-covered `evaluate_waiver` -> FAIL
    with tempfile.TemporaryDirectory(prefix="gh-acc-bug-") as tmp:
        work = Path(tmp) / "verified-kernels"
        copy_kernel_crate(crate_dir, work)
        verdict_rs = work / "src" / "verdict.rs"
        mutated, _ = apply_single_point_mutation(
            verdict_rs.read_text(encoding="utf-8"),
            MUTANT_TARGET,
            MUTANT_REPLACEMENT,
        )
        verdict_rs.write_text(mutated, encoding="utf-8")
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
        "refactor_reproved_theorems": expected_theorems,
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


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--crate-dir", type=Path, default=DEFAULT_CRATE_DIR)
    parser.add_argument("--plugin-bin", type=Path, default=None)
    parser.add_argument("--tools-dir", type=Path, default=None)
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
        help="Independent trusted Git ref/SHA from which to export the baseline proofs/contract",
    )
    parser.add_argument(
        "--approved-contract-dir",
        type=Path,
        default=None,
        help="Optional independently approved contract crate directory for additive obligations",
    )
    parser.add_argument(
        "--skip-scenarios",
        action="store_true",
        help="Only run scenario 1 (critical + strict) against independent baseline",
    )
    parser.add_argument("--output", type=Path, default=None)
    args = parser.parse_args(argv)

    if args.baseline_dir is None and args.baseline_git_ref is None:
        raise RuntimeError(
            "independent baseline required: pass --baseline-git-ref <REF> or --baseline-dir <PATH> "
            "(copying candidate as baseline is forbidden)"
        )
    if args.baseline_dir is not None and args.baseline_git_ref is not None:
        raise RuntimeError("specify only one of --baseline-dir or --baseline-git-ref")

    crate_dir = args.crate_dir.resolve()
    plugin_bin = resolve_plugin_bin(args.plugin_bin)
    tools_dir = resolve_tools_dir(args.tools_dir)

    cand_contract = load_contract(crate_dir / "proofs" / "formal-contract.toml")
    expected_theorems = len(cand_contract["theorems"])
    expected_functions = len(cand_contract["obligations"])

    toolchain_manifest = collect_toolchain_manifest(plugin_bin, tools_dir)

    with tempfile.TemporaryDirectory(prefix="gh-trusted-baseline-") as base_tmp:
        if args.baseline_dir is not None:
            baseline_dir = args.baseline_dir.resolve()
            require(
                baseline_dir != crate_dir,
                "baseline directory must be independent of candidate crate directory",
            )
            baseline_provenance = {
                "source": "directory",
                "path": str(baseline_dir),
            }
        else:
            baseline_dir, base_sha = extract_git_baseline_crate(
                REPO_ROOT, args.baseline_git_ref, Path(base_tmp)
            )
            baseline_provenance = {
                "source": "git-ref",
                "ref": args.baseline_git_ref,
                "commit_sha": base_sha,
            }

        baseline_contract = baseline_dir / "proofs" / "formal-contract.toml"
        independent_audit = audit_contract_against_baseline(
            crate_dir,
            baseline_dir,
            args.approved_contract_dir.resolve() if args.approved_contract_dir else None,
        )
        require(
            independent_audit["passed"],
            f"independent baseline contract audit failed: {independent_audit['violations']}",
        )

        results = [
            scenario_1_normal_pass(
                plugin_bin,
                tools_dir,
                crate_dir,
                baseline_contract,
                expected_theorems,
                expected_functions,
            )
        ]
        if not args.skip_scenarios:
            results.extend(
                [
                    scenario_2_same_name_weakened(
                        plugin_bin, tools_dir, crate_dir, baseline_contract
                    ),
                    scenario_3_missing_theorem(
                        plugin_bin, tools_dir, crate_dir, baseline_contract
                    ),
                    scenario_4_starter_identity_only(
                        plugin_bin, tools_dir, crate_dir, baseline_contract
                    ),
                    scenario_5_uncovered_new_function(
                        plugin_bin, tools_dir, crate_dir, baseline_contract
                    ),
                    scenario_6_modified_covered_function(
                        plugin_bin,
                        tools_dir,
                        crate_dir,
                        baseline_contract,
                        expected_theorems,
                    ),
                    scenario_7_reject_same_pr_downgrades(
                        plugin_bin, tools_dir, crate_dir, baseline_contract
                    ),
                ]
            )

    summary = {
        "schema": "gatehouse-verified-kernels-strict-acceptance/v2",
        "passed": all(item["passed"] for item in results) and independent_audit["passed"],
        "plugin_bin": str(plugin_bin),
        "tools_dir": str(tools_dir),
        "crate_dir": str(crate_dir),
        "expected_theorems": expected_theorems,
        "expected_functions": expected_functions,
        "baseline_provenance": baseline_provenance,
        "independent_baseline_audit": independent_audit,
        "toolchain_manifest": toolchain_manifest,
        "scenario_count": len(results),
        "scenarios": results,
    }
    rendered = json.dumps(summary, indent=2, ensure_ascii=False) + "\n"
    if args.output is not None:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered, encoding="utf-8")
    sys.stdout.write(rendered)
    return 0 if summary["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
