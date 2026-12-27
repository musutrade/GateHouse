#!/usr/bin/env python3
"""Deterministic, fail-closed Rust -> Lean 4 verification gate for GateHouse kernels.

Extracts fresh Lean 4 from `tools/harness-gate/quality-core/verified-kernels` using
`cargo hax into lean`, runs Lean 4.36.0 against `ComparisonSpec.lean` and
`VerdictSpec.lean`, enforces the pure Lean 4 kernel axiom allowlist
`{propext, Classical.choice, Quot.sound}`, runs an isolated negative mutant
check confirming Lean emits a counterexample on a boundary bug, and emits
structured JSON with `summary.verified_theorems` on stdout.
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
from typing import Any


REPO_ROOT = Path(__file__).resolve().parents[2]
DEFAULT_CRATE_DIR = REPO_ROOT / "tools" / "harness-gate" / "quality-core" / "verified-kernels"

ALLOWED_KERNEL_AXIOMS = frozenset({"propext", "Classical.choice", "Quot.sound"})

REQUIRED_THEOREMS: tuple[str, ...] = (
    # Comparison kernel (9 theorems)
    "compare_fraction_u64_rejects_zero_den",
    "compare_fraction_u64_exact",
    "compare_fraction_u64_reflexive",
    "compare_fraction_u64_antisymmetric",
    "compare_fraction_u64_transitive_le",
    "check_fraction_threshold_monotone_ge",
    "eval_cmp_op_complements",
    "order_from_len_and_lex_exact",
    "ratio_within_total_exact",
    # Verdict & waiver kernel (12 theorems)
    "parser_count_under_minimum_fails",
    "parser_count_monotone",
    "waiver_rejects_expired",
    "waiver_rejects_self_approval",
    "waiver_rejects_revoked_and_scope_mismatch",
    "waiver_never_applies_to_cancelled_or_passed",
    "required_step_fail_closed_no_pass",
    "required_step_waived_never_pass",
    "gate_verdict_incomplete_evidence_always_fail",
    "gate_verdict_waived_never_pass",
    "combine_step_verdict_fail_absorbing",
    "finalize_gate_verdict_fail_closed",
)

AXIOM_PRINT_RE = re.compile(
    r"'([^']+)'\s+depends on axioms:\s*\[([^\]]*)\]",
    re.MULTILINE | re.DOTALL,
)
NO_AXIOM_PRINT_RE = re.compile(
    r"'([^']+)'\s+does not depend on any axioms",
    re.MULTILINE,
)

MUTANT_TARGET = "now_secs < expires_secs"
MUTANT_REPLACEMENT = "now_secs <= expires_secs"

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


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def build_hax_env() -> dict[str, str]:
    env = os.environ.copy()
    tools_dir = env.get("RUST_LEAN_TOOLS_DIR")
    if not tools_dir:
        candidate = Path.home() / ".cache" / "rust-lean-probe-OVxI"
        if candidate.is_dir():
            tools_dir = str(candidate)
    if tools_dir:
        root = Path(tools_dir)
        path_parts = [
            str(root),
            str(root / "lean-4.36.0-linux" / "bin"),
            str(Path.home() / ".cargo" / "bin"),
            env.get("PATH", ""),
        ]
        env["PATH"] = ":".join(part for part in path_parts if part)
        if (root / "cache").is_dir():
            env["XDG_CACHE_HOME"] = str(root / "cache")
        if (root / "cargo").is_dir():
            env["CARGO_HOME"] = str(root / "cargo")
        if (root / "data").is_dir():
            env["XDG_DATA_HOME"] = str(root / "data")
        env.setdefault("RUSTUP_HOME", str(Path.home() / ".rustup"))
    env.setdefault("CARGO_BUILD_JOBS", "2")
    return env


def strip_aeneas_file(path: Path) -> str:
    lines = path.read_text(encoding="utf-8").splitlines()
    start = next((i for i, line in enumerate(lines) if line.startswith("namespace ")), None)
    if start is None:
        raise ValueError(f"extracted file {path.name} missing `namespace` header")
    body = [line for line in lines[start:] if line.strip() != "@[discriminant isize]"]
    return "\n".join(body).rstrip()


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


def extract_counterexamples(lean_output: str) -> list[str]:
    lines = lean_output.splitlines()
    findings: list[str] = []
    idx = 0
    while idx < len(lines):
        line = lines[idx]
        if "counterexample" in line.lower():
            snippet = [line.strip()]
            idx += 1
            while idx < len(lines):
                nxt = lines[idx].rstrip()
                if not nxt.strip():
                    if len(snippet) > 1:
                        break
                    idx += 1
                    continue
                if re.match(r"^[^:\s]+:\d+:\d+:\s+(?:error|warning):", nxt):
                    break
                if nxt.startswith("'") and "depends on axioms:" in nxt:
                    break
                snippet.append(nxt.strip())
                idx += 1
            findings.append(" | ".join(snippet))
            continue
        idx += 1
    return findings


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


def extract_crate_to_lean(
    crate_dir: Path,
    work_dir: Path,
    env: dict[str, str],
    *,
    mutate_verdict: bool = False,
) -> tuple[int, str, str, str]:
    shutil.copyfile(crate_dir / "Cargo.toml", work_dir / "Cargo.toml")
    shutil.copytree(crate_dir / "src", work_dir / "src")

    if mutate_verdict:
        verdict_rs = work_dir / "src" / "verdict.rs"
        original = verdict_rs.read_text(encoding="utf-8")
        if MUTANT_TARGET not in original:
            raise RuntimeError(
                f"mutant target `{MUTANT_TARGET}` not found in {verdict_rs}"
            )
        verdict_rs.write_text(
            original.replace(MUTANT_TARGET, MUTANT_REPLACEMENT, 1),
            encoding="utf-8",
        )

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
        return extract.returncode, "", "", diag

    types_body = strip_aeneas_file(types_path) if types_path.is_file() else ""
    funs_body = strip_aeneas_file(funs_path)
    return extract.returncode, types_body, funs_body, diag


def run_positive_verification(
    crate_dir: Path,
    prelude_path: Path,
    spec_paths: list[Path],
    env: dict[str, str],
) -> dict[str, Any]:
    with tempfile.TemporaryDirectory(prefix="gh-formal-pos-") as tmp:
        work = Path(tmp)
        rc, types_body, funs_body, extract_diag = extract_crate_to_lean(
            crate_dir, work, env, mutate_verdict=False
        )
        if rc != 0 or not funs_body:
            return {
                "passed": False,
                "extract_returncode": rc,
                "lean_returncode": None,
                "theorems": [],
                "errors": [f"cargo-hax extraction failed (rc={rc})"],
                "diagnostics": extract_diag[-4000:],
            }

        parts = [prelude_path.read_text(encoding="utf-8").rstrip()]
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
            lean_output, lean_proc.returncode, REQUIRED_THEOREMS
        )
        return {
            "passed": not errors and all(t["verified"] for t in theorems),
            "extract_returncode": rc,
            "lean_returncode": lean_proc.returncode,
            "theorems": theorems,
            "errors": errors,
            "diagnostics": lean_output[-4000:],
        }


def run_mutant_verification(
    crate_dir: Path,
    prelude_path: Path,
    verdict_spec_path: Path,
    env: dict[str, str],
) -> dict[str, Any]:
    with tempfile.TemporaryDirectory(prefix="gh-formal-mut-") as tmp:
        work = Path(tmp)
        rc, types_body, funs_body, extract_diag = extract_crate_to_lean(
            crate_dir, work, env, mutate_verdict=True
        )
        if rc != 0 or not funs_body:
            return {
                "passed": False,
                "mutation": f"{MUTANT_TARGET} -> {MUTANT_REPLACEMENT}",
                "extract_returncode": rc,
                "lean_returncode": None,
                "counterexamples": [],
                "errors": [f"mutant cargo-hax extraction failed (rc={rc})"],
                "diagnostics": extract_diag[-4000:],
            }

        parts = [prelude_path.read_text(encoding="utf-8").rstrip()]
        if types_body:
            parts.append(types_body)
        parts.append(funs_body)
        parts.append(verdict_spec_path.read_text(encoding="utf-8").rstrip())
        parts.append(MUTANT_COUNTEREXAMPLE_PROBE.strip())

        verify_file = work / "VerifyMutant.lean"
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
        counterexamples = extract_counterexamples(lean_output)
        errors: list[str] = []
        if lean_proc.returncode == 0:
            errors.append("mutant unexpectedly passed Lean verification")
        if not counterexamples:
            errors.append("mutant failed Lean verification without emitting a counterexample")
        return {
            "passed": lean_proc.returncode != 0 and bool(counterexamples),
            "mutation": f"{MUTANT_TARGET} -> {MUTANT_REPLACEMENT}",
            "extract_returncode": rc,
            "lean_returncode": lean_proc.returncode,
            "counterexamples": counterexamples,
            "errors": errors,
            "diagnostics": lean_output[-4000:],
        }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--crate-dir",
        type=Path,
        default=DEFAULT_CRATE_DIR,
        help="Path to the verified-kernels Cargo crate directory",
    )
    parser.add_argument(
        "--skip-mutant-check",
        action="store_true",
        help="Skip the negative boundary-mutant counterexample verification",
    )
    args = parser.parse_args()

    crate_dir = args.crate_dir.resolve()
    proofs_dir = crate_dir / "proofs"
    prelude_path = proofs_dir / "Prelude.lean"
    helpers_path = proofs_dir / "SpecHelpers.lean"
    comparison_spec = proofs_dir / "ComparisonSpec.lean"
    verdict_spec = proofs_dir / "VerdictSpec.lean"
    spec_paths = [helpers_path, comparison_spec, verdict_spec]

    env = build_hax_env()

    pos = run_positive_verification(crate_dir, prelude_path, spec_paths, env)
    mutant = (
        None
        if args.skip_mutant_check
        else run_mutant_verification(crate_dir, prelude_path, verdict_spec, env)
    )

    all_errors = list(pos["errors"])
    if mutant is not None:
        all_errors.extend(mutant["errors"])

    overall_passed = pos["passed"] and (mutant is None or mutant["passed"]) and not all_errors
    verified_count = (
        sum(1 for t in pos["theorems"] if t["verified"]) if overall_passed else 0
    )

    payload = {
        "schema": "gatehouse-formal-kernels/v1",
        "passed": overall_passed,
        "crate": "gatehouse-verified-kernels",
        "allowed_kernel_axioms": sorted(ALLOWED_KERNEL_AXIOMS),
        "inputs": {
            "cargo_toml_sha256": sha256_file(crate_dir / "Cargo.toml"),
            "lib_rs_sha256": sha256_file(crate_dir / "src" / "lib.rs"),
            "comparison_rs_sha256": sha256_file(crate_dir / "src" / "comparison.rs"),
            "verdict_rs_sha256": sha256_file(crate_dir / "src" / "verdict.rs"),
            "prelude_lean_sha256": sha256_file(prelude_path),
            "spec_helpers_lean_sha256": sha256_file(helpers_path),
            "comparison_spec_lean_sha256": sha256_file(comparison_spec),
            "verdict_spec_lean_sha256": sha256_file(verdict_spec),
        },
        "summary": {
            "required_theorems": len(REQUIRED_THEOREMS),
            "verified_theorems": verified_count,
            "mutant_blocked": None if mutant is None else mutant["passed"],
            "mutant_counterexample_count": (
                0 if mutant is None else len(mutant["counterexamples"])
            ),
            "error_count": len(all_errors),
        },
        "theorems": pos["theorems"],
        "mutant_check": mutant,
        "errors": all_errors,
    }

    sys.stdout.write(json.dumps(payload, indent=2, ensure_ascii=False) + "\n")
    return 0 if overall_passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
