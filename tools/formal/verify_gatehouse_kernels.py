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


def audit_contract_against_baseline(
    candidate_crate: Path,
    baseline_crate: Path,
    approved_crate: Path | None = None,
) -> dict[str, Any]:
    """Audit candidate contract/proofs against an independent trusted baseline."""
    violations: list[str] = []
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

    # Prelude and shared SpecHelpers must remain byte-identical to trusted baseline.
    protected_files = ["proofs/Prelude.lean", "proofs/SpecHelpers.lean"]
    file_hashes: dict[str, dict[str, str]] = {}
    for rel in protected_files:
        base_file = baseline_crate / rel
        cand_file = candidate_crate / rel
        if not base_file.is_file() or not cand_file.is_file():
            violations.append(f"missing protected proof file: {rel}")
            continue
        b_sha = sha256_file(base_file)
        c_sha = sha256_file(cand_file)
        file_hashes[rel] = {"baseline_sha256": b_sha, "candidate_sha256": c_sha}
        if b_sha != c_sha:
            violations.append(f"protected file modified relative to trusted baseline: {rel}")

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
        approved_sha = sha256_file(approved_contract_path)
        cand_sha = sha256_file(cand_contract_path)
        approved_delta_match = approved_sha == cand_sha
        if not approved_delta_match:
            violations.append(
                "candidate formal-contract.toml does not match independently approved contract"
            )

    pending_independent_approval = bool(
        (added_theorems or added_obligations) and approved_crate is None
    )

    return {
        "passed": not violations,
        "baseline_contract_sha256": sha256_file(base_contract_path),
        "candidate_contract_sha256": sha256_file(cand_contract_path),
        "protected_files": file_hashes,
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


def apply_single_point_mutation(original: str, target: str, replacement: str) -> tuple[str, str]:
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
            fromfile="src/verdict.rs (original)",
            tofile="src/verdict.rs (mutant)",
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
) -> tuple[int, str, str, str, str]:
    shutil.copyfile(crate_dir / "Cargo.toml", work_dir / "Cargo.toml")
    shutil.copytree(crate_dir / "src", work_dir / "src")

    mutation_diff = ""
    if mutate_verdict:
        verdict_rs = work_dir / "src" / "verdict.rs"
        original = verdict_rs.read_text(encoding="utf-8")
        mutated, mutation_diff = apply_single_point_mutation(
            original, MUTANT_TARGET, MUTANT_REPLACEMENT
        )
        verdict_rs.write_text(mutated, encoding="utf-8")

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


def run_positive_verification(
    crate_dir: Path,
    prelude_path: Path,
    spec_paths: list[Path],
    required_theorems: tuple[str, ...],
    env: dict[str, str],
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

        return {
            "passed": not errors and all(t["verified"] for t in theorems),
            "extract_returncode": rc,
            "lean_returncode": lean_proc.returncode,
            "probe_returncode": probe_proc.returncode,
            "theorems": theorems,
            "extracted_evaluate_waiver": extract_lean_definition(
                funs_body, "verdict.evaluate_waiver"
            ),
            "witness_unmutated": witness_unmutated,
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
            "target_theorem_location": f"proofs/VerdictSpec.lean:{thm_start}-{thm_end}",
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

    crate_dir = args.crate_dir.resolve()
    proofs_dir = crate_dir / "proofs"
    contract_path = proofs_dir / "formal-contract.toml"
    contract = load_contract(contract_path)
    required_theorems = tuple(t["name"] for t in contract["theorems"])

    prelude_path = crate_dir / contract["lean"]["prelude"]
    helper_paths = [crate_dir / p for p in contract["lean"].get("helpers", [])]
    spec_paths = helper_paths + [crate_dir / p for p in contract["lean"].get("specs", [])]
    verdict_spec = proofs_dir / "VerdictSpec.lean"

    env, tool_info = build_hax_env(args.tools_dir)

    baseline_audit: dict[str, Any] | None = None
    baseline_provenance: dict[str, Any] | None = None
    with tempfile.TemporaryDirectory(prefix="gh-formal-base-") as base_tmp:
        baseline_crate: Path | None = None
        if args.baseline_dir is not None:
            baseline_crate = args.baseline_dir.resolve()
            if baseline_crate == crate_dir:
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
        crate_dir, prelude_path, spec_paths, required_theorems, env
    )
    if args.skip_mutant_check:
        mutant = {
            "passed": False,
            "skipped": True,
            "errors": [
                "mutant check skipped (--skip-mutant-check); overall PASS cannot be issued"
            ],
        }
    elif pos["passed"]:
        mutant = run_mutant_verification(
            crate_dir,
            prelude_path,
            verdict_spec,
            pos["extracted_evaluate_waiver"],
            pos["witness_unmutated"],
            env,
        )
    else:
        mutant = {
            "passed": False,
            "skipped": False,
            "errors": [
                "mutant check not executed because unmutated positive verification failed"
            ],
        }

    all_errors = list(pos["errors"])
    if baseline_audit is not None:
        all_errors.extend(baseline_audit["violations"])
    all_errors.extend(mutant["errors"])

    overall_passed = (
        pos["passed"]
        and mutant["passed"]
        and (baseline_audit is None or baseline_audit["passed"])
        and not all_errors
    )
    verified_count = (
        sum(1 for t in pos["theorems"] if t["verified"]) if overall_passed else 0
    )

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
            "prelude_lean_sha256": sha256_file(prelude_path),
            "spec_helpers_lean_sha256": sha256_file(proofs_dir / "SpecHelpers.lean"),
            "comparison_spec_lean_sha256": sha256_file(proofs_dir / "ComparisonSpec.lean"),
            "verdict_spec_lean_sha256": sha256_file(verdict_spec),
        },
        "baseline_provenance": baseline_provenance,
        "baseline_audit": baseline_audit,
        "summary": {
            "required_theorems": len(required_theorems),
            "verified_theorems": verified_count,
            "mutant_blocked": mutant["passed"],
            "error_count": len(all_errors),
        },
        "theorems": pos["theorems"],
        "mutant_check": mutant,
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
