#!/usr/bin/env python3
"""Fail-closed end-to-end verifier for GateHouse Rattle Authority (GHRA v2).

Steps (any failure aborts fail-closed with a non-zero exit code):
1. Build `//cli:gatehouse-rattle-authority` via Bazel.
2. Run all Rattle unit/proof test suites (`bazel test //...`).
3. Verify `bazel-bin/cli/gatehouse_rattle_authority.verdict` exists and is non-empty.
4. Verify zero `.axioms` files were emitted under `bazel-bin/`.
5. Compute SHA-256 of `bazel-bin/cli/gatehouse_rattle_authority`.
6. Execute `cargo nextest run --manifest-path tools/harness-gate/Cargo.toml --locked
   --test rattle_authority_differential` with both `GATEHOUSE_RATTLE_AUTHORITY`
   and `GATEHOUSE_RATTLE_AUTHORITY_SHA256` pinned to the built binary.
7. Emit a machine-readable JSON receipt (`schema: "rattle-authority-verify/v1"`).
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
from pathlib import Path
from typing import Any


REPO_ROOT = Path(__file__).resolve().parents[2]
AUTHORITY_DIR = REPO_ROOT / "tools" / "harness-gate" / "rattle-authority"
CARGO_MANIFEST = REPO_ROOT / "tools" / "harness-gate" / "Cargo.toml"
BINARY_REL = Path("bazel-bin") / "cli" / "gatehouse_rattle_authority"
VERDICT_REL = Path("bazel-bin") / "cli" / "gatehouse_rattle_authority.verdict"
BAZEL_TEST_LINE_RE = re.compile(r"^(//[^\s]+)\s+(?:\(cached\)\s+)?([A-Z_]+)\b")


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while True:
            chunk = fh.read(65536)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def count_axioms_files(bazel_bin: Path) -> tuple[int, list[str]]:
    if not bazel_bin.exists():
        return 0, []
    found: list[str] = []
    root_real = bazel_bin.resolve()
    for dirpath, _dirnames, filenames in os.walk(root_real):
        for name in filenames:
            if name.endswith(".axioms"):
                full = Path(dirpath) / name
                try:
                    rel = str(full.relative_to(root_real))
                except ValueError:
                    rel = str(full)
                found.append(rel)
    found.sort()
    return len(found), found


def parse_bazel_tests(stdout: str, stderr: str) -> list[dict[str, str]]:
    results: list[dict[str, str]] = []
    seen: set[str] = set()
    for line in (stdout + "\n" + stderr).splitlines():
        m = BAZEL_TEST_LINE_RE.match(line.strip())
        if m and m.group(1) not in seen:
            seen.add(m.group(1))
            results.append({"target": m.group(1), "status": m.group(2)})
    return results


def run_step(
    cmd: list[str],
    *,
    cwd: Path,
    env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        cmd,
        cwd=str(cwd),
        env=env,
        text=True,
        capture_output=True,
        check=False,
    )


def write_receipt(output: str | None, receipt: dict[str, Any]) -> None:
    payload = json.dumps(receipt, indent=2, sort_keys=True) + "\n"
    if output:
        out_path = Path(output)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(payload, encoding="utf-8")


def verify(rattle_repo: str | None, bazel_bin_cmd: str) -> dict[str, Any]:
    receipt: dict[str, Any] = {
        "schema": "rattle-authority-verify/v1",
        "passed": False,
        "binary_sha256": None,
        "verdict_bytes": 0,
        "axioms_count": 0,
        "bazel_tests": [],
        "differential_passed": False,
        "runtime_enforce_passed": False,
        "runtime_shadow_passed": False,
    }

    if not AUTHORITY_DIR.is_dir():
        receipt["error"] = f"authority directory not found: {AUTHORITY_DIR}"
        return receipt

    override_args: list[str] = []
    if rattle_repo:
        resolved_rattle = Path(rattle_repo).resolve()
        if not resolved_rattle.is_dir():
            receipt["error"] = f"--rattle-repo directory does not exist: {resolved_rattle}"
            return receipt
        override_args.append(f"--override_module=rattle={resolved_rattle}")

    # 1. Build the end-to-end verified Rattle authority binary.
    try:
        build_proc = run_step(
            [bazel_bin_cmd, "build", *override_args, "//cli:gatehouse-rattle-authority"],
            cwd=AUTHORITY_DIR,
        )
    except OSError as exc:
        receipt["error"] = f"failed to invoke bazel build: {exc}"
        return receipt
    if build_proc.returncode != 0:
        receipt["error"] = f"bazel build failed (exit {build_proc.returncode})"
        receipt["build_stderr"] = build_proc.stderr[-4000:]
        return receipt

    # 2. Run all Rattle library/kernel tests.
    try:
        test_proc = run_step(
            [bazel_bin_cmd, "test", *override_args, "//..."],
            cwd=AUTHORITY_DIR,
        )
    except OSError as exc:
        receipt["error"] = f"failed to invoke bazel test: {exc}"
        return receipt
    receipt["bazel_tests"] = parse_bazel_tests(test_proc.stdout, test_proc.stderr)
    if test_proc.returncode != 0:
        receipt["error"] = f"bazel test //... failed (exit {test_proc.returncode})"
        receipt["test_stderr"] = test_proc.stderr[-4000:]
        return receipt

    # 3. Verify non-empty .verdict artifact and executable binary.
    binary_path = AUTHORITY_DIR / BINARY_REL
    verdict_path = AUTHORITY_DIR / VERDICT_REL
    if not binary_path.is_file():
        receipt["error"] = f"built authority binary missing: {binary_path}"
        return receipt
    if not verdict_path.is_file():
        receipt["error"] = f"verdict certificate missing: {verdict_path}"
        return receipt

    verdict_bytes = verdict_path.stat().st_size
    receipt["verdict_bytes"] = verdict_bytes
    if verdict_bytes <= 0:
        receipt["error"] = f"verdict certificate is empty: {verdict_path}"
        return receipt

    # 4. Verify zero foreign .axioms files anywhere under bazel-bin/.
    axioms_count, axioms_files = count_axioms_files(AUTHORITY_DIR / "bazel-bin")
    receipt["axioms_count"] = axioms_count
    if axioms_count != 0:
        receipt["axioms_files"] = axioms_files
        receipt["error"] = f"unexpected .axioms files found ({axioms_count}): {axioms_files}"
        return receipt

    # 5. Hash the exact built binary.
    binary_sha256 = sha256_file(binary_path)
    receipt["binary_sha256"] = binary_sha256

    # 6. Execute live differential parity suite pinned to the exact binary SHA-256.
    diff_env = os.environ.copy()
    diff_env["GATEHOUSE_RATTLE_AUTHORITY"] = str(binary_path.resolve())
    diff_env["GATEHOUSE_RATTLE_AUTHORITY_SHA256"] = binary_sha256
    try:
        diff_proc = run_step(
            [
                "cargo",
                "nextest",
                "run",
                "--manifest-path",
                str(CARGO_MANIFEST),
                "--locked",
                "--test",
                "rattle_authority_differential",
            ],
            cwd=REPO_ROOT,
            env=diff_env,
        )
    except OSError as exc:
        receipt["error"] = f"failed to invoke cargo nextest: {exc}"
        return receipt

    if diff_proc.returncode != 0:
        receipt["error"] = (
            f"rattle_authority_differential failed (exit {diff_proc.returncode})"
        )
        receipt["differential_stderr"] = diff_proc.stderr[-4000:]
        return receipt

    receipt["differential_passed"] = True

    # 7. Execute live runtime wiring tests under both `enforce` and `shadow` modes.
    for mode, receipt_key in (
        ("enforce", "runtime_enforce_passed"),
        ("shadow", "runtime_shadow_passed"),
    ):
        rt_env = diff_env.copy()
        rt_env["GATEHOUSE_RATTLE_AUTHORITY_MODE"] = mode
        try:
            rt_proc = run_step(
                [
                    "cargo",
                    "nextest",
                    "run",
                    "--manifest-path",
                    str(CARGO_MANIFEST),
                    "--locked",
                    "--test",
                    "rattle_authority_runtime",
                ],
                cwd=REPO_ROOT,
                env=rt_env,
            )
        except OSError as exc:
            receipt["error"] = f"failed to invoke cargo nextest ({mode}): {exc}"
            return receipt
        if rt_proc.returncode != 0:
            receipt["error"] = (
                f"rattle_authority_runtime ({mode}) failed (exit {rt_proc.returncode})"
            )
            receipt[f"runtime_{mode}_stderr"] = rt_proc.stderr[-4000:]
            return receipt
        receipt[receipt_key] = True

    receipt["passed"] = True
    return receipt


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Build, verify (.verdict / 0 axioms), and differential-test GateHouse Rattle Authority."
    )
    parser.add_argument(
        "--rattle-repo",
        default=None,
        help="Optional path to Rattle repo passed via --override_module=rattle=PATH.",
    )
    parser.add_argument(
        "--bazel",
        default=os.environ.get("BAZEL", "bazel"),
        help="Bazel binary path or command name (default: $BAZEL or 'bazel').",
    )
    parser.add_argument(
        "--output",
        default=None,
        help="Optional path to write the rattle-authority-verify/v1 JSON receipt.",
    )
    args = parser.parse_args(argv)

    receipt = verify(args.rattle_repo, args.bazel)
    write_receipt(args.output, receipt)

    print(
        json.dumps(
            {
                "schema": receipt["schema"],
                "passed": receipt["passed"],
                "binary_sha256": receipt["binary_sha256"],
                "verdict_bytes": receipt["verdict_bytes"],
                "axioms_count": receipt["axioms_count"],
                "bazel_tests": len(receipt["bazel_tests"]),
                "differential_passed": receipt["differential_passed"],
                "runtime_enforce_passed": receipt["runtime_enforce_passed"],
                "runtime_shadow_passed": receipt["runtime_shadow_passed"],
                **({"error": receipt["error"]} if "error" in receipt else {}),
            },
            sort_keys=True,
        )
    )
    return 0 if receipt["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
