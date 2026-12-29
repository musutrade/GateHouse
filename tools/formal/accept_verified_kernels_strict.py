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
    paths_refer_to_same_target,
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


def build_execution_env(tools_dir: Path, base_env: dict[str, str] | None = None) -> dict[str, str]:
    """Construct the exact execution environment shared by probes, doctor, and plugin runs."""
    env = dict(os.environ if base_env is None else base_env)
    env["RUST_LEAN_TOOLS_DIR"] = str(tools_dir)
    if (tools_dir / "rustup").is_dir():
        env["RUSTUP_HOME"] = str(tools_dir / "rustup")
    if (tools_dir / "cache").is_dir():
        env["HAX_CACHE_DIR"] = str(tools_dir / "cache")
        env["XDG_CACHE_HOME"] = str(tools_dir / "cache")
    path_prefix = [
        str(tools_dir / "lean-4.36.0-linux" / "bin"),
        str(tools_dir),
    ]
    existing_path = env.get("PATH", "")
    env["PATH"] = os.pathsep.join(
        [*path_prefix, *([existing_path] if existing_path else [])]
    )
    return env


def _probe_cmd(
    cmd: list[str], env: dict[str, str], timeout: int = 30
) -> tuple[int | None, str, str]:
    try:
        proc = subprocess.run(
            cmd, capture_output=True, text=True, timeout=timeout, env=env
        )
        return proc.returncode, proc.stdout, proc.stderr
    except (OSError, subprocess.SubprocessError) as exc:
        return None, "", str(exc)


def _probe_needed_rustc_driver(binary: Path, env: dict[str, str]) -> list[str]:
    """Inspect ELF NEEDED entries for librustc_driver (documents §10 nightly boundary)."""
    readelf = shutil.which("readelf", path=env.get("PATH"))
    if not readelf:
        return []
    rc, stdout, _ = _probe_cmd([readelf, "-d", str(binary)], env=env, timeout=15)
    if rc != 0:
        return []
    return re.findall(r"\[(librustc_driver[^\]]+)\]", stdout)


def _find_first_file(candidates: list[Path]) -> Path | None:
    for candidate in candidates:
        if candidate.is_file():
            return candidate
    return None


def _resolve_rustc_entry(env: dict[str, str]) -> dict[str, Any]:
    """Resolve the active rustc compiler without collapsing rustup proxies into rustup."""
    rustc_which = shutil.which("rustc", path=env.get("PATH"))
    if not rustc_which:
        return {
            "found": False,
            "path": None,
            "invoked_path": None,
            "sha256": None,
            "version": None,
            "verbose_version": None,
            "is_rustup_proxy": False,
        }
    invoked = Path(rustc_which)
    resolved_invoked = invoked.resolve()
    is_proxy = resolved_invoked.name == "rustup"

    rc_v, stdout_v, stderr_v = _probe_cmd([str(invoked), "-Vv"], env=env)
    verbose = (stdout_v or stderr_v).strip() if rc_v == 0 else None
    first_line = verbose.splitlines()[0].strip() if verbose else None

    real_rustc: Path | None = None
    rc_sys, stdout_sys, _ = _probe_cmd([str(invoked), "--print", "sysroot"], env=env)
    if rc_sys == 0 and stdout_sys.strip():
        candidate = Path(stdout_sys.strip()) / "bin" / "rustc"
        if candidate.is_file():
            real_rustc = candidate.resolve()
    if real_rustc is None and not is_proxy and invoked.is_file():
        real_rustc = resolved_invoked

    return {
        "found": bool(real_rustc is not None and real_rustc.is_file() and first_line),
        "path": str(real_rustc) if real_rustc is not None else str(resolved_invoked),
        "invoked_path": str(invoked),
        "sha256": sha256_file(real_rustc) if real_rustc is not None and real_rustc.is_file() else None,
        "version": first_line,
        "verbose_version": verbose,
        "is_rustup_proxy": is_proxy,
    }


def _collect_extraction_backends(tools_dir: Path, env: dict[str, str]) -> dict[str, Any]:
    """Discover actual extraction backends (charon, charon-driver, aeneas) and nightly rustc."""
    backends: dict[str, Any] = {
        "charon": [],
        "charon_driver": [],
        "aeneas": [],
        "nightly_rustc": [],
    }
    hax_tools = tools_dir / "cache" / "hax" / "tools"
    if hax_tools.is_dir():
        for bin_path in sorted(hax_tools.rglob("*")):
            if not bin_path.is_file() or not os.access(bin_path, os.X_OK):
                continue
            name = bin_path.name
            if name == "charon":
                rc, out, err = _probe_cmd([str(bin_path), "version"], env=env)
                ver = (out or err).strip().splitlines()[0] if rc == 0 and (out or err).strip() else None
                backends["charon"].append(
                    {
                        "path": str(bin_path.resolve()),
                        "sha256": sha256_file(bin_path),
                        "version": ver,
                    }
                )
            elif name == "charon-driver":
                backends["charon_driver"].append(
                    {
                        "path": str(bin_path.resolve()),
                        "sha256": sha256_file(bin_path),
                        "needed_rustc_driver": _probe_needed_rustc_driver(bin_path, env),
                    }
                )
            elif name == "aeneas":
                rc, out, err = _probe_cmd([str(bin_path), "-version"], env=env)
                ver = (out or err).strip().splitlines()[0] if rc == 0 and (out or err).strip() else None
                backends["aeneas"].append(
                    {
                        "path": str(bin_path.resolve()),
                        "sha256": sha256_file(bin_path),
                        "version": ver,
                    }
                )

    toolchains_dir = tools_dir / "rustup" / "toolchains"
    if toolchains_dir.is_dir():
        for tc_dir in sorted(toolchains_dir.iterdir()):
            if "nightly" not in tc_dir.name:
                continue
            rustc_bin = tc_dir / "bin" / "rustc"
            if rustc_bin.is_file():
                rc, out, err = _probe_cmd([str(rustc_bin), "-Vv"], env=env)
                verbose = (out or err).strip() if rc == 0 else None
                first_line = verbose.splitlines()[0].strip() if verbose else None
                backends["nightly_rustc"].append(
                    {
                        "toolchain": tc_dir.name,
                        "path": str(rustc_bin.resolve()),
                        "sha256": sha256_file(rustc_bin),
                        "version": first_line,
                    }
                )
    return backends


def collect_toolchain_manifest(
    plugin_bin: Path,
    tools_dir: Path,
    base_env: dict[str, str] | None = None,
) -> dict[str, Any]:
    """Collect §10 tool paths, versions, extraction backends, and SHA-256 digests."""
    env = build_execution_env(tools_dir, base_env=base_env)

    def tool_entry(
        path: Path | None,
        version_cmd: list[str] | None = None,
        *,
        join_lines: bool = False,
        allow_nonzero: bool = False,
    ) -> dict[str, Any]:
        if path is None or not path.is_file():
            return {
                "found": False,
                "path": str(path) if path else None,
                "sha256": None,
                "version": None,
            }
        resolved = path.resolve()
        version: str | None = None
        if version_cmd:
            rc, out, err = _probe_cmd(version_cmd, env=env)
            raw = (out or err).strip()
            if raw and (rc == 0 or allow_nonzero):
                version = " ".join(raw.split()) if join_lines else raw.splitlines()[0].strip()
        return {
            "found": True,
            "path": str(resolved),
            "sha256": sha256_file(resolved),
            "version": version,
        }

    lean_bin_dir = tools_dir / "lean-4.36.0-linux" / "bin"
    cargo_hax = tools_dir / "cargo-hax"
    lean_bin = lean_bin_dir / "lean"
    lake_bin = lean_bin_dir / "lake"
    nanoda_candidates = [lean_bin_dir / "nanoda_bin", tools_dir / "nanoda_bin"]
    which_nanoda = shutil.which("nanoda_bin", path=env.get("PATH"))
    if which_nanoda:
        nanoda_candidates.append(Path(which_nanoda))
    nanoda_bin = _find_first_file(nanoda_candidates)

    bwrap_which = shutil.which("bwrap", path=env.get("PATH"))
    bwrap_bin = Path(bwrap_which) if bwrap_which else None
    rustc_entry = _resolve_rustc_entry(env)
    extraction_backends = _collect_extraction_backends(tools_dir, env)

    doctor_rc, doctor_stdout, doctor_stderr = _probe_cmd(
        [str(plugin_bin), "--tools-dir", str(tools_dir), "doctor", "--mode", "critical"],
        env=env,
        timeout=60,
    )
    doctor_payload: dict[str, Any] = {}
    if doctor_stdout.strip():
        try:
            doctor_payload = json.loads(doctor_stdout)
        except json.JSONDecodeError:
            doctor_payload = {"raw": doctor_stdout.strip()}

    return {
        "gateprobes_rust_lean": tool_entry(plugin_bin, [str(plugin_bin), "--version"]),
        "cargo_hax": tool_entry(
            cargo_hax, [str(cargo_hax), "--version"], join_lines=True
        ),
        "lean": tool_entry(lean_bin, [str(lean_bin), "--version"]),
        "lake": tool_entry(lake_bin, [str(lake_bin), "--version"]),
        "nanoda_bin": tool_entry(
            nanoda_bin,
            [str(nanoda_bin), "--help"] if nanoda_bin else None,
        ),
        "bwrap": tool_entry(
            bwrap_bin, [str(bwrap_bin), "--version"] if bwrap_bin else None
        ),
        "rustc": rustc_entry,
        "extraction_backends": extraction_backends,
        "doctor_returncode": doctor_rc,
        "doctor_critical": doctor_payload,
        "doctor_stderr": doctor_stderr.strip() if doctor_stderr.strip() else None,
        "section_10_note": (
            "Extraction via cargo-hax/charon-driver links nightly librustc_driver; "
            "formal verification remains isolated and non-authoritative until an explicit §8 policy delta."
        ),
    }


REQUIRED_EXTRACTION_BACKENDS = (
    "charon",
    "charon_driver",
    "aeneas",
    "nightly_rustc",
)

BACKEND_CONSTRAINT_FIELDS: dict[str, frozenset[str]] = {
    "charon": frozenset({"path", "sha256", "version"}),
    "charon_driver": frozenset({"path", "sha256", "needed_rustc_driver"}),
    "aeneas": frozenset({"path", "sha256", "version"}),
    "nightly_rustc": frozenset({"toolchain", "path", "sha256", "version"}),
}


def _backend_entry_matches_constraint(
    actual: dict[str, Any], constraint: dict[str, Any], backend_key: str
) -> bool:
    for field, expected_value in constraint.items():
        if field == "needed_rustc_driver":
            act_val = actual.get("needed_rustc_driver")
            if not isinstance(act_val, list) or not isinstance(expected_value, list):
                return False
            if sorted(str(v) for v in act_val) != sorted(str(v) for v in expected_value):
                return False
        else:
            if actual.get(field) != expected_value:
                return False
    return True


def _verify_extraction_backends(
    manifest: dict[str, Any],
    expected_backends: Any,
    violations: list[str],
) -> None:
    backends = manifest.get("extraction_backends")
    if not isinstance(backends, dict):
        violations.append("toolchain manifest missing extraction_backends inventory")
        actual_by_key: dict[str, list[dict[str, Any]]] = {}
    else:
        actual_by_key = {}
        for key in REQUIRED_EXTRACTION_BACKENDS:
            entries = backends.get(key)
            if not isinstance(entries, list) or not entries:
                violations.append(
                    f"required extraction backend missing from toolchain manifest: {key}"
                )
                continue
            valid_entries: list[dict[str, Any]] = []
            for idx, item in enumerate(entries):
                if not isinstance(item, dict):
                    violations.append(
                        f"extraction_backends.{key}[{idx}] must be an object"
                    )
                    continue
                if not item.get("path"):
                    violations.append(
                        f"extraction_backends.{key}[{idx}] missing binary path"
                    )
                sha = item.get("sha256")
                if not isinstance(sha, str) or len(sha) != 64:
                    violations.append(
                        f"extraction_backends.{key}[{idx}] missing valid sha256 digest"
                    )
                if key in ("charon", "aeneas", "nightly_rustc"):
                    ver = item.get("version")
                    if not isinstance(ver, str) or not ver.strip():
                        violations.append(
                            f"extraction_backends.{key}[{idx}] missing version"
                        )
                    elif key == "nightly_rustc" and (
                        not ver.startswith("rustc ") or "nightly" not in ver
                    ):
                        violations.append(
                            f"extraction_backends.nightly_rustc[{idx}] unexpected version: {ver!r}"
                        )
                if key == "nightly_rustc":
                    tc = item.get("toolchain")
                    if not isinstance(tc, str) or not tc.strip():
                        violations.append(
                            f"extraction_backends.nightly_rustc[{idx}] missing toolchain name"
                        )
                if key == "charon_driver":
                    needed = item.get("needed_rustc_driver")
                    if not isinstance(needed, list):
                        violations.append(
                            f"extraction_backends.charon_driver[{idx}] missing needed_rustc_driver list"
                        )
                valid_entries.append(item)
            actual_by_key[key] = valid_entries

    if expected_backends is None:
        return
    if not isinstance(expected_backends, dict):
        violations.append("expected_manifest extraction_backends must be an object")
        return

    unknown_backend_keys = sorted(
        set(expected_backends.keys()) - set(REQUIRED_EXTRACTION_BACKENDS)
    )
    if unknown_backend_keys:
        violations.append(
            f"unrecognized extraction_backends constraint key(s) in expected_manifest: {unknown_backend_keys}"
        )

    for key, raw_spec in expected_backends.items():
        if key not in REQUIRED_EXTRACTION_BACKENDS:
            continue
        if isinstance(raw_spec, dict):
            constraints = [raw_spec]
        elif isinstance(raw_spec, list) and raw_spec:
            constraints = raw_spec
        else:
            violations.append(
                f"expected_manifest extraction_backends.{key} must be a non-empty list or object"
            )
            continue

        allowed_fields = BACKEND_CONSTRAINT_FIELDS[key]
        valid_constraints: list[dict[str, Any]] = []
        for idx, item in enumerate(constraints):
            if not isinstance(item, dict) or not item:
                violations.append(
                    f"expected_manifest extraction_backends.{key}[{idx}] must be a non-empty object"
                )
                continue
            unknown_fields = sorted(set(item.keys()) - allowed_fields)
            if unknown_fields:
                violations.append(
                    f"unrecognized constraint field(s) in expected_manifest extraction_backends.{key}[{idx}]: {unknown_fields}"
                )
                continue
            valid_constraints.append(item)

        actual_entries = actual_by_key.get(key, [])
        if not actual_entries:
            violations.append(
                f"expected extraction backend missing from manifest: {key}"
            )
            continue

        for idx, constraint in enumerate(valid_constraints):
            if not any(
                _backend_entry_matches_constraint(act, constraint, key)
                for act in actual_entries
            ):
                violations.append(
                    f"trusted extraction_backends.{key}[{idx}] mismatch: no actual entry satisfies {constraint}"
                )

        if valid_constraints:
            for idx, act in enumerate(actual_entries):
                if not any(
                    _backend_entry_matches_constraint(act, constraint, key)
                    for constraint in valid_constraints
                ):
                    violations.append(
                        f"untrusted actual extraction_backends.{key}[{idx}] ({act.get('path')}, sha256={act.get('sha256')}) does not match expected_manifest"
                    )


def verify_toolchain_manifest(
    manifest: dict[str, Any],
    expected_manifest: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Fail-closed verification of tool identity, extraction backends, doctor health, and optional pinned digests."""
    violations: list[str] = []

    required_tools = (
        "gateprobes_rust_lean",
        "cargo_hax",
        "lean",
        "lake",
        "nanoda_bin",
        "bwrap",
        "rustc",
    )
    for key in required_tools:
        entry = manifest.get(key)
        if not isinstance(entry, dict) or not entry.get("found"):
            violations.append(f"required formal tool missing or unresolved: {key}")
            continue
        if not entry.get("sha256"):
            violations.append(f"required formal tool missing sha256 digest: {key}")
        if not entry.get("version"):
            violations.append(f"required formal tool missing version: {key}")

    rustc_entry = manifest.get("rustc") or {}
    if rustc_entry.get("found"):
        rustc_path = str(rustc_entry.get("path") or "")
        rustc_ver = str(rustc_entry.get("version") or "")
        if Path(rustc_path).name == "rustup" or rustc_ver.startswith("rustup"):
            violations.append(
                f"rustc entry resolved to rustup proxy instead of compiler binary: path={rustc_path!r}, version={rustc_ver!r}"
            )
        elif not rustc_ver.startswith("rustc "):
            violations.append(f"unexpected rustc version format: {rustc_ver!r}")

    hax_entry = manifest.get("cargo_hax") or {}
    if hax_entry.get("found"):
        hax_ver = str(hax_entry.get("version") or "").strip()
        if hax_ver == "hax" or "version=" not in hax_ver:
            violations.append(
                f"cargo_hax version is incomplete/truncated: {hax_ver!r}"
            )

    doctor_rc = manifest.get("doctor_returncode")
    doctor = manifest.get("doctor_critical")
    if doctor_rc != 0:
        violations.append(f"gateprobes-rust-lean doctor --mode critical exited rc={doctor_rc}")
    if not isinstance(doctor, dict) or doctor.get("healthy") is not True:
        violations.append("gateprobes-rust-lean doctor --mode critical did not report healthy=true")
    else:
        doctor_tools = doctor.get("tools")
        if not isinstance(doctor_tools, list) or not doctor_tools:
            violations.append("doctor_critical missing tools inventory")
        else:
            doc_by_name = {
                t.get("name"): t for t in doctor_tools if isinstance(t, dict) and t.get("name")
            }
            for t in doctor_tools:
                if not isinstance(t, dict):
                    continue
                if t.get("found") is not True or t.get("error") is not None:
                    violations.append(
                        f"doctor reported unhealthy tool {t.get('name')!r}: found={t.get('found')}, error={t.get('error')!r}"
                    )
            cross_map = {
                "rustc": "rustc",
                "cargo-hax": "cargo_hax",
                "lean": "lean",
                "lake": "lake",
                "bwrap": "bwrap",
                "nanoda_bin": "nanoda_bin",
            }
            for doc_name, man_key in cross_map.items():
                doc_entry = doc_by_name.get(doc_name)
                man_entry = manifest.get(man_key) or {}
                if doc_entry is None:
                    violations.append(f"doctor_critical missing expected tool {doc_name!r}")
                    continue
                if not man_entry.get("found"):
                    continue
                doc_ver = " ".join(str(doc_entry.get("version") or "").split())
                man_ver = " ".join(str(man_entry.get("version") or "").split())
                if doc_ver and man_ver and doc_ver != man_ver:
                    violations.append(
                        f"tool version conflict for {doc_name}: doctor={doc_ver!r} vs manifest={man_ver!r}"
                    )
                doc_path = doc_entry.get("path")
                if doc_path:
                    if man_key == "rustc":
                        invoked = man_entry.get("invoked_path")
                        real_p = man_entry.get("path")
                        matches_rustc = (
                            (invoked and paths_refer_to_same_target(Path(doc_path), Path(invoked)))
                            or (real_p and paths_refer_to_same_target(Path(doc_path), Path(real_p)))
                        )
                        if not matches_rustc:
                            violations.append(
                                f"tool path conflict for rustc: doctor={doc_path!r} vs manifest invoked={invoked!r} real={real_p!r}"
                            )
                    else:
                        man_path = man_entry.get("path")
                        if man_path and not paths_refer_to_same_target(Path(doc_path), Path(man_path)):
                            violations.append(
                                f"tool path conflict for {doc_name}: doctor={doc_path!r} vs manifest={man_path!r}"
                            )

    expected_backends = None
    if expected_manifest is not None:
        if not isinstance(expected_manifest, dict):
            violations.append("expected_manifest must be a JSON object")
        else:
            unwrapped = (
                expected_manifest["toolchain_manifest"]
                if isinstance(expected_manifest.get("toolchain_manifest"), dict)
                and "tools" not in expected_manifest
                else expected_manifest
            )
            if "tools" in unwrapped:
                expected_tools = unwrapped["tools"]
                if not isinstance(expected_tools, dict):
                    violations.append("expected_manifest.tools must be a JSON object")
                    expected_tools = {}
                else:
                    unknown_tools = sorted(set(expected_tools.keys()) - set(required_tools))
                    if unknown_tools:
                        violations.append(
                            f"unrecognized tool constraint key(s) in expected_manifest.tools: {unknown_tools}"
                        )
            else:
                expected_tools = unwrapped
                known_manifest_keys = set(required_tools) | {
                    "extraction_backends",
                    "doctor_returncode",
                    "doctor_critical",
                    "doctor_stderr",
                    "section_10_note",
                }
                unknown_top = sorted(set(unwrapped.keys()) - known_manifest_keys)
                if unknown_top:
                    violations.append(
                        f"unrecognized constraint key(s) in expected_manifest: {unknown_top}"
                    )

            for key, spec in expected_tools.items():
                if key not in required_tools:
                    continue
                if not isinstance(spec, dict):
                    violations.append(
                        f"expected_manifest tool constraint for {key} must be an object"
                    )
                    continue
                actual = manifest.get(key) or {}
                if not actual.get("found"):
                    violations.append(f"expected tool missing: {key}")
                    continue
                if "sha256" in spec and actual.get("sha256") != spec["sha256"]:
                    violations.append(
                        f"trusted sha256 mismatch for {key}: expected {spec['sha256']}, got {actual.get('sha256')}"
                    )
                if "version" in spec and actual.get("version") != spec["version"]:
                    violations.append(
                        f"trusted version mismatch for {key}: expected {spec['version']!r}, got {actual.get('version')!r}"
                    )

            if "extraction_backends" in unwrapped:
                expected_backends = unwrapped["extraction_backends"]

    _verify_extraction_backends(manifest, expected_backends, violations)

    return {
        "passed": not violations,
        "violations": violations,
    }


def run_plugin(
    plugin_bin: Path,
    tools_dir: Path,
    cwd: Path,
    extra_args: list[str],
) -> tuple[int, dict[str, Any], str]:
    env = build_execution_env(tools_dir)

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
    with tempfile.TemporaryDirectory(prefix="gh-acc-pass-") as tmp:
        work = Path(tmp) / "verified-kernels"
        copy_kernel_crate(crate_dir, work)
        # 1a. critical mode (Lean default + nanoda_bin + bwrap + independent baseline)
        rc_crit, rep_crit, stderr_crit = run_plugin(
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
            work,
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
        "--expected-toolchain-manifest",
        type=Path,
        default=None,
        help="Optional trusted JSON manifest pinning expected tool versions and SHA-256 digests",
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
    if args.approved_contract_dir is not None:
        require(
            not paths_refer_to_same_target(args.approved_contract_dir, crate_dir),
            "approved contract directory must be independent of candidate crate directory",
        )
    plugin_bin = resolve_plugin_bin(args.plugin_bin)
    tools_dir = resolve_tools_dir(args.tools_dir)

    cand_contract = load_contract(crate_dir / "proofs" / "formal-contract.toml")
    expected_theorems = len(cand_contract["theorems"])
    expected_functions = len(cand_contract["obligations"])

    expected_manifest = None
    if args.expected_toolchain_manifest is not None:
        expected_manifest = json.loads(
            args.expected_toolchain_manifest.read_text(encoding="utf-8")
        )
    toolchain_manifest = collect_toolchain_manifest(plugin_bin, tools_dir)
    toolchain_audit = verify_toolchain_manifest(
        toolchain_manifest, expected_manifest=expected_manifest
    )

    with tempfile.TemporaryDirectory(prefix="gh-trusted-baseline-") as base_tmp:
        if args.baseline_dir is not None:
            baseline_dir = args.baseline_dir.resolve()
            require(
                not paths_refer_to_same_target(baseline_dir, crate_dir),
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

        if toolchain_audit["passed"]:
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
        else:
            results = []

    summary = {
        "schema": "gatehouse-verified-kernels-strict-acceptance/v2",
        "passed": (
            toolchain_audit["passed"]
            and independent_audit["passed"]
            and bool(results)
            and all(item["passed"] for item in results)
        ),
        "plugin_bin": str(plugin_bin),
        "tools_dir": str(tools_dir),
        "crate_dir": str(crate_dir),
        "expected_theorems": expected_theorems,
        "expected_functions": expected_functions,
        "baseline_provenance": baseline_provenance,
        "independent_baseline_audit": independent_audit,
        "toolchain_audit": toolchain_audit,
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
