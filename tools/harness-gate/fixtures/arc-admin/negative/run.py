#!/usr/bin/env python3
"""Replay command-boundary faults in disposable fixtures using the crate-local minimal arc-admin fixture."""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import tomllib

ROOT = Path(__file__).resolve().parent
FIXTURE_ROOT = ROOT.parent
REPO = ROOT.parents[4]

MINIMAL_FROZEN_INPUTS = (
    "sources/.arc-flow/flow.toml.txt",
    "import/flow.toml",
    "import/flow.import.json",
    "quality/quality.toml",
    "quality/packs/backend/capabilities.json",
    "quality/packs/backend/policy.json",
    "quality/packs/frontend/capabilities.json",
    "quality/packs/frontend/policy.json",
    "quality/packs/frontend-api/capabilities.json",
    "quality/packs/frontend-api/policy.json",
)


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def snapshot_frozen_inputs() -> dict[str, str]:
    hashes: dict[str, str] = {}
    for rel in MINIMAL_FROZEN_INPUTS:
        path = FIXTURE_ROOT / rel
        if not path.is_file():
            raise RuntimeError(f"missing required frozen fixture input: {rel}")
        hashes[rel] = digest(path)
    if not hashes:
        raise RuntimeError("frozen fixture input set must not be empty")
    return hashes


def run(binary: Path, output: Path) -> None:
    imported = FIXTURE_ROOT / "import/flow.toml"
    inventory = tomllib.loads(imported.read_text(encoding="utf-8"))
    ids = ["frontend.e2e", "backend.tests", "frontend.fullstack-smoke"]
    steps = {s["id"]: s for s in inventory["steps"] if s["id"] in ids}
    if set(steps) != set(ids):
        raise RuntimeError(f"missing expected step ids in fixture import: {sorted(set(ids) - set(steps))}")
    before = snapshot_frozen_inputs()
    output.mkdir(parents=True, exist_ok=True)
    scratch = output / ".scratch"
    scratch.mkdir(parents=True, exist_ok=True)
    cases = []
    try:
        for step_id in ids:
            for status in [0, 7]:
                with tempfile.TemporaryDirectory(prefix="command-", dir=scratch) as directory:
                    root = Path(directory)

                    def invoke(*args: str) -> dict:
                        command = [str(binary), "--project-root", str(root), *args]
                        result = subprocess.run(command, capture_output=True, text=True, timeout=60)
                        return dict(
                            command=command,
                            exit_code=result.returncode,
                            stdout=result.stdout,
                            stderr=result.stderr,
                        )

                    assert invoke("init", "--preset", "generic")["exit_code"] == 0
                    subprocess.run(["git", "init", "-q", str(root)], check=True)
                    flow = f'''version = 2
[project]
name = "arc-admin-negative-boundary"
default_profile = "full"
hook_profile = "full"
[paths]
reports = ".harness-gate/reports"
audit_config = ".harness-gate/audit.toml"
secrets_config = ".harness-gate/secrets.toml"
[scope]
unmatched = "all"
[[scope.rules]]
patterns = ["**"]
components = ["{steps[step_id]['component']}"]
[policy]
required_steps = ["{step_id}"]
[[steps]]
id = "{step_id}"
label = "controlled command boundary"
component = "{steps[step_id]['component']}"
profiles = ["full"]
program = "sh"
args = ["boundary.sh"]
cwd = "{{root}}"
log = "boundary.log"
timeout_secs = 20
'''
                    (root / ".harness-gate/flow.toml").write_text(flow, encoding="utf-8")
                    script = root / "boundary.sh"
                    script.write_text(
                        f"echo controlled-project-command\nexit {status}\n",
                        encoding="utf-8",
                    )
                    source_hash = digest(script)
                    check = invoke("config", "check")
                    assert check["exit_code"] == 0, check
                    receipt = invoke("verify", "--profile", "full", "--all")
                    assert receipt["exit_code"] == (1 if status else 0), receipt
                    report = json.loads(
                        (root / ".harness-gate/reports/test_result.json").read_text(encoding="utf-8")
                    )
                    assert report["passed"] == (status == 0)
                    step = next(s for s in report["steps"] if s["step_id"] == step_id)
                    assert step["passed"] == (status == 0)
                    log = Path(step["log"]).read_text(encoding="utf-8")
                    assert "controlled-project-command" in log
                    assert report["evidence_complete"]
                    sealed = Path(report["report_directory"])
                    manifest = json.loads((sealed / "manifest.json").read_text(encoding="utf-8"))
                    for artifact in manifest["artifacts"]:
                        path = sealed / artifact["path"]
                        assert digest(path) == artifact["sha256"]
                        assert path.stat().st_size == artifact["size_bytes"]
                    assert source_hash == digest(script)
                    missing_ci = invoke("verify", "--profile", "ci", "--all")
                    assert missing_ci["exit_code"] != 0, missing_ci
                    assert (
                        json.loads(
                            (root / ".harness-gate/reports/test_result.json").read_text(
                                encoding="utf-8"
                            )
                        )
                        == report
                    )
                    case = dict(
                        id=f"{step_id}-{status}",
                        injected_exit_code=status,
                        expected_exit_code=1 if status else 0,
                        original_step=steps[step_id],
                        flow=flow,
                        script=script.read_text(encoding="utf-8"),
                        config_check=check,
                        receipt=receipt,
                        report=report,
                        log=log,
                        manifest=manifest,
                        absent_ci=missing_ci,
                        source_unchanged=True,
                    )
                    rendered = (
                        json.dumps(case)
                        .replace(str(root), "<fixture>")
                        .replace(str(REPO), "<workspace>")
                    )
                    cases.append(json.loads(rendered))
                assert not root.exists()
    finally:
        if scratch.exists():
            shutil.rmtree(scratch)
    after = snapshot_frozen_inputs()
    assert after == before
    (output / "commands.json").write_text(
        json.dumps(
            dict(
                schema="arc-admin-negative-commands/v1",
                imported_flow_sha256=digest(imported),
                frozen_source_hashes=before,
                frozen_sources_unchanged=True,
                disposable_fixtures_removed=True,
                cases=cases,
            ),
            indent=2,
            sort_keys=True,
        )
        + "\n",
        encoding="utf-8",
    )
    print(f"{len(cases)} command controls/negatives passed; disposable fixtures removed")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--harness-gate", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    run(args.harness_gate.resolve(), args.output.resolve())
