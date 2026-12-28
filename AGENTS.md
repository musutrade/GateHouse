# GateHouse (`harness-gate`) — Agent Guide

This repository develops **`harness-gate` Core** (paired with external collectors and ecosystem presets in `musutrade/GateProbes`).

## Active Codebase Map

Focus searches and edits here:

- `tools/harness-gate/src/` — Rust CLI (`cli.rs`, `app/`), config (`config/`), scope (`scope/`), secret scan (`secrets/`), architecture audit (`audit/`), execution & report publication (`verify/`), services & leases (`service/`), signed adapter & runtime hosts (`process/`), findings (`findings/`), report history (`report_history/`), presets (`preset/`).
- `tools/harness-gate/quality-core/` — Language-agnostic evidence validation, policy evaluation, debt/no-regression ratchet, and `verified-kernels/` (Lean 4 formally verified comparison & verdict kernels).
- `tools/harness-gate/runtime-protocol/` — Shared runtime/lifecycle wire & storage protocol crate (`gatehouse-runtime-protocol`).
- `tools/harness-gate/tests/` — Integration tests.
- `schema/` & `tools/harness-gate/quality-core/schema/` — Published JSON Schemas.
- `docs/engineering-policy.md`, `docs/quality-workflow.md`, `docs/configuration.md`, `docs/failure-codes.md` — Active normative docs.

## Historical, Frozen, and Pinned Zones (Do Not Confuse With Active Product)

`.rgignore` and `.cursorignore` hide noisy historical trees from default search (use `rg --no-ignore` if explicitly needed):

- **SHA-256 Handoff Pins (`docs/quality/ci-plugin-test-handoff.json`)**: `tools/quality/tests/run_core.py` enforces exact SHA-256 digests on `guarded_sources` (including `test-data/manifest.json`, `tools/maintenance/test_data.py`, `tools/maintenance/restore_evidence.py`, `tools/harness-gate/presets/default.secrets.toml`, `empty.audit.toml`, and frozen Python reference/oracle modules in `tools/quality/`). Do **not** modify pinned files unless renewing the GateProbes handoff in the same change.
- **Frozen Python Oracles (`docs/quality/python-retention.md`)**: C-class Python policy/evidence modules are reference-only compatibility oracles, never authoritative product code. New product logic belongs in Rust.
- **Dogfood / Retired / Historical Evidence**: `docs/dogfood/arc-admin/`, `retired/`, `docs/quality/issue-*/`, `docs/quality/ci-topology/`, and `docs/benchmarks/` are retained only for compatibility/CI tests. Historical OpenSpec and unreferenced validation archives live in GitHub Release assets indexed by `docs/quality/archived-evidence-index.json`.

## Workspace Hygiene (External Test Data)

Ordinary Rust builds and unit tests do **not** require hydrated external regression data (~50 MB / 1,600+ gitignored files).

```bash
# Check hydrated test-data footprint & local cache status
python3 tools/maintenance/workspace_hygiene.py --status

# Safely remove unmodified hydrated test-data to keep local checkout slim
python3 tools/maintenance/workspace_hygiene.py --clean

# Restore pinned test-data before full regression / docs validation
python3 tools/maintenance/test_data.py          # or --offline when cached
```

## Standard Validation Commands

```bash
# Rust tests, lint, and formatting
cargo nextest run --manifest-path tools/harness-gate/Cargo.toml --locked
cargo clippy --manifest-path tools/harness-gate/Cargo.toml --locked --all-targets --all-features -- -D warnings
cargo fmt --manifest-path tools/harness-gate/Cargo.toml -- --check

# Documentation links, policy anchors, and schema checks
python3 tools/quality/docs_consistency.py --pure --output /tmp/docs-check.json

# Core Python test suite (requires hydrated test-data)
python3 tools/quality/tests/run_core.py
```

## Normative Engineering Red Lines

Every change (human or AI agent) inherits `docs/engineering-policy.md`:

- **Fail-closed authority**: Collectors measure; Rust Core decides. Missing, stale, or unverifiable evidence must block, never pass.
- **Never weaken gates to get green CI**: Do not lower CRAP (`<= 30`), coverage (`>= 80%`), or minimum test counts; do not delete/skip failing tests, self-approve waivers, reset baselines, or fall back to Python/non-authoritative paths.
- **Repo hygiene**: Respect incremental size limits (`tools/maintenance/repository_size.py`); never commit unarchived bulk logs or historical dumps.
