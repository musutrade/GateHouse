# GateHouse (`harness-gate`)

[English](README.md) | [简体中文](README.zh-CN.md) | [Documentation](docs/README.md) | [AI Coding Guide](docs/guides/ai-coding.md)

**Configuration-driven, fail-closed project verification CLI written in Rust:**
`init -> verify -> one project decision`.

> **Current release:** Core **v0.16.0** is published on [GitHub Releases](https://github.com/musutrade/GateHouse/releases/tag/v0.16.0) and [crates.io (`harness-gate`)](https://crates.io/crates/harness-gate/0.16.0) — see [release notes](docs/releases/0.16.0.zh-CN.md), [public verification receipt](docs/releases/0.16.0-public-verification.md), and [release status](docs/release-status.md).
> Active Core development lives in **GateHouse**; external collectors and ecosystem presets live in **[GateProbes](https://github.com/musutrade/GateProbes)**.

---

## Why GateHouse?

- **Fail-closed authority in Rust**: Mandatory built-in secret scanning and architecture auditing always run before external build/test steps; missing, stale, or unverifiable required evidence always blocks (`FAIL`).
- **Built for AI coding assistants**: Structured JSON summaries (`verify`/`step`/`hook --json`), opt-in secret-redacted `--failure-tail-lines`, strictly read-only 5-tool stdio MCP server (`harness-gate mcp`), idempotent `AGENTS.md`/`CLAUDE.md` rule generation (`agent-guidance`), and fast partial file diagnostics (`diagnose --file --json`).
- **Formally verified decision kernels**: Core comparison, verdict/waiver, policy aggregation, debt-ratchet, evidence, plan certificate, scheduler, lease, and adapter replay-window rules live in `gatehouse-verified-kernels` (`0.2.0`), backed by 103 Lean 4 theorems and dual-kernel (`Lean 4` + `nanoda_bin`) checks. On Linux x86-64 (AVX2), operators can optionally enable the out-of-process [Rattle Authority](tools/harness-gate/rattle-authority/README.md) binary (`GATEHOUSE_RATTLE_AUTHORITY` + `GATEHOUSE_RATTLE_AUTHORITY_SHA256`, `enforce` or `shadow` mode, Linux sealed `memfd`) for end-to-end machine-checked `.verdict` execution with zero changes to project configs.
- **Deterministic architecture & dependency-graph audits**: Lexical regex/allowlist rules plus optional Cargo workspace `[[dependency_rules]]` layering & cycle checks (`dependency-graph/v1`) in `.harness-gate/audit.toml`.
- **Language-agnostic orchestration**: Execution mechanics live in `flow.toml`; optional quality policies live in `quality.toml`. Collectors measure facts; Rust Core decides.

---

## Installation

### From crates.io

```bash
cargo install harness-gate --version 0.16.0 --locked
```

### Pre-built Binaries (Verified Installer)

Download pre-built binaries for Linux (`x86_64`), macOS (`x86_64`, `arm64`), and Windows (`x86_64`) from [v0.16.0](https://github.com/musutrade/GateHouse/releases/tag/v0.16.0), or use the checksum- and Sigstore-verified installer:

```bash
curl --fail --show-error --location --proto '=https' --tlsv1.2 \
  -o /tmp/harness-gate-install.sh \
  https://raw.githubusercontent.com/musutrade/GateHouse/v0.16.0/install.sh
bash /tmp/harness-gate-install.sh --version v0.16.0
harness-gate --version
```

Manual verification of downloaded assets (`SHA256SUMS` + Sigstore):

```bash
sha256sum --check SHA256SUMS
cosign verify-blob --signature harness-gate-linux-amd64.sig \
  --certificate harness-gate-linux-amd64.crt \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  --certificate-identity 'https://github.com/musutrade/GateHouse/.github/workflows/release.yml@refs/tags/v0.16.0' \
  harness-gate-linux-amd64
```

### From Source

```bash
git clone https://github.com/musutrade/GateHouse.git
cd GateHouse
cargo install --locked --path tools/harness-gate
```

---

## Installation and Quick Start

### Step 1: Execution-only quick start (60 seconds)

In any Git repository, initialize with the built-in `generic` preset (or any reviewed external preset from GateProbes using `--presets-dir` + `--execution-only`):

```bash
harness-gate init --preset generic --execution-only
harness-gate config check
harness-gate verify --plan --all --json
harness-gate verify --all --json --failure-tail-lines 20
```

`--execution-only` creates only `flow.toml`, `audit.toml`, `secrets.toml`, and `.gitignore` — it omits `quality.toml` and explicitly reports `quality.status = "not_configured"` (never fabricating a quality pass).

### Step 2: Connect AI Coding Assistants

```bash
# Preview and insert managed workflow rules into AGENTS.md or CLAUDE.md
harness-gate agent-guidance --target AGENTS.md --dry-run

# Fast non-authoritative single-file check during editing
harness-gate diagnose --file src/main.rs --json

# Run strictly read-only 5-tool MCP server over stdio (zero writes/subprocesses/network)
harness-gate --project-root /path/to/repo mcp
```

See the full **[AI Coding Workflow Guide](docs/guides/ai-coding.md)** for Claude Code / Codex / Cursor MCP setup.

### Step 3: Add Trusted Quality Gates (Optional)

When you are ready for coverage (`>= 80%`), CRAP (`<= 30`), and debt-ratchet enforcement, initialize with a reviewed GateProbes catalog (`--presets-dir /path/to/GateProbes/presets`), inspect `QUALITY.md`, and run `harness-gate verify --profile ci --all`. See [docs/quality-workflow.md](docs/quality-workflow.md) and [docs/quality-presets.md](docs/quality-presets.md).

---

## Working Model

```text
Git changed files
  -> scope.rules (path -> components)
  -> steps matched by component + profile (hook / full / ci)
  -> mandatory secret scan + architecture audit (incl. optional [[dependency_rules]])
  -> project-owned build / lint / test commands (parallel scheduler, timeouts, parsers)
  -> optional quality collectors + trusted baseline + Rust policy evaluation
  -> unified blocking decision + JSON / Markdown / optional HTML / JUnit reports
```

---

## Command Overview

`harness-gate --help` organizes commands into four sections (**Daily Verification**, **Configuration & Diagnostics**, **Reports & Findings**, and **Advanced & Operations**). Grouped `report <verify|dashboard|history|export>` and `cache clear` subcommands are equivalent to their top-level `report-*` and `cache-clear` counterparts.

| Section | Command | Description |
| --- | --- | --- |
| Daily Verification | `harness-gate verify` (`check`) | Run mandatory gates, matched steps, and optional quality evaluation (`--all`, `--staged`, `--base`, `--profile`, `--plan`, `--json`, `--failure-tail-lines N`). |
| Daily Verification | `harness-gate hook` | Run the fast staged pre-commit profile (`--json`, `--failure-tail-lines N`). |
| Daily Verification | `harness-gate step <id>` | Run one full-profile step after mandatory secrets and audit gates (`--json`, `--failure-tail-lines N`). |
| Daily Verification | `harness-gate scope` | Show changed files and matched components (`--json`). |
| Daily Verification | `harness-gate secrets` | Scan tracked/working-tree or `--staged` files for credentials without printing secrets (`--json`). |
| Daily Verification | `harness-gate audit` | Run deterministic architecture & optional Cargo `[[dependency_rules]]` graph checks (`--json`). |
| Daily Verification | `harness-gate diagnose --file <p>` | Non-authoritative, partial file-level diagnostic (`--json` -> `file-diagnostic/v1`). |
| Configuration & Diagnostics | `harness-gate init` / `presets` | Initialize `.harness-gate/` config (`--execution-only`, `--preset`, `--presets-dir`, `--interactive`, `--plugin`) or list presets. |
| Configuration & Diagnostics | `harness-gate config check` | Validate `flow.toml`, `audit.toml`, `secrets.toml`, and optional `quality.toml` (also `print`, `suggest`, `import`, `migrate`). |
| Configuration & Diagnostics | `harness-gate doctor` | Check declared local toolchain and project prerequisites (`--json`, `--strict`). |
| Configuration & Diagnostics | `harness-gate explain <code>` | Explain any failure, CLI, or `HGCFG-*` diagnostic code (`--list`, `--search`, `--json`). |
| Configuration & Diagnostics | `harness-gate schema export` | Export `flow.schema.json` or `quality.schema.json`. |
| Configuration & Diagnostics | `harness-gate agent-guidance` | Preview (`--dry-run`) and interactively apply a managed block to `AGENTS.md` or `CLAUDE.md`. |
| Configuration & Diagnostics | `harness-gate mcp` | Strictly read-only 5-tool MCP stdio server by default (`explain`, `config_check`, `verify_plan`, `config_suggest`, `scope_readonly`); opt-in host-authorized execution tools require `--allow-authorized-exec --execution-grant` (see [threat model](docs/mcp-execution-and-suggest-apply.md)). |
| Reports & Findings | `harness-gate report <verify\|dashboard\|history\|export>` | Verify, query, render offline HTML dashboards from, or export pinned local report archives (top-level `report-verify` / `report-dashboard` / `report-history` / `report-export` remain supported). |
| Reports & Findings | `harness-gate findings` / `parse-logs` | Consume completed reports as structured findings or SARIF (never evaluates policy), or extract JSONL trace errors. |
| Advanced & Operations | `harness-gate cache clear` / `cache-clear` | Clear authenticated local step-cache entries while retaining unknown or modified files. |
| Advanced & Operations | `harness-gate cleanup` / `lifecycle-cleanup` | Reclaim stale resource leases or reconcile a retained lifecycle service by exact fence and invocation. |
| Advanced & Operations | `harness-gate plugins` / `quality` / `adapter` / `compat` / `podman-capture` | Validate plugin locks, run advanced quality/adapter/compat interfaces, or capture read-only Podman evidence. |

For detailed report, history archive, interactive init, and external hook instructions, see **[docs/guides/reports-and-history.md](docs/guides/reports-and-history.md)**.

---

## Common Failure & Diagnostic Codes

Use `harness-gate explain <CODE>` (or `harness-gate explain --list`) for actionable guidance. Full registry: **[docs/failure-codes.md](docs/failure-codes.md)**.

| Category | Examples | Meaning |
| --- | --- | --- |
| Built-in gates | `SECRET_SCAN_FAILED`, `AUDIT_FAILED` | Credential match or architecture / dependency-graph violation blocked execution. |
| Execution | `STEP_FAILED`, `STEP_TIMED_OUT`, `PARSER_FAILED`, `STEP_CANCELLED` | Project command failed, timed out, fell below parser minimums, or was cancelled. |
| Quality | `QUALITY_BLOCKED`, `QUALITY_MEASUREMENT_ERROR` | Policy/ratchet violation or missing/unverifiable required evidence. |
| Config / CLI | `HGCFG-*`, `E1000`–`E1401` | Configuration schema/constraint error or CLI boundary rejection. |

---

## Configuration & Documentation Map

- **[Documentation Index](docs/README.md)** — Full role-based guide directory.
- **[AI Coding Workflow Guide](docs/guides/ai-coding.md)** — MCP, `AGENTS.md`, `diagnose`, JSON summaries & redacted tails.
- **[Configuration Reference (EN)](docs/configuration.md)** / **[配置参考 (中文)](docs/configuration.zh-CN.md)** — Complete `flow.toml`, `audit.toml` (v2 + `[[dependency_rules]]`), `secrets.toml`, and [JSON Schemas](schema/README.md).
- **[Reports, History & Hooks Guide](docs/guides/reports-and-history.md)** — Offline HTML reports, hotspots, dashboards, local archives, and explicit Git hooks.
- **[Quality Workflow & Presets](docs/quality-workflow.md)** — Opt-in quality packs, collectors, baselines, and [GateProbes plugin installation](docs/quality/standalone-installation.md).
- **[Engineering Policy](docs/engineering-policy.md)** — Normative fail-closed rules, thresholds (`CRAP <= 30`, coverage `>= 80%`), and extension boundaries.
- **[Release Status](docs/release-status.md)** & **[Changelog](CHANGELOG.md)** — Published versions, receipts, and migration notes.

---

## Development (Contributing to GateHouse)

Ordinary Rust builds and unit tests require **no** historical evidence downloads; full regression and doc checks hydrate pinned data on demand via `tools/maintenance/test_data.py` (see [test-data/README.md](test-data/README.md) and [CONTRIBUTING.md](CONTRIBUTING.md)).

```bash
# Fast local Rust validation
cargo nextest run --manifest-path tools/harness-gate/Cargo.toml --locked
cargo clippy --manifest-path tools/harness-gate/Cargo.toml --locked --all-targets --all-features -- -D warnings
cargo fmt --manifest-path tools/harness-gate/Cargo.toml -- --check

# Full docs & Python quality suite (requires pinned test-data)
python3 tools/maintenance/test_data.py
python3 tools/quality/docs_consistency.py --pure --output /tmp/docs-check.json
python3 tools/quality/tests/run_core.py
python3 tools/maintenance/workspace_hygiene.py --clean
```

---

## License

MIT License — see [LICENSE](LICENSE).
