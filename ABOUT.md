# About GateHouse

GateHouse is the active development repository for **`harness-gate`**, a
configuration-driven project verification CLI written in Rust. Its workflow is
**`init -> verify -> one project decision`**: declare execution and quality intent,
run the configured checks, and combine their results into one blocking decision.
The CLI command, crates.io package (`harness-gate`), release binary prefix and
`.harness-gate/` configuration directory remain unchanged across the repository
split, while **GateHouse** (Core) and **GateProbes** (collectors and presets)
form the active paired repositories.

## What it does

- Maps Git changes to components and selects checks by profile (`hook`, `full`, `ci`).
- Runs secret scanning and architecture audits before configured external steps.
- Orchestrates project-owned build, lint, test and integration commands with
  timeouts, structured result parsing and temporary service lifecycle management.
- Invokes configured collectors and evaluates their evidence against quality
  policies, trusted baselines and non-regression rules in the Rust core.
- Publishes JSON and Markdown results, with optional HTML/JUnit reports and
  structured evidence for independent consumers.

Execution belongs in `flow.toml`; quality intent belongs in `quality.toml`.
Collectors measure facts; Core owns requiredness, thresholds and the final
quality decision. Missing or invalid required evidence blocks success.
See the [workflow and architecture](docs/quality-workflow.md).

## Repository responsibilities

| Project | Responsibility |
| --- | --- |
| [GateHouse](https://github.com/musutrade/GateHouse) | Core source, CLI, schemas, orchestration, policy evaluation and current issues/PRs. |
| [GateProbes](https://github.com/musutrade/GateProbes) | External collectors, ecosystem presets and independently signed plugin releases. |
| [Harness-Gate](https://github.com/musutrade/Harness-Gate) | Pre-migration history, issues and immutable Core releases through 0.4.8. |

New languages and frameworks integrate through project-owned commands or
collector + capability/policy packs. Support and certification depend on the
actual collector and measurement series; a preset name alone grants no quality
capability. Application-specific tests stay with the application.

## Version and installation

Current Core **0.17.0** is published on GitHub and crates.io (`harness-gate`)
with [verified installation and onboarding acceptance](docs/releases/0.17.0-public-verification.md);
see [release status](docs/release-status.md) and the
[0.17.0 release notes](docs/releases/0.17.0.zh-CN.md) for AI-coding workflows,
Lean 4 verified kernels, opt-in Linux x86-64 Rattle Authority, managed-service
lifecycle-host requirements and the full release chain since Core 0.4.9.

Core embeds only `generic`, loads reviewed GateProbes presets through
`--presets-dir` or `HARNESS_GATE_PRESETS_DIR`, and publishes a Core-only
inventory. Historical releases through Core 0.4.8 retain their immutable
Harness-Gate download and signing identities; Core 0.4.9 and later publish from
GateHouse. Use the [version-specific quick start](README.md#installation-and-quick-start),
[standalone plugin installation guide](docs/quality/standalone-installation.md)
and [verified delivery record](docs/release-status.md).

Core supports Linux, macOS and Windows under the MIT license. Ordinary source
builds need no historical evidence download. Full regression and documentation
checks restore [pinned optional data](test-data/README.md), with digest-verified
caching and an explicit offline mode.

## Start here

- [English README](README.md) / [中文 README](README.zh-CN.md): installation and usage.
- [Documentation index](docs/README.md): configuration, integration and diagnosis.
- [Contributing](CONTRIBUTING.md): build, test and documentation checks.
- [Engineering policy](docs/engineering-policy.md): authority and required quality semantics.
- [Migration acceptance](docs/gatehouse-migration-acceptance.md): source continuity and validation.
- [Issues](https://github.com/musutrade/GateHouse/issues): bugs and feature requests.
- [Crate API documentation](https://docs.rs/harness-gate): published Rust API.
