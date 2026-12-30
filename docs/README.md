# Documentation / 文档目录

> **Current release / 当前正式版：** Core **v0.16.0** is published and verified on [GitHub Releases](https://github.com/musutrade/GateHouse/releases/tag/v0.16.0) and [crates.io (`harness-gate`)](https://crates.io/crates/harness-gate/0.16.0).
> See the [0.16.0 release notes](releases/0.16.0.zh-CN.md), [public verification receipt](releases/0.16.0-public-verification.md), and [release status](release-status.md).

GateHouse maintains the `harness-gate` Core CLI. External language collectors, runtime adapters, and ecosystem presets live in [GateProbes](https://github.com/musutrade/GateProbes) (see [repository migration](gatehouse-migration.md) and [migration acceptance](gatehouse-migration-acceptance.md)).

Start with the [English README](../README.md) or [中文 README](../README.zh-CN.md) for installation and a 2-minute quick start.

---

## 1. Quick Start & AI Coding / 快速入门与 AI 编程

| Guide / 文档 | What it covers / 适用场景 |
| --- | --- |
| [English README](../README.md) · [中文 README](../README.zh-CN.md) | Installation ([EN](../README.md#installation) / [ZH](../README.zh-CN.md#安装)), 2-minute quick start, command overview |
| [AI Coding & Agent Integration](guides/ai-coding.md) | Execution-only onboarding (`init --execution-only`), `agent-guidance`, read-only `mcp` server, `diagnose --file --json`, machine-readable `--json`, and `[[dependency_rules]]` |
| [Reports, Local History & Git Hooks](guides/reports-and-history.md) | Interactive `init`, offline HTML reports & GitHub Actions export, automatic local archiving, `report <verify\|history\|dashboard\|export>` (`report-*`), and explicit Git hooks |
| [Reference Ecosystem Presets](quality-presets.md) | Signed GateProbes presets (`plugin-lock`), project bootstrapping, and verification boundaries |

---

## 2. Configuration, Execution & Architecture / 配置、执行与架构审计

| Guide / 文档 | What it covers / 适用场景 |
| --- | --- |
| [Configuration Reference (EN)](configuration.md) · [配置参考 (ZH)](configuration.zh-CN.md) | Complete `flow.toml`, `secrets.toml`, `audit.toml` (including `[[dependency_rules]]`), and schema v2 reference |
| [Verification Plan (EN)](verification-plan.md) · [验证计划 (ZH)](verification-plan.zh-CN.md) | Scope matching, `--explain-plan`, impact analysis, and `step` execution semantics |
| [Step Cache](step-cache.md) · [Windows Step-Cache Evaluation](step-cache-windows-evaluation.md) · [Input Snapshots](input-snapshots.md) | Deterministic `step-cache/v1` caching, Windows trusted-storage evaluation & acceptance gates, and staged/worktree snapshot isolation |
| [Execution Boundary](execution-boundary.md) · [Result Boundary](result-boundary.md) · [Result Identities](result-identities.md) · [Saved Results](saved-results.md) | Authoritative verification boundaries, result schema identities, and report retention |
| [Published JSON Schemas](../schema/README.md) | Versioned schemas (`machine-result/v1`, `verification-result-summary/v1`, `dependency-graph/v1`, `findings/v1`, `file-diagnostic/v1`, etc.) |

---

## 3. Quality Gates & Collectors / 质量门禁与采集器

| Guide / 文档 | What it covers / 适用场景 |
| --- | --- |
| [Quality Workflow](quality-workflow.md) | End-to-end quality workflow: collectors measure, Rust Core evaluates and decides fail-closed |
| [Quality Configuration](quality-configuration.md) · [Quality Profiles](quality-profiles.md) · [Quality Verification](quality-verification.md) | `quality.toml`, partial vs. full profiles, rule evaluation, and evidence verification |
| [Quality Baselines](quality-baselines.md) · [Quality Compilation](quality-compilation.md) | Baseline resolution, debt ratchet (no-regression), and waiver semantics |
| [Trusted Collectors](quality-collectors.md) · [Plugin Lock (EN)](plugin-lock.md) · [Plugin Lock (ZH)](plugin-lock.zh-CN.md) · [Standalone Rust Plugin](quality/standalone-installation.md) | Signed collector installation, digest pinning, and trust boundaries |
| [Multi-Language Collector Certification](quality/collector-certification.md) · [TypeScript/Angular Certification](quality/typescript-certification.md) | Machine-checked GateProbes certification reconciliation across Python, Go, and JS/TS (no fabricated cross-ecosystem equivalence) |

---

## 4. Findings, Troubleshooting & Operations / 问题反馈、排查与运维

| Guide / 文档 | What it covers / 适用场景 |
| --- | --- |
| [Findings & SARIF Integration](findings.md) | Versioned `findings/v1`, SARIF export, and explicit GitHub PR annotations |
| [Failure Codes](failure-codes.md) · [常见修复路径](../README.zh-CN.md#常见修复路径) | Structured diagnostic codes, exit codes, and recovery actions |
| [Operator Recovery](operator-recovery.md) · [Operator Lifecycle Migration](operator-lifecycle-migration.md) | Service lease recovery, cleanup journals, and operator lifecycle transitions |
| [Podman Native Lifecycle](podman-native-lifecycle.md) · [Runtime Lifecycle v1](runtime-lifecycle-v1.md) · [Runtime Readiness v3](runtime-readiness-v3.md) · [Protocol Retirement Matrix](runtime-protocol-retirement-matrix.md) | Signed runtime adapter lifecycle & readiness contracts, generation evolution inventory, and retirement boundaries |
| [Local Storage](local-storage.md) · [Repository Size Policy](repository-size-policy.md) | Inspecting/pruning local report & cache artifacts and incremental repo size limits |

---

## 5. Governance, Formal Verification & Development / 治理、形式化验证与开发

| Guide / 文档 | What it covers / 适用场景 |
| --- | --- |
| [Engineering Policy](engineering-policy.md) · [Python Retention & Oracle Review](quality/python-retention.md) | Normative red lines (fail-closed authority, CRAP `<= 30`, coverage `>= 80%`) and frozen C/D-class Python oracle retirement ledger |
| [Core API Contracts](core-api-contracts.md) | Internal Rust Core module contracts and security invariants |
| [Lean 4 Verified Kernels](../tools/harness-gate/quality-core/verified-kernels/Cargo.toml) · [Formal Contract](../tools/harness-gate/quality-core/verified-kernels/proofs/formal-contract.toml) | Formally verified comparison, verdict, policy aggregation, debt-ratchet, evidence, plan, scheduler, lease, and adapter kernels (`gatehouse-verified-kernels`) |
| [Rattle Authority (Linux x86-64)](../tools/harness-gate/rattle-authority/README.md) · [Verifier Script](../tools/formal/verify_rattle_authority.py) | Opt-in out-of-process Rattle `.verdict` authority covering all 9 `#![total]` kernels and 5 verified loops (`GHRA` v2, Linux sealed `memfd`, `enforce`/`shadow` runtime modes) |
| [Contributing](../CONTRIBUTING.md) · [Pinned Regression Data](../test-data/README.md) | Building from source, running `nextest`/`clippy`/`run_core.py`, and managing offline test-data |
| [CI Topology](quality/ci-topology/README.md) · [Docs-Only CI Routing](quality/ci-docs-routing.md) | Required CI checks, shard topology, and fast pure-docs CI routing |
| [Release Governance](release-governance.md) | Protected release workflow, Sigstore provenance, and crates.io publication rules |

---

## 6. Releases, Decisions & Historical Archive / 发布记录、决策与归档

| Guide / 文档 | What it covers / 适用场景 |
| --- | --- |
| [Release Status](release-status.md) · [Historical Releases (0.14.0 – 0.4.2)](releases/history.md) | Current published versions table, acceptance receipts, compatibility, and release history |
| [Architecture Decision Records (ADRs)](adr/README.md) · [Historical Specifications](specs/README.md) | Point-in-time design decisions and historical specifications |
| [Historical Process Archive](archive/README.md) | Completed remediation logs, probes, and retired migration proposals (including [runtime plugin boundary proposal](archive/runtime-plugin-boundary.md)) |
| [Archived Evidence Restoration](quality/archived-evidence.md) | Index and verified restoration of externalized historical validation archives |

---

> **Boundary note:** Core installation, collector installation, native measurement certification, and project policy adoption are separate milestones. Installing a preset or collector does not create a trusted baseline or prove that a project's quality gates pass.
