# Python retention and Rust product boundary

GH-152 applies the final dispositions after GH-151's authority transfer, merged
as PR #158 at `63a7f9538b13d4f8888eff6b35663cda40270e70` with successful required
CI. The [original inventory](https://github.com/musutrade/GateHouse/blob/54673d92273d6faf52c35f4a637aa58814709eaf/docs/quality/gh-146/python-boundary.md) remains historical evidence;
the [final inventory](https://github.com/musutrade/Harness-Gate/blob/d9a932b23dcfea709175285b594ca200450a9971/docs/quality/gh-152/python-boundary.json) governs current retention.

The released `harness-gate` binary uses its own `harness_gate::quality` library
module (production sources in `tools/harness-gate/quality-core`) and owns
normalized evidence validation, project/subject identity, typed policy evaluation,
requiredness, baseline/lineage/debt/ratchet and exception semantics, cross-component
contracts, aggregation and project reports. `harness-gate quality evaluate` takes
explicit trusted context and does not require Python or fall back to it. The
legacy report field `mode: shadow` is a compatibility field, not an authority switch.
Native tools and external collectors measure; they cannot choose final decisions.
The separate unpublished `quality-replay` package (historically named
`harness-gate-quality-core`) is a development comparator, not a release dependency.
Repository release eligibility still requires the existing `Required Quality
Aggregate` and all its dependencies. A generic pass cannot waive those checks.

## Final C-class dispositions

All eight modules are frozen at the source hashes in the final inventory.
Their accepted generic behavior is retained solely for compatibility replay,
adapter preflight and rollback investigation. They are not a second product core.

| Module | Retained role | Authoritative replacement / boundary |
| --- | --- | --- |
| `harness_evidence.py` | Evidence oracle and adapter normalization helpers | Rust evidence, schema and measurement integrity |
| `project_model.py` | Project/subject oracle and adapter identity helpers | Rust project and subject validation |
| `policy_engine.py` | Frozen policy oracle | Rust policy evaluation and aggregate requiredness |
| `policy_ratchet.py` | Frozen baseline/lineage/debt/exception oracle | Rust ratchet semantics |
| `cross_component.py` | Frozen contract/provenance oracle | Rust cross-component validation |
| `project_report.py` | Frozen configuration/report oracle | Rust generic project reports |
| `collector_runner.py` | Python process transport with frozen reference preflight | Transport may remain Python; Rust independently validates normalized evidence and decides |
| `quality_evidence.py` | Frozen shared schema helper and legacy `complexity-evidence` validation | Generic `harness-evidence/v1` authority is Rust; legacy Rust measurement validation remains required Python tooling |

The Python policy and project-report CLIs now require `--reference-only`.
Their exit codes describe reference replay outcomes and cannot approve a release.
Library APIs remain available to retained tests and adapters. Required tooling
uses `quality_evidence.py` only for legacy measurement integrity; it does not
import the Python generic decision engine. Regression checks pin the frozen
sources and inspect that required-tool dependency boundary. The shipped CLI
corpus test runs Rust evaluation with an empty executable search path.

## A/B/D retention and retirement

- **A — CI/dev tooling:** retain Python for CI orchestration, documentation checks,
  benchmarks, coverage, risk and CLI contracts. Maintain and test it normally.
  Existing required checks retain their blocking responsibilities; language
  uniformity is not a reason to rewrite them.
- **B — Ecosystem adapters:** retain Python/native-tool parsing and normalization
  behind collector protocol v1. Adapter maintenance may extend measurement support
  through separately reviewed contracts. Calls to frozen helpers are preflight
  or normalization only; Rust revalidates inputs. Development contract replay
  helpers that call Python policy/reporting remain reference-only.
- **D — Migration/reference tooling:** freeze the accepted corpus, expected outputs,
  measurement identities and historical acceptance records. Keep replay drivers
  runnable for regression and rollback; allow portability/security repairs with
  unchanged accepted semantics and full differential evidence. Add new behavior
  in Rust with separately reviewed fixtures, never by refreshing the old oracle
  to hide a mismatch. Advisory replay success has no release-approval path.

C-class hash changes require a reviewed explanation and retained before/after
corpus and negative-matrix evidence; changing a hash alone is not acceptance.
Transport or legacy-measurement fixes in the mixed modules must establish that
generic oracle semantics did not change. Product behavior changes belong in Rust
and a separately reviewed contract delta, not in the frozen Python reference.

Retire a C/D implementation only in a follow-up review once every live replay,
adapter and test caller has a replacement, equivalent positive/negative coverage
is retained, and the accepted rollback no longer needs that implementation.
Archive the source/hash, corpus and decision evidence before removal; historical
accepted evidence and baselines are never regenerated or deleted to pass a gate.
Do not automatically select Python when Rust fails. Rollback follows the
[GH-151 reviewed release rollback](gh-151/README.md#rollback) and required CI.

This is a runtime-authority consolidation, not additional ecosystem certification.
The bounded [TypeScript/Angular acceptance](typescript-certification.md),
[multi-language collector certification ledger](collector-certification.md), and
[Rust acceptance](rust-equivalence-acceptance.md) retain their original limits;
Python/Java/Go and arbitrary native tools gain no certification from this change.

## GH-217 C/D-class retirement review

The [GH-217](https://github.com/musutrade/GateHouse/issues/217) retirement review
is recorded in the machine-checked ledger
[python-oracle-retirement.json](python-oracle-retirement.json) (enforced by
`tools/quality/docs_consistency.py` and
`tools/quality/tests/test_python_retention.py`). The relevant
[Engineering Policy](../engineering-policy.md) semantics are **unchanged**: zero
SHA-256 pinned `guarded_sources` in
[ci-plugin-test-handoff.json](ci-plugin-test-handoff.json) were modified and zero
compatibility tests were deleted.

Every C-class module (8/8) and every present D-class module (3/3) currently has
active blocking pins, CI callers, differential Rust Core test callers, external
GateProbes consumers, or open GH-151/GH-118 rollback dependencies and therefore
receives disposition **`RETAIN`**. The remaining two D-class modules
(`typescript_acceptance.py` and `typescript_advisory.py`) were already removed
from GateHouse in Issue #13 cleanup and receive disposition
**`TRANSFERRED_ABSENT_IN_CORE`**.

| Class | Module | Present | Handoff pin | Disposition | Primary blocking callers / dependencies |
| --- | --- | --- | --- | --- | --- |
| C | `tools/quality/collector_runner.py` | Yes | `guarded_sources` | `RETAIN` | `test_collector_runner.py`, `test_core_test_selection.py`, `retired/legacy-collector`, GateProbes `pinned_core.py` & `plugins/typescript-risk/test-core.cjs`, GH-151 rollback |
| C | `tools/quality/cross_component.py` | Yes | `guarded_sources` | `RETAIN` | `policy_engine.py`, `quality-core/policy_tests.rs` differential oracle, GH-151 rollback |
| C | `tools/quality/harness_evidence.py` | Yes | `guarded_sources` | `RETAIN` | 18 active repo callers (`quality-core/tests/{reference,policy_reference}.py`, `fixtures/workflow/compiler/acceptance.py`, `generic-core/replay.py`, `rust_reference_cached.py`, 7 unit test suites), GateProbes `pinned_core.py` / `http-json-contract` / `rust-source-risk`, GH-151 rollback |
| C | `tools/quality/policy_engine.py` | Yes | `guarded_sources` | `RETAIN` | 9 active repo callers (`quality-core/tests/policy_reference.py`, `generic-core/replay.py`, `project_report.py`, `rust_reference.py`, 5 test suites), `test_python_retention.py`, `ci.yml` shadow, GH-151 rollback |
| C | `tools/quality/policy_ratchet.py` | Yes | `guarded_sources` | `RETAIN` | `policy_engine.py`, `quality-core/tests/policy_reference.py`, GH-151 rollback |
| C | `tools/quality/project_model.py` | Yes | `guarded_sources` | `RETAIN` | 14 active repo callers (`quality-core/tests/{reference,policy_reference}.py`, `fixtures/workflow/compiler/acceptance.py`, `generic-core/replay.py`, `rust_collector_clean_host.py`, etc.), GateProbes `pinned_core.py`, GH-151 rollback |
| C | `tools/quality/project_report.py` | Yes | `guarded_sources` | `RETAIN` | `quality-core/tests/policy_reference.py`, `generic-core/replay.py`, `test_project_report.py`, `test_python_retention.py`, GH-151 rollback |
| C | `tools/quality/quality_evidence.py` | Yes | `guarded_sources` | `RETAIN` | **Required active CI risk tooling** (`complexity_analyzer.py`, `function_risk.py` legacy `complexity-evidence` mixed-role exception), `harness_evidence.py`, `project_model.py`, GateProbes `pinned_core.py` |
| D | `tools/quality/rust_equivalence.py` | Yes | None | `RETAIN` | `test_rust_equivalence.py` (required Core test suite), `test_fixture_ownership.py` (D11 assertion), GH-118 retrospective GH-96/GH-97 window replay |
| D | `tools/quality/rust_reference.py` | Yes | `guarded_sources` | `RETAIN` | `rust_reference_cached.py` (invoked by `.github/workflows/ci.yml` `quality-generic-shadow`), `rust_equivalence.py`, `test_rust_reference.py`, `test_rust_reference_sources.py`, `test_typescript_policy.py`, GH-118/GH-151 rollback |
| D | `tools/quality/rust_reference_cached.py` | Yes | None (post-GH-152) | `RETAIN` | Directly invoked by `.github/workflows/ci.yml` `quality-generic-shadow` job, `test_rust_reference.py`, `test_rust_equivalence.py`, `test_ci_state.py` |
| D | `tools/quality/typescript_acceptance.py` | No | `transferred_sources` | `TRANSFERRED_ABSENT_IN_CORE` | Removed in Issue #13 (absence enforced by `core_isolation_check.py`); frozen copy retained in GateProbes `compatibility/legacy-core/snapshot` |
| D | `tools/quality/typescript_advisory.py` | No | `transferred_sources` | `TRANSFERRED_ABSENT_IN_CORE` | Removed in Issue #13 (absence enforced by `core_isolation_check.py`); frozen copy retained in GateProbes `compatibility/legacy-core/snapshot`. **Observed drift:** manual `.github/workflows/frontend-advisory.yml` still invokes `python3 tools/quality/typescript_advisory.py` and requires a dedicated workflow-ownership update alongside `docs/quality/release-ownership.json` |

The four supporting generic-core corpus drivers
(`tools/quality/fixtures/generic-core/{authority,differential,profile_oracles,replay}.py`)
are also pinned in `ci-plugin-test-handoff.json` `guarded_sources` and retained
(`RETAIN`) for `test_generic_core_corpus.py`, `quality-core` differential tests,
and `.github/workflows/rust-generic-shadow.yml`.

### Phased retirement preconditions

No C-class or present D-class module may be deleted until its blocking cluster
satisfies all of the following preconditions in a reviewed Engineering Policy §8
change:

1. **GateProbes `pinned_core.py` & handoff decoupling** (`collector_runner.py`,
   `harness_evidence.py`, `project_model.py`, `quality_evidence.py`, plus
   transitive `guarded_sources`): migrate GateProbes `contract.py` /
   `test-core.cjs` consumers to released Rust Core binary validation and renew
   `docs/quality/ci-plugin-test-handoff.json` with genuine GateProbes CI evidence.
2. **Rust `quality-core` differential test & corpus decoupling**
   (`cross_component.py`, `harness_evidence.py`, `policy_engine.py`,
   `policy_ratchet.py`, `project_model.py`, `project_report.py`): replace live
   Python oracle execution in `tools/harness-gate/quality-core/tests/` and
   `generic-core/replay.py` with frozen golden corpus checks while preserving
   equivalent positive/negative test coverage in Rust Core.
3. **CI shadow & legacy risk-stage decoupling** (`rust_reference.py`,
   `rust_reference_cached.py`, `rust_equivalence.py`, and the mixed-role
   `quality_evidence.py` exception): replace or formally retire `.github/workflows/ci.yml`
   `quality-generic-shadow`, migrate/archive GH-96/GH-97 equivalence tests, and
   separate legacy `complexity-evidence` validation from `quality_evidence.py`.
4. **Rollback closure & §8 archival**: confirm the GH-151 / GH-118 rollback
   windows no longer require Python replay, and archive source bytes, SHA-256
   digests, corpus inputs, and decision evidence before removal.
