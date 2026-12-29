# Harness-Gate Engineering Policy

Status: **Normative repository policy**

This document defines engineering invariants that apply to every change in this repository, whether the work is performed by a human, Codex, Symphony, another agent, or automation. Accepted ADRs and OpenSpec changes explain and evolve individual decisions; this policy states the durable rules that all later work inherits.

An OpenSpec or issue does not need to repeat these rules. Silence does not disable them. A change may alter a rule only through an explicit normative policy delta with rationale, compatibility/measurement evidence, rollback consequences, and review. Change-specific acceptance criteria may be stricter than this policy but may not silently weaken it.

## 1. Authority and measurement boundary

- Collectors measure and normalize facts. They do not decide final delivery PASS/FAIL.
- Requiredness, thresholds, baseline/lineage rules, debt and ratchet semantics, cross-component aggregation, and final generic decisions belong to the released Rust Harness-Gate core.
- External collectors/adapters may use any implementation language. Their language does not transfer decision authority out of the Rust core.
- A reference, shadow, compatibility, migration, or advisory implementation cannot approve a release or silently become an authoritative fallback.

## 2. Fail-closed required gates

- A required gate may pass only from valid evidence and a successful authoritative decision.
- Missing, stale, malformed, mixed-identity, incompatible, modified, or unverifiable evidence must not become success.
- `unsupported`, `not_configured`, `not_collected`, `not_applicable`, and `measurement_error` are distinct capability states. None may be fabricated as a favorable numeric value.
- If policy requires a capability that is expected to be supported, missing collection or measurement failure is a blocking failure. A genuinely uncertified ecosystem capability must remain explicitly unsupported rather than being guessed.
- Tool failure, timeout, runner loss, missing artifact, parser failure, or collector crash must never be converted to PASS merely to keep delivery moving.

## 3. CRAP, coverage, complexity, and risk

CRAP is a normal quality gate for an ecosystem and measurement series only after that capability has been explicitly validated. For the currently accepted Rust risk series:

- changed production functions require exact CRAP `<= 30`;
- selected functions and changed functions with cyclomatic complexity greater than 10 additionally require line coverage `>= 80%` and region coverage `>= 80%`;
- historical unmodified debt may remain visible under the accepted debt policy, but new debt is forbidden and existing debt must not regress;
- improvements must not silently rebound through a baseline or lineage reset;
- changes outside a certified measurement boundary must fail for measurement review rather than receive invented CRAP or coverage results.

These are this repository's gates and the reference preset defaults. Installed
projects own their CRAP ceiling through the existing `harness-policy/v1` rule
referenced by `quality.toml`. The independent native plugin must pass that limit
to Core rather than replace it with a fixed value or an unconfigured fallback.
This configuration boundary does not change this repository's threshold or allow
measurement, lineage, requiredness or non-regression failures to become success.

For ecosystems whose CRAP capability has not been certified, CRAP must remain `unsupported`; similar-looking complexity or coverage numbers must not be combined into an invented cross-tool CRAP series.

Thresholds, measurement-series identity, and supported source boundaries are policy. They must not be weakened, widened, or replaced merely to make CI green. Any intentional change requires an explicit policy delta and compatible evidence.

GH-196's bounded selection delta is defined in the
[audit exclusion measurement review](quality/issue-196/README.md):
`gh196-audit-exclusions/1` adds `audit/scanner/filter.rs`, retains the full prior
inventory, and requires fresh paired base/head evidence under that same
selection. No threshold, requiredness, debt or ratchet rule changes.

GH-198's bounded selection delta is defined in the
[verified kernels measurement review](quality/issue-198/README.md):
`gh198-verified-kernels/1` adds `verify/waiver.rs` and the linked
`quality-core/verified-kernels/src/` crate sources to the risk series and
registers them in `production-source-2` under the blocking `quality-core`
boundary, retaining the full prior inventory and requiring fresh paired
base/head evidence under that same selection. No threshold, requiredness, debt
or ratchet rule changes.

GH-202 Phase 1 / GH-207 Track A / GH-208 Track B extends the selection to
`gh202-gh208-wave4/1`, adding `quality-core/verified-kernels/src/{policy,ratchet}.rs`,
the split `verify/report/{model,presentation,storage,evidence,retention}.rs`
submodules, `audit/{config,graph,mod,report}.rs`, and `project/paths.rs` while
keeping all prior sources, thresholds, requiredness, debt, and ratchet rules
unchanged and requiring fresh paired base/head recollection under the same
selection.

GH-202 Phase 2 extends the selection to `gh202-phase2/1`, adding
`quality-core/verified-kernels/src/{evidence,plan,scheduler}.rs` and
`verify/plan.rs` while keeping all prior sources, thresholds, requiredness,
debt, and ratchet rules unchanged and requiring fresh paired base/head
recollection under the same selection. Built-in gates (`builtin.secret-scan`
and `builtin.architecture-audit`) may never be waived, and at most one waiver
per verification step is permitted (multi-waiver ambiguity fails closed).

GH-202 Phase 3 extends the selection to `gh202-phase3/1`, adding
`quality-core/verified-kernels/src/{lease,adapter}.rs` under the blocking
`quality-core` boundary while keeping all prior sources, thresholds,
requiredness, debt, and ratchet rules unchanged and requiring fresh paired
base/head recollection under the same selection.

### Normative policy deltas (GH-202 Phase 1 & GH-208 Track B)

1. **Required-rule violation combination tightening (`GH-202 Phase 1`)**:
   - **Rule**: A policy rule with `required = true` and `on_violation = "informational"`
     is now explicitly rejected across all Rust Core policy/ratchet validation and
     evaluation entry points (`validate_policy_document`, `validate_policy`,
     `evaluate`, `aggregate`, `AggregationPolicy::selected`, `project_report::report`,
     and public `quality::ratchet::decision`).
   - **Rationale**: Prevents a required rule from silently producing a non-blocking
     `informational` violation while preserving legal ratchet-produced `LegacyInfo`
     (`informational` outcomes from `required = true`, `on_violation = "fail" | "warning"`
     with `allow_legacy_debt = true`) and required `warning` blocking semantics.
   - **Migration & rollback**: Existing policies declaring `required = true` with
     `on_violation = "informational"` must either set `on_violation = "fail"` /
     `"warning"` (if the rule is truly required) or set `required = false` (if
     advisory). The frozen Python compatibility oracle and handoff schemas remain
     untouched; rolling back this change would only restore acceptance of the
     contradictory combination in Rust Core and requires updating the Lean 4
     `PolicySpec.lean` contract through independent approval.

2. **Optional structural dependency audit (`GH-208 Track B`, `[[dependency_rules]]`)**:
   - **Controlled producer & pin ownership**: Core does not embed a Cargo resolver
     or invoke `cargo metadata`. An external controlled producer (project CI or
     explicit build step) generates a `dependency-graph/v1` fact for a single Cargo
     workspace's direct `normal` dependencies under fixed target/features. The
     repository configuration (`audit.toml`) owns the independent `expected_graph_sha256`
     pin and canonical `resolution` options; the graph carries an independent
     `options_digest` (never embedding `expected_graph_sha256`).
   - **Fail-closed consumption & responsibility boundary**:
     1. **External orchestration chain (CI / build step)**: When an external
        producer fails or times out, the controlling execution chain must abort
        immediately and not invoke `harness-gate audit` against a leftover graph
        on disk (even when all inputs, graph bytes, and pins remain unchanged).
     2. **Core consumption (`harness-gate`)**: Core never invokes Cargo or the
        producer, and static digests do not claim to prove that an external
        producer run succeeded. Instead, Core verifies graph integrity
        (`expected_graph_sha256`), resolution options (`options_digest`), and
        input freshness (`source_inputs` SHA-256). Every node `manifest_path`
        and every edge `source.file` must belong to the verified `source_inputs`
        set (capped at 4096 inputs and 256 features matching
        `schema/dependency-graph.schema.json`). Missing/incomplete/unresolved
        graphs, tampered bytes, resolution or source drift, GH-196
        `[paths].exclude` conflicts, explicit empty `dependency_rules = []`, or
        cycle/time budget overflows all fail closed without regex fallback.
   - **Measured cost, budgets & rollback**: During an audit invocation each
     bound source input is read with the rule's byte cap, hashed, and dropped
     immediately; cross-rule caching retains only `(byte_len, sha256)` metadata
     and re-checks the active rule's size cap on hits (preventing cumulative raw
     file residency across many inputs). File byte caps (2 MiB default, 8 MiB
     hard cap), `source_inputs` count (4096), `resolution.features` count (256),
     node count (4096), and edge count (32768) are rejected up front during load/graph
     validation; cycle witness count (64), total witness bytes (64 KiB), and the
     evaluation deadline (`max_eval_ms`: 5 s default / 30 s hard cap) are
     checked continuously during traversal and cycle construction. Local debug
     CLI measurements (`harness-gate audit --project-root <dir>` on a 3-member,
     2-edge workspace fixture, 5 runs each): median 53.64 ms (51.67–56.98 ms)
     for a valid graph and median 50.36 ms (49.79–52.78 ms) on a `source_inputs`
     drift failure (`E1102`); peak RSS with 0 / 8 / 32 extra 1 MiB bound inputs
     remained flat at 27,108 / 28,120 / 28,044 KiB (`/usr/bin/time -f "%M"`).
     Omitting `[[dependency_rules]]` preserves regex-only Audit v2 behavior with
     zero runtime cost; rolling back simply removes the optional section.
   - **Supported `audit.toml` v2 snippet**:

     ```toml
     [[dependency_rules]]
     id = "workspace.layer-direction"
     relation = "cargo-workspace-direct-normal/v1"
     graph_path = ".harness-gate/dependency-graph.json"
     expected_graph_sha256 = "<64-hex-sha256-of-graph-json>"
     workspace_manifest = "Cargo.toml"
     lockfile = "Cargo.lock"
     source_inputs = ["Cargo.toml", "Cargo.lock", "crates/app/Cargo.toml", "crates/domain/Cargo.toml"]
     allow_same_layer = false
     forbid_cycles = true
     suggestion = "Depend downward only: app -> domain."

     [dependency_rules.resolution]
     target = "x86_64-unknown-linux-gnu"
     features = []
     no_default_features = false
     all_features = false
     dependency_kind = "normal"

     [dependency_rules.member_layers]
     app = "app"
     domain = "domain"

     [[dependency_rules.allowed_edges]]
     from = "app"
     to = "domain"
     ```

## 4. Debt and no-regression ratchet

- Historical debt may be retained only when the governing policy explicitly permits it and the debt remains visible.
- New or newly selected code must not create new quality debt.
- Existing debt must not worsen.
- An improvement cannot be discarded by silently rebasing to the worse state.
- Exceptions document reviewed context and compensating controls; they do not turn a failing quality measurement into a passing one unless a separately approved policy explicitly defines that behavior.

## 5. CI repair integrity

A failing required gate must be repaired at its root cause. The following are not acceptable CI fixes unless they are the subject of an explicit reviewed policy change:

- lowering CRAP, coverage, complexity, critical-path, performance, or other quality thresholds;
- changing a required gate to advisory or optional;
- deleting or skipping a failing test, mandatory matrix row, supported source, or required platform solely to obtain green status;
- swallowing errors, treating missing evidence as success, or adding an automatic fallback to a non-authoritative implementation;
- broadening waivers/exceptions or resetting baselines to hide a regression;
- changing measurement series so incompatible values can be compared as if they were continuous.

Rollback must preserve evidence and trust semantics. A reviewed revert may remove a broken extension, but it must not rewrite history or silently accept a weaker baseline.

## 6. Verification profiles and cost

Quality is continuous, but not every measurement belongs in every latency tier.

- `hook` is the fast deterministic developer path. Expensive full coverage/CRAP collection and broad cross-platform certification need not run here.
- `full` is the normal complete local verification path and must run the required quality measurements supported by the selected project/policy, including CRAP where certified and required.
- `ci` is the authoritative hosted verification path. It must preserve required evidence, baseline/ratchet semantics, and fail-closed aggregation.
- Expensive cross-platform or ecosystem-certification work should be risk-driven by affected capabilities/paths when that can be done without weakening required assurance.
- CI performance regressions are engineering regressions. New required work must state its expected profile/critical-path cost and avoid unnecessary recollection of equivalent evidence.

### CI cadence amendment

The CI cost reduction separates supplemental trend collection from per-change
acceptance. This explicitly replaces the previous push-required cadence for the
three-platform performance baseline and the independent tarpaulin/Codecov series.
They run daily and on manual dispatch in `quality-trends.yml`, with the same
platforms, five samples, cold build isolation and measurement commands. Measurement failure
remains a failed workflow; the existing non-blocking Codecov upload error policy
remains unchanged. Results never automatically adopt a baseline.

Every full PR and unmatched main push requires fresh production/legacy coverage,
paired exact risk/CRAP, critical-path evidence, native Linux/macOS/Windows tests,
and applicable contracts/security/build checks. Thresholds, measurement series,
requiredness within these gates, debt and release authority are unchanged.
The tarpaulin series is not substituted with LLVM quality measurements or mixed
with that series. The tradeoff is explicit: supplemental performance and Codecov
trend regressions may be discovered at the next daily run rather than every push.
Release-specific validation remains governed by the release workflow. The existing
weekly baseline candidate workflow still requires review before baseline adoption.

Rollback restores the two jobs and aggregate dependencies to every full push;
it does not reset history or adopt a worse measurement baseline. Validate both
routing and failure propagation when changing this cadence.

### Equivalent main push check inheritance

A main push may inherit successful Linux/macOS/Windows tests and quality coverage
checks from its accepted PR instead of repeating them. This explicitly amends the
fresh-per-push requirement above; every full PR still collects fresh evidence.
The original evidence retains its synthetic merge commit identity and is never
presented as a fresh measurement of the main commit.

Inheritance requires a normal two-parent merge, identical tested and pushed Git
trees, the same risk base (the push's previous commit), same-repository PR head,
unchanged receipt producer and workflow from that base, and matching configuration
inputs. A receipt uploaded before repository classification records the tested
merge tree, base, head, run and attempt. The verifier independently checks GitHub's
latest successful run/attempt and every required child job, plus receipt artifact
identity, digest and upload timing. Receipts are limited to 24 hours. This proves
configuration equivalence, not identical versions of floating hosted tools.

Only `test`, `test-cross-platform` and `quality-coverage` may be skipped under a
verified inheritance result; the dependent advisory shadow is also skipped.
Security audit, builds, contracts, documentation and script validation still run,
including main-only native release builds and CLI contracts. The aggregate rejects
failed, cancelled or missing jobs even when inheritance is verified. There is no
permission to bypass PR checks or substitute a different risk baseline.

Absent, ambiguous, stale or invalid evidence, API/permission errors, direct pushes,
squash/rebase merges, fork PRs and producer changes fall back to full execution.
The first deployment therefore runs fully. Rollback removes inheritance routing
and restores fresh execution; it does not change evidence identity or thresholds.

## 7. Project-owned validation and extension boundaries

Application- and repository-specific validation logic belongs to the project being verified. Harness-Gate orchestrates, ingests and decides at generic boundaries; it does not become the implementation home for every API, E2E, integration, smoke, migration, load, generation or framework-specific test system.

Harness-Gate extensions are divided into three layers:

- **Command hooks / execution gates** run project-owned validation commands. Harness-Gate owns generic orchestration semantics such as scope/profile selection, dependencies, services, environment handling, timeout, retry, requiredness, logs/artifacts and blocking composition. The project owns the test code, fixtures, domain assertions and tool invocation semantics.
- **Structured result adapters** may ingest reusable machine formats such as JUnit, SARIF or versioned JSON contracts to improve diagnostics and reporting. Parsing a tool result does not transfer requiredness, threshold, ratchet or release authority to that tool or parser.
- **Quality collector plugins** measure normalized facts intended for generic policy evaluation. Collectors remain measurement-only; the released Rust core retains requiredness, thresholds, baseline/ratchet/debt, cross-component aggregation and final generic quality decisions.

A new application validation tool or framework must not require a Harness-Gate Generic Core code change merely to participate if its validation can be expressed through the generic command-hook contract. Native product support is justified only for a reusable protocol, structured-result format, service/execution primitive, ecosystem/capability pack, certification boundary or generic policy semantic—not merely because a particular test runner or framework is popular.

When migrating an existing project with mature validation, current required assurance is the migration baseline until replacement parity and fail-closed behavior are evidenced. A migration must not obtain success by silently dropping, weakening or reclassifying valid project-owned gates. Unsupported migration semantics are product/capability gaps to surface and resolve, not reasons to weaken the project.

## 8. OpenSpec and change governance

Every OpenSpec, issue, PR, and agent task inherits this document.

Changes touching quality, coverage, complexity, CRAP, collectors, evidence, policy, baseline, ratchet/debt, exceptions, CI profiles, presets, project aggregation, release authority, project-validation ownership, structured-result ingestion, or extension boundaries must explicitly state one of:

- the relevant engineering-policy semantics are unchanged; or
- the change proposes a normative policy delta and identifies the exact rule being changed.

A policy delta requires rationale, migration/compatibility impact, negative/fail-closed tests, and evidence demonstrating that the change is intentional rather than a workaround for a failing gate.

## 9. Documentation and machine enforcement

This policy is the normative human/agent contract. ADRs provide decision history; OpenSpec provides change-specific deltas; Harness-Gate configuration and Rust policy code provide executable enforcement.

Documentation and machine enforcement must not knowingly drift. Where a normative rule can be checked deterministically, repository consistency/contract tests should guard it. A documentation mismatch must not be resolved by weakening the machine gate without an approved policy delta.

## 10. Stable compiler interfaces and first-party Rust plugin delivery

### Native delivery amendment (2026-09-14)

The user has explicitly selected the existing native measurement engine for
independent delivery, with the matching toolchain supplied externally. This
amendment takes precedence over the stable-only and pure-Rust-runtime restrictions
below for the **native collector product**. It does not make the stable candidate
a prerequisite for native delivery.

- Preserve the native MIR instrumentation, owner mapping, coverage, complexity and
  CRAP definitions and all existing fail-closed and historical debt rules. No
  temporary macro exemption or stable measurement substitution is introduced.
- Publish our precompiled program and necessary adapter resources using Core's
  release eligibility, checksum, Sigstore, provenance and immutable-release flow.
  Do not bundle Rust, LLVM, Python, a linker or their system environments.
- The native product may use its existing compiler-private driver and Python
  adapters. Its exact supported rustc commit, compiler libraries, LLVM tools,
  Python and linker requirements are explicit external dependencies. Check them
  before collection; call the selected compiler directly without changing the
  user's default toolchain or automatically installing dependencies.
- The stable implementation remains an explicitly selected candidate. Do not
  automatically switch engines, reinterpret metrics, adopt historical baselines
  or reset lineage. Packaging/tool-path changes must retain their actual identity;
  any continuity claim requires comparison evidence and explicit migration.
- The new native release must pass real native collection, re-export, Core policy
  and installation tests. Existing immutable releases remain untouched. The old
  bundled-runtime publication workflow remains suspended; it is not re-enabled.
- Core's ordinary required CI continues to use stable public interfaces. The
  native product's explicitly selected build/acceptance workflow may use its
  pinned compiler-private implementation.

The remaining stable-only requirements describe the stable candidate and its
future promotion, not a prohibition on the authorized native delivery above.

- Officially released plugins and required CI gates MUST NOT depend on unstable compiler APIs, `rustc_private`, `RUSTC_BOOTSTRAP`, nightly-only features or `-Z` flags. Using a stable compiler executable with an instability escape hatch does not satisfy this rule.
- The first-party Rust quality collector MUST be implemented entirely in Rust, including its command entry, orchestration, measurement, normalization, validation and user-facing lifecycle logic. Its installed runtime MUST NOT require Python or ship a private Python interpreter. This is specific to our Rust collector; it does not prohibit third-party adapters in other languages or repository-only test/release automation.
- Publish our own precompiled plugin artifacts and necessary resources by supported target, following Harness-Gate's release verification model. Users install the documented external Rust/Cargo/coverage and project-native dependencies. Do not bundle entire Rust/LLVM/C/Python environments by default or silently install/change users' toolchains and system packages. User approval of an optional dependency-install action must be explicit.
- Compatibility MUST follow documented and tested public interfaces and actual runtime requirements, not publisher kernel or distribution equality. Rust coverage data and LLVM tools still need compatible versions. Record the selected toolchain and evidence format; do not claim unrestricted cross-version compatibility or discard provenance because the interfaces are public.
- Stable coverage flags, compatible coverage tools and source syntax analysis are the preferred production path. Unsupported macros, conditional compilation, generated code or ambiguous source/coverage ownership MUST remain explicit capability errors or unsupported boundaries; they must not be guessed or counted as success.
- Source availability alone MUST NOT be treated as proof of measurement accuracy. Distinguish the macro implementation from the code generated for a particular invocation. Accurate generated-source metrics require the selected dependency source/version, invocation inputs, relevant features/cfg/target/build inputs, verified generated code or validated measurement rules, and unambiguous ownership under a declared metric definition. Coverage additionally requires actual execution evidence; macro source cannot establish which generated paths ran. Source-level metrics must not be presented as exact compiler-internal metrics.
- A macro or derive invocation alone MUST NOT justify blanket unsupported classification. Investigate concrete gaps using a minimal reproducer, fixed inputs and regression fixtures. Correct defects in our collector through a focused PR; for dependency defects, prepare a focused source-level patch and regression test and prefer an upstream PR. Track upstream acceptance and the fixed release independently; temporary downstream patches require explicit source/version provenance and an exit plan. An upstream submission or available source is not proof that the installed dependency is fixed.
- When stable interfaces lack necessary information, document the specific missing information and tested boundary and track the upstream capability request or validated alternative. Do not claim an arbitrary library patch can expose absent compiler information. Fixes must preserve the measured program's business behavior and the metric contract; changing either requires an explicit reviewed change. Promote support only after real measurement validation, including generated-code ownership and failure cases, without weakening required gates.
- Replacing MIR-based measurements with source/standard-coverage measurements is a new measurement series. Validate definitions and boundaries with real positive/negative fixtures and side-by-side evidence before promotion. Existing thresholds, requiredness and historical evidence remain authoritative until a reviewed transition; never mix incomparable old/new values or automatically adopt/reset a baseline.
- Compiler-internal experiments may remain explicitly opt-in, isolated and non-authoritative. Required CI may test that prohibited behavior is rejected, but MUST NOT need to enable or build the unstable backend. Experiments must not enter official installation, signing/publication or required measurement through a fallback.
- During this migration, existing immutable releases and historical verification remain available as legacy evidence. New signing/publication of the legacy Python/compiler-private Rust collector and its installer is suspended. Reopening publication requires the pure-Rust stable implementation, its release contract, actual installation/upgrade and measurement acceptance, and an explicit reviewed change removing the migration hold. The independent Harness-Gate Core release and existing stable required gates continue normally.

## 11. Source decisions

This policy consolidates durable rules already established by accepted repository decisions, especially:

- ADR-0039, required coverage/risk/traceability gates;
- ADR-0040, language-agnostic evidence/policy and fail-closed authority boundary;
- ADR-0049, project-owned validation and generic extension boundaries;
- ADR-0053, stable interfaces and pure-Rust collector delivery;
- the accepted Rust generic-core authority transfer and Python retention policy.

Those records remain the detailed source for measurement identities, historical acceptance evidence, migration chronology, and extension-boundary rationale.

### Impact-routed PR and main checks

This amendment supersedes the per-change fresh metrics and universal native-test
requirements above. Known ordinary Rust product/source-test edits defer full
coverage, paired Risk and critical-path matrix collection to daily CI (02:17 UTC)
or manual full validation. Linux full tests, security, format, Clippy, Linux build,
contracts, documentation and script checks remain required. No test assertions,
thresholds, measurement identities or release checks change.

Only `.rs` files under `tools/harness-gate/src/` and `tools/harness-gate/tests/`,
plus pure documentation, qualify for this deferral. Runtime, process, service,
filesystem utilities, project/scope/secrets, application/verification entry points
and integration tests still trigger native tests (and native builds/contracts on
main). Any other path, including Cargo inputs, quality bindings, fixtures, workflows,
maintenance, schemas, configuration or unknown scope, triggers full checks. Renames
include both paths. Pure-document routing remains unchanged.

Daily/manual CI runs all gates regardless of changed paths and selects its Risk
base from the most recent successful daily/manual CI run on an ancestor main
commit whose quality collection actually succeeded. Initial lineage starts at
`444b378e15497d852689d12721b40dab0e7fe0cd`, verified against its successful full
main push. Later per-change pushes cannot advance periodic lineage. It never advances that lineage from a
routed/skipped collection or a failed run. If that base cannot be identified,
collection fails explicitly instead of substituting yesterday's last commit.
A failed periodic run requires triage and correction before further feature
merges; GitHub Actions failure notifications remain the notification mechanism.
Full validation can be dispatched immediately. The target detection delay is one
daily cycle; scheduler delays and failures can extend it and require intervention.

The aggregate keeps every dependency and accepts skipped only for explicitly
deferred jobs or previously verified PR inheritance. Failed, cancelled and missing
jobs still block. Existing receipt inheritance remains limited to fully successful
PR checks; a routed PR cannot claim success for unmeasured gates. A non-inherited
main push uses its own impact routing, so fallback does not force unnecessary
metrics for ordinary changes. No coverage candidate is fabricated for skipped
collection, and its dependent shadow does not run.
