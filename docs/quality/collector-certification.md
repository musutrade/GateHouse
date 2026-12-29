# Multi-Language Collector Certification Reconciliation (GH-217)

Status: **Machine-checked reconciliation ledger** (paired with [collector-certification.json](collector-certification.json) and enforced by `tools/quality/docs_consistency.py` and `tools/quality/tests/test_collector_certification.py`).

## Engineering Policy impact

The relevant [Engineering Policy](../engineering-policy.md) semantics are **unchanged**. Collectors measure and normalize facts; released Rust Core (`harness-gate`) retains requiredness, thresholds, baseline/lineage/ratchet semantics, and final PASS/FAIL authority. Uncertified ecosystems and capabilities remain explicitly `unsupported` rather than receiving fabricated defaults or cross-ecosystem equivalence claims.

This ledger reconciles GateHouse Core (`0.15.2`, base commit `96c3864b625faf507e6d2a79645c8b3ae3c54332`) against the actual ground-truth state of `musutrade/GateProbes` (`d9e25ee514a9128476758407cf77aa45f3f362fc`, `plugins/registry.json` languages: `["rust", "python", "typescript"]`, pinned Core contract `v0.7.1`) for [GateHouse #217](https://github.com/musutrade/GateHouse/issues/217) (coordinated with `#63`, `#65`, `#68`, and `#208` Track D).

## Ecosystem certification summary

| Ledger ID | Ecosystem & track | Certification status | GateProbes plugin / tag | Supported capabilities | Same-series base/head fixtures | Core replay acceptance |
| --- | --- | --- | --- | --- | --- | --- |
| `python-pytest-coverage` | Python (`pytest` + `coverage.py`) | **`not_certified`** | None (`onboarding-presets` `python-minimal` is execution-only `unittest`, not a quality collector) | None (`[]`) | Absent | Not run (no collector) |
| `go-test-coverprofile` | Go (`go test -coverprofile`) | **`not_certified`** | None (`"go"` is not in `plugins/registry.json` `languages`; no executor or plugin) | None (`[]`) | Absent | Not run (no collector) |
| `js-ts-typescript-risk` | JS/TS (`GateProbes/plugins/typescript-risk`, pre-transpile original-TS Istanbul) | **`certified_bounded`** (Linux x86_64 / Node 24) | `plugins/typescript-risk` (`typescript-risk-v0.1.0`, run `39241085432`) | `coverage.line`, `coverage.function`, `complexity.cyclomatic`, `risk.crap` | **Partial (single-revision only)** — no committed two-revision base/head ratchet pair yet | **Accepted (bounded)** — Core `0.6.0` release, `0.7.1` CI pin, and GH-217 local `0.15.2` replay (17 unit + 4 Core tests pass) |
| `js-ts-vitest-angular-reference` | JS/TS (bounded Angular 22 + Vitest 4.0.8 + `@vitest/coverage-istanbul@4.0.8` reference) | **`certified_bounded`** (retained fixture only) | Delegated legacy replay (`compatibility/legacy-core`, run `39353443143`) | `coverage.line`, `coverage.function` (`risk.crap`, `complexity.*`, `branch`, `region` explicitly `unsupported`) | **Present** — 2 real pairs (`compatible`, `regression`, 88 native comparisons) | **Accepted (bounded)** — GH-217 local `0.15.2` empty-`PATH` replay: 16/16 Angular + 3/3 OpenAPI contract cases (0 mismatches) |
| `js-ts-vitest-v8-and-jest` | JS/TS (generic `vitest` V8 provider & `jest` all providers) | **`not_certified`** | None (remapped V8 explicitly rejected/unsupported; Jest has zero plugins/fixtures) | None (`[]`) | Absent | Not run (no collector) |

> **Reference contrast only (non-equivalent):** `GateProbes/plugins/rust-source-risk` (`0.3.0` / `0.4.0`, series `rust-source-function-risk` and `rust-treesitter-line-crap-v1`) is tracked under separate Rust collector contracts and is never equated with Python, Go, or JS/TS series.

## Non-equivalence red lines

1. **No cross-ecosystem CRAP equivalence**: `js-ts-typescript-risk` computes exact rational CRAP from TypeScript AST decision counts and pre-transpile Istanbul statement-start lines (`typescript-decision-count-innermost-lines` / `istanbul-original-lines-innermost/v1`). It is **not** equivalent to Rust MIR CRAP or `rust-source-risk` AST/LLVM CRAP.
2. **No conflation within JS/TS**: `js-ts-vitest-angular-reference` (`typescript-reference@1`, series `measurement-series/v1:b680df6dc529cafbbadf4ebba23627d2f34c6c16d30d22dcf5210b29c727a408`) supports only `coverage.line` and `coverage.function` on the five retained Angular fixture sources and explicitly marks `risk.crap` and `complexity.*` as `unsupported`. It cannot share baselines with `js-ts-typescript-risk`.
3. **No line/block/region conflation**: Python `coverage.py` line/arc metrics, Go `go test -coverprofile` statement blocks, Istanbul statement-start lines, and LLVM coverage regions have distinct denominators and must never be normalized into a shared cross-ecosystem series.
4. **No preset-as-collector or synthetic-as-certified claims**: GateProbes `onboarding-presets` `python-minimal` (`products/onboarding/presets/python/flow.toml`) runs `python3 -m unittest` only; GateHouse `tools/quality/fixtures/harness-evidence/polyglot.json` uses a synthetic `"synthetic-coverage.py"` schema fixture. Neither certifies Python quality measurement.

## Per-ecosystem audit details

### 1. Python (`python-pytest-coverage`) — `not_certified`

- **Observed GateProbes state**: No Python quality collector exists in `GateProbes/plugins/registry.json` or `plugins/releases.json`. The only Python onboarding product (`products/onboarding/products.json` `python-minimal@1.0.13`) is an execution-only `flow.toml` running `python3 -m unittest discover -s tests -v`.
- **Tool versions / boundaries**: None pinned for `pytest` or `coverage.py`. Denominator rules (executable lines vs. branch arcs, `pragma: no cover`, `TYPE_CHECKING`, decorators, comprehensions, nested defs/lambdas) and host exclusion rules are not yet specified.
- **Fixtures / collection / Core replay**: Absent; no real collection or Core replay acceptance has occurred.
- **Promotion criteria**: Implement and register a dedicated GateProbes collector emitting `harness-collector-response/v1` / `harness-evidence/v1`, pin exact Python/`pytest`/`coverage.py` versions and denominator/exclusion rules, commit >=2 real same-series base/head fixture pairs plus fail-closed negative cases, and pass independent GateProbes CI + released Core `harness-gate quality evaluate` replay.

### 2. Go (`go-test-coverprofile`) — `not_certified`

- **Observed GateProbes state**: `GateProbes/plugins/registry.json` declares `languages: ["rust", "python", "typescript"]` only; GateProbes CI explicitly rejects any language without an executor and registry entry. No Go plugin, collector, or onboarding preset exists (`go-minimal` appears solely as a negative manifest-tampering string in `plugins/onboarding-presets/tests_package/test_package_contract.py`).
- **Tool versions / boundaries**: None pinned for `go` or `-covermode`. Statement-block denominator rules (`set`/`count`/`atomic`), generated-file exclusions (`// Code generated`, `_test.go`), build-tag boundaries, and Go AST function/method/closure identities are not yet specified.
- **Fixtures / collection / Core replay**: Absent; no real collection or Core replay acceptance has occurred.
- **Promotion criteria**: Add a Go language executor and registry entry in GateProbes alongside a Go collector plugin, pin Go toolchain and `-covermode` semantics without equating statement blocks to LLVM regions or Rust CRAP, commit real same-series base/head pairs plus negative cases, and pass GateProbes CI + released Core replay.

### 3. JS/TS — `typescript-risk` (`js-ts-typescript-risk`) — `certified_bounded`

- **Observed GateProbes state**: Published as immutable tag `typescript-risk-v0.1.0` (release run `39241085432`) from `GateProbes/plugins/typescript-risk` (`@harness-gate/typescript-collector@0.1.0`).
- **Exact tool versions**: Node `24.18.0` (`>=24 <25`), TypeScript `6.0.2`, `istanbul-lib-instrument@6.0.3`, instrumentation rule `original-typescript-before-transpile/v1`, Linux x86_64.
- **Denominator & exclusion boundaries**: Inventories every `.ts` file under `source_root` (including `.spec.ts`/`.test.ts` unless explicitly host-excluded); ambient `.d.ts` excluded automatically; AST `declarationOnly` files flagged without ever relying on a zero native denominator; `.tsx`, symlinks, mapped Angular/V8 reports, Angular templates, generated runtime functions, `coverage.branch`, `coverage.region`, and `complexity.cognitive` remain explicitly `unsupported` or fail closed. Empty denominators emit `not_applicable` with no numeric value.
- **Same-series base/head fixture status**: **Partial (single-revision only)**. `test-core.cjs` validates single-revision synthetic fixtures (exact CRAP=10 pass, CC=11 fail, CC=10 low-coverage fail, tampered artifact, subprocess transport, signed adapter-v2 binding tamper) and [typescript-risk-plugin/rc2/README.md](typescript-risk-plugin/rc2/README.md) records single-snapshot CodexSymphony Angular acceptance; no committed two-revision same-series base/head ratchet pair exists yet for `typescript-risk@0.1.0`.
- **Real Core replay verification (GH-217)**: Executed offline against locally built workspace Core `harness-gate 0.15.2` on an isolated temporary copy of `GateProbes/plugins/typescript-risk` (`d9e25ee`): `npm test` passed **17/17** unit tests and `node --test test-core.cjs` passed **4/4** Core decision/tamper/transport/project-binding tests (0 failures, 0 skips). See also [typescript-risk-plugin/README.md](typescript-risk-plugin/README.md).

### 4. JS/TS — Bounded Angular/Vitest Reference (`js-ts-vitest-angular-reference`) — `certified_bounded`

- **Observed state**: Detailed in [typescript-certification.md](typescript-certification.md) and [typescript-collector.md](typescript-collector.md); legacy collector tests delegated to GateProbes `compatibility/legacy-core` (run `39353443143`, 103/103 passing).
- **Exact tool versions**: Angular `22.0.8`, Node `24.18.0`, npm `11.16.0`, TypeScript `6.0.2`, Vitest `4.0.8`, `@vitest/coverage-istanbul@4.0.8`, `jsdom@28.0.0`, `openapi-typescript-codegen@0.29.0`, `oasdiff 1.11.7`.
- **Series & boundaries**: Exact series `measurement-series/v1:b680df6dc529cafbbadf4ebba23627d2f34c6c16d30d22dcf5210b29c727a408` (`typescript-reference@1`, `typescript-original-source/v1@1`, `istanbul-start-line-max-innermost/v1@1`). Supports `coverage.line` and `coverage.function` for the five retained Angular fixture paths only; `complexity.*`, `risk.crap`, `coverage.branch`, `coverage.region`, templates, SSR, and real browser E2E are explicitly `unsupported`.
- **Same-series base/head fixtures & Core replay (GH-217)**: Two real native pairs (`compatible`: `c549ccc9...` -> `e8c569b3...`; `regression`: `e09b4802...` -> `6322986c...`, 88 native comparisons). Replayed locally during GH-217 via `tools/quality/fixtures/generic-core/authority.py` against workspace Core `harness-gate 0.15.2` with empty `PATH`: **16/16 Angular cases** and **3/3 OpenAPI contract cases** passed with **0 mismatches** (33/33 total generic-core corpus pass).

### 5. JS/TS — Generic Vitest V8 & Jest (`js-ts-vitest-v8-and-jest`) — `not_certified`

- **Observed state**: `@vitest/coverage-v8` / remapped Angular V8 coverage is explicitly rejected as `unsupported` by both `typescript-risk@0.1.0` and `typescript-reference@1`. Jest has zero GateProbes plugins, fixtures, collection receipts, or Core replay acceptance.
- **Promotion criteria**: Dedicated GateProbes collector contracts with pinned tool versions, explicit source-map/ownership rules (never equating mapped V8 byte ranges to Istanbul lines or LLVM regions), real same-series base/head pairs, negative matrices, and released Core replay acceptance.

## Verification commands

```bash
# 1. Machine-checked certification ledger, links, and policy anchors (no Cargo or GateProbes checkout needed)
python3 tools/quality/docs_consistency.py --pure --output /tmp/docs-check-217.json

# 2. Core Python tests (including test_collector_certification.py and test_python_retention.py)
python3 tools/maintenance/test_data.py --offline
python3 tools/quality/tests/run_core.py

# 3. Local Core 0.15.2 replay of retained generic-core corpus (14 Rust + 16 Angular/Vitest + 3 contract)
cargo build --locked --manifest-path tools/harness-gate/Cargo.toml
python3 tools/quality/fixtures/generic-core/authority.py \
  --harness-gate tools/harness-gate/target/debug/harness-gate \
  --output /tmp/gh217-authority

# 4. Local Core 0.15.2 replay of GateProbes typescript-risk (in an isolated temp copy; GateProbes stays read-only)
cp -r /home/gem/GateProbes/plugins/typescript-risk /tmp/gh217-ts-risk
(cd /tmp/gh217-ts-risk && npm ci --ignore-scripts --offline && npm test && \
  PYTHONPATH="$OLDPWD/tools/quality" \
  HARNESS_GATE_BINARY="$OLDPWD/tools/harness-gate/target/debug/harness-gate" \
  HARNESS_GATE_EXPECTED_VERSION="$(sed -n 's/^version = \"\(.*\)\"/\1/p' "$OLDPWD/tools/harness-gate/Cargo.toml" | head -n1)" \
  node --test test-core.cjs)
```

See also [Python retention and oracle retirement review](python-retention.md).
