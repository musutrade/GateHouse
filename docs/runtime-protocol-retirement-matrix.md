# Runtime Protocol Generation Evolution & Retirement Matrix

Status: **Authoritative inventory and retirement contract** (Issue #216 / #207 Track B; coordinated with GateHouse #65).
Machine-readable contract: [runtime-protocol-inventory.json](runtime-protocol-inventory.json).

> **Engineering Policy statement (§8):** Normative [Engineering Policy](engineering-policy.md) semantics are **unchanged**. This document audits every active runtime protocol generation, caller, CLI entrypoint, `gatehouse-runtime-protocol` consumer, GateProbes plugin version, journal/lease recovery boundary, and rollback requirement. It does **not** retire any currently active protocol generation without explicit cross-repository approval, never allows silent protocol downgrade, and never grants container mutation privileges to read-only probe, readiness, or capture hosts.

---

## 1. Executive Summary & Architectural Clarification

GateHouse Core `0.15.2` and `gatehouse-runtime-protocol` `0.6.1` currently contain **six** distinct runtime-boundary generations (one retired legacy CLI path plus five versioned protocol surfaces). A critical finding of this audit is that the protocol version numbers do **not** form a linear replacement chain — each generation carries a distinct authority level:

1. **Legacy Docker/Podman CLI (`LeaseRecord` schema v2)** — **RETIRED** for container operations since Core `0.14.1` (`RetiredRuntimeOperations` fails closed; existing container markers are retained read-only without migration). `ResourceLease` schema v2 remains active **only** for report-directory leases.
2. **`gate-runtime/v1`** — **Maintenance / Frozen (Tier 1 earliest retirement candidate)**. Read-only Unix probe (`adapter runtime-probe`). Zero active GateProbes plugins consume v1.
3. **`gate-runtime/v2`** — **Maintenance / Frozen (Tier 2)**. Read-only Linux ELF probe (`adapter runtime-probe-v2` and `adapter runtime-probe-installed`). Retained for historical `docker-runtime-v0.1.1` compatibility in GateProbes `runtime-importer 0.7.0`.
4. **`gate-runtime/v3`** — **Active Read-Only Readiness (Tier 3)**. Linux per-invocation `getrandom`-minted Docker image readiness (`services.<id>.readiness_host` via `doctor`). Currently **required** for Docker service availability checks even when `lifecycle_host` is configured (`service::check_available` refuses Docker `lifecycle_host` without `readiness_host`).
5. **`gate-runtime/lifecycle-v1`** — **Active Primary Mutation Protocol (Do Not Retire)**. Durable, fenced Linux container lifecycle (`resolve-image`, `create`, `status`, `start`, `stop`, `remove`, `health-exec`) serving **both** Docker (`docker-lifecycle 0.1.0`) and rootless Podman 5.7.0 (`podman-lifecycle 0.3.0`).
6. **`gate-runtime/lifecycle-v2`** — **Active Read-Only Podman Capture (Tier 3)**. Despite its module name (`lifecycle_v2`), this profile is **strictly read-only capture** (`podman-capture` CLI, `podman-lifecycle 0.2.0` profile, `authority: "read-only-runtime-facts"`). It is **not** a mutation successor to `lifecycle-v1`; Podman 5.7 mutation landed on `gate-runtime/lifecycle-v1` (`podman-lifecycle 0.3.0`).

---

## 2. Complete Generation & Consumer Matrix

| Generation | Protocol / Schemas | Authority | Platform | Core CLI & Service Callers | Core / Protocol Crate Modules | Active GateProbes Consumers | Retirement Tier |
| --- | --- | --- | --- | --- | --- | --- | --- |
| **Legacy CLI / Lease v2** | `schema_version = 2` (`LeaseRecord`) | **Retired** (zero container mutation) | Unix, Windows | `cleanup`, `verify`, `doctor` (fail-closed refusal for containers; report-directory lease active) | `src/service/lease.rs`, `lease/container.rs`, `lease/retired.rs`, `lifecycle_public/linux.rs` | None | **Tier 0 — Retired (Core 0.14.1)** |
| **`runtime_host` v1** | Wire: `gate-runtime/v1`<br>Host: `gate-runtime-host/v1`<br>Store (internal): `intent.json` | Read-only probe (`capabilities`, `inspect` only) | Unix (Windows fails closed) | `harness-gate adapter runtime-probe` | `src/process/runtime_host.rs`<br>`runtime_protocol::{lib, wire, intent, store}` | **None** (0 active plugins) | **Tier 1 — Earliest candidate** (after semver deprecation) |
| **`runtime_host` v2** | Wire: `gate-runtime/v2`<br>Host: `gate-runtime-host/v2` or `gate-runtime-host/installed-v1`<br>Install: `gate-runtime-installation/v1`<br>Config: `gate-runtime-engine-config/v2` | Read-only ELF probe (`capabilities:[inspect]`, `inspect:present\|unavailable`) | Linux (macOS/Windows fail closed) | `harness-gate adapter runtime-probe-v2`<br>`harness-gate adapter runtime-probe-installed` | `src/process/runtime_config.rs`, `runtime_host_v2.rs`, `runtime_host_files.rs`<br>`runtime_protocol::v2` | `runtime-importer 0.7.0` (`preflight.py` profile `docker-runtime-v*` for historical `docker-runtime 0.1.1`) | **Tier 2 — Frozen** (blocked by importer profile) |
| **`runtime_host` v3** | Wire: `gate-runtime/v3`<br>Host: `gate-runtime-host/installed-v2`<br>Install: `gate-runtime-installation/v1`<br>Config: `gate-runtime-engine-config/v3` | Read-only image readiness (`readiness` only, `adapter_version == "0.2.0"`, Docker only) | Linux (macOS/Windows fail closed) | `harness-gate doctor` (`services.<id>.readiness_host`) | `src/service/mod.rs`, `src/process/runtime_host_v3.rs`, `runtime_host_files_v3.rs`, `runtime_request_v3.rs`<br>`runtime_protocol::v3` | `runtime-importer 0.7.0` (`preflight.py` profile `docker-readiness-v0.2.0`) | **Tier 3 — Active** (required for Docker `doctor` availability) |
| **`lifecycle` v1** | Wire: `gate-runtime/lifecycle-v1`<br>Host: `gate-runtime/lifecycle-host-v1`<br>Install: `gate-runtime/lifecycle-installation-v1`<br>Config: `gate-runtime/lifecycle-config-v1`<br>Storage: `service-slot/v1`, `reservation/v1`, `lease/v1`, `operator/v1`, `operator-proof/v1` | **`container-lifecycle/mutate`** (`resolve-image`, `create`, `status`, `start`, `stop`, `remove`, `health-exec`) | Linux (macOS/Windows fail closed) | `harness-gate verify` (`services.<id>.lifecycle_host`)<br>`harness-gate doctor` (Podman `lifecycle_host`)<br>`harness-gate lifecycle-cleanup` | `src/process/runtime_lifecycle_host.rs`, `src/service/{lifecycle.rs, lifecycle/recovery.rs, lifecycle_public/*}`<br>`runtime_protocol::lifecycle::*` | `docker-lifecycle 0.1.0` (`=0.3.0`, Core `0.10.0`)<br>`podman-lifecycle 0.3.0` (`=0.6.0`, Core `0.13.0`)<br>`runtime-importer 0.7.0` (Core `0.13.0`, `0.14.1`) | **Active Primary — Do Not Retire** |
| **`lifecycle` v2** | Profile: `gate-runtime/lifecycle-v2`<br>Host: `gate-runtime/podman-host-v1`<br>Install: `gate-runtime/podman-installation-v1`<br>Config: `gate-runtime/podman-context-v1`<br>Wire: `podman-capture-{v1,expected-v1,response-v1}`, `podman-plan-evidence-v1` | **`read-only-runtime-facts`** (`capture` only; zero mutation or lease authority) | Linux (macOS/Windows fail closed) | `harness-gate --project-root <ABS> podman-capture --trust-host` | `src/app/mod.rs`, `src/process/podman_capture_host.rs`<br>`runtime_protocol::lifecycle_v2::*` | `podman-lifecycle 0.3.0` (retains capture handler)<br>`runtime-importer 0.7.0` (`podman-lifecycle-v0.2.0` profile)<br>Core `podman-capture-joint-tests` (`lifecycle_fixture.py`) | **Tier 3 — Active Read-Only Capture** |

### Non-Runtime-Protocol GateProbes Plugins (Confirmed Out-of-Boundary)

The GateProbes audit verified that the following active plugins do **not** link `gatehouse-runtime-protocol` or use `runtime_host` / `lifecycle` wire formats:

| GateProbes Plugin | Version | Protocol / Boundary | Core Consumer |
| --- | --- | --- | --- |
| `postgres-service` (`gateprobes-postgres`) | `0.1.1` | `gate-service-check/v1` (`protocol/service-check.schema.json`, `check-facts-only`) | `tools/harness-gate/src/recipes/mod.rs` |
| `operator-lifecycle` (`gateprobes-operator`) | `0.1.1` | Standalone host CLI (`hooks`, `canary`, `rollback`, `explicit-host-integration-only`) | Invokes released `harness-gate` by SHA-256 pin |
| `typescript-risk`, `http-json-contract`, `rust-source-risk` | active | Collector / signed adapter protocol (`adapter run`) | `tools/harness-gate/src/process/adapter.rs` |
| `github-check`, `github-actions`, `onboarding-presets` | active | Reporting / CI / preset packs | `src/findings/`, `src/preset/`, `src/plugins.rs` |

---

## 3. Non-Downgrade & Least-Privilege Security Invariants

Every supported generation enforces fail-closed isolation enforced by Rust unit and integration tests (`runtime-protocol/src/contract.rs` `generation_matrix_tests` and `tests/runtime_protocol_matrix_test.rs`):

1. **Zero silent version downgrade**:
   - Wire parsers (`parse_request` in `v1`, `v2`, `v3`, `lifecycle::wire`, `lifecycle_v2::capture_wire::CaptureRequest::decode`) strictly match a single exact protocol/schema string and reject every other generation.
   - Host loaders strictly segregate host schemas:
     - `runtime-probe` accepts only `gate-runtime-host/v1`.
     - `runtime-probe-v2` accepts only `gate-runtime-host/v2` (rejects `installed-v1`, `installed-v2`, `v1`, `lifecycle-host-v1`, `podman-host-v1`).
     - `runtime-probe-installed` accepts only `gate-runtime-host/installed-v1` (rejects downgrade to `gate-runtime-host/v2` or omission of `installation`).
     - `runtime_host_files_v3` accepts only `gate-runtime-host/installed-v2` + `gate-runtime-engine-config/v3` (rejects downgrade to `installed-v1` and rejects any static `expected`, `invocation`, `generation`, or `operation_key` fields).
     - `VerifiedInstallation` (`lifecycle-v1`) accepts only `gate-runtime/lifecycle-host-v1` + `gate-runtime/lifecycle-installation-v1` + `gate-runtime/lifecycle-config-v1` with exact product/version/engine tuples `("docker-lifecycle", "0.1.0", "docker")` or `("podman-lifecycle", "0.3.0", "podman")`.
     - `VerifiedPodmanInstallation` (`lifecycle-v2`) accepts only `gate-runtime/podman-host-v1` + `gate-runtime/podman-installation-v1` + `gate-runtime/podman-context-v1` with exact tuple `("podman-lifecycle", "0.2.0", "gate-runtime/lifecycle-v2")`.
2. **Read-only capture/probe/readiness hosts never grant mutation privileges**:
   - `runtime_host` (v1 public probe): refuses `Operation::Remove` before dispatch **and** rejects `Outcome::Capabilities` advertising `Capability::Remove`.
   - `runtime_host_v2` (v2 & installed-v1): refuses `Operation::Remove` before spawn, rejects `Outcome::Capabilities` containing `Capability::Remove`, and refuses `Outcome::Absent`.
   - `runtime_host_v3` (v3 readiness): structurally admits only `readiness { image }`; `capabilities`, `inspect`, `remove`, and `absent` fail deserialization before spawn.
   - `podman_capture_host` (`lifecycle-v2`): structurally admits only `gate-runtime/podman-capture-v1`; never holds a `ServiceSlot`, `Journal`, or `Dispatch` token. Conversely, `VerifiedInstallation` (`lifecycle-v1`) strictly rejects `podman-lifecycle 0.2.0` / `gate-runtime/lifecycle-v2` / `gate-runtime/podman-host-v1`, blocking escalation of a read-only capture installation into container mutation.
3. **Explicit rejection diagnostics without untrusted echo**:
   - All protocol parsers and protected loaders emit static error classifications that never echo untrusted JSON field values, paths, or secrets.

---

## 4. Journal & Lease Recovery Compatibility Matrix

| Persisted Artifact | Location | Schema | Active Readers / Recovery Path | Cross-Generation Boundary |
| --- | --- | --- | --- | --- |
| Legacy container lease | `.harness-gate/leases/<sha256>.json` | `schema_version = 2` (`resource_kind = "container"`) | `harness-gate cleanup` (read-only diagnosis + retention; `RetiredRuntimeOperations` blocks engine mutation) | Rejected by `v1`, `v2`, `v3`, `lifecycle-v1`, and `ManagedLifecycle::start()` (`reject_legacy_marker`). Never auto-migrated. |
| Report-directory lease | `.harness-gate/leases/<sha256>.json` | `schema_version = 2` (`resource_kind = "report-directory"`) | `ResourceLease` + `ReportDirectoryGuard` + release certificate | Unrelated to container runtimes; remains active on Unix & Windows. |
| Staged v1 intent record | Operator-provisioned dir `intent.json` | `gatehouse_runtime_protocol::intent::Intent` | Internal `store::Store` + staged `runtime_host::recover_unknown` (never wired to CLI/`ServiceManager`) | Rejected by `lifecycle-v1` `Journal`/`ServiceSlot` and vice versa. |
| Lifecycle v1 service slot | `.harness-gate/lifecycle-services/<sha256(proj,res)>/service.json` | `gatehouse-lifecycle-service-slot/v1` | `ServiceSlot`, `LifecycleService`, `OperatorRecovery::open_mapped` (`harness-gate lifecycle-cleanup`) | Exact match on `(project_id, resource_id, fence, lease_invocation)` and installation/config/executable/engine binding. Cross-engine swap (Docker ↔ Podman) rejected before dispatch. |
| Lifecycle v1 reservation | `.../journal-<inv>/reservation.json` | `gatehouse-lifecycle-reservation/v1` | `Reservation::create` / `into_journal` | Blocks concurrent start; failure never auto-retries; `OperatorRecovery` refuses pre-ID records. |
| Lifecycle v1 journal & tombstone | `.../journal-<inv>/lease.json`, `active`, `tombstone.json` | `gatehouse-lifecycle-lease/v1` | `Journal`, `OperatorRecovery` | Replays full attempt history from immutable `create`. `OperatorRecovery::begin` permits **only** `Status`, `Stop`, `Remove` (forbids `ResolveImage`, `Create`, `Start`, `HealthExec`). Slot release requires durable `AbsenceProof` + `tombstone.json` + `operator-<auth>.proof.json`. |
| Podman capture (`lifecycle-v2`) | None (stdout only) | Stateless (`podman-plan-evidence-v1`) | None | Never writes lease/journal files. |

---

## 5. Tiered Retirement Sequence & Rollback Boundaries

No active generation is removed in Core `0.15.x` / `gatehouse-runtime-protocol 0.6.x`. Future retirement must proceed strictly in tier order with explicit cross-repository approval:

### Tier 1 — `gate-runtime/v1` (`adapter runtime-probe` & staged `v1` store/host)
- **Prerequisites before removal**:
  1. Announce deprecation of `harness-gate adapter runtime-probe` and internal `runtime_host::{dispatch_authorized, recover_unknown}` in release notes for at least one minor release.
  2. Confirm zero GateProbes scripts, CI workflows, or onboarding presets reference `runtime-probe`.
  3. Schedule crate removal in the next breaking `gatehouse-runtime-protocol` release (`>= 0.7.0` / `1.0.0`).
- **Rollback**: Re-enable the CLI route or restore the previous Core release; no persistent production leases exist to migrate.

### Tier 2 — `gate-runtime/v2` (`adapter runtime-probe-v2`, `runtime-probe-installed`)
- **Prerequisites before removal**:
  1. Coordinate with GateProbes `runtime-importer` (and GateHouse #65) to deprecate and remove the historical `docker-runtime-v*` (`0.1.1`) profile.
  2. Publish a Core deprecation notice for `adapter runtime-probe-v2` and `adapter runtime-probe-installed`.
  3. Remove `runtime_host_v2`, `runtime_host_files`, `runtime_config`, and `gatehouse_runtime_protocol::v2` in a coordinated breaking release.
- **Rollback**: Stateless probe; operators pin the prior Core + `runtime-importer` release pair.

### Tier 3A — `gate-runtime/v3` (`readiness_host` for Docker `doctor`)
- **Prerequisites before removal**:
  1. Introduce and accept an explicit Docker availability check backed by `lifecycle-v1` (or a unified read-only readiness contract) with negative no-CLI-fallback tests.
  2. Coordinate with GateProbes `runtime-importer` to retire `docker-readiness-v0.2.0`.
  3. Provide migration guidance for existing `flow.toml` files configuring `readiness_host`.
- **Rollback**: Restore `readiness_host` routing and pinned `docker-readiness 0.2.0` installation; stateless (no journal migration).

### Tier 3B — `gate-runtime/lifecycle-v2` (`podman-capture` CLI & `lifecycle_v2` crate module)
- **Prerequisites before removal**:
  1. Confirm no operator workflow or acceptance gate depends on `harness-gate podman-capture` or `podman-capture-joint-tests`.
  2. Coordinate with GateProbes to drop `podman-lifecycle-v0.2.0` from `runtime-importer` and the capture dispatch submode from a future `podman-lifecycle` release.
  3. Update `tools/quality/lifecycle_fixture.py` and `gatehouse-runtime-protocol` in a coordinated breaking release.
- **Rollback**: Stateless capture; operators pin the prior Core + `podman-lifecycle` release pair.

### Protected Primary — `gate-runtime/lifecycle-v1`
- **Status**: Active production mutation contract for Docker `0.1.0` and Podman `0.3.0`.
- **Evolution rule**: Any future breaking lifecycle protocol (e.g., `lifecycle-v3` or a new versioned mutation schema) MUST:
  - Use a new explicit protocol identifier and host/installation/slot schemas (never overload `lifecycle-v1` or `lifecycle-v2`).
  - Refuse automatic migration of in-flight `gatehouse-lifecycle-service-slot/v1` / `gatehouse-lifecycle-lease/v1` records; require operators to reconcile and release existing fences via `lifecycle-cleanup` before switching hosts.
  - Preserve full rollback by keeping prior Core + adapter binaries able to reconcile retained fences with zero schema ambiguity.

---

## 6. Related Documentation

- [Runtime Lifecycle v1 Specification](runtime-lifecycle-v1.md)
- [Podman Native Lifecycle](podman-native-lifecycle.md)
- [Runtime Readiness v3](runtime-readiness-v3.md)
- [Operator Recovery](operator-recovery.md) · [Operator Lifecycle Migration](operator-lifecycle-migration.md)
- [Release Status & Compatibility](release-status.md)
- [Core API Contracts](core-api-contracts.md)
