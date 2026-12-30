# Published Releases and Acceptance

This page tracks the **currently published** GateHouse Core releases, ecosystem compatibility, and recent release candidates. Older release records (`Core 0.14.0` through `0.4.2`) live in [Historical Releases (0.14.0 – 0.4.2)](releases/history.md).

## Current Published Versions

| Component | Published Version | Distribution | Source / Verification |
| --- | --- | --- | --- |
| `harness-gate` (Core CLI & crate) | **0.17.0** | [GitHub `v0.17.0`](https://github.com/musutrade/GateHouse/releases/tag/v0.17.0) · [crates.io](https://crates.io/crates/harness-gate/0.17.0) | `dde4b54` (PR #238) · [public receipt](releases/0.17.0-public-verification.md) · [release notes](releases/0.17.0.zh-CN.md) |
| `gatehouse-runtime-protocol` | **0.6.2** | [crates.io](https://crates.io/crates/gatehouse-runtime-protocol/0.6.2) | Published alongside Core `0.16.0` |
| `gatehouse-verified-kernels` | **0.2.0** | [crates.io](https://crates.io/crates/gatehouse-verified-kernels/0.2.0) | Lean 4 formally verified comparison, verdict, aggregation, ratchet, evidence, plan, scheduler, lease & adapter kernels (103 theorems) |
| `onboarding-presets` (GateProbes) | **1.0.15** | [GateProbes `onboarding-presets-v1.0.15`](https://github.com/musutrade/GateProbes/releases/tag/onboarding-presets-v1.0.15) | [29-step acceptance receipt](releases/onboarding-presets-1.0.15-acceptance.md) |
| `runtime-importer` (GateProbes) | **0.7.0** | [GateProbes `runtime-importer-v0.7.0`](https://github.com/musutrade/GateProbes/releases/tag/runtime-importer-v0.7.0) | [acceptance receipt](https://github.com/musutrade/GateProbes/blob/7fb3cf289dba4db1ce1ce8e790e61c170ad1ba48/docs/releases/runtime-importer-0.7.0-acceptance.md) |
| `podman-lifecycle` (GateProbes) | **0.3.0** | [GateProbes `podman-lifecycle-v0.3.0`](https://github.com/musutrade/GateProbes/releases/tag/podman-lifecycle-v0.3.0) | [published status](https://github.com/musutrade/GateProbes/blob/7fb3cf289dba4db1ce1ce8e790e61c170ad1ba48/docs/releases/podman-lifecycle-0.3.0-status.md) |

---

## Core 0.17.0 published and accepted

[Core v0.17.0](https://github.com/musutrade/GateHouse/releases/tag/v0.17.0) and
crates.io (`harness-gate 0.17.0`, reusing `gatehouse-runtime-protocol 0.6.2` and
`gatehouse-verified-kernels 0.2.0`) are published from
`dde4b548994444337ab85734e2ba17f374649859` (PR #238).
Exact-main CI `52772639110` and release `52774092171` passed on attempt 1 (9/9 jobs).
Downloaded Linux binary verification (`6e2db65e...`), `SHA256SUMS`, GitHub build
provenance attestations (all 4 platform binaries), and downloaded
[onboarding-presets 1.0.15](releases/onboarding-presets-1.0.15-acceptance.md)
(29 real steps) passed. Delivers the opt-in Linux x86-64
[Rattle Authority](../tools/harness-gate/rattle-authority/README.md) (`GHRA` v2,
9/9 `#![total]` kernels + 5 verified loops, Linux sealed `memfd`, live
`enforce`/`shadow` runtime wiring) with 100% backwards compatibility when unset.
See the [0.17.0 release notes](releases/0.17.0.zh-CN.md) and
[public verification receipt](releases/0.17.0-public-verification.md) for
identities and limits.

## Core 0.16.0 published and accepted

[Core v0.16.0](https://github.com/musutrade/GateHouse/releases/tag/v0.16.0) and
crates.io (`harness-gate 0.16.0`, `gatehouse-runtime-protocol 0.6.2`,
`gatehouse-verified-kernels 0.2.0`) are published from
`eeb3721e50aad1aafdbac0c7cf5bccfa054914ff` (PR #233).
Exact-main CI `52635857074` and release `52637119002` passed on attempt 1 (9/9 jobs).
Downloaded Linux binary verification (`1370aa3f...`), `SHA256SUMS`, GitHub build
provenance attestations (all 4 platform binaries), and downloaded
[onboarding-presets 1.0.14](releases/onboarding-presets-1.0.14-acceptance.md)
(29 real steps) passed. See the
[0.16.0 release notes](releases/0.16.0.zh-CN.md) and
[public verification receipt](releases/0.16.0-public-verification.md) for
identities and limits.

## Core 0.15.2 published and accepted

[Core v0.15.2](https://github.com/musutrade/GateHouse/releases/tag/v0.15.2) and
crates.io (`harness-gate 0.15.2`, `gatehouse-runtime-protocol 0.6.1`,
`gatehouse-verified-kernels 0.1.0`) are published from
`af61667398ba11b9eb4a15d19eea57cd8655bd46` (PR #222).
Exact-main CI `52452827185` and release `52453857109` passed on attempt 1 (9/9 jobs).
Downloaded Linux binary verification (`29957030...`), `SHA256SUMS`, GitHub build
provenance attestation, and downloaded [onboarding-presets 1.0.13](releases/onboarding-presets-1.0.13-acceptance.md)
(29 real steps) passed. See the
[0.15.2 release notes](releases/0.15.2.zh-CN.md) and
[public verification receipt](releases/0.15.2-public-verification.md) for
identities and limits.

## Core 0.15.1 historical candidate (Core publication failed)

Never published `harness-gate` or GitHub Release. Tagged at `b9dc9746f4869cc9cb53dec929ae918dc1f2f460` (PR #221) after exact-main CI `52444441420` passed.
Release run `52445508217` passed policy, all four platform builds, and published `gatehouse-runtime-protocol 0.6.1` and `gatehouse-verified-kernels 0.1.0` to crates.io, then stopped in `Release quality gates` (`cargo test --locked`) because an in-process `SIGTERM` unit test cancelled sibling tests. The tag and failed run remain immutable; see [0.15.1 notes](releases/0.15.1.zh-CN.md) and [onboarding-presets 1.0.12 receipt](releases/onboarding-presets-1.0.12-acceptance.md).

## Core 0.15.0 historical candidate (publication failed)

Never published. Tagged at `ac62657080eb64d06fa4b9107fb1238778074a65` (PR #220) after exact-main CI `52436309917` passed.
Release run `52437406048` passed policy and all four platform builds, then failed closed in `publish_runtime_protocol.py` before any crates.io or GitHub publication because commit `55e9d79` updated `runtime-protocol/Cargo.toml` and `Cargo.lock` without bumping `0.6.0`. The tag and failed run remain immutable; see [0.15.0 notes](releases/0.15.0.zh-CN.md) and [onboarding-presets 1.0.11 receipt](releases/onboarding-presets-1.0.11-acceptance.md).

## Core 0.14.1 published and accepted

[Core v0.14.1](https://github.com/musutrade/GateHouse/releases/tag/v0.14.1) and
crates.io are published from `c22a12e25a5ea6f617d4afb9dd4e2410dc14f267` (PR #185).
Exact-main CI `40075426671` and release `40075741279` passed on attempt 1.
Downloaded Linux installation, onboarding 1.0.10 (29 steps) and real rootless
Podman 5.7.0 normal lifecycle acceptance passed. See the
[public verification receipt](releases/0.14.1-public-verification.md) for identities
and limits. This delivers the Core legacy CLI retirement through published artifacts.

## Published runtime importer and Podman lifecycle

`runtime-importer-v0.7.0` and `podman-lifecycle-v0.3.0` are published in GateProbes.
The importer formally declares Core `0.13.0` and `0.14.1`; downloaded-archive
acceptance passed against both published Core binaries. The adapter's immutable
packaged manifest still records Core `0.13.0` and its packaging-time candidate
wording; that is packaging history, not a current unpublished fact, and it was not
edited. The current catalog entry is published, and Core's exact installation
descriptor gate is unchanged.

- [runtime-importer 0.7.0 acceptance](https://github.com/musutrade/GateProbes/blob/7fb3cf289dba4db1ce1ce8e790e61c170ad1ba48/docs/releases/runtime-importer-0.7.0-acceptance.md)
- [podman-lifecycle 0.3.0 published status](https://github.com/musutrade/GateProbes/blob/7fb3cf289dba4db1ce1ce8e790e61c170ad1ba48/docs/releases/podman-lifecycle-0.3.0-status.md)

Real-engine acceptance stays Linux x86_64 rootless Podman 5.7.0 normal lifecycle;
it is not expanded by this status note.

Core v0.14.0 was tagged at `c3a79e6b9449c2b9a69ac4480a7ec350c33c1a89`,
but release run `40072636598` attempt 1 failed before GitHub/Core registry publication.
Protocol 0.6.0 already existed; repackaging changed only Cargo's VCS commit stamp,
which the raw archive checksum comparison incorrectly rejected. The tag and failure
remain immutable. The repair authenticates the registry download and compares crate
contents, permitting only the clean packaging commit SHA to differ.
See [repair scope and release gates](releases/0.14.1.zh-CN.md).
Published onboarding-presets 1.0.10 is pinned for exact Core 0.14.1 compatibility;
see the [downloaded compatibility receipt](releases/onboarding-presets-1.0.10-acceptance.md).

## Compatibility

- **Core `v0.17.0`** pairs with `gatehouse-runtime-protocol 0.6.2`, `gatehouse-verified-kernels 0.2.0`, and GateProbes `onboarding-presets 1.0.15` (verified with 29 real steps on Linux x86_64; see [0.17.0 public receipt](releases/0.17.0-public-verification.md)).
- **Core `v0.16.0`** pairs with `gatehouse-runtime-protocol 0.6.2`, `gatehouse-verified-kernels 0.2.0`, and GateProbes `onboarding-presets 1.0.14` (verified with 29 real steps on Linux x86_64; see [0.16.0 public receipt](releases/0.16.0-public-verification.md)).
- **Core `v0.15.2`** pairs with `gatehouse-runtime-protocol 0.6.1`, `gatehouse-verified-kernels 0.1.0`, and GateProbes `onboarding-presets 1.0.13` (verified with 29 real steps on Linux x86_64; see [0.15.2 public receipt](releases/0.15.2-public-verification.md)).
- **Core `v0.14.1`** pairs with `onboarding-presets 1.0.10`, `runtime-importer 0.7.0`, and `podman-lifecycle 0.3.0` (verified on Linux x86_64 rootless Podman 5.7.0 normal lifecycle).
- **Historical native collector ABI records** (e.g., RC3/RC8 exact glibc/kernel fingerprints and `Core 0.4.2 – 0.14.0` release chains) are preserved verbatim in [Historical Releases (0.14.0 – 0.4.2)](releases/history.md#compatibility).
