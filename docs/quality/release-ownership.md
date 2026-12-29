# Release and install ownership

This note assigns release and install machinery to one owning repository for the
core/plugin split (OpenSpec task 3.3). The initial task classified ownership;
subsequent publication handoffs are recorded below. Repository naming and wider compatibility-path cleanup remain
separate work.

| Owner | Path | Why |
| --- | --- | --- |
| GateHouse | `tools/release/publish_runtime_protocol.py` | Publishes the Core runtime protocol crate dependency through the Core release environment; verifies an existing version against the exact local package before skipping upload. No collector implementation or GateProbes release authority. |
| GateHouse | `tools/release/publish_verified_kernels.py` | Publishes the Core verified-kernels crate dependency through the Core release environment; verifies an existing version (including packaged Lean proof contracts) against the exact local package before skipping upload. No collector implementation or GateProbes release authority. |
| GateHouse | `.github/workflows/release.yml` | Core tag release workflow: build, quality gates, publish and crates.io |
| GateHouse | `install.sh` | Core install entry for `harness-gate` |
| GateProbes | `tools/release/bootstrap_collector.sh`, `build_collector_bootstrap.py` | Collector bootstrap/toolchain delivery |
| GateProbes | `tools/release/collector_*.py` | Collector lifecycle: assets, components, transport, store, receipts, policy, Sigstore, install and maintenance |
| GateProbes | `tools/release/install_collector.py`, `download_collector_release.py`, `friendly_collector_install.py` | Collector install, download and user-facing selection |
| GateProbes | `tools/release/package_independent_collectors.py`, `prepare_collector_candidate.py`, `stage_collector_candidate.py`, `sign_collector_candidate.py`, `production_collector_release.py` | Collector packaging, candidate staging/signing and production release |
| GateProbes | `tools/release/production_installer.py`, `build_user_installer.py`, `publish_user_installer.py` | Rust collector production bootstrap, user installer build and publication |
| GateProbes | `tools/release/rust-collector-release.production.yml` | Collector release workflow template |

## Shared tools

`release_policy.py`, `release_inventory.py` and `generate-sbom.py` are used by
both core and plugin release paths. They keep **one editable source in
GateHouse**. GateProbes carries generated copies from a pinned GateHouse
revision and never edits its own copy independently. The `generated_copies` map
in [`release-ownership.json`](release-ownership.json) records each copy's
repository, revision and exact digest. `release_policy.py` and
`release_inventory.py` were copied at revision `dcc9194d` for the native
collector release chain; `generate-sbom.py` is fetched at release time from the
pinned GateHouse source commit and needs no committed copy.

## Plugin release identity

GateProbes declares its own repository, tag prefix, workflow path and environment
rules. GateHouse trusts a signing identity that is explicitly provisioned, never
one inferred from a substituted download URL.

The native Rust/MIR collector now publishes from GateProbes. Its prerelease
`rust-collector-v0.1.0-rc.8` carries the Sigstore certificate identity
`https://github.com/musutrade/GateProbes/.github/workflows/native-collector-release.yml@refs/tags/rust-collector-v0.1.0-rc.8`
with matching provenance, re-verified independently. `install.sh` provisions
that identity for the Rust collector (default `0.1.0-rc.8`) while Core binary
installs through v0.4.8 keep the Harness-Gate `release.yml` identity.
Core versions starting at v0.4.9 use the GateHouse `release.yml` identity under
the explicit installer version cutover; historical tags are not copied or
re-signed. A new download URL still
never changes a trusted identity by itself. The protected production chain
keeps its separate RSA/Sigstore trust and is retired under task 4.3.

## Four independent package releases

TypeScript risk, HTTP/JSON contract, Rust source risk and Rust measurer now
publish through GateProbes `collector-release.yml`. Their signed public releases
and fresh installation acceptance are recorded in the
[publication handoff](independent-plugin-release-acceptance.md). Core `release.yml`
no longer invokes `package_independent_collectors.py` or includes their packages
in its inventory. The historical helper remains for compatibility tests and
rollback; keeping its source does not make it an active Core publication path.
Shared policy/inventory tools still have the single editable source described
above. The existing Core consumption pin is unchanged.

## Remaining collector workflows

The split leaves collector-related workflows in GateHouse with a recorded
owner and disposition; the RC8 native plugin chain and the legacy six-asset
production chain are separate products and are recorded separately.

| Workflow | Owner | Disposition |
| --- | --- | --- |
| `native-collector-release.yml` | GateHouse | Retired from active workflows on 2026-10-12: archived at `retired/workflows/`, restore commit `6aaa2342`; current main no longer triggers it. Tag creation is not prohibited, and a tag pointing at a historical commit still runs that commit's workflow. Historical releases, signatures and tags are retained. |
| `rust-collector-release.yml` | GateHouse | Retired from active workflows on 2026-10-14, byte-preserved at `retired/workflows/`; restore commit `189fc31c`. Legacy bundled-runtime RSA/Sigstore six-asset chain remains paused, not migrated, and separate from RC8. GateProbes owns any future revival. |
| `rust-measure-native.yml` | GateHouse | Retired from active workflows on 2026-10-12: archived at `retired/workflows/`, restore commit `4ec65a76`. It built the plugin analyzer from core source; core acceptance now uses the pinned Linux amd64 measurer release and cross-platform analyzer builds belong to GateProbes. |

The paused production chain is not a prerequisite for the RC8 native delivery
and is not re-enabled by this split. Its hold step suspends signing and
publication; any revival requires a reviewed measurement migration and an
explicit product decision. No RSA key, self-hosted runner group, environment
approval or publication path is provisioned while it stays paused. GateProbes
owns the scripts and any future revival.

The [legacy retirement record](legacy-collector-retirement.md) lists the exact
source digest, retained script/test consumers and rollback constraints. Restoring
the archived file preserves its migration hold and does not authorize publication.

## Enforcement

`tools/quality/tests/test_release_ownership.py` checks that every top-level
`tools/release` file has exactly one owner, that GateHouse keeps
`release.yml`/`install.sh`, that every shared tool's editable source is
GateHouse, that each recorded generated copy still matches the digest of the
GateHouse source it was copied from, and that every workflow under
`.github/workflows/` has exactly one recorded owner and an allowed
disposition. `tools/release/tests` follows the scripts it covers and is not
classified here.

## Current reconciliation — 2026-10-14

The initial path assignments above retain their historical handoff meaning.
Current Core active paths and frozen legacy ownership are recorded in
`release-ownership.json` and the [physical cleanup inventory](issue-13/README.md).
Transferred collector implementation is absent from active Core tools; the
remaining legacy delivery bytes are frozen under `retired/legacy-collector` for
original Core protection tests. GateProbes owns product maintenance and any
future bundled-product revival. Shared governance sources remain Core-owned.

Core 0.4.9 has actual GateHouse signing/provenance and Linux install acceptance,
followed by completed crates.io delivery; see the
[public receipt](../releases/0.4.9-public-verification.md). The active measurer
consumer now uses the separately verified [GateProbes pin](https://github.com/musutrade/GateHouse/blob/54673d92273d6faf52c35f4a637aa58814709eaf/docs/quality/issue-11/README.md),
with explicit old-identity rollback. Original release acceptance is unchanged.

Native RC8 remains published, prerelease and mutable at the asset layer. Its
protected tag and verified exact signatures do not imply immutable assets.
Merged GateProbes [PR #19](https://github.com/musutrade/GateProbes/pull/19) records the
legacy limitation and enforces actual future-publication protection with a
machine receipt. It does not modify RC8 or promote it to stable. The
[Issue 15 reconciliation](https://github.com/musutrade/GateHouse/blob/54673d92273d6faf52c35f4a637aa58814709eaf/docs/quality/issue-15/README.md) records the accepted closure evidence.

## Follow-up ownership correction — 2026-10-15

The installer description under "Plugin release identity" above is historical.
Under #28, active `install.sh` installs **only Core**; legacy plugin flags fail
before downloading and point to the full-commit, checksum-verified GateProbes
installer. The compatibility execution bridge is retired, and GateProbes owns
the sole editable native installation implementation, version/asset/signing
selection, upgrade and rollback. Historical tagged Core installers keep their
original behavior and identities. The [Issue 28 receipt](https://github.com/musutrade/GateHouse/blob/54673d92273d6faf52c35f4a637aa58814709eaf/docs/quality/issue-28/README.md)
records real public RC8 verification and distinguishes fixture rollback from
published-version/runtime certification.

Postgres now also has independently signed public delivery with compatible Core
0.5.0; see the [public receipt](../releases/postgres-service-0.1.1-acceptance.md).
The [Issue 34 reconciliation](https://github.com/musutrade/GateHouse/blob/54673d92273d6faf52c35f4a637aa58814709eaf/docs/quality/issue-34/README.md) records subsequent source-only
features, cross-repository handoffs and scope limits. Shared governance ownership,
frozen legacy bytes, required gates and release authority remain unchanged.
