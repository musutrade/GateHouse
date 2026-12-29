# onboarding-presets 1.0.14 compatibility receipt

Published 2026-12-29 as [onboarding-presets-v1.0.14](https://github.com/musutrade/GateProbes/releases/tag/onboarding-presets-v1.0.14). Both execution-only products (`rust-minimal`, `python-minimal`) retain all prior declarations (`0.5.0`–`0.15.2`) and add exact Core `0.16.0` compatibility.

- [PR #116](https://github.com/musutrade/GateProbes/pull/116), head `cf039d5`
- Immutable tag/source commit: `bc1dac82b6859ca24a69034c0e5e5d4e17759a0e`
- PR CI `52631315767`, main CI `52631825078`, release `52632251443`: attempt 1, success.
- `gateprobes-onboarding-presets-1.0.14.tar.gz` SHA-256: `c796d551270d10dfdc3e449f0cd24e5a06937adb6b0a3791e5c7af88b4a6bc5b`
- `gateprobes-onboarding-presets-1.0.14.tar.gz.sbom.cdx.json` SHA-256: `9cc9202018c983d6a60885cb3b123ab6447e6a0ae5b61fa2a18041ccdaf97dcb`
- `SHA256SUMS` SHA-256: `9db2bf0a456f4dca23d3779b41369236b870435a1ec5866d7dbf24e4cbd89e25`
- `release-inventory.json` SHA-256: `d9c1ec7d6ab702eebf8004ccc6614dbf05bf6bc2fa718c015b9362c506480c96`

## Verification

The downloaded archive matches the locally accepted candidate byte-for-byte. `SHA256SUMS` checks and `gh attestation verify` against signer workflow `musutrade/GateProbes/.github/workflows/collector-release.yml` passed, and the publisher workflow verified all four Sigstore signatures and attestations for exact identity `https://github.com/musutrade/GateProbes/.github/workflows/collector-release.yml@refs/tags/onboarding-presets-v1.0.14`.

The downloaded archive passed 29 real Rust/Python steps with each binary:

| Core | Origin | SHA-256 |
| --- | --- | --- |
| 0.15.2 | Published downloaded predecessor | `29957030c0172376e97aee549ee65c4359f9864bcb8cb77f3382ca79215148ad` |
| 0.16.0 | Isolated source-built candidate from `release/core-0.16.0` | `e8aba8ab87715a89df81e62afa29a9fa482846f0158baccbe308a329e73d2f5b` |

Checks cover init/check/verify, trust/tamper negatives, upgrade and exact rollback. Core CI now fetches this exact archive and derives its execution prefix from the same pin.

This does not certify a downloaded Core 0.16.0 artifact before publication or expand runtime/importer compatibility. Previous preset releases and original candidate receipts remain unchanged.
