# onboarding-presets 1.0.12 compatibility receipt

Published 2026-12-29 as [onboarding-presets-v1.0.12](https://github.com/musutrade/GateProbes/releases/tag/onboarding-presets-v1.0.12). Both execution-only products (`rust-minimal`, `python-minimal`) retain all prior declarations (`0.5.0`–`0.15.0`) and add exact Core `0.15.1` compatibility.

- [PR #107](https://github.com/musutrade/GateProbes/pull/107), head `18a4c9f`
- Immutable tag/source commit: `c3b99cc517867261d1f307b743d81c2f4fed3669`
- PR CI `52439072593`, main CI `52439920665`, release `52440918362`: attempt 1, success.
- `gateprobes-onboarding-presets-1.0.12.tar.gz` SHA-256: `6256d5078da024fa49cc10d320e4737fc66b9b03771cb0d7ee5f87f8450c2e4c`
- `gateprobes-onboarding-presets-1.0.12.tar.gz.sbom.cdx.json` SHA-256: `0e9d30d1a1b1d2dd05fedd0c98851b5a7bb13f3f95df63fe3dceb5379c65a8f8`
- `SHA256SUMS` SHA-256: `0c61e608bd7f1e07a6116e1fdc3783edee3b0e926e4481aefda3b90304885693`
- `release-inventory.json` SHA-256: `08a0216e689c4b4e1663e5e857efd6b7c533afd6448ae7c71007e1f1db0296b9`

## Verification

The downloaded archive matches the locally accepted candidate byte-for-byte. `SHA256SUMS` checks and `gh attestation verify` against signer workflow `musutrade/GateProbes/.github/workflows/collector-release.yml` passed, and the publisher workflow verified all four Sigstore signatures and attestations for exact identity `https://github.com/musutrade/GateProbes/.github/workflows/collector-release.yml@refs/tags/onboarding-presets-v1.0.12`.

The downloaded archive passed 29 real Rust/Python steps with each binary:

| Core | Origin | SHA-256 |
| --- | --- | --- |
| 0.14.1 | Published downloaded predecessor | `6b4f36d432266e43e22d82776729d76f04098c5cf63ae2295f508359a37e060c` |
| 0.15.1 | Isolated source-built candidate from `ac626570` + protocol `0.6.1` / Core `0.15.1` bump | `0a72409f73b7e8de15a4121a65d30d652345ae52b1ec7d9d97cdc08774d0fc18` |

Checks cover init/check/verify, trust/tamper negatives, upgrade and exact rollback. Core CI now fetches this exact archive and derives its execution prefix from the same pin.

This does not certify a downloaded Core 0.15.1 artifact before publication or expand runtime/importer compatibility. Previous preset releases, failed Core tag `v0.15.0`, and original candidate receipts remain unchanged.
