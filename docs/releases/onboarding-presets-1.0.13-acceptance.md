# onboarding-presets 1.0.13 compatibility receipt

Published 2026-12-29 as [onboarding-presets-v1.0.13](https://github.com/musutrade/GateProbes/releases/tag/onboarding-presets-v1.0.13). Both execution-only products (`rust-minimal`, `python-minimal`) retain all prior declarations (`0.5.0`–`0.15.1`) and add exact Core `0.15.2` compatibility.

- [PR #108](https://github.com/musutrade/GateProbes/pull/108), head `a8e2030`
- Immutable tag/source commit: `a9958fc3d42f4ab56faaea3bbb44bfc75dc44bef`
- PR CI `52449172649`, main CI `52449905969`, release `52450435354`: attempt 1, success.
- `gateprobes-onboarding-presets-1.0.13.tar.gz` SHA-256: `1c9c6bdbf28486e86c345f51b835babdd1f087f9dd0988bce82ad2b5bb7485fa`
- `gateprobes-onboarding-presets-1.0.13.tar.gz.sbom.cdx.json` SHA-256: `588d9a484246d248d708afda4a78954bb913948863b27a741676dc882929ff86`
- `SHA256SUMS` SHA-256: `e7a5f6ef8d1082abd8d8afe6203e9879e567a174745f638aaec55e1af96cd515`
- `release-inventory.json` SHA-256: `68b56f5953ba05134d67f9aae18d72579380546eba9016c6c9ba62523c281e25`

## Verification

The downloaded archive matches the locally accepted candidate byte-for-byte. `SHA256SUMS` checks and `gh attestation verify` against signer workflow `musutrade/GateProbes/.github/workflows/collector-release.yml` passed, and the publisher workflow verified all four Sigstore signatures and attestations for exact identity `https://github.com/musutrade/GateProbes/.github/workflows/collector-release.yml@refs/tags/onboarding-presets-v1.0.13`.

The downloaded archive passed 29 real Rust/Python steps with each binary:

| Core | Origin | SHA-256 |
| --- | --- | --- |
| 0.14.1 | Published downloaded predecessor | `6b4f36d432266e43e22d82776729d76f04098c5cf63ae2295f508359a37e060c` |
| 0.15.2 | Isolated source-built candidate from `b9dc9746` + `0.15.2` test-isolation fix | `69250eeaf97aa65f881a3624f9a9e5462b5b3a8cee1c9942ff01243579e2263f` |

Checks cover init/check/verify, trust/tamper negatives, upgrade and exact rollback. Core CI now fetches this exact archive and derives its execution prefix from the same pin.

This does not certify a downloaded Core 0.15.2 artifact before publication or expand runtime/importer compatibility. Previous preset releases, failed Core tags `v0.15.0`/`v0.15.1`, and original candidate receipts remain unchanged.
