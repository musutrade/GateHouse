# onboarding-presets 1.0.11 compatibility receipt

Published 2026-12-29 as [onboarding-presets-v1.0.11](https://github.com/musutrade/GateProbes/releases/tag/onboarding-presets-v1.0.11). Both execution-only products (`rust-minimal`, `python-minimal`) retain all prior declarations (`0.5.0`–`0.14.1`) and add exact Core `0.15.0` compatibility.

- [PR #106](https://github.com/musutrade/GateProbes/pull/106), head `88cd651`
- Immutable tag/source commit: `0d66d3280537f344085dd7883722aeeb1faca434`
- PR CI `52432170576` (passed on retry after transient CDN HTTP 503), main CI `52433162154`, release `52433928169`: success.
- `gateprobes-onboarding-presets-1.0.11.tar.gz` SHA-256: `a174101e5909a240fda4d4ea48280dd485f392287745cef5586d5652cd634558`
- `gateprobes-onboarding-presets-1.0.11.tar.gz.sbom.cdx.json` SHA-256: `f17838d6e12dfaec099da44085213d7dd55fe9fbb27a92ca8875cdf84041097c`
- `SHA256SUMS` SHA-256: `56ef2e5f74f32a16a11fa3218a803a4c1244ae4c47d6943e1611d0de32a6597d`
- `release-inventory.json` SHA-256: `b53f7ad94dcf7b549e2327fbbf698032cdcb7e7126bcf3ae35047e8b27c38f48`

## Verification

The downloaded archive matches the locally accepted candidate byte-for-byte. `SHA256SUMS` checks and `gh attestation verify` against signer workflow `musutrade/GateProbes/.github/workflows/collector-release.yml` passed, and the publisher workflow verified all four Sigstore signatures and attestations for exact identity `https://github.com/musutrade/GateProbes/.github/workflows/collector-release.yml@refs/tags/onboarding-presets-v1.0.11`.

The downloaded archive passed 29 real Rust/Python steps with each binary:

| Core | Origin | SHA-256 |
| --- | --- | --- |
| 0.14.1 | Published downloaded predecessor | `6b4f36d432266e43e22d82776729d76f04098c5cf63ae2295f508359a37e060c` |
| 0.15.0 | Isolated source-built candidate from `b997a71` + manifest bump | `f05315258fde10ba1dfff18e7bedb7f57b171eae87501017b3d70c0adae71a10` |

Checks cover init/check/verify, trust/tamper negatives, upgrade and exact rollback. Core CI now fetches this exact archive and derives its execution prefix from the same pin.

This does not certify a downloaded Core 0.15.0 artifact before publication or expand runtime/importer compatibility. Previous preset releases and original candidate receipts remain unchanged.
