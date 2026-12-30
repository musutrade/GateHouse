# onboarding-presets 1.0.15 compatibility receipt

Published 2026-12-30 as [onboarding-presets-v1.0.15](https://github.com/musutrade/GateProbes/releases/tag/onboarding-presets-v1.0.15). Both execution-only products (`rust-minimal`, `python-minimal`) retain all prior declarations (`0.5.0`–`0.16.0`) and add exact Core `0.17.0` compatibility.

- [PR #117](https://github.com/musutrade/GateProbes/pull/117), head `74b2f14`
- Immutable tag/source commit: `0796734bce194e6d50bc7da0c8b8f8cbe2af1efd`
- PR CI `52768710916`, main CI `52769343384`, release `52769900573`: attempt 1, success.
- `gateprobes-onboarding-presets-1.0.15.tar.gz` SHA-256: `2c1c024f45eefcf292beebb2c96cef036fd48109aac52960eb3b7c7eb6674a57`
- `gateprobes-onboarding-presets-1.0.15.tar.gz.sbom.cdx.json` SHA-256: `37c6d07fa16a952a0b9e4f40724b328e55eda5ac44729d34d58a6b72652dfe67`
- `SHA256SUMS` SHA-256: `89c405fb3a0a5e3da32e6f6079190e03bb00d1b97ab429fc6eec6dfbe2c967dc`
- `release-inventory.json` SHA-256: `c868637e986b6864043873e1040f069d403755f1f3f185af1c48e2ad7e4af873`

## Verification

The downloaded archive matches the locally accepted candidate byte-for-byte. `SHA256SUMS` checks and `gh attestation verify` against signer workflow `musutrade/GateProbes/.github/workflows/collector-release.yml` passed, and the publisher workflow verified all four Sigstore signatures and attestations for exact identity `https://github.com/musutrade/GateProbes/.github/workflows/collector-release.yml@refs/tags/onboarding-presets-v1.0.15`.

The downloaded archive passed 29 real Rust/Python steps with each binary:

| Core | Origin | SHA-256 |
| --- | --- | --- |
| 0.16.0 | Published downloaded predecessor | `1370aa3f29f468290e645ffd59fb9879901b64d1e1fd6b43955ba099d997efe9` |
| 0.17.0 | Isolated source-built candidate from `release/core-0.17.0` | `d097af13083a70536c993498c4932588210324a962e0e4748016815e641ee6d5` |

Checks cover init/check/verify, trust/tamper negatives, upgrade and exact rollback. Core CI now fetches this exact archive and derives its execution prefix from the same pin.

This does not certify a downloaded Core 0.17.0 artifact before publication or expand runtime/importer compatibility. Previous preset releases and original candidate receipts remain unchanged.
