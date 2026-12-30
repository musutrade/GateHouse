# GateHouse Rattle Verified Authority (`rattle-authority`)

Standalone Rattle Bazel module implementing GateHouse's three machine-verified decision kernels (`comparison`, `ratchet`, `verdict`) and the persistent `GHRA` v1 authority binary (`//cli:gatehouse-rattle-authority`).

## Pinned Toolchain

- **Bazel**: `9.3.1` (`.bazelversion`)
- **Rattle**: pinned commit `f866f1146`
  - Compiler key: `5bb0e64be25ddb96ed69e62a270f997168d0723086ef0beef09dbe12ca3a530d`
  - Default `MODULE.bazel` override points to the portable sibling checkout path `../../../../rattle/rattle` (where `rattle/` sits beside `GateHouse/`).
  - Override on hosts with a different checkout layout via CLI flag:
    ```bash
    bazel build --override_module=rattle=/path/to/rattle/rattle //cli:gatehouse-rattle-authority
    bazel test --override_module=rattle=/path/to/rattle/rattle //...
    ```
  - Or create a gitignored `.bazelrc.user` in this directory containing:
    ```text
    common --override_module=rattle=/path/to/rattle/rattle
    ```

## Build & Verify

From `tools/harness-gate/rattle-authority/`:

```bash
# Build the end-to-end verified binary and its .verdict certificate
bazel build //cli:gatehouse-rattle-authority

# Run all kernel verification builds and unit tests
bazel test //...
```

Outputs (gitignored under `bazel-bin/`):
- `bazel-bin/cli/gatehouse_rattle_authority` — compiled ELF binary (`-O3`; `//cli:gatehouse-rattle-authority` is an alias because Rattle crate names must be valid Rust identifiers).
- `bazel-bin/cli/gatehouse_rattle_authority.verdict` — non-empty machine-checked end-to-end verdict artifact (zero foreign axioms; no `.axioms` file).

## Module Layout

- `comparison/`: `#![total]` exact `u64`/`u128` fraction & threshold comparison kernel (`CmpOrder`, `CmpOp`, `eval_cmp_op`, `order_from_len_and_lex`, `compare_fraction_u64`, `check_fraction_threshold`, `ratio_within_total`, `decode_op`, `decode_order`) + AnTT specs & proofs.
- `ratchet/`: `#![total]` debt ratchet trend & monotonic no-regression kernel (`Prior`, `RatchetTrend`, `RatchetDebt`, `RatchetAction`, `RatchetDecision`, `ratchet_trend`, `ratchet_decision`) + AnTT specs & proofs.
- `verdict/`: `#![total]` fail-closed gate verdict, waiver eligibility, and verified slice folds (`WaiverDecision`, `StepOutcome`, `GateVerdict`, `parser_count_meets_minimum`, `evaluate_waiver`, `waiver_is_valid`, `can_apply_waiver`, `evaluate_required_step`, `finalize_gate_verdict`, `decide_gate_verdict`, `combine_step_verdict`, `fold_step_verdicts`, `evaluate_gate_steps`, `decode_step_fail_closed`, `fold_raw_step_bytes`, `evaluate_raw_gate_steps`) + AnTT specs, proofs, and loop invariants.
- `cli/`: `#![dialect(Rust)]` pure-Rattle `gatehouse-rattle-authority` executable serving the `GHRA` v1 wire protocol over `stdin`/`stdout`.

## Wire Protocol Summary (`GHRA` v1)

Little-endian binary framing over `stdin` -> `stdout`, persistent loop until clean EOF on the 1-byte op code (`stdout.flush()` after every response).

| Phase / Op | Request | Response |
| --- | --- | --- |
| Handshake (mandatory) | `b"GHRA"` + `1u16 LE` + `0u16 LE` (8 B) | `b"GHRK"` + `1u16 LE` + `0x0007u16 LE` (8 B; bit0=comparison, bit1=ratchet, bit2=verdict) |
| `0x01` `check_fraction_threshold` | `obs_num:u64`, `obs_den:u64`, `cmp_op:u8` (`0..=5`), `lim_num:u64`, `lim_den:u64` (33 B) | 1 B: `0x00`=false, `0x01`=true, `0xFF`=None |
| `0x02` `ratio_within_total` | `covered:u64`, `total:u64` (16 B) | 1 B: `0x00`=false, `0x01`=true |
| `0x03` `ratchet_decision` | `cmp_op:u8`, `head_pass:u8`, `has_prior:u8`, `base_pass:u8`, `order:u8`, `allow_legacy:u8`, `deny_regression:u8` (7 B) | 7 B: `ok`, `trend`, `debt`, `remaining_debt`, `regression`, `legacy_debt_allowed`, `action` (invalid bool/op/order returns `[0; 7]`) |
| `0x04` `evaluate_waiver` | `revoked:u8`, `scope_matches:u8`, `self_approved:u8`, `now_secs:i64`, `now_nanos:u32`, `expires_secs:i64`, `expires_nanos:u32` (27 B) | 1 B: `0..=4` (`WaiverDecision`), `0xFF`=invalid bool |
| `0x05` `evaluate_gate_steps` | `evidence_complete:u8` (`0`/`1`), `len:u32 LE` (`<= 65536`), `steps:[u8; len]` (`>3` -> `Fail`) | 1 B: `0=Pass`, `1=Waived`, `2=Cancelled`, `3=Fail` |

Exit codes: `0` on clean EOF at op-code boundary; `1` on I/O error; `2` on protocol violation (bad handshake, unknown op code, bad `evidence_complete` byte in `0x05`, `len > 65536`, or truncated read).

## Threat Model & Verification Notes

- **Target platform**: Linux x86-64 (AVX2) as targeted by Rattle's verified backend.
- **End-to-end `.verdict`**: All library crates (`comparison`, `ratchet`, `verdict`) are `#![total]` pure Rattle with zero `extern "C"` exports and zero foreign axioms; the CLI binary links only pure Rattle crates and `@rattle//library/std`, producing a verified `.verdict` artifact with no `.axioms` file.
- **Fail-closed authority boundary**: All wire parsing checks lengths (`<= 65536`), strict boolean bytes (`0`/`1`), and valid enum discriminants, failing closed or terminating with exit code `2` on malformed input.
