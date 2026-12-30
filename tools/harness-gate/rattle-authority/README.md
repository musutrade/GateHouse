# GateHouse Rattle Verified Authority (`rattle-authority`)

Standalone Rattle Bazel module implementing all **9/9** machine-verified `#![total]` GateHouse decision kernels (`comparison`, `ratchet`, `verdict`, `policy`, `evidence`, `plan`, `scheduler`, `lease`, `adapter`), **5** verified slice/graph loops, and the persistent `GHRA` v2 authority binary (`//cli:gatehouse-rattle-authority`).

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

# Run all 9 kernel verification builds and unit tests
bazel test //...
```

Outputs (gitignored under `bazel-bin/`):
- `bazel-bin/cli/gatehouse_rattle_authority` — compiled ELF binary (`-O3`; `//cli:gatehouse-rattle-authority` is an alias because Rattle crate names must be valid Rust identifiers).
- `bazel-bin/cli/gatehouse_rattle_authority.verdict` — non-empty machine-checked end-to-end verdict artifact (zero foreign axioms; no `.axioms` file).

## Module Layout (9/9 Kernels & 5 Verified Loops)

1. **`comparison/`**: `#![total]` exact `u64`/`u128` fraction & threshold comparison kernel (`CmpOrder`, `CmpOp`, `eval_cmp_op`, `order_from_len_and_lex`, `compare_fraction_u64`, `check_fraction_threshold`, `ratio_within_total`, `decode_op`, `decode_order`) + verified loop **`compare_canonical_digits`** (`proofs/Invariants.antt`).
2. **`ratchet/`**: `#![total]` debt ratchet trend & monotonic no-regression kernel (`Prior`, `RatchetTrend`, `RatchetDebt`, `RatchetAction`, `RatchetDecision`, `ratchet_trend`, `ratchet_decision`).
3. **`verdict/`**: `#![total]` fail-closed gate verdict, waiver eligibility, and verified slice folds (`WaiverDecision`, `StepOutcome`, `GateVerdict`, `parser_count_meets_minimum`, `evaluate_waiver`, `waiver_is_valid`, `can_apply_waiver`, `evaluate_required_step`, `finalize_gate_verdict`, `decide_gate_verdict`, `combine_step_verdict`, **`fold_step_verdicts`**, `evaluate_gate_steps`, `decode_step_fail_closed`, `fold_raw_step_bytes`, `evaluate_raw_gate_steps`) (`proofs/Invariants.antt`).
4. **`policy/`**: `#![total]` policy rule combination validation, blocker severity lattice (`Violation`, `PolicyGate`, `BlockerContribution`, `PolicyEntry`, `policy_combination_valid`, `contribution`, `join_blockers`, `decode_violation`, `decode_policy_gate`) + verified slice loop **`fold_policy_entries`** (`proofs/Invariants.antt`).
5. **`evidence/`**: `#![total]` fail-closed evidence completeness & artifact binding kernel (`PathMembership`, `DeclarationMerge`, `BindingVerdict`, `EvidenceVerdict`, `classify_path_membership`, `path_membership_ok`, `classify_declaration_merge`, `verify_artifact_binding`, `decide_evidence_complete`, `evidence_is_complete`, `combine_evidence_verdict`, `verify_manifest_consistency`, `decode_evidence_verdict`) + verified slice loop **`fold_evidence_verdicts`** (`proofs/Invariants.antt`).
6. **`plan/`**: `#![total]` pure DAG and mandatory built-in gate dominance certificate checker (`PlanNodeClass`, `PlanCertVerdict`, `PlanNodeInput`, `PlanEdgeInput`, `check_plan_node`, `check_plan_edge`, `combine_plan_check`, `check_plan_certificate`, `plan_cert_is_valid`, `decode_plan_node_class`) + verified loops **`fold_plan_nodes`** & **`fold_plan_edges`** (`proofs/Invariants.antt`) and batch entrypoint `verify_plan_certificate_batch`.
7. **`scheduler/`**: `#![total]` verification scheduler state-transition & built-in waiver-boundary kernel (`SchedulerNodeState`, `DispatchVerdict`, `CompletionInput`, `NodeWaiverPolicy`, `evaluate_dispatch`, `can_dispatch_node`, `transition_on_dispatch`, `transition_on_completion`, `should_block_descendant`, `transition_descendant_on_ancestor`, `transition_on_cancel`, `evaluate_node_waiver_policy`, `waiver_policy_allows_apply`, `decode_node_state`, `decode_completion_input`).
8. **`lease/`**: `#![total]` lease ownership verification, strict expiry classification, and report-directory guard decision table (`OwnerFields`, `ProcessObservation`, `LeaseState`, `AcquireExistingDecision`, `ReportGuardState`, `CleanupDecision`, `owner_fields_match`, `lease_is_expired`, `classify_lease_state`, `decide_acquire_existing`, `decide_cleanup`, `decode_process_observation`, `decode_report_guard_state`).
9. **`adapter/`**: `#![total]` signed adapter request time-window bounds (overflow-free `u128` sums) and one-time nonce consumption kernel (`TimeWindowDecision`, `NonceClaimDecision`, `u64_add_u128`, `accepted_until_u128`, `evaluate_time_window`, `nonce_is_retained`, `evaluate_nonce_claim`).
10. **`cli/`**: `#![dialect(Rust)]` pure-Rattle `gatehouse-rattle-authority` executable linking all 9 proved crates and serving the `GHRA` v2 wire protocol over `stdin`/`stdout`.

## Wire Protocol Summary (`GHRA` v2)

Little-endian binary framing over `stdin` -> `stdout`, persistent loop until clean EOF on the 1-byte op code (`stdout.flush()` after every response). All batch lengths are bounded by `<= 65536`.

| Phase / Op | Request | Response |
| --- | --- | --- |
| Handshake (mandatory) | `b"GHRA"` + `2u16 LE` + `0u16 LE` (8 B) | `b"GHRK"` + `2u16 LE` + `0x01FFu16 LE` (8 B; bits 0..8 = all 9 kernels) |
| `0x01` `check_fraction_threshold` | `obs_num:u64`, `obs_den:u64`, `cmp_op:u8` (`0..=5`), `lim_num:u64`, `lim_den:u64` (33 B) | 1 B: `0x00`=false, `0x01`=true, `0xFF`=None |
| `0x02` `ratio_within_total` | `covered:u64`, `total:u64` (16 B) | 1 B: `0x00`=false, `0x01`=true |
| `0x03` `ratchet_decision` | `cmp_op:u8`, `head_pass:u8`, `has_prior:u8`, `base_pass:u8`, `order:u8`, `allow_legacy:u8`, `deny_regression:u8` (7 B) | 7 B: `ok`, `trend`, `debt`, `remaining_debt`, `regression`, `legacy_debt_allowed`, `action` (invalid bool/op/order returns `[0; 7]`) |
| `0x04` `evaluate_waiver` | `revoked:u8`, `scope_matches:u8`, `self_approved:u8`, `now_secs:i64`, `now_nanos:u32`, `expires_secs:i64`, `expires_nanos:u32` (27 B) | 1 B: `0..=4` (`WaiverDecision`), `0xFF`=invalid bool |
| `0x05` `evaluate_gate_steps` | `evidence_complete:u8` (`0`/`1`), `len:u32 LE` (`<= 65536`), `steps:[u8; len]` (`>3` -> `Fail`) | 1 B: `0=Pass`, `1=Waived`, `2=Cancelled`, `3=Fail` |
| `0x06` `compare_canonical_digits` | `lhs_len:u32 LE`, `rhs_len:u32 LE` (`<= 65536`), `lhs:[u8; lhs_len]`, `rhs:[u8; rhs_len]` | 1 B: `0=Less`, `1=Equal`, `2=Greater` |
| `0x07` `fold_policy_contributions` | `len:u32 LE` (`<= 65536`), `len` pairs `(required:u8, gate:u8 0..=9)` | 1 B: `0=NonBlocking`, `1=Blocked`, `2=Fail`, `3=MeasurementError` |
| `0x08` `policy_combination_valid` | `required:u8`, `violation:u8` (`0..=2`) (2 B) | 1 B: `0=false`, `1=true` |
| `0x09` `verify_artifact_binding` | 6 × `u8` (`0`/`1`): `invocation_matches`, `path_in_bounds`, `no_symlink`, `regular_file`, `size_matches`, `digest_matches` (6 B) | 1 B: `0..=5` (`BindingVerdict`) |
| `0x0A` `fold_evidence_verdicts` | `len:u32 LE` (`<= 65536`), `verdicts:[u8; len]` (`0=Complete`, `1=Incomplete`) | 1 B: `0=Complete`, `1=Incomplete` |
| `0x0B` `classify_path_membership` | `in_required:u8`, `in_allowed:u8`, `in_actual:u8` (3 B) | 1 B: `0..=6` (`PathMembership`) |
| `0x0C` `classify_declaration_merge` | 6 × `u8` (`0`/`1`): `same_kind`, `old_is_step_log`, `new_is_step_log`, `old_has_step`, `new_has_step`, `same_step` (6 B) | 1 B: `0..=4` (`DeclarationMerge`) |
| `0x0D` `verify_plan_certificate_batch` | 40 B header (`plan_len`, `secret_count`, `audit_count`, `unique_id_count` as `u64 LE`; `nodes_len`, `edges_len` as `u32 LE <= 65536`) + `nodes_len` × 19 B (`pos:u64`, `kind:u8 0..=2`, `dep_count:u64`, `has_secret_dep:u8`, `has_audit_dep:u8`) + `edges_len` × 17 B (`node_pos:u64`, `has_dep_pos:u8`, `dep_pos:u64`) | 1 B: `0..=10` (`PlanCertVerdict`) |
| `0x0E` `evaluate_dispatch` | `state:u8` (`0..=5`), `unmet_deps:u64`, `cancelled:u8`, `running_count:u64`, `max_parallel:u64` (26 B) | 1 B: `0..=4` (`DispatchVerdict`) |
| `0x0F` `transition_on_completion` | `state:u8` (`0..=5`), `outcome:u8` (`0..=2`), `waiver_applied:u8` (3 B) | 1 B: `0..=5` (`SchedulerNodeState`) |
| `0x10` `evaluate_node_waiver_policy` | `is_builtin:u8`, `total_step_waivers:u64`, `valid_step_waivers:u64` (17 B) | 1 B: `0..=4` (`NodeWaiverPolicy`) |
| `0x11` `decide_acquire_existing` | `is_report_directory:u8`, `now:u64`, `expires_at:u64`, `observation:u8` (`0..=4`), `identity_proven:u8` (19 B) | 1 B: `0..=3` (`AcquireExistingDecision`) |
| `0x12` `decide_cleanup` | `guard:u8` (`0..=2`), `now:u64`, `expires_at:u64`, `observation:u8` (`0..=4`), `identity_proven:u8` (19 B) | 2 B `[tag, stale_flag]`: `[0,0]` RetainActive, `[1,0]` RetainAliveIdentityUnknown, `[2,0/1]` RetainUnprovenIdentity, `[3,0]` RetainReportOwnerUncertain, `[4,0]` ReclaimStale |
| `0x13` `evaluate_time_window` | `issued_at_ms:u64`, `expires_at_ms:u64`, `now_ms:u64`, `skew_ms:u64`, `has_max_age:u8`, `max_age_ms:u64` (41 B) | 1 B: `0..=4` (`TimeWindowDecision`) |
| `0x14` `evaluate_nonce_claim` | `scope_matches:u8`, `has_existing:u8`, `existing_accepted_until_ms:u64`, `now_ms:u64`, `ledger_duplicate:u8` (19 B) | 1 B: `0..=2` (`NonceClaimDecision`) |

Exit codes: `0` on clean EOF at op-code boundary; `1` on I/O error; `2` on protocol violation (bad handshake, unknown op code, bad boolean or enum discriminant, batch length `> 65536`, or truncated read).

## Threat Model & Verification Notes

- **Target platform**: Linux x86-64 (AVX2) as targeted by Rattle's verified backend.
- **End-to-end `.verdict`**: All 9 library crates (`comparison`, `ratchet`, `verdict`, `policy`, `evidence`, `plan`, `scheduler`, `lease`, `adapter`) are `#![total]` pure Rattle with zero `extern "C"` exports, zero `unsafe`, zero `proved = False`, zero `unproved`, and zero foreign axioms; the CLI binary links only pure Rattle crates and `@rattle//library/std`, producing a verified `.verdict` artifact with no `.axioms` file.
- **Fail-closed authority boundary**: All wire parsing checks lengths (`<= 65536`), strict boolean bytes (`0`/`1`), and valid enum discriminants, failing closed or terminating with exit code `2` on malformed input.
