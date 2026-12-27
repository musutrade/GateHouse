# GH-198 verified kernels measurement review

This is the normative additive measurement-selection and production-inventory
delta for PR #198. `gh198-verified-kernels/1` adds `verify/waiver.rs` to the
complete `gh196-audit-exclusions/1` risk inventory, and registers the linked
`verified-kernels/src` workspace crate as a fourth production source root under
the blocking `quality-core` boundary in `production-source-2`.

No earlier production source or selected hotspot is removed. `src/verify/waiver.rs`
was already owned by the blocking `verify` boundary in `production-source-2`;
this change also collects its paired function risk evidence. Declaration-only
`verified-kernels/src/lib.rs` has no executable LLVM mapping and is hash-pinned
in `unmapped_sources`; `verified-kernels/src/comparison.rs` and
`verified-kernels/src/verdict.rs` remain production-owned and measured for
blocking line, function, and region coverage. Because `verified-kernels/src`
carries `#[cfg(not(hax))]` and `#[cfg_attr(not(hax), ...)]` extraction guards
for Lean 4 formal verification that are outside `harness-gate-rust-measure/0.4.0`'s
rustc target-cfg predicate grammar, its kernel sources are verified by Lean 4
theorems and blocking production coverage rather than AST complexity rewriting.

The pinned analyzer remains `harness-gate-rust-measure/0.4.0`, with the same
`mccabe-rust-3/1`, closure instrumentation, UTF-8 insertion mapping and compiler
configuration identity. Tests check `verify/waiver.rs`'s AST and instrumentation
round trip for Linux, macOS and Windows target configurations, plus production
inventory ownership and reference archive extraction for `verified-kernels/src`.

Both the actual base and candidate must be freshly collected with this exact
expanded inventory and tool identity. Comparisons reject the previous selection
and mixed selections. Existing reports retain their original identities; no
baseline is adopted or rewritten. CI continues to require real AST/LLVM joins,
coverage, risk and the Required Quality Aggregate.

The existing 80% line/region rules, exact CRAP <=30 requirement, changed-function
selection, debt retention and no-regression ratchet remain unchanged. There is
no new waiver or synthetic executable counter. Evidence is produced by the
PR's paired risk shards and ordinary quality artifact assembly.

Rolling back the selection change restores the previous inventory and its
rejection of changes to the unmeasured waiver module. Historical evidence and
thresholds remain intact; reports from the two selections must never be mixed.
