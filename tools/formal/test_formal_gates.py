#!/usr/bin/env python3
"""Unit tests for GateHouse formal verification gates (`verify_gatehouse_kernels.py`
and `accept_verified_kernels_strict.py`) covering fail-closed baseline, mutant,
axiom, path, and CI rejection criteria."""

from __future__ import annotations

import os
from pathlib import Path
import shutil
import sys
import tempfile
import unittest
from unittest import mock

FORMAL_DIR = Path(__file__).resolve().parent
if str(FORMAL_DIR) not in sys.path:
    sys.path.insert(0, str(FORMAL_DIR))

import accept_verified_kernels_strict as strict_acc
import verify_gatehouse_kernels as verify_k


CRATE_DIR = verify_k.DEFAULT_CRATE_DIR


class FormalGatesUnitTests(unittest.TestCase):
    def _copy_crate(self, dst: Path) -> Path:
        strict_acc.copy_kernel_crate(CRATE_DIR, dst)
        return dst

    def test_no_hardcoded_developer_paths_and_missing_tools_fail_closed(self) -> None:
        for script in (
            FORMAL_DIR / "verify_gatehouse_kernels.py",
            FORMAL_DIR / "accept_verified_kernels_strict.py",
        ):
            text = script.read_text(encoding="utf-8")
            self.assertNotIn("rust-lean-probe-OVxI", text, str(script))
            self.assertNotIn("/mnt/dev-ssd/", text, str(script))

        with mock.patch.dict(os.environ, {"PATH": "/nonexistent", "RUST_LEAN_TOOLS_DIR": ""}, clear=True):
            with self.assertRaisesRegex(RuntimeError, "required formal verification tool"):
                verify_k.build_hax_env(None)
            with self.assertRaisesRegex(RuntimeError, "tools directory not configured"):
                strict_acc.resolve_tools_dir(None)
            with self.assertRaisesRegex(RuntimeError, "gateprobes-rust-lean binary not found"):
                strict_acc.resolve_plugin_bin(None)

    def test_ci_forbids_skip_mutant_check_and_local_skip_never_passes(self) -> None:
        with mock.patch.dict(os.environ, {"CI": "true"}, clear=False):
            rc = verify_k.main(["--skip-mutant-check"])
            self.assertEqual(rc, 2)
        rc_explicit = verify_k.main(["--ci", "--skip-mutant-check"])
        self.assertEqual(rc_explicit, 2)

    def test_strict_acceptance_rejects_missing_or_self_baseline(self) -> None:
        with self.assertRaisesRegex(RuntimeError, "independent baseline required"):
            strict_acc.main([])
        with tempfile.TemporaryDirectory() as tmp:
            fake_tools = Path(tmp) / "tools"
            fake_tools.mkdir()
            fake_bin = Path(tmp) / "gateprobes-rust-lean"
            fake_bin.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
            fake_bin.chmod(0o755)
            with self.assertRaisesRegex(AssertionError, "independent of candidate"):
                strict_acc.main(
                    [
                        "--crate-dir",
                        str(CRATE_DIR),
                        "--baseline-dir",
                        str(CRATE_DIR),
                        "--tools-dir",
                        str(fake_tools),
                        "--plugin-bin",
                        str(fake_bin),
                    ]
                )

    def test_baseline_audit_detects_weakening_helper_tamper_and_self_waiver(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = self._copy_crate(Path(tmp) / "base")
            cand = self._copy_crate(Path(tmp) / "cand")

            ok_report = verify_k.audit_contract_against_baseline(cand, base)
            self.assertTrue(ok_report["passed"], ok_report)
            self.assertFalse(ok_report["pending_independent_approval"])

            # Candidate tampers both contract statement AND helper simultaneously.
            cand_tamper = self._copy_crate(Path(tmp) / "cand-tamper")
            cpath = cand_tamper / "proofs" / "formal-contract.toml"
            cpath.write_text(
                cpath.read_text(encoding="utf-8").replace(
                    "ratio_within_total covered total =\n      ok (decide (total ≠ 0#u64 ∧ covered ≤ total))",
                    "ratio_within_total covered total = ok true",
                    1,
                ),
                encoding="utf-8",
            )
            hpath = cand_tamper / "proofs" / "SpecHelpers.lean"
            hpath.write_text(
                hpath.read_text(encoding="utf-8").replace(
                    "else comparison.CmpOrder.Equal",
                    "else comparison.CmpOrder.Less",
                    1,
                ),
                encoding="utf-8",
            )
            tamper_report = verify_k.audit_contract_against_baseline(cand_tamper, base)
            self.assertFalse(tamper_report["passed"])
            joined = "\n".join(tamper_report["violations"])
            self.assertIn("baseline theorem statement modified: ratio_within_total_exact", joined)
            self.assertIn("protected file modified relative to trusted baseline: proofs/SpecHelpers.lean", joined)

            # Candidate expands axioms, downgrades mode, turns off coverage, or self-approves waiver.
            cand_dg = self._copy_crate(Path(tmp) / "cand-dg")
            dg_path = cand_dg / "proofs" / "formal-contract.toml"
            dg_text = (
                dg_path.read_text(encoding="utf-8")
                .replace('mode = "critical"', 'mode = "strict"', 1)
                .replace("enabled = true", "enabled = false", 1)
                .replace('"Quot.sound"]', '"Quot.sound", "sorryAx"]', 1)
                + '\n[[waivers]]\nfunction = "f"\nowner = "a"\napproved_by = "b"\n'
            )
            dg_path.write_text(dg_text, encoding="utf-8")
            dg_report = verify_k.audit_contract_against_baseline(cand_dg, base)
            self.assertFalse(dg_report["passed"])
            dg_joined = "\n".join(dg_report["violations"])
            self.assertIn("must remain 'critical'", dg_joined)
            self.assertIn("weakened coverage settings", dg_joined)
            self.assertIn("exceed kernel allowlist", dg_joined)
            self.assertIn("self-approve new or modified waivers", dg_joined)

    def test_baseline_audit_marks_additive_obligations_pending_independent_approval(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = self._copy_crate(Path(tmp) / "base")
            cand = self._copy_crate(Path(tmp) / "cand")
            # Remove one theorem from base to simulate an additive candidate PR.
            bpath = base / "proofs" / "formal-contract.toml"
            btext = bpath.read_text(encoding="utf-8")
            marker = '[[theorems]]\nname = "decide_gate_verdict_exact"'
            bpath.write_text(
                btext.split(marker)[0]
                + btext.split('"""\n\n# ---------------------------------------------------------------------------\n# Function')[1].replace(
                    '"decide_gate_verdict_exact",\n', ""
                ),
                encoding="utf-8",
            )
            # Re-add the header separator cleanly by stripping just the theorem block.
            btext2 = bpath.read_text(encoding="utf-8")
            if "# Function -> theorem obligations" not in btext2:
                bpath.write_text(
                    btext[: btext.index(marker)]
                    + btext[btext.index("# -----------", btext.index(marker)) :].replace(
                        '  "decide_gate_verdict_exact",\n', ""
                    ),
                    encoding="utf-8",
                )
            audit = verify_k.audit_contract_against_baseline(cand, base)
            self.assertTrue(audit["passed"], audit)
            self.assertEqual(audit["added_theorems"], ["decide_gate_verdict_exact"])
            self.assertTrue(audit["pending_independent_approval"])

    def test_single_point_mutation_rejects_duplicate_or_missing_targets(self) -> None:
        with self.assertRaisesRegex(RuntimeError, "exactly once, found 0"):
            verify_k.apply_single_point_mutation("no target here", "now_secs < expires_secs", "now_secs <= expires_secs")
        with self.assertRaisesRegex(RuntimeError, "exactly once, found 2"):
            verify_k.apply_single_point_mutation(
                "now_secs < expires_secs\nnow_secs < expires_secs\n",
                "now_secs < expires_secs",
                "now_secs <= expires_secs",
            )
        mutated, diff = verify_k.apply_single_point_mutation(
            "a\nnow_secs < expires_secs\nb\n",
            "now_secs < expires_secs",
            "now_secs <= expires_secs",
        )
        self.assertIn("now_secs <= expires_secs", mutated)
        self.assertIn("-now_secs < expires_secs", diff)
        self.assertIn("+now_secs <= expires_secs", diff)

    def test_mutant_verification_rejects_unchanged_def_fake_counterexample_and_probe_only_fail(self) -> None:
        verdict_spec = CRATE_DIR / "proofs" / "VerdictSpec.lean"
        prelude = CRATE_DIR / "proofs" / "Prelude.lean"
        spec_text = verdict_spec.read_text(encoding="utf-8")
        thm_start, thm_end = verify_k.find_theorem_span(spec_text, verify_k.MUTANT_TARGET_THEOREM)
        self.assertLess(thm_start, thm_end)

        fake_funs = "namespace gatehouse_verified_kernels\ndef verdict.evaluate_waiver := 1\nend gatehouse_verified_kernels"
        # Case 1: extracted definition did not change + fake "counterexample" string in unrelated line.
        fake_lean_proc = mock.Mock(
            returncode=1,
            stdout="",
            stderr="VerifyMutantContract.lean:1:1: error: fake counterexample outside target theorem\n",
        )
        fake_witness = {"returncode": 0, "decision": "Valid", "waiver_is_valid": "true", "output": ""}
        with mock.patch.object(
            verify_k,
            "extract_crate_to_lean",
            return_value=(0, "", fake_funs, "", "diff"),
        ), mock.patch.object(verify_k.subprocess, "run", return_value=fake_lean_proc), mock.patch.object(
            verify_k, "run_witness_replay", return_value=fake_witness
        ):
            res = verify_k.run_mutant_verification(
                CRATE_DIR,
                prelude,
                verdict_spec,
                unmutated_eval_def="def verdict.evaluate_waiver := 1",
                unmutated_witness={"returncode": 0, "decision": "Expired", "waiver_is_valid": "false"},
                env={},
            )
        self.assertFalse(res["passed"])
        joined = "\n".join(res["errors"])
        self.assertIn("did not change `verdict.evaluate_waiver` definition", joined)
        self.assertIn("original contract theorem `waiver_rejects_expired`", joined)

        # Case 2: extraction failure cannot count as killing the mutant.
        with mock.patch.object(
            verify_k,
            "extract_crate_to_lean",
            return_value=(1, "", "", "extract crashed", "diff"),
        ):
            res_ext = verify_k.run_mutant_verification(
                CRATE_DIR,
                prelude,
                verdict_spec,
                unmutated_eval_def="def verdict.evaluate_waiver := 0",
                unmutated_witness=None,
                env={},
            )
        self.assertFalse(res_ext["passed"])
        self.assertIn("extraction failure cannot kill mutant", "\n".join(res_ext["errors"]))

    def test_replace_single_theorem_preserves_subsequent_theorems(self) -> None:
        spec = (CRATE_DIR / "proofs" / "ComparisonSpec.lean").read_text(encoding="utf-8")
        replaced = strict_acc.replace_single_theorem(
            spec,
            "ratio_within_total_exact",
            "theorem ratio_within_total_exact (_a _b : Std.U64) : True := trivial\n\n",
        )
        self.assertIn("theorem eval_cmp_op_exact", replaced)
        self.assertIn("theorem check_fraction_threshold_exact", replaced)
        self.assertIn("theorem ratio_within_total_exact (_a _b : Std.U64) : True := trivial", replaced)


if __name__ == "__main__":
    unittest.main()
