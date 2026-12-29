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

    def test_ci_mode_requires_independent_baseline(self) -> None:
        rc = verify_k.main(["--ci", "--crate-dir", str(CRATE_DIR)])
        self.assertEqual(rc, 2)
        with mock.patch.dict(os.environ, {"CI": "true"}, clear=False):
            rc_env = verify_k.main(["--crate-dir", str(CRATE_DIR)])
            self.assertEqual(rc_env, 2)

    def test_effective_lean_path_switch_and_reorder_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = self._copy_crate(Path(tmp) / "base")

            # Case 1: candidate leaves SpecHelpers.lean untouched, but redirects [lean].helpers.
            cand_helper_switch = self._copy_crate(Path(tmp) / "cand-helper-switch")
            alt_helper = cand_helper_switch / "proofs" / "AltHelpers.lean"
            alt_helper.write_text("-- alternate helper\n", encoding="utf-8")
            cpath = cand_helper_switch / "proofs" / "formal-contract.toml"
            cpath.write_text(
                cpath.read_text(encoding="utf-8").replace(
                    'helpers = ["proofs/SpecHelpers.lean"]',
                    'helpers = ["proofs/AltHelpers.lean"]',
                    1,
                ),
                encoding="utf-8",
            )
            rep_helper = verify_k.audit_contract_against_baseline(cand_helper_switch, base)
            self.assertFalse(rep_helper["passed"])
            self.assertIn(
                "effective [lean].helpers paths/order changed",
                "\n".join(rep_helper["violations"]),
            )

            # Case 2: candidate redirects [lean].prelude while leaving Prelude.lean untouched.
            cand_prelude_switch = self._copy_crate(Path(tmp) / "cand-prelude-switch")
            alt_prelude = cand_prelude_switch / "proofs" / "AltPrelude.lean"
            alt_prelude.write_text(
                (cand_prelude_switch / "proofs" / "Prelude.lean").read_text(encoding="utf-8"),
                encoding="utf-8",
            )
            ppath = cand_prelude_switch / "proofs" / "formal-contract.toml"
            ppath.write_text(
                ppath.read_text(encoding="utf-8").replace(
                    'prelude = "proofs/Prelude.lean"',
                    'prelude = "proofs/AltPrelude.lean"',
                    1,
                ),
                encoding="utf-8",
            )
            rep_prelude = verify_k.audit_contract_against_baseline(cand_prelude_switch, base)
            self.assertFalse(rep_prelude["passed"])
            self.assertIn(
                "effective [lean].prelude path changed",
                "\n".join(rep_prelude["violations"]),
            )

            # Case 3: candidate reorders baseline specs.
            cand_reorder = self._copy_crate(Path(tmp) / "cand-reorder")
            rpath = cand_reorder / "proofs" / "formal-contract.toml"
            rpath.write_text(
                rpath.read_text(encoding="utf-8").replace(
                    '  "proofs/ComparisonSpec.lean",\n  "proofs/VerdictSpec.lean",',
                    '  "proofs/VerdictSpec.lean",\n  "proofs/ComparisonSpec.lean",',
                    1,
                ),
                encoding="utf-8",
            )
            rep_reorder = verify_k.audit_contract_against_baseline(cand_reorder, base)
            self.assertFalse(rep_reorder["passed"])
            self.assertIn(
                "effective [lean].specs dropped or reordered",
                "\n".join(rep_reorder["violations"]),
            )

    def test_approved_contract_dir_rejects_self_reference_and_accepts_independent_delta(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = self._copy_crate(Path(tmp) / "base")
            cand = self._copy_crate(Path(tmp) / "cand")
            cand_symlink = Path(tmp) / "cand-link"
            cand_symlink.symlink_to(cand)

            # Simulate an additive candidate PR relative to base.
            bpath = base / "proofs" / "formal-contract.toml"
            btext = bpath.read_text(encoding="utf-8")
            marker = '[[theorems]]\nname = "decide_gate_verdict_exact"'
            bpath.write_text(
                btext[: btext.index(marker)]
                + btext[btext.index("# -----------", btext.index(marker)) :].replace(
                    '  "decide_gate_verdict_exact",\n', ""
                ),
                encoding="utf-8",
            )

            # Direct self-reference and symlink self-reference are rejected.
            for bad_approved in (cand, cand_symlink):
                rep_bad = verify_k.audit_contract_against_baseline(cand, base, bad_approved)
                self.assertFalse(rep_bad["passed"])
                self.assertTrue(rep_bad["pending_independent_approval"])
                self.assertIn("self-approval forbidden", "\n".join(rep_bad["violations"]))

                rc_verify = verify_k.main(
                    [
                        "--crate-dir",
                        str(cand),
                        "--baseline-dir",
                        str(base),
                        "--approved-contract-dir",
                        str(bad_approved),
                    ]
                )
                self.assertEqual(rc_verify, 2)

                fake_tools = Path(tmp) / "tools"
                fake_tools.mkdir(exist_ok=True)
                fake_bin = Path(tmp) / "gateprobes-rust-lean"
                fake_bin.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
                fake_bin.chmod(0o755)
                with self.assertRaisesRegex(AssertionError, "approved contract directory must be independent"):
                    strict_acc.main(
                        [
                            "--crate-dir",
                            str(cand),
                            "--baseline-dir",
                            str(base),
                            "--approved-contract-dir",
                            str(bad_approved),
                            "--tools-dir",
                            str(fake_tools),
                            "--plugin-bin",
                            str(fake_bin),
                        ]
                    )

            # Independent approved copy matching candidate clears pending_independent_approval.
            approved = self._copy_crate(Path(tmp) / "approved-protected")
            rep_ok = verify_k.audit_contract_against_baseline(cand, base, approved)
            self.assertTrue(rep_ok["passed"], rep_ok)
            self.assertTrue(rep_ok["approved_contract_matched"])
            self.assertFalse(rep_ok["pending_independent_approval"])
            self.assertEqual(rep_ok["added_theorems"], ["decide_gate_verdict_exact"])

    def test_toolchain_manifest_resolves_rustup_proxy_nanoda_and_enforces_doctor_conflicts(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            tools_dir = root / "tools"
            lean_bin_dir = tools_dir / "lean-4.36.0-linux" / "bin"
            lean_bin_dir.mkdir(parents=True)
            sysroot_bin = root / "sysroot" / "bin"
            sysroot_bin.mkdir(parents=True)
            proxy_bin = root / "cargo-bin"
            proxy_bin.mkdir(parents=True)
            hax_charon = tools_dir / "cache" / "hax" / "tools" / "charon" / "nightly-x"
            hax_aeneas = tools_dir / "cache" / "hax" / "tools" / "aeneas" / "build-abc"
            nightly_bin = tools_dir / "rustup" / "toolchains" / "nightly-2026-11-25-x86_64-unknown-linux-gnu" / "bin"
            for d in (hax_charon, hax_aeneas, nightly_bin):
                d.mkdir(parents=True)

            def make_exe(path: Path, body: str) -> Path:
                path.write_text("#!/bin/sh\n" + body + "\n", encoding="utf-8")
                path.chmod(0o755)
                return path

            real_rustc = make_exe(
                sysroot_bin / "rustc",
                'if [ "$1" = "--print" ]; then echo "' + str(root / "sysroot") + '"; else echo "rustc 1.101.0 (abc 2026-12-22)"; echo "binary: rustc"; fi',
            )
            # Simulate rustup proxy: rustc is a symlink to rustup which dispatches by argv[0].
            rustup_bin = make_exe(
                proxy_bin / "rustup",
                'base=$(basename "$0")\nif [ "$base" = "rustc" ]; then exec "' + str(real_rustc) + '" "$@"; else echo "rustup 1.29.4"; fi',
            )
            rustc_proxy = proxy_bin / "rustc"
            rustc_proxy.symlink_to(rustup_bin)

            cargo_hax = make_exe(
                tools_dir / "cargo-hax",
                'printf "hax \\nversion=0.5.1\\ncommit=deadbeef\\n"',
            )
            lean_exe = make_exe(lean_bin_dir / "lean", 'echo "Lean (version 4.36.0)"')
            lake_exe = make_exe(lean_bin_dir / "lake", 'echo "Lake version 5.0.0"')
            nanoda_exe = make_exe(lean_bin_dir / "nanoda_bin", 'echo "nanoda_bin 0.4.17"')
            bwrap_exe = make_exe(proxy_bin / "bwrap", 'echo "bubblewrap 0.11.1"')
            make_exe(hax_charon / "charon", 'echo "0.1.333 (cafebabe)"')
            make_exe(hax_charon / "charon-driver", 'exit 0')
            make_exe(hax_aeneas / "aeneas", 'echo "aeneas build-abc"')
            make_exe(nightly_bin / "rustc", 'echo "rustc 1.102.0-nightly (123 2026-11-24)"')

            doctor_json = {
                "schema": "gateprobes-rust-lean-doctor/v1",
                "mode": "critical",
                "healthy": True,
                "tools": [
                    {"name": "rustc", "found": True, "path": str(rustc_proxy), "version": "rustc 1.101.0 (abc 2026-12-22)", "error": None},
                    {"name": "cargo-hax", "found": True, "path": str(cargo_hax), "version": "hax version=0.5.1 commit=deadbeef", "error": None},
                    {"name": "lean", "found": True, "path": str(lean_exe), "version": "Lean (version 4.36.0)", "error": None},
                    {"name": "lake", "found": True, "path": str(lake_exe), "version": "Lake version 5.0.0", "error": None},
                    {"name": "bwrap", "found": True, "path": str(bwrap_exe), "version": "bubblewrap 0.11.1", "error": None},
                    {"name": "nanoda_bin", "found": True, "path": str(nanoda_exe), "version": "nanoda_bin 0.4.17", "error": None},
                ],
            }
            plugin_bin = make_exe(
                root / "gateprobes-rust-lean",
                'if [ "$1" = "--version" ]; then echo "gateprobes-rust-lean 0.1.0"; else cat <<\'EOF\'\n'
                + strict_acc.json.dumps(doctor_json)
                + "\nEOF\nfi",
            )

            env = {"PATH": f"{proxy_bin}:/usr/bin:/bin"}
            manifest = strict_acc.collect_toolchain_manifest(plugin_bin, tools_dir, base_env=env)
            self.assertTrue(manifest["rustc"]["found"])
            self.assertTrue(manifest["rustc"]["is_rustup_proxy"])
            self.assertEqual(manifest["rustc"]["path"], str(real_rustc.resolve()))
            self.assertEqual(manifest["rustc"]["version"], "rustc 1.101.0 (abc 2026-12-22)")
            self.assertEqual(manifest["cargo_hax"]["version"], "hax version=0.5.1 commit=deadbeef")
            self.assertTrue(manifest["nanoda_bin"]["found"])
            self.assertEqual(manifest["nanoda_bin"]["version"], "nanoda_bin 0.4.17")
            self.assertEqual(len(manifest["extraction_backends"]["charon"]), 1)
            self.assertEqual(len(manifest["extraction_backends"]["aeneas"]), 1)
            self.assertEqual(len(manifest["extraction_backends"]["nightly_rustc"]), 1)

            audit_ok = strict_acc.verify_toolchain_manifest(manifest)
            self.assertTrue(audit_ok["passed"], audit_ok)

            # Conflict 1: rustc resolved to rustup binary/version fails closed.
            bad_rustup = strict_acc.json.loads(strict_acc.json.dumps(manifest))
            bad_rustup["rustc"]["path"] = str(rustup_bin)
            bad_rustup["rustc"]["version"] = "rustup 1.29.4"
            res_rustup = strict_acc.verify_toolchain_manifest(bad_rustup)
            self.assertFalse(res_rustup["passed"])
            self.assertIn("rustup proxy", "\n".join(res_rustup["violations"]))

            # Conflict 2: missing nanoda_bin or truncated cargo_hax fails closed.
            bad_nanoda = strict_acc.json.loads(strict_acc.json.dumps(manifest))
            bad_nanoda["nanoda_bin"]["found"] = False
            bad_nanoda["cargo_hax"]["version"] = "hax"
            res_nanoda = strict_acc.verify_toolchain_manifest(bad_nanoda)
            self.assertFalse(res_nanoda["passed"])
            joined = "\n".join(res_nanoda["violations"])
            self.assertIn("nanoda_bin", joined)
            self.assertIn("cargo_hax version is incomplete", joined)

            # Conflict 3: unhealthy doctor or version mismatch fails closed.
            bad_doc = strict_acc.json.loads(strict_acc.json.dumps(manifest))
            bad_doc["doctor_critical"]["healthy"] = False
            res_doc = strict_acc.verify_toolchain_manifest(bad_doc)
            self.assertFalse(res_doc["passed"])
            self.assertIn("healthy=true", "\n".join(res_doc["violations"]))

            bad_ver = strict_acc.json.loads(strict_acc.json.dumps(manifest))
            bad_ver["doctor_critical"]["tools"][2]["version"] = "Lean (version 4.99.0)"
            res_ver = strict_acc.verify_toolchain_manifest(bad_ver)
            self.assertFalse(res_ver["passed"])
            self.assertIn("tool version conflict for lean", "\n".join(res_ver["violations"]))

            # Conflict 4: expected manifest sha256 mismatch fails closed.
            res_pin = strict_acc.verify_toolchain_manifest(
                manifest,
                expected_manifest={"tools": {"lean": {"sha256": "0" * 64}}},
            )
            self.assertFalse(res_pin["passed"])
            self.assertIn("trusted sha256 mismatch for lean", "\n".join(res_pin["violations"]))

            # Also test multi-entry charon_driver layout matching real hax cache (aeneas + charon).
            make_exe(hax_aeneas / "charon", 'echo "0.1.333 (cafebabe)"')
            make_exe(hax_aeneas / "charon-driver", 'exit 0')
            manifest_dual = strict_acc.collect_toolchain_manifest(
                plugin_bin, tools_dir, base_env=env
            )
            self.assertEqual(len(manifest_dual["extraction_backends"]["charon_driver"]), 2)

            # (d) Exact match between actual and expected extraction_backends passes.
            expected_matching = strict_acc.json.loads(strict_acc.json.dumps(manifest_dual))
            res_match = strict_acc.verify_toolchain_manifest(
                manifest_dual, expected_manifest=expected_matching
            )
            self.assertTrue(res_match["passed"], res_match)

            # (a) Tampering only both extraction_backends.charon_driver sha256s to 64 zeros fails
            # both verify_toolchain_manifest AND strict_acc.main overall verdict!
            expected_tampered_driver = strict_acc.json.loads(
                strict_acc.json.dumps(manifest_dual)
            )
            for item in expected_tampered_driver["extraction_backends"]["charon_driver"]:
                item["sha256"] = "0" * 64
            res_driver = strict_acc.verify_toolchain_manifest(
                manifest_dual, expected_manifest=expected_tampered_driver
            )
            self.assertFalse(res_driver["passed"])
            self.assertIn(
                "trusted extraction_backends.charon_driver",
                "\n".join(res_driver["violations"]),
            )

            base_crate = self._copy_crate(root / "base-crate")
            cand_crate = self._copy_crate(root / "cand-crate")
            tampered_manifest_path = root / "expected-tampered-driver.json"
            tampered_manifest_path.write_text(
                strict_acc.json.dumps(expected_tampered_driver), encoding="utf-8"
            )
            strict_out_path = root / "strict-driver-fail.json"
            with mock.patch.object(
                strict_acc, "collect_toolchain_manifest", return_value=manifest_dual
            ), mock.patch.object(
                strict_acc,
                "scenario_1_normal_pass",
                side_effect=AssertionError("scenarios must not run when toolchain audit fails"),
            ):
                rc_strict = strict_acc.main(
                    [
                        "--crate-dir",
                        str(cand_crate),
                        "--baseline-dir",
                        str(base_crate),
                        "--tools-dir",
                        str(tools_dir),
                        "--plugin-bin",
                        str(plugin_bin),
                        "--expected-toolchain-manifest",
                        str(tampered_manifest_path),
                        "--output",
                        str(strict_out_path),
                    ]
                )
            self.assertEqual(rc_strict, 1)
            strict_payload = strict_acc.json.loads(
                strict_out_path.read_text(encoding="utf-8")
            )
            self.assertFalse(strict_payload["passed"])
            self.assertFalse(strict_payload["toolchain_audit"]["passed"])
            self.assertEqual(strict_payload["scenario_count"], 0)
            self.assertIn(
                "trusted extraction_backends.charon_driver",
                "\n".join(strict_payload["toolchain_audit"]["violations"]),
            )

            # (b) Removing extraction_backends or a required backend from actual manifest fails closed.
            no_backends = strict_acc.json.loads(strict_acc.json.dumps(manifest_dual))
            no_backends.pop("extraction_backends")
            res_no_backends = strict_acc.verify_toolchain_manifest(
                no_backends, expected_manifest=expected_matching
            )
            self.assertFalse(res_no_backends["passed"])
            self.assertIn(
                "missing extraction_backends inventory",
                "\n".join(res_no_backends["violations"]),
            )
            res_no_backends_unpinned = strict_acc.verify_toolchain_manifest(no_backends)
            self.assertFalse(res_no_backends_unpinned["passed"])

            missing_aeneas = strict_acc.json.loads(strict_acc.json.dumps(manifest_dual))
            missing_aeneas["extraction_backends"]["aeneas"] = []
            res_missing_aeneas = strict_acc.verify_toolchain_manifest(missing_aeneas)
            self.assertFalse(res_missing_aeneas["passed"])
            self.assertIn(
                "required extraction backend missing from toolchain manifest: aeneas",
                "\n".join(res_missing_aeneas["violations"]),
            )

            # (c) Unrecognized backend constraint key (or unrecognized field) in expected_manifest fails closed.
            bad_backend_key = {
                "extraction_backends": {
                    "unknown_backend": [{"sha256": "a" * 64}],
                }
            }
            res_unknown_key = strict_acc.verify_toolchain_manifest(
                manifest_dual, expected_manifest=bad_backend_key
            )
            self.assertFalse(res_unknown_key["passed"])
            self.assertIn(
                "unrecognized extraction_backends constraint key",
                "\n".join(res_unknown_key["violations"]),
            )

            bad_backend_field = {
                "extraction_backends": {
                    "charon_driver": [{"unknown_field": "x"}],
                }
            }
            res_unknown_field = strict_acc.verify_toolchain_manifest(
                manifest_dual, expected_manifest=bad_backend_field
            )
            self.assertFalse(res_unknown_field["passed"])
            self.assertIn(
                "unrecognized constraint field",
                "\n".join(res_unknown_field["violations"]),
            )

    def test_targeted_policy_and_ratchet_mutant_rejection_rules(self) -> None:
        prelude = CRATE_DIR / "proofs" / "Prelude.lean"
        helpers = [CRATE_DIR / "proofs" / "SpecHelpers.lean"]
        for spec_cfg in verify_k.TARGETED_MUTANT_SPECS:
            spec_path = CRATE_DIR / spec_cfg["spec_rel"]
            self.assertTrue(spec_path.is_file(), spec_cfg["id"])
            thm_start, thm_end = verify_k.find_theorem_span(
                spec_path.read_text(encoding="utf-8"), spec_cfg["target_theorem"]
            )
            self.assertLess(thm_start, thm_end)

            # 1. Extraction failure never kills a mutant.
            with mock.patch.object(
                verify_k,
                "extract_crate_to_lean",
                return_value=(1, "", "", "extract failed", "diff"),
            ):
                res_ext = verify_k.run_targeted_mutant_verification(
                    CRATE_DIR,
                    prelude,
                    helpers,
                    spec_path,
                    spec_cfg,
                    unmutated_funs_body=f"def {spec_cfg['extracted_def']} := 0",
                    unmutated_witness={"returncode": 0, "value": spec_cfg["expected_unmutated"]},
                    env={},
                )
            self.assertFalse(res_ext["passed"])
            self.assertIn("extraction failure cannot kill mutant", "\n".join(res_ext["errors"]))

            # 2. Unchanged extracted definition + unrelated error outside target theorem fails closed.
            fake_funs = f"namespace gatehouse_verified_kernels\ndef {spec_cfg['extracted_def']} := 0\nend gatehouse_verified_kernels"
            fake_lean = mock.Mock(
                returncode=1,
                stdout="",
                stderr="VerifyMutantContract.lean:1:1: error: unrelated error outside theorem span\n",
            )
            fake_witness = {"returncode": 0, "value": spec_cfg["expected_mutated"], "output": ""}
            with mock.patch.object(
                verify_k,
                "extract_crate_to_lean",
                return_value=(0, "", fake_funs, "", "diff"),
            ), mock.patch.object(verify_k.subprocess, "run", return_value=fake_lean), mock.patch.object(
                verify_k, "run_generic_witness_replay", return_value=fake_witness
            ):
                res_bad = verify_k.run_targeted_mutant_verification(
                    CRATE_DIR,
                    prelude,
                    helpers,
                    spec_path,
                    spec_cfg,
                    unmutated_funs_body=fake_funs,
                    unmutated_witness={"returncode": 0, "value": spec_cfg["expected_unmutated"]},
                    env={},
                )
            self.assertFalse(res_bad["passed"])
            joined = "\n".join(res_bad["errors"])
            self.assertIn("did not change", joined)
            self.assertIn("did not fail under mutant", joined)

            # 3. Lean timeout never kills a mutant.
            changed_funs = f"namespace gatehouse_verified_kernels\ndef {spec_cfg['extracted_def']} := 1\nend gatehouse_verified_kernels"
            with mock.patch.object(
                verify_k,
                "extract_crate_to_lean",
                return_value=(0, "", changed_funs, "", "diff"),
            ), mock.patch.object(
                verify_k.subprocess,
                "run",
                side_effect=verify_k.subprocess.TimeoutExpired(cmd="lean", timeout=120),
            ):
                res_to = verify_k.run_targeted_mutant_verification(
                    CRATE_DIR,
                    prelude,
                    helpers,
                    spec_path,
                    spec_cfg,
                    unmutated_funs_body=fake_funs,
                    unmutated_witness={"returncode": 0, "value": spec_cfg["expected_unmutated"]},
                    env={},
                )
            self.assertFalse(res_to["passed"])
            self.assertIn("timeout cannot kill mutant", "\n".join(res_to["errors"]))

    def test_expected_mutant_reconciliation_rejects_missing_targets(self) -> None:
        specs = (
            "proofs/ComparisonSpec.lean",
            "proofs/VerdictSpec.lean",
            "proofs/PolicySpec.lean",
            "proofs/RatchetSpec.lean",
            "proofs/EvidenceSpec.lean",
            "proofs/PlanSpec.lean",
            "proofs/SchedulerSpec.lean",
        )
        expected = verify_k.expected_mutant_ids_for_specs(specs)
        self.assertEqual(
            expected,
            [
                "waiver_expiry",
                "policy_required_informational",
                "policy_required_warning_nonblocking",
                "policy_join_fail_measurement_error",
                "ratchet_trend_direction_flip",
                "ratchet_legacy_regression",
                "ratchet_deny_regression",
                "evidence_missing_required_passes",
                "evidence_digest_mismatch_passes",
                "plan_self_loop_accepted",
                "plan_external_skip_audit_dep",
                "scheduler_concurrency_off_by_one",
                "scheduler_builtin_waiver_bypass",
            ],
        )

        # Having only waiver_expiry pass must NOT satisfy reconciliation when Phase 1/2 specs are present.
        exp_out, missing, errors = verify_k.reconcile_mutant_coverage(
            specs, [{"id": "waiver_expiry", "passed": True, "errors": []}]
        )
        self.assertEqual(exp_out, expected)
        self.assertEqual(len(missing), 12)
        self.assertIn("policy_required_warning_nonblocking", missing)
        self.assertIn("ratchet_trend_direction_flip", missing)
        self.assertIn("evidence_missing_required_passes", missing)
        self.assertIn("plan_self_loop_accepted", missing)
        self.assertIn("scheduler_builtin_waiver_bypass", missing)
        self.assertTrue(any("missing required targeted mutant check" in e for e in errors))

        # Full set of 13 mutants reconciles cleanly with zero missing IDs.
        all_ok = [{"id": mid, "passed": True, "errors": []} for mid in expected]
        _, missing_ok, errors_ok = verify_k.reconcile_mutant_coverage(specs, all_ok)
        self.assertEqual(missing_ok, [])
        self.assertEqual(errors_ok, [])

        # Including Phase 3 LeaseSpec + AdapterSpec resolves all 19 targeted mutants.
        phase3_specs = (
            *specs,
            "proofs/LeaseSpec.lean",
            "proofs/AdapterSpec.lean",
        )
        expected_p3 = verify_k.expected_mutant_ids_for_specs(phase3_specs)
        self.assertEqual(
            expected_p3,
            [
                *expected,
                "lease_expiry_equality_bug",
                "lease_unknown_identity_stale",
                "lease_report_acquire_bypass",
                "adapter_expired_strict_boundary",
                "adapter_nonce_retention_strict_boundary",
                "adapter_duplicate_nonce_accepted",
            ],
        )
        _, missing_p3, errors_p3 = verify_k.reconcile_mutant_coverage(phase3_specs, all_ok)
        self.assertEqual(len(missing_p3), 6)
        self.assertIn("lease_expiry_equality_bug", missing_p3)
        self.assertIn("adapter_expired_strict_boundary", missing_p3)
        self.assertTrue(any("missing required targeted mutant check" in e for e in errors_p3))

        all_p3_ok = [{"id": mid, "passed": True, "errors": []} for mid in expected_p3]
        _, missing_p3_ok, errors_p3_ok = verify_k.reconcile_mutant_coverage(phase3_specs, all_p3_ok)
        self.assertEqual(missing_p3_ok, [])
        self.assertEqual(errors_p3_ok, [])


if __name__ == "__main__":
    unittest.main()
