"""Machine-checked reconciliation tests for multi-language collector certification (GH-217)."""
from __future__ import annotations

import copy
import json
from pathlib import Path
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools/quality"))
import docs_consistency as docs

LEDGER = ROOT / "docs/quality/collector-certification.json"
DOC = ROOT / "docs/quality/collector-certification.md"
TS_CERT_DOC = ROOT / "docs/quality/typescript-certification.md"
TS_TOOLCHAIN = ROOT / "tools/quality/fixtures/typescript-angular/toolchain.json"


class CollectorCertificationTests(unittest.TestCase):
    def setUp(self):
        self.ledger = json.loads(LEDGER.read_text())
        self.by_id = {row["id"]: row for row in self.ledger["ecosystems"]}

    def test_checked_in_ledger_and_doc_pass_consistency(self):
        self.assertEqual(docs.collector_certification_failures(ROOT), [])

    def test_ecosystems_are_tracked_separately_with_honest_boundaries(self):
        self.assertEqual(
            set(self.by_id),
            set(docs.REQUIRED_CERTIFICATION_ECOSYSTEMS),
        )
        # Python (pytest+coverage.py), Go (go test -coverprofile), and generic Vitest-V8/Jest are uncertified.
        for uncertified in ("python-pytest-coverage", "go-test-coverprofile", "js-ts-vitest-v8-and-jest"):
            row = self.by_id[uncertified]
            self.assertEqual(row["certification_status"], "not_certified")
            self.assertEqual(row["capabilities_supported"], [])
            self.assertIn("risk.crap", row["capabilities_unsupported"])
            self.assertFalse(row["cross_ecosystem_equivalence_claimed"])
            self.assertIsNone(row["gateprobes_plugin"])
        # Bounded JS/TS tracks keep distinct series and never claim cross-ecosystem CRAP equivalence.
        ts_risk = self.by_id["js-ts-typescript-risk"]
        self.assertEqual(ts_risk["certification_status"], "certified_bounded")
        self.assertEqual(ts_risk["published_tag"], "typescript-risk-v0.1.0")
        self.assertEqual(ts_risk["same_series_base_head_fixtures"]["status"], "partial_single_revision_only")
        self.assertIn("coverage.region", ts_risk["capabilities_unsupported"])
        self.assertIn("coverage.branch", ts_risk["capabilities_unsupported"])
        ts_ref = self.by_id["js-ts-vitest-angular-reference"]
        self.assertEqual(ts_ref["certification_status"], "certified_bounded")
        self.assertEqual(ts_ref["capabilities_supported"], ["coverage.line", "coverage.function"])
        self.assertIn("risk.crap", ts_ref["capabilities_unsupported"])
        self.assertEqual(ts_ref["same_series_base_head_fixtures"]["status"], "present")

    def test_angular_reference_series_and_toolchain_stay_synced_with_repo_records(self):
        ts_ref = self.by_id["js-ts-vitest-angular-reference"]
        series_id = ts_ref["series_identity"]["series_id"]
        self.assertIn(series_id, TS_CERT_DOC.read_text())
        toolchain = json.loads(TS_TOOLCHAIN.read_text())
        self.assertEqual(ts_ref["tool_versions"]["angular"], toolchain["angular"])
        self.assertEqual(ts_ref["tool_versions"]["node"], toolchain["node"])
        self.assertEqual(ts_ref["tool_versions"]["typescript"], toolchain["typescript"])
        self.assertEqual("vitest@" + ts_ref["tool_versions"]["vitest"], toolchain["runner"])
        self.assertEqual(ts_ref["tool_versions"]["coverage_provider"], toolchain["coverage_provider"])

    def _sandbox(self, ledger_data: dict, doc_text: str | None = None) -> list[str]:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            quality = root / "docs/quality"
            quality.mkdir(parents=True)
            (quality / "collector-certification.json").write_text(json.dumps(ledger_data))
            (quality / "collector-certification.md").write_text(
                DOC.read_text() if doc_text is None else doc_text
            )
            return docs.collector_certification_failures(root)

    def test_fail_closed_against_fabricated_certification_or_equivalence(self):
        # 1. Fabricating supported capability on an uncertified ecosystem must fail.
        mutated = copy.deepcopy(self.ledger)
        mutated["ecosystems"][0]["capabilities_supported"] = ["coverage.line"]
        self.assertTrue(self._sandbox(mutated))

        # 2. Claiming cross-ecosystem equivalence must fail.
        mutated = copy.deepcopy(self.ledger)
        mutated["ecosystems"][2]["cross_ecosystem_equivalence_claimed"] = True
        self.assertTrue(self._sandbox(mutated))

        # 3. Overlapping supported and unsupported capabilities must fail.
        mutated = copy.deepcopy(self.ledger)
        mutated["ecosystems"][2]["capabilities_unsupported"].append("risk.crap")
        self.assertTrue(self._sandbox(mutated))

        # 4. Claiming accepted Core replay on an uncertified ecosystem must fail.
        mutated = copy.deepcopy(self.ledger)
        mutated["ecosystems"][1]["core_replay_acceptance"]["status"] = "accepted_bounded"
        self.assertTrue(self._sandbox(mutated))

        # 5. Dropping a required ecosystem track must fail.
        mutated = copy.deepcopy(self.ledger)
        mutated["ecosystems"] = [row for row in mutated["ecosystems"] if row["id"] != "go-test-coverprofile"]
        self.assertTrue(self._sandbox(mutated))

        # 6. Doc omitting an ecosystem ID must fail.
        self.assertTrue(self._sandbox(self.ledger, DOC.read_text().replace("go-test-coverprofile", "removed")))

        # 7. Flipping an uncertified ecosystem to certified_full or experimental must fail closed.
        for promoted in ("certified_full", "experimental"):
            with self.subTest(promoted=promoted):
                mutated = copy.deepcopy(self.ledger)
                go_row = next(r for r in mutated["ecosystems"] if r["id"] == "go-test-coverprofile")
                go_row["certification_status"] = promoted
                self.assertTrue(self._sandbox(mutated))

        # 8. Promoting a single-revision certified_bounded ecosystem to certified_full must fail closed.
        mutated = copy.deepcopy(self.ledger)
        ts_risk = next(r for r in mutated["ecosystems"] if r["id"] == "js-ts-typescript-risk")
        ts_risk["certification_status"] = "certified_full"
        failures = self._sandbox(mutated)
        self.assertTrue(any("same_series_base_head_fixtures.status == 'present'" in f for f in failures), failures)

        # 9. Certified ecosystem without accepted Core replay must fail closed.
        mutated = copy.deepcopy(self.ledger)
        ts_ref = next(r for r in mutated["ecosystems"] if r["id"] == "js-ts-vitest-angular-reference")
        ts_ref["core_replay_acceptance"]["status"] = "not_run_no_collector"
        failures = self._sandbox(mutated)
        self.assertTrue(any("accepted Core replay" in f for f in failures), failures)


if __name__ == "__main__":
    unittest.main()
