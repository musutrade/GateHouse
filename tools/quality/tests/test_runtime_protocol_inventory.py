"""Contract and negative tests for docs/runtime-protocol-inventory.json (#216)."""
from __future__ import annotations

import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools" / "quality"))
import docs_consistency as docs


def _copy_inventory_fixture(dest: Path) -> Path:
    for rel in (
        "docs/runtime-protocol-inventory.json",
        "docs/runtime-protocol-retirement-matrix.md",
        "tools/harness-gate/Cargo.toml",
        "tools/harness-gate/runtime-protocol/Cargo.toml",
        "tools/harness-gate/runtime-protocol/src/lib.rs",
        "tools/harness-gate/runtime-protocol/src/v2.rs",
        "tools/harness-gate/runtime-protocol/src/v3.rs",
        "tools/harness-gate/runtime-protocol/src/lifecycle/wire.rs",
        "tools/harness-gate/runtime-protocol/src/lifecycle_v2/profile.rs",
    ):
        target = dest / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(ROOT / rel, target)
    inv = json.loads((dest / "docs/runtime-protocol-inventory.json").read_text())
    for gen in inv["generations"]:
        for mod in gen["core_modules"]:
            target = dest / mod
            if not target.exists():
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text("// stub\n")
    return dest


class RuntimeProtocolInventoryTests(unittest.TestCase):
    def test_checked_in_inventory_passes_all_invariants(self):
        self.assertEqual(docs.runtime_protocol_inventory_failures(ROOT), [])

    def test_rejects_downgrade_allowance_and_readonly_mutation_escalation(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = _copy_inventory_fixture(Path(tmp))
            inv_path = root / "docs/runtime-protocol-inventory.json"
            original = json.loads(inv_path.read_text())

            # 1. Allowing silent downgrade fails closed.
            bad = json.loads(json.dumps(original))
            bad["global_invariants"]["silent_version_downgrade"] = "allowed"
            inv_path.write_text(json.dumps(bad))
            failures = docs.runtime_protocol_inventory_failures(root)
            self.assertTrue(any("silent_version_downgrade" in f for f in failures), failures)

            # 2. Promoting read-only lifecycle-v2 capture to mutation authority fails closed.
            bad = json.loads(json.dumps(original))
            for gen in bad["generations"]:
                if gen["id"] == "lifecycle-v2":
                    gen["authority"] = "container-lifecycle/mutate"
            inv_path.write_text(json.dumps(bad))
            failures = docs.runtime_protocol_inventory_failures(root)
            self.assertTrue(any("lifecycle-v2" in f for f in failures), failures)

            # 3. Missing core module path fails closed.
            bad = json.loads(json.dumps(original))
            bad["generations"][0]["core_modules"].append("tools/harness-gate/src/does_not_exist.rs")
            inv_path.write_text(json.dumps(bad))
            failures = docs.runtime_protocol_inventory_failures(root)
            self.assertTrue(any("does_not_exist.rs" in f for f in failures), failures)

            # 4. Version drift against Cargo.toml fails closed.
            bad = json.loads(json.dumps(original))
            bad["core_version"] = "0.0.0"
            inv_path.write_text(json.dumps(bad))
            failures = docs.runtime_protocol_inventory_failures(root)
            self.assertTrue(any("core_version" in f for f in failures), failures)


if __name__ == "__main__":
    unittest.main()
