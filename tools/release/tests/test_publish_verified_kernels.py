"""Unit and control-flow tests for verified-kernels crate publication. Test-only."""
from __future__ import annotations

import hashlib
import importlib.util
import io
import json
from pathlib import Path
import subprocess
import tarfile
import tempfile
import tomllib
import unittest
from unittest.mock import patch
from urllib.error import HTTPError

SPEC = importlib.util.spec_from_file_location(
    "verified_kernels_publish",
    Path(__file__).resolve().parents[1] / "publish_verified_kernels.py",
)
m = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(m)


class VerifiedKernelsRegistryIdentity(unittest.TestCase):
    def metadata(self, body=b"package", version="0.1.0"):
        return json.dumps(
            {"version": {"num": version, "checksum": hashlib.sha256(body).hexdigest()}}
        ).encode()

    def test_absent_is_not_published(self):
        with patch.object(m, "fetch", return_value=None) as fetch:
            self.assertFalse(
                m.verify_existing("gatehouse-verified-kernels", "0.1.0", b"package")
            )
            self.assertEqual(fetch.call_count, 1)

    def test_existing_requires_metadata_and_download(self):
        with patch.object(m, "fetch", side_effect=[self.metadata(), b"package"]) as fetch:
            self.assertTrue(
                m.verify_existing("gatehouse-verified-kernels", "0.1.0", b"package")
            )
            self.assertEqual(fetch.call_count, 2)

    def test_conflicts_fail_closed(self):
        for responses in (
            [self.metadata(b"other"), b"package"],
            [self.metadata(version="0.2.0")],
            [self.metadata(), b"other"],
            [self.metadata(), None],
        ):
            with self.subTest(responses=responses), patch.object(
                m, "fetch", side_effect=responses
            ):
                with self.assertRaises(RuntimeError):
                    m.verify_existing("gatehouse-verified-kernels", "0.1.0", b"package")

    def test_network_failure_is_not_absence(self):
        with patch.object(m, "fetch", side_effect=TimeoutError):
            with self.assertRaises(TimeoutError):
                m.verify_existing("gatehouse-verified-kernels", "0.1.0", b"package")


class RepackagedVerifiedKernels(unittest.TestCase):
    metadata = VerifiedKernelsRegistryIdentity.metadata

    def crate(self, sha="a" * 40, changes=None, extra=(), omit=()):
        files = {
            ".cargo_vcs_info.json": json.dumps(
                {
                    "git": {"sha1": sha},
                    "path_in_vcs": "tools/harness-gate/quality-core/verified-kernels",
                }
            ).encode(),
            "Cargo.toml": b'[package]\nname="gatehouse-verified-kernels"\nversion="0.1.0"\n',
            "Cargo.toml.orig": b"original manifest",
            "Cargo.lock": b"locked dependencies",
            "src/lib.rs": b"pub mod verdict;\n",
            "proofs/formal-contract.toml": b'version = 1\nmode = "critical"\n',
            "proofs/VerdictSpec.lean": b"-- spec\n",
        }
        files.update(changes or {})
        output = io.BytesIO()
        with tarfile.open(fileobj=output, mode="w:gz") as archive:
            for name, data in [*files.items(), *extra]:
                if name in omit:
                    continue
                member = tarfile.TarInfo("gatehouse-verified-kernels-0.1.0/" + name)
                member.size = len(data)
                member.mode = 0o644
                archive.addfile(member, io.BytesIO(data))
        return output.getvalue()

    def verify_pair(self, published, local):
        with patch.object(m, "fetch", side_effect=[self.metadata(published), published]):
            return m.verify_existing("gatehouse-verified-kernels", "0.1.0", local)

    def test_only_packaging_commit_can_change(self):
        published, local = self.crate(), self.crate(sha="b" * 40)
        self.assertNotEqual(
            hashlib.sha256(published).digest(), hashlib.sha256(local).digest()
        )
        self.assertTrue(self.verify_pair(published, local))

    def test_source_proof_contract_manifest_and_file_set_changes_rejected(self):
        for name in (
            "Cargo.toml",
            "Cargo.toml.orig",
            "Cargo.lock",
            "src/lib.rs",
            "proofs/formal-contract.toml",
            "proofs/VerdictSpec.lean",
            "new-file",
        ):
            with self.subTest(name=name), self.assertRaisesRegex(
                RuntimeError, "contents differ"
            ):
                self.verify_pair(self.crate(), self.crate(changes={name: b"changed"}))
        with self.assertRaisesRegex(RuntimeError, "contents differ"):
            self.verify_pair(self.crate(), self.crate(omit=("proofs/formal-contract.toml",)))

    def test_vcs_path_dirty_and_unknown_fields_not_ignored(self):
        for stamp in (
            {"git": {"sha1": "b" * 40}, "path_in_vcs": "different"},
            {
                "git": {"sha1": "b" * 40, "dirty": True},
                "path_in_vcs": "tools/harness-gate/quality-core/verified-kernels",
            },
            {
                "git": {"sha1": "not-a-commit"},
                "path_in_vcs": "tools/harness-gate/quality-core/verified-kernels",
            },
            {
                "git": {"sha1": "b" * 40},
                "path_in_vcs": "tools/harness-gate/quality-core/verified-kernels",
                "extra": True,
            },
        ):
            with self.subTest(stamp=stamp), self.assertRaises(RuntimeError):
                self.verify_pair(
                    self.crate(),
                    self.crate(
                        changes={".cargo_vcs_info.json": json.dumps(stamp).encode()}
                    ),
                )
        with self.assertRaisesRegex(RuntimeError, "lacks manifest or VCS"):
            self.verify_pair(self.crate(), self.crate(omit=(".cargo_vcs_info.json",)))

    def test_archive_aliases_duplicates_and_size_limit_rejected(self):
        for name in ("../escape", "src/../lib.rs", "/absolute", "src/lib.rs"):
            with self.subTest(name=name), self.assertRaisesRegex(
                RuntimeError, "invalid or duplicate"
            ):
                self.verify_pair(self.crate(), self.crate(extra=((name, b"extra"),)))
        with patch.object(m, "MAX_BYTES", 10), self.assertRaisesRegex(
            RuntimeError, "exceed limit"
        ):
            self.verify_pair(self.crate(), self.crate(sha="b" * 40))

    def test_registry_checksum_is_verified_before_content_equivalence(self):
        published, local = self.crate(), self.crate(sha="b" * 40)
        with patch.object(m, "fetch", side_effect=[self.metadata(local), published]):
            with self.assertRaisesRegex(RuntimeError, "registry checksum"):
                m.verify_existing("gatehouse-verified-kernels", "0.1.0", local)


class VerifiedKernelsControlFlow(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="verified-kernels-publish-control-")
        self.addCleanup(self.temp.cleanup)
        self.target = Path(self.temp.name)
        package = tomllib.loads(m.MANIFEST.read_text())["package"]
        self.package = (
            self.target / "package" / f"{package['name']}-{package['version']}.crate"
        )
        self.package.parent.mkdir(parents=True)
        self.package.write_bytes(b"exact-package")
        self.metadata = json.dumps({"target_directory": str(self.target)}).encode()
        self.commands = []

    def check_output(self, args, **kwargs):
        if args[:2] == ["git", "status"]:
            return b""
        if "metadata" in args:
            return self.metadata
        raise AssertionError(args)

    def fake_run(self, args, **kwargs):
        self.commands.append(args)
        return subprocess.CompletedProcess(args, 0)

    def command_count(self, word):
        return sum(1 for args in self.commands if word in args)

    def test_core_manifest_pins_exact_verified_kernels_version(self):
        core = tomllib.loads(
            (m.ROOT / "tools/harness-gate/Cargo.toml").read_text(encoding="utf-8")
        )
        kernels = tomllib.loads(m.MANIFEST.read_text(encoding="utf-8"))["package"]
        dep = core["dependencies"]["gatehouse-verified-kernels"]
        self.assertEqual(kernels["name"], "gatehouse-verified-kernels")
        self.assertEqual(dep["path"], "quality-core/verified-kernels")
        self.assertEqual(dep["version"], f"={kernels['version']}")

    def test_clean_checkout_is_required_before_package_or_upload(self):
        with patch.object(m.subprocess, "check_output", return_value=b" M dirty"):
            with patch.object(m.subprocess, "run") as run:
                with self.assertRaisesRegex(RuntimeError, "clean checkout"):
                    m.main()
                run.assert_not_called()

    def test_existing_matching_package_skips_dry_run_and_upload(self):
        with patch.object(m.subprocess, "check_output", side_effect=self.check_output):
            with patch.object(m.subprocess, "run", side_effect=self.fake_run):
                with patch.object(m, "verify_existing", return_value=True):
                    m.main()
        self.assertEqual(self.command_count("package"), 1)
        self.assertEqual(self.command_count("publish"), 0)

    def test_existing_mismatch_refuses_before_upload(self):
        with patch.object(m.subprocess, "check_output", side_effect=self.check_output):
            with patch.object(m.subprocess, "run", side_effect=self.fake_run):
                with patch.object(
                    m, "verify_existing", side_effect=RuntimeError("mismatch")
                ):
                    with self.assertRaisesRegex(RuntimeError, "mismatch"):
                        m.main()
        self.assertEqual(self.command_count("publish"), 0)

    def test_absent_runs_dry_run_upload_then_bounded_visibility(self):
        with patch.object(m.subprocess, "check_output", side_effect=self.check_output):
            with patch.object(m.subprocess, "run", side_effect=self.fake_run):
                with patch.object(
                    m, "verify_existing", side_effect=[False, False, True]
                ) as verify:
                    with patch.object(m.time, "sleep") as sleep:
                        m.main()
        self.assertEqual(self.command_count("package"), 1)
        self.assertEqual(sum(1 for args in self.commands if "publish" in args), 2)
        self.assertEqual(verify.call_count, 3)
        sleep.assert_called_once_with(10)

    def test_upload_failure_is_not_retried(self):
        def fake_run(args, **kwargs):
            self.commands.append(args)
            if "publish" in args and "--dry-run" not in args:
                raise subprocess.CalledProcessError(1, args)
            return subprocess.CompletedProcess(args, 0)

        with patch.object(m.subprocess, "check_output", side_effect=self.check_output):
            with patch.object(m.subprocess, "run", side_effect=fake_run):
                with patch.object(m, "verify_existing", return_value=False) as verify:
                    with patch.object(m.time, "sleep") as sleep:
                        with self.assertRaises(subprocess.CalledProcessError):
                            m.main()
        self.assertEqual(
            sum(
                1
                for args in self.commands
                if "publish" in args and "--dry-run" not in args
            ),
            1,
        )
        verify.assert_called_once()
        sleep.assert_not_called()

    def test_visibility_timeout_fails_without_upload_retry(self):
        with patch.object(m.subprocess, "check_output", side_effect=self.check_output):
            with patch.object(m.subprocess, "run", side_effect=self.fake_run):
                with patch.object(m, "verify_existing", return_value=False) as verify:
                    with patch.object(m.time, "sleep") as sleep:
                        with self.assertRaisesRegex(
                            RuntimeError, "visibility is unverified"
                        ):
                            m.main()
        self.assertEqual(
            sum(
                1
                for args in self.commands
                if "publish" in args and "--dry-run" not in args
            ),
            1,
        )
        self.assertEqual(verify.call_count, 5)
        self.assertEqual(sleep.call_count, 3)

    def test_registry_404_is_absence_but_other_http_errors_propagate(self):
        with patch.object(
            m.urllib.request,
            "urlopen",
            side_effect=HTTPError("u", 404, "missing", {}, None),
        ):
            self.assertIsNone(m.fetch("https://example.invalid/version"))
        with patch.object(
            m.urllib.request,
            "urlopen",
            side_effect=HTTPError("u", 500, "server", {}, None),
        ):
            with self.assertRaises(HTTPError):
                m.fetch("https://example.invalid/version")


if __name__ == "__main__":
    unittest.main()
