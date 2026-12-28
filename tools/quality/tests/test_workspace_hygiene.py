"""Fail-closed tests for workspace_hygiene.py."""
from __future__ import annotations

import hashlib
import io
import json
from pathlib import Path
import sys
import tarfile
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / 'maintenance'))
import test_data as td
import workspace_hygiene as wh


class WorkspaceHygieneTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        self.root = self.base / 'checkout'
        self.root.mkdir()
        self.cache = self.base / 'cache'
        self.cache.mkdir()
        self.name = 'docs/quality/gh-999/evidence.json'
        self.payload = b'{"ok":true}\n'
        self.member = {
            'size': len(self.payload),
            'sha256': hashlib.sha256(self.payload).hexdigest(),
        }
        self.row = {
            'group': 'quality-history',
            'url': 'https://github.com/musutrade/Harness-Gate/releases/download/source-data-20261013/quality-history-20261013.tar.gz',
            'files': {self.name: self.member},
            'file_count': 1,
        }
        self._build_archive([(self.name, self.payload)])
        self.manifest = {
            'schema': 'external-test-data/v1',
            'source_commit': 'a' * 40,
            'archives': [self.row],
        }

    def _build_archive(self, members):
        path = self.base / 'data.tar.gz'
        with tarfile.open(path, 'w:gz') as archive:
            for name, payload in members:
                item = tarfile.TarInfo(name)
                item.size = len(payload)
                archive.addfile(item, io.BytesIO(payload))
        self.row.update(archive_size=path.stat().st_size, archive_sha256=td.digest(path))
        self.cached = self.cache / (self.row['archive_sha256'] + '.tar.gz')
        self.cached.write_bytes(path.read_bytes())

    def _read_manifest(self):
        path = self.base / 'manifest.json'
        path.write_text(json.dumps(self.manifest))
        return td.read_manifest(path)

    def test_status_dry_run_and_clean_roundtrip(self):
        manifest = self._read_manifest()
        td.hydrate(self.root, manifest, self.cache, {'quality-history'}, offline=True)
        target = self.root / self.name
        self.assertTrue(target.is_file())

        status = wh.group_status(self.root, manifest, self.cache, {'quality-history'})
        self.assertEqual(status['hydrated_files'], 1)
        self.assertEqual(status['hydrated_bytes'], len(self.payload))
        self.assertTrue(status['groups'][0]['archive_cached'])

        preview = wh.clean_hydrated(self.root, manifest, self.cache, {'quality-history'}, dry_run=True)
        self.assertEqual(preview['removed_files'], 1)
        self.assertTrue(target.is_file())

        cleaned = wh.clean_hydrated(self.root, manifest, self.cache, {'quality-history'}, dry_run=False)
        self.assertEqual(cleaned['removed_files'], 1)
        self.assertEqual(cleaned['removed_bytes'], len(self.payload))
        self.assertGreaterEqual(cleaned['pruned_dirs'], 1)
        self.assertFalse(target.exists())
        self.assertFalse((self.root / 'docs/quality/gh-999').exists())

        # Offline re-hydration works cleanly afterward.
        restored = td.hydrate(self.root, manifest, self.cache, {'quality-history'}, offline=True)
        self.assertEqual(restored['restored_files'], 1)
        self.assertEqual(target.read_bytes(), self.payload)

    def test_refuses_to_delete_locally_modified_file(self):
        manifest = self._read_manifest()
        td.hydrate(self.root, manifest, self.cache, {'quality-history'}, offline=True)
        target = self.root / self.name
        target.write_bytes(b'local edit')
        with self.assertRaisesRegex(ValueError, 'locally modified'):
            wh.clean_hydrated(self.root, manifest, self.cache, {'quality-history'})
        self.assertEqual(target.read_bytes(), b'local edit')

    def test_reports_uncached_group_when_cache_absent(self):
        manifest = self._read_manifest()
        td.hydrate(self.root, manifest, self.cache, {'quality-history'}, offline=True)
        self.cached.unlink()
        status = wh.group_status(self.root, manifest, self.cache, {'quality-history'})
        self.assertFalse(status['groups'][0]['archive_cached'])
        cleaned = wh.clean_hydrated(self.root, manifest, self.cache, {'quality-history'}, dry_run=True)
        self.assertEqual(cleaned['uncached_groups'], ['quality-history'])

    def test_rejects_symlink_destination(self):
        manifest = self._read_manifest()
        try:
            (self.root / 'docs').symlink_to(self.base, target_is_directory=True)
        except OSError:
            self.skipTest('symlink privilege unavailable')
        with self.assertRaisesRegex(ValueError, 'symlink'):
            wh.clean_hydrated(self.root, manifest, self.cache, {'quality-history'})


if __name__ == '__main__':
    unittest.main()
