#!/usr/bin/env python3
"""Inspect or safely remove locally hydrated external test-data files.

Reads the pinned `test-data/manifest.json` without modifying `test_data.py` or
`restore_evidence.py`. Only deletes regular files that match their exact
manifest size and SHA-256 digest; modified, unknown, or symlinked paths are
retained and reported fail-closed.
"""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_data as td  # noqa: E402


PRUNABLE_PREFIXES = (
    'docs/quality',
    'docs/dogfood',
    'tools/quality/fixtures',
)


def group_status(root: Path, manifest: dict, cache: Path, groups: set[str]) -> dict:
    root = root.resolve(strict=True)
    known = {row['group'] for row in manifest['archives']}
    td.require(groups <= known, f'unknown groups: {sorted(groups - known)}')

    summary = []
    total_present_bytes = 0
    total_present_files = 0
    total_modified_files = 0

    for row in manifest['archives']:
        if row['group'] not in groups:
            continue
        present = 0
        present_bytes = 0
        modified = []
        for name, member in row['files'].items():
            path = td.destination(root, name)
            if not path.exists():
                continue
            if td.matches(path, member):
                present += 1
                present_bytes += member['size']
            else:
                modified.append(name)
        archive_path = cache / (row['archive_sha256'] + '.tar.gz')
        cached = (
            archive_path.is_file()
            and not archive_path.is_symlink()
            and archive_path.stat().st_size == row['archive_size']
            and td.digest(archive_path) == row['archive_sha256']
        )
        summary.append({
            'group': row['group'],
            'total_files': row['file_count'],
            'hydrated_files': present,
            'hydrated_bytes': present_bytes,
            'modified_files': sorted(modified),
            'archive_cached': cached,
            'archive_bytes': row['archive_size'],
        })
        total_present_files += present
        total_present_bytes += present_bytes
        total_modified_files += len(modified)

    return {
        'root': str(root),
        'cache': str(cache),
        'hydrated_files': total_present_files,
        'hydrated_bytes': total_present_bytes,
        'modified_files': total_modified_files,
        'groups': summary,
    }


def prune_empty_parents(root: Path, rel_path: str) -> int:
    pruned = 0
    allowed_roots = [root / prefix for prefix in PRUNABLE_PREFIXES]
    current = (root / rel_path).parent
    while current != root:
        if any(current == allowed for allowed in allowed_roots):
            break
        if not any(allowed in current.parents for allowed in allowed_roots):
            break
        if current.is_symlink() or not current.is_dir():
            break
        try:
            current.rmdir()
            pruned += 1
        except OSError:
            break
        current = current.parent
    return pruned


def clean_hydrated(
    root: Path,
    manifest: dict,
    cache: Path,
    groups: set[str],
    dry_run: bool = False,
) -> dict:
    root = root.resolve(strict=True)
    known = {row['group'] for row in manifest['archives']}
    td.require(groups <= known, f'unknown groups: {sorted(groups - known)}')

    candidates: list[tuple[str, Path, int]] = []
    modified: list[str] = []
    missing_cache_groups: list[str] = []

    for row in manifest['archives']:
        if row['group'] not in groups:
            continue
        archive_path = cache / (row['archive_sha256'] + '.tar.gz')
        cached = (
            archive_path.is_file()
            and not archive_path.is_symlink()
            and archive_path.stat().st_size == row['archive_size']
            and td.digest(archive_path) == row['archive_sha256']
        )
        group_has_hydrated = False
        for name, member in row['files'].items():
            path = td.destination(root, name)
            if not path.exists():
                continue
            if td.matches(path, member):
                candidates.append((name, path, member['size']))
                group_has_hydrated = True
            else:
                modified.append(name)
        if group_has_hydrated and not cached:
            missing_cache_groups.append(row['group'])

    if modified:
        raise ValueError(
            f'refusing clean; locally modified external data detected ({len(modified)} file(s)): '
            + ', '.join(sorted(modified)[:5])
        )

    removed_files = 0
    removed_bytes = 0
    pruned_dirs = 0
    if not dry_run:
        for name, path, size in candidates:
            path.unlink()
            removed_files += 1
            removed_bytes += size
            pruned_dirs += prune_empty_parents(root, name)
    else:
        removed_files = len(candidates)
        removed_bytes = sum(size for _, _, size in candidates)

    return {
        'dry_run': dry_run,
        'groups': sorted(groups),
        'removed_files': removed_files,
        'removed_bytes': removed_bytes,
        'pruned_dirs': pruned_dirs,
        'uncached_groups': sorted(missing_cache_groups),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--root', type=Path, default=ROOT)
    parser.add_argument('--manifest', type=Path)
    parser.add_argument(
        '--cache',
        type=Path,
        default=Path(os.environ.get('XDG_CACHE_HOME', Path.home() / '.cache'))
        / 'gatehouse-test-data',
    )
    parser.add_argument('--group', action='append', help='default: all manifest groups')
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--status', action='store_true', help='report hydrated files and cache status (default)')
    mode.add_argument('--clean', action='store_true', help='remove verified unmodified hydrated test-data files')
    parser.add_argument('--dry-run', action='store_true', help='preview --clean without deleting files')
    args = parser.parse_args(argv)

    try:
        manifest = td.read_manifest(args.manifest or args.root / 'test-data/manifest.json')
        groups = set(args.group or [row['group'] for row in manifest['archives']])
        if args.clean:
            result = clean_hydrated(args.root, manifest, args.cache, groups, dry_run=args.dry_run)
        else:
            result = group_status(args.root, manifest, args.cache, groups)
    except (ValueError, OSError, KeyError, TypeError) as error:
        parser.exit(1, f'workspace hygiene failed: {error}\n')
    print(json.dumps(result, indent=2))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
