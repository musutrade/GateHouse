"""Keep the frozen Python oracle outside authoritative generic evaluation."""
import ast
import copy
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[3]
QUALITY = ROOT / 'tools/quality'
INVENTORY = ROOT / 'docs/quality/gh-152/python-boundary.json'
RETIREMENT_LEDGER = ROOT / 'docs/quality/python-oracle-retirement.json'

sys.path.insert(0, str(QUALITY))
import docs_consistency as docs


class PythonRetentionTests(unittest.TestCase):
    def test_all_c_modules_have_unchanged_frozen_sources(self):
        original = json.loads((ROOT / 'docs/quality/gh-146/python-boundary.json').read_text())
        current = json.loads(INVENTORY.read_text())
        frozen = {r['module']: r for r in current['modules'] if r['category'] == 'C'}
        self.assertEqual(set(frozen), {r['module'] for r in original['modules']
                                       if r['category'] == 'C'})
        for name, row in frozen.items():
            with self.subTest(module=name):
                self.assertEqual(hashlib.sha256((ROOT / name).read_bytes()).hexdigest(),
                                 row['sha256'], 'Frozen oracle change needs reviewed evidence')
                self.assertIn('no generic release-approval path', row['final_disposition'])

    def test_required_measurement_imports_cannot_reach_generic_python_decisions(self):
        rows = json.loads(INVENTORY.read_text())['modules']
        forbidden = {Path(r['module']).stem for r in rows if r['category'] == 'C'}
        # Required legacy complexity measurement validation is the explicit mixed-role exception.
        forbidden.remove('quality_evidence')
        pending = ['ci_quality', 'ci_acceptance', 'coverage', 'critical_paths', 'critical_paths_collect',
                   'production_coverage', 'risk', 'function_risk', 'contracts',
                   'docs_consistency']
        visited = set()
        while pending:
            name = pending.pop()
            if name in visited:
                continue
            visited.add(name)
            self.assertNotIn(name, forbidden)
            tree = ast.parse((QUALITY / (name + '.py')).read_text())
            for node in ast.walk(tree):
                names = ([alias.name for alias in node.names] if isinstance(node, ast.Import)
                         else [node.module] if isinstance(node, ast.ImportFrom) else [])
                pending.extend(n for n in names if n and (QUALITY / (n + '.py')).is_file())
        self.assertIn('quality_evidence', visited)

    def test_reference_clis_reject_implicit_decision_use_before_reading_inputs(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / 'result.json'
            commands = {
                'policy_engine.py': [arg for name in (
                    'policy', 'evidence', 'project', 'source-root', 'artifact-root', 'expected')
                    for arg in ('--' + name, str(Path(directory) / 'missing'))],
                'project_report.py': ['check'],
            }
            for script, args in commands.items():
                with self.subTest(script=script):
                    result = subprocess.run([sys.executable, str(QUALITY / script),
                                             *args, '--output', str(output)],
                                            capture_output=True, text=True, check=False)
                    self.assertEqual(result.returncode, 2)
                    self.assertIn('--reference-only', result.stderr)
                    self.assertFalse(output.exists())

    def test_retirement_ledger_matches_gh152_boundary_and_handoff_pins(self):
        self.assertEqual(docs.python_oracle_retirement_failures(ROOT), [])
        ledger = json.loads(RETIREMENT_LEDGER.read_text())
        gh152 = json.loads(INVENTORY.read_text())
        by_mod = {row['module']: row for row in ledger['modules']}
        gh152_cd = {row['module']: row for row in gh152['modules'] if row['category'] in ('C', 'D')}
        self.assertTrue(set(gh152_cd) <= set(by_mod))
        for mod, row in gh152_cd.items():
            with self.subTest(module=mod):
                self.assertEqual(by_mod[mod]['category'], row['category'])
                if row['category'] == 'C':
                    self.assertEqual(by_mod[mod]['sha256'], row['sha256'])
                    self.assertEqual(by_mod[mod]['disposition'], 'RETAIN')
                    self.assertTrue(by_mod[mod]['pinned_in_handoff_guarded_sources'])

    def test_retirement_ledger_captures_every_active_python_ast_caller(self):
        ledger = json.loads(RETIREMENT_LEDGER.read_text())
        tracked = subprocess.check_output(['git', 'ls-files'], cwd=ROOT, text=True).splitlines()
        active_py = [
            rel for rel in tracked
            if rel.endswith('.py') and not rel.startswith('retired/') and (ROOT / rel).is_file()
        ]
        imports_by_file = {}
        for rel in active_py:
            tree = ast.parse((ROOT / rel).read_text(errors='replace'))
            names = set()
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    names.update(alias.name.split('.')[0] for alias in node.names)
                elif isinstance(node, ast.ImportFrom) and node.module:
                    names.add(node.module.split('.')[0])
            imports_by_file[rel] = names
        for row in ledger['modules']:
            mod = row['module']
            stem = Path(mod).stem
            actual_callers = sorted(
                rel for rel, names in imports_by_file.items()
                if rel != mod and stem in names
            )
            with self.subTest(module=mod):
                self.assertEqual(sorted(row['active_repo_callers']), actual_callers)

    def test_retirement_ledger_rejects_pin_tampering_or_premature_retirement(self):
        ledger = json.loads(RETIREMENT_LEDGER.read_text())
        boundary = json.loads((ROOT / 'docs/quality/python-boundary.json').read_text())
        handoff = json.loads((ROOT / 'docs/quality/ci-plugin-test-handoff.json').read_text())
        doc = (ROOT / 'docs/quality/python-retention.md').read_text()

        def run_check(mutated_ledger):
            with tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                (root / 'docs/quality').mkdir(parents=True)
                (root / 'docs/quality/python-oracle-retirement.json').write_text(json.dumps(mutated_ledger))
                (root / 'docs/quality/python-boundary.json').write_text(json.dumps(boundary))
                (root / 'docs/quality/ci-plugin-test-handoff.json').write_text(json.dumps(handoff))
                (root / 'docs/quality/python-retention.md').write_text(doc)
                # Copy present modules, callers, and drivers so only the tested mutation fails.
                paths = {row['module'] for row in ledger['modules'] if row['present_in_repo']}
                for row in ledger['modules']:
                    for field in ('active_repo_callers', 'text_or_contract_callers',
                                  'retired_snapshot_callers', 'workflow_callers'):
                        paths.update(row[field])
                for drv in ledger['supporting_corpus_drivers']:
                    paths.add(drv['path'])
                for rel in paths:
                    dest = root / rel
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    dest.write_bytes((ROOT / rel).read_bytes())
                return docs.python_oracle_retirement_failures(root)

        self.assertEqual(run_check(ledger), [])

        # 1. Marking a pinned C-class module as RETIRED_ARCHIVED must fail.
        bad = copy.deepcopy(ledger)
        bad['modules'][0]['disposition'] = 'RETIRED_ARCHIVED'
        self.assertTrue(run_check(bad))

        # 2. Omitting a C/D module must fail.
        bad = copy.deepcopy(ledger)
        bad['modules'] = bad['modules'][1:]
        self.assertTrue(run_check(bad))

        # 3. Stale SHA-256 must fail.
        bad = copy.deepcopy(ledger)
        bad['modules'][0]['sha256'] = '0' * 64
        self.assertTrue(run_check(bad))

        # 4. Recording a nonexistent caller path must fail.
        bad = copy.deepcopy(ledger)
        bad['modules'][0]['active_repo_callers'].append('tools/quality/tests/nonexistent_caller.py')
        self.assertTrue(run_check(bad))
