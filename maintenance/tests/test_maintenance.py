"""Tests for the daily maintenance tooling and the /atestra:update check. No network: fetches are faked."""
import json, re, shutil, sys, tempfile, unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / 'maintenance'))
sys.path.insert(0, str(ROOT / 'scripts'))
import check_updates as C
import bump as B

def faker(table):
    def fetch(url, timeout=None):
        for key, value in table.items():
            if url.endswith(key):
                if isinstance(value, Exception): raise value
                return value
        raise AssertionError(f'unexpected fetch {url}')
    return fetch

PINS = C.read_pins(ROOT)
CLEAN = {**{f'/{n}/json': {'info': {'version': v}} for n, v in PINS.items()},
         **{f'/{n}/{v}/json': {'vulnerabilities': []} for n, v in PINS.items()},
         'claude-code/latest': {'version': json.loads((ROOT / 'maintenance/versions.json').read_text())['claude_code_tested']}}

class Check(unittest.TestCase):
    def test_reads_pins_from_launcher(self):
        self.assertIn('cryptography', PINS); self.assertIn('mcp', PINS)

    def test_version_order(self):
        self.assertTrue(C.newer('51.0.10', '51.0.9'))
        self.assertTrue(C.newer('2.1.400', '2.1.351'))
        self.assertFalse(C.newer('51.0.1', '51.0.1'))
        self.assertTrue(C.newer('52.0.0', '52.0.0rc1'))

    def test_all_clear(self):
        r = C.check(fetch=faker(CLEAN))
        self.assertEqual(r['status'], 'ok'); self.assertEqual(r['actions'], [])
        self.assertIn('All clear', C.markdown(r))

    def test_advisory_targets_fixed_release(self):
        pinned = PINS['cryptography']
        t = dict(CLEAN)
        t[f'/cryptography/{pinned}/json'] = {'vulnerabilities': [
            {'id': 'GHSA-test', 'aliases': ['CVE-2099-1'], 'fixed_in': ['999.0.1'], 'summary': 'bad', 'withdrawn': None},
            {'id': 'GHSA-old', 'aliases': [], 'fixed_in': ['1.0'], 'withdrawn': '2020-01-01'}]}
        t['/cryptography/json'] = {'info': {'version': '999.0.3'}}
        r = C.check(fetch=faker(t))
        self.assertEqual(r['status'], 'security')
        sec = [a for a in r['actions'] if a['kind'] == 'security']
        self.assertEqual(len(sec), 1, 'withdrawn advisories are ignored')
        self.assertEqual(sec[0]['to'], '999.0.1')
        self.assertTrue(any(a['kind'] == 'update' and a['to'] == '999.0.3' for a in r['actions']))

    def test_new_claude_code_flagged(self):
        t = dict(CLEAN); t['claude-code/latest'] = {'version': '99.0.0'}
        r = C.check(fetch=faker(t))
        self.assertEqual(r['status'], 'action')
        self.assertEqual([a['kind'] for a in r['actions']], ['claude-code'])

    def test_network_failure_is_not_all_clear(self):
        t = dict(CLEAN); t['/mcp/json'] = OSError('offline')
        r = C.check(fetch=faker(t))
        self.assertNotEqual(r['status'], 'ok')
        self.assertTrue(any(a['kind'] == 'unknown' for a in r['actions']))

class Bump(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(); self.root = Path(self.tmp.name)
        for rel in B.PIN_FILES + [s[0] for s in B.VERSION_SITES] + ['CHANGELOG.md', 'maintenance/versions.json']:
            src = ROOT / rel
            if src.exists():
                (self.root / rel).parent.mkdir(parents=True, exist_ok=True); shutil.copy(src, self.root / rel)
    def tearDown(self): self.tmp.cleanup()

    def versions(self):
        out = []
        for rel, rx in B.VERSION_SITES:
            out.append(re.search(rx, (self.root / rel).read_text(), re.M).group(2))
        return out

    def test_pin_and_patch_release(self):
        old = PINS['cryptography']; v = B.current_version(self.root)
        self.assertEqual(B.main(['--pin', 'cryptography==999.0.1', '--note', 'Security: test.'], root=self.root), 0)
        for rel in ['scripts/run.sh', '.github/requirements/ci.in']:
            text = (self.root / rel).read_text()
            self.assertIn('cryptography==999.0.1', text, rel); self.assertNotIn(f'cryptography=={old}', text, rel)
        new = B.next_version(v, 'patch')
        self.assertEqual(self.versions(), [new] * len(B.VERSION_SITES))
        log = (self.root / 'CHANGELOG.md').read_text()
        self.assertTrue(log.startswith('# Changelog'))
        self.assertLess(log.index(f'## {new} '), log.index(f'## {v} '))
        self.assertIn(f'`cryptography` {old} → 999.0.1', log)
        self.assertNotEqual(B.main(['--pin', 'cryptography==999.0.1', '--release', 'none'], root=self.root), 2)

    def test_release_needs_a_reason(self):
        self.assertEqual(B.main([], root=self.root), 2)
        self.assertEqual(self.versions(), [B.current_version(self.root)] * len(B.VERSION_SITES))

    def test_rejects_bad_pin(self):
        self.assertEqual(B.main(['--pin', 'cryptography==1;rm -rf /'], root=self.root), 2)
        with self.assertRaises(SystemExit): B.set_pin(self.root, 'notpinned', '1.0')

    def test_claude_code_tested_only(self):
        v = B.current_version(self.root)
        self.assertEqual(B.main(['--claude-code-tested', '9.9.9', '--release', 'none'], root=self.root), 0)
        self.assertEqual(json.loads((self.root / 'maintenance/versions.json').read_text())['claude_code_tested'], '9.9.9')
        self.assertEqual(B.current_version(self.root), v)

class Consistency(unittest.TestCase):
    def test_versions_agree(self):
        found = {rel: re.search(rx, (ROOT / rel).read_text(), re.M).group(2) for rel, rx in B.VERSION_SITES}
        self.assertEqual(len(set(found.values())), 1, found)

    def test_changelog_has_current_version(self):
        v = B.current_version(ROOT)
        self.assertRegex((ROOT / 'CHANGELOG.md').read_text(), rf'(?m)^## {re.escape(v)}\b')

    def test_ci_installs_the_launcher_pins(self):
        # CI installs the hash-locked ci.txt, built from ci.in; both must carry run.sh's pins.
        for rel in ('.github/requirements/ci.in', '.github/requirements/ci.txt'):
            text = (ROOT / rel).read_text()
            for n, v in PINS.items(): self.assertRegex(text, rf'(?m)^{re.escape(n)}=={re.escape(v)}\b', rel)
        self.assertIn('--require-hashes -r .github/requirements/ci.txt', (ROOT / '.github/workflows/ci.yml').read_text())

class UpdateCheck(unittest.TestCase):
    def setUp(self):
        import atestra as A; self.A = A
    def test_update_available(self):
        A = self.A
        rep = A.update_report(fetch=faker({'plugin.json': {'version': '99.0.0'}, '/cryptography/1.0/json': {'vulnerabilities': []}}),
                              installed={'cryptography': '1.0'})
        self.assertTrue(rep['update_available']); self.assertEqual(rep['latest'], '99.0.0'); self.assertEqual(rep['errors'], [])
    def test_up_to_date_and_advisory(self):
        A = self.A
        rep = A.update_report(fetch=faker({'plugin.json': {'version': A.VERSION},
                                           '/cryptography/1.0/json': {'vulnerabilities': [{'id': 'GHSA-x', 'fixed_in': ['2.0']}]}}),
                              installed={'cryptography': '1.0'})
        self.assertFalse(rep['update_available'])
        self.assertEqual(rep['packages'][0]['advisories'], [{'id': 'GHSA-x', 'fixed_in': ['2.0']}])
    def test_offline_reports_errors_not_up_to_date(self):
        A = self.A
        rep = A.update_report(fetch=faker({'plugin.json': OSError('offline'), '/cryptography/1.0/json': OSError('offline')}),
                              installed={'cryptography': '1.0'})
        self.assertIsNone(rep['latest']); self.assertFalse(rep['update_available']); self.assertEqual(len(rep['errors']), 2)
    def test_guard_treats_update_check_as_read_only(self):
        import os
        A = self.A; old = os.environ.get('CLAUDE_PLUGIN_ROOT')
        os.environ['CLAUDE_PLUGIN_ROOT'] = str(ROOT)
        try:
            self.assertTrue(A.is_read_only_cli(f'sh "{ROOT}/scripts/run.sh" update-check'))
            self.assertFalse(A.is_read_only_cli(f'sh "{ROOT}/scripts/run.sh" update-check; rm -rf ~'))
        finally:
            if old is None: os.environ.pop('CLAUDE_PLUGIN_ROOT', None)
            else: os.environ['CLAUDE_PLUGIN_ROOT'] = old
    def test_skill_runs_update_check(self):
        skill = (ROOT / 'skills/update/SKILL.md').read_text()
        self.assertIn('run.sh" update-check', skill); self.assertIn('disable-model-invocation: true', skill)

if __name__ == '__main__':
    unittest.main()
