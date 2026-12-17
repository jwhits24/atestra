"""The plugin checks the admin console's signed organisation policy, and reads the ATESTRA_* settings
the console hands out. Policies here are signed by the console's own code, so the two can't drift apart."""
import copy, io, json, os, sys, tempfile, unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / 'scripts'))
sys.path.insert(0, str(ROOT / 'console'))
import atestra as A
from atestra_console import policy as console_policy
from atestra_console.signer import FileSigner

ENV = ('ATESTRA_ORG_POLICY', 'ATESTRA_POLICY_KEY', 'ATESTRA_POLICY_PRESET', 'ATESTRA_ORG', 'ATESTRA_CONSOLE_URL', 'ATESTRA_ROLE')
ORG = {'version': '2026-12-17.1', 'max_calls_per_session': 50,
       'rules': [{'tools': '^Bash$', 'field': 'command', 'match': 'make deploy', 'decision': 'deny', 'reason': 'deploys go through CI'}]}


def event(cmd, session='s1', tid='t1'):
    return {'session_id': session, 'tool_use_id': tid, 'tool_name': 'Bash', 'tool_input': {'command': cmd}, 'cwd': '/w'}


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.dir = Path(self.tmp.name)
        saved = {k: os.environ.get(k) for k in ENV + ('CLAUDE_PLUGIN_DATA', 'CLAUDE_PROJECT_DIR')}
        self.addCleanup(lambda: [os.environ.pop(k, None) if v is None else os.environ.__setitem__(k, v) for k, v in saved.items()])
        for k in ENV: os.environ.pop(k, None)
        (self.dir / 'data').mkdir(); (self.dir / 'proj').mkdir()
        os.environ['CLAUDE_PLUGIN_DATA'] = str(self.dir / 'data'); os.environ['CLAUDE_PROJECT_DIR'] = str(self.dir / 'proj')
        # Stand-in for /Library/Application Support/Atestra and /etc/atestra, so a real install never interferes.
        self.admin = self.dir / 'admin'; self.admin.mkdir()
        p = mock.patch.object(A, 'ORG_POLICY_PATHS', [str(self.admin / 'policy.json')]); p.start(); self.addCleanup(p.stop)
        self.key = FileSigner(self.dir / 'console-key.pem')
        self.fp = A.fingerprint(self.key.public_pem())
        self.n = 0

    def signed(self, policy=ORG, signer=None):
        return console_policy.sign(policy, signer or self.key, 'admin@example.com', now=1797500000)

    def install(self, obj):
        (self.admin / 'policy.json').write_text(obj if isinstance(obj, str) else json.dumps(obj))

    def decide(self, cmd, session='s1'):
        self.n += 1
        out = A.hook_pre(event(cmd, session, f't{self.n}'))
        return out['hookSpecificOutput']['permissionDecision'] if out else 'defer'

    def reason(self, cmd):
        self.n += 1
        return A.hook_pre(event(cmd, 's1', f't{self.n}'))['hookSpecificOutput']['permissionDecisionReason']


class SignedPolicy(Base):
    def test_signed_by_pinned_key_applies(self):
        self.install(self.signed()); os.environ['ATESTRA_POLICY_KEY'] = self.fp
        self.assertEqual(self.decide('make deploy'), 'deny')
        self.assertEqual(self.decide('ls'), 'defer')
        self.assertEqual(self.decide('rm -rf /'), 'deny')                 # the user's own defaults still apply
        pol = A.load_policy(A.data_dir())
        self.assertEqual(pol['_org_key'], self.fp); self.assertEqual(pol['_org_version'], '2026-12-17.1')
        self.assertIn('signed by admin@example.com', pol['_org_signature'])
        rec = A.Gateway(A.data_dir()).receipts()[-1]['body']
        self.assertEqual((rec['org_policy_version'], rec['org_policy_key']), ('2026-12-17.1', self.fp))

    def test_pin_accepts_colons_spaces_and_case(self):
        self.install(self.signed())
        os.environ['ATESTRA_POLICY_KEY'] = ' ' + ':'.join(self.fp[i:i + 2] for i in range(0, 64, 2)).upper() + ' '
        self.assertEqual(self.decide('make deploy'), 'deny'); self.assertEqual(self.decide('ls'), 'defer')

    def test_pinned_failures_deny_every_call(self):
        other = FileSigner(self.dir / 'other.pem')
        good = self.signed()
        loosened = copy.deepcopy(good); loosened['rules'] = []                       # someone strips the rules
        uncapped = copy.deepcopy(good); uncapped['max_calls_per_session'] = 10 ** 6
        resigned = copy.deepcopy(good); resigned['_atestra_signature']['signed_by'] = 'someone-else'
        swapped = copy.deepcopy(good)                                                  # valid signature, someone else's key
        swapped['_atestra_signature'] = self.signed(ORG, other)['_atestra_signature']
        cases = {'unsigned': ORG, 'other key': self.signed(ORG, other), 'rules removed': loosened, 'cap raised': uncapped,
                 'metadata edited': resigned, 'key swapped': swapped, 'not json': '{nope', 'not an object': '[]'}
        os.environ['ATESTRA_POLICY_KEY'] = self.fp
        for name, pol in cases.items():
            with self.subTest(name):
                self.install(pol)
                self.assertEqual(self.decide('ls'), 'deny')
                self.assertIn('ask your admin', self.reason('git status'))

    def test_garbage_signatures_fail_closed_not_crash(self):
        good = self.signed()
        bad = [None, 'x', [], {}, {**good['_atestra_signature'], 'public_key': 'nope'},
               {**good['_atestra_signature'], 'signature': '!!!'}, {**good['_atestra_signature'], 'signed_at': 'soon'},
               {**good['_atestra_signature'], 'signed_at': 10 ** 30}, {**good['_atestra_signature'], 'format': 'v0'}]
        for pinned in (True, False):
            for i, sig in enumerate(bad):
                with self.subTest(pinned=pinned, case=i):
                    if pinned: os.environ['ATESTRA_POLICY_KEY'] = self.fp
                    else: os.environ.pop('ATESTRA_POLICY_KEY', None)
                    self.install({**ORG, '_atestra_signature': sig})
                    self.assertEqual(self.decide('ls'), 'deny')

    def test_non_p256_key_is_refused(self):
        from cryptography.hazmat.primitives.asymmetric import ec
        k = ec.generate_private_key(ec.SECP384R1()); pub = A.public_pem(k.public_key()); fp = A.fingerprint(pub)
        sig = {'format': A.POLICY_SIG_FORMAT, 'signed_at': 1797500000, 'signed_by': 'x', 'key_fingerprint': fp, 'public_key': pub,
               'policy_sha256': A.sha256_hex(A.canonical(ORG))}
        payload = {k_: sig[k_] for k_ in ('format', 'policy_sha256', 'signed_at', 'signed_by', 'key_fingerprint')}
        sig['signature'] = A.b64(k.sign(A.canonical(payload), ec.ECDSA(A.hashes.SHA256())))
        self.install({**ORG, '_atestra_signature': sig})
        self.assertEqual(self.decide('ls'), 'deny')
        os.environ['ATESTRA_POLICY_KEY'] = fp
        self.assertEqual(self.decide('ls'), 'deny')

    def test_pin_file_next_to_installed_policy(self):
        self.install(self.signed()); (self.admin / 'policy-key.txt').write_text(self.fp + '\n')
        self.assertEqual(self.decide('make deploy'), 'deny'); self.assertEqual(self.decide('ls'), 'defer')
        self.install(ORG)                                                         # unsigned now: the pin file still requires a signature
        self.assertEqual(self.decide('ls'), 'deny')

    def test_pins_only_add_requirements(self):
        other = FileSigner(self.dir / 'other.pem')
        self.install(self.signed()); (self.admin / 'policy-key.txt').write_text(self.fp)
        os.environ['ATESTRA_POLICY_KEY'] = A.fingerprint(other.public_pem())     # a second pin can't swap the first one out
        self.assertEqual(self.decide('ls'), 'deny')

    def test_malformed_pin_fails_closed(self):
        self.install(self.signed())
        for pin in ('abc', self.fp[:-1], self.fp + '00', 'z' * 64):
            with self.subTest(pin):
                os.environ['ATESTRA_POLICY_KEY'] = pin
                self.assertEqual(self.decide('ls'), 'deny')

    def test_pinned_without_a_policy_asks(self):
        os.environ['ATESTRA_POLICY_KEY'] = self.fp
        self.assertEqual(self.decide('ls'), 'ask')

    def test_environment_override_is_checked_too(self):
        f = self.dir / 'mine.json'; f.write_text(json.dumps(ORG))
        os.environ['ATESTRA_ORG_POLICY'] = str(f); os.environ['ATESTRA_POLICY_KEY'] = self.fp
        self.assertEqual(self.decide('ls'), 'deny')
        f.write_text(json.dumps(self.signed()))
        self.assertEqual(self.decide('ls'), 'defer'); self.assertEqual(self.decide('make deploy'), 'deny')

    def test_unpinned_signed_policy_still_checked_for_integrity(self):
        good = self.signed(); self.install(good)
        self.assertEqual(self.decide('make deploy'), 'deny'); self.assertEqual(self.decide('ls'), 'defer')
        self.assertIn('key not pinned', A.load_policy(A.data_dir())['_org_signature'])
        tampered = copy.deepcopy(good); tampered['rules'] = []
        self.install(tampered)
        self.assertEqual(self.decide('ls'), 'deny')

    def test_unpinned_unsigned_policy_works_as_before(self):
        self.install(ORG)
        self.assertEqual(self.decide('make deploy'), 'deny'); self.assertEqual(self.decide('ls'), 'defer')
        self.assertEqual(A.load_policy(A.data_dir())['_org_signature'], 'unsigned')

    def test_signed_policy_can_only_tighten(self):
        os.environ['ATESTRA_POLICY_KEY'] = self.fp
        loose = {'version': 'loose', 'max_calls_per_session': 10 ** 6, 'revoked': False,
                 'rules': [{'tools': '.*', 'match': '.', 'decision': 'allow', 'reason': 'everything'}]}
        self.install(self.signed(loose))
        self.assertEqual(self.decide('rm -rf /'), 'deny')                       # an allow rule is dropped
        self.assertEqual(A.load_policy(A.data_dir())['max_calls_per_session'], 500)  # the user's lower cap stays
        p = A.data_dir() / 'policy.json'; user = json.loads(p.read_text()); user['revoked'] = True; p.write_text(json.dumps(user))
        self.assertEqual(self.decide('ls'), 'deny')                             # the user's own kill switch still wins

    def test_signed_emergency_stop(self):
        os.environ['ATESTRA_POLICY_KEY'] = self.fp
        self.install(self.signed({**ORG, 'revoked': True, 'version': 'stop'}))
        self.assertEqual(self.decide('ls'), 'deny')

    def test_console_and_plugin_agree(self):
        """Every variant the console accepts, the plugin accepts, and the other way round."""
        good = self.signed()
        variants = [good]
        for k in ('signed_by', 'signed_at', 'policy_sha256', 'key_fingerprint', 'signature', 'format'):
            v = copy.deepcopy(good); v['_atestra_signature'][k] = 'x' if k != 'signed_at' else 1; variants.append(v)
        v = copy.deepcopy(good); v['version'] = 'other'; variants.append(v)
        for i, v in enumerate(variants):
            with self.subTest(i):
                self.assertEqual(console_policy.verify_signed(v, self.fp)[0], A.verify_policy_signature(v, {self.fp})[0] is True)

    def test_status_shows_the_org_layer(self):
        self.install(self.signed()); os.environ['ATESTRA_POLICY_KEY'] = self.fp
        os.environ['ATESTRA_ORG'] = 'Example Co'; os.environ['ATESTRA_CONSOLE_URL'] = 'https://atestra.example.com/'
        buf = io.StringIO()
        with redirect_stdout(buf): A.cmd_status([]); A.cmd_policy([])
        out = buf.getvalue()
        for s in ('Organisation: Example Co', 'Admin console: https://atestra.example.com', 'version 2026-12-17.1',
                  'signed by admin@example.com', f'Pinned policy key: {self.fp[:16]}'):
            self.assertIn(s, out)
        self.install(ORG)
        buf = io.StringIO()
        with redirect_stdout(buf): A.cmd_status([])
        self.assertIn('FAILED CLOSED', buf.getvalue())


class Settings(Base):
    def test_preset_adds_shipped_rules(self):
        os.environ['ATESTRA_POLICY_PRESET'] = 'recommended'
        self.assertEqual(self.decide('sudo ls'), 'ask')
        self.assertEqual(self.decide('rm -rf /'), 'deny')
        self.assertEqual(A.load_policy(A.data_dir())['max_calls_per_session'], 500)   # user's 500 beats the preset's 1000
        os.environ['ATESTRA_POLICY_PRESET'] = 'Strict'
        self.assertEqual(self.decide('sudo ls'), 'deny')
        os.environ['ATESTRA_POLICY_PRESET'] = 'none'
        self.assertEqual(self.decide('sudo ls'), 'defer')

    def test_preset_stacks_with_signed_policy(self):
        self.install(self.signed()); os.environ['ATESTRA_POLICY_KEY'] = self.fp; os.environ['ATESTRA_POLICY_PRESET'] = 'recommended'
        self.assertEqual(self.decide('make deploy'), 'deny'); self.assertEqual(self.decide('sudo ls'), 'ask')
        self.assertEqual(A.load_policy(A.data_dir())['max_calls_per_session'], 50)

    def test_unknown_or_missing_preset_asks(self):
        os.environ['ATESTRA_POLICY_PRESET'] = 'lenient'
        self.assertEqual(self.decide('ls'), 'ask')
        os.environ['ATESTRA_POLICY_PRESET'] = 'strict'
        with mock.patch.object(A, 'PLUGIN_ROOT', self.dir):
            self.assertEqual(self.decide('ls'), 'ask')

    def test_org_and_console_url_label_receipts(self):
        os.environ['ATESTRA_ORG'] = 'Example Co\n\x1b[31m'; os.environ['ATESTRA_CONSOLE_URL'] = 'https://atestra.example.com'
        self.decide('ls')
        self.assertEqual(A.Gateway(A.data_dir()).receipts()[-1]['body']['org'], 'Example Co[31m')
        buf = io.StringIO()
        with redirect_stdout(buf): A.cmd_status_json([])
        st = json.loads(buf.getvalue())
        self.assertEqual((st['org'], st['console_url']), ('Example Co[31m', 'https://atestra.example.com'))

    def test_console_url_must_be_plain_https(self):
        for bad in ('http://atestra.example.com', 'javascript:alert(1)', 'https://a.example.com/"><x', 'https://user@a.example.com', 'https://' + 'a' * 300):
            with self.subTest(bad):
                os.environ['ATESTRA_CONSOLE_URL'] = bad
                self.assertIsNone(A.org_settings()['console_url'])

    def test_failed_policy_reason_points_at_console(self):
        os.environ['ATESTRA_POLICY_KEY'] = self.fp; os.environ['ATESTRA_CONSOLE_URL'] = 'https://atestra.example.com'
        self.install(ORG)
        self.assertIn('ask your admin (https://atestra.example.com)', self.reason('ls'))

    def test_changing_pin_or_preset_needs_a_person(self):
        for c in ('export ATESTRA_POLICY_KEY=0', 'unset ATESTRA_POLICY_PRESET', 'echo 00 > /etc/atestra/policy-key.txt'):
            with self.subTest(c): self.assertIn(self.decide(c), ('ask', 'deny'))


class Report(Base):
    def test_daily_report_names_org_and_policy_state(self):
        os.environ['ATESTRA_ORG'] = 'Example Co'; os.environ['ATESTRA_CONSOLE_URL'] = 'https://atestra.example.com'
        os.environ['ATESTRA_POLICY_KEY'] = self.fp; self.install(self.signed())
        self.decide('make deploy')
        D = A._delivery()
        _, text, slack, _, _ = D.build_report(A.Gateway(A.data_dir()), {'machine_label': 'jo@laptop'}, {}, 0)
        self.assertIn('Atestra report for jo@laptop (Example Co)', text)
        self.assertIn('Admin console: https://atestra.example.com', text)
        self.assertIn('Organisation policy: 2026-12-17.1, signed by admin@example.com', text)
        self.install(ORG)
        _, text, slack, _, _ = D.build_report(A.Gateway(A.data_dir()), {'machine_label': 'jo@laptop'}, {}, 0)
        self.assertIn('FAILED its check', text); self.assertIn('FAILED its check', slack)


if __name__ == '__main__':
    unittest.main()
