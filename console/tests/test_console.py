"""Console tests: backup verification, key approval, signed policy, sign-in checks and the web app.
Run from console/: python -m unittest discover -s tests"""
import base64, csv, gzip, io, json, sys, tempfile, time, unittest, zipfile
from pathlib import Path
from urllib.parse import urlencode

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

from atestra_console import auth as A
from atestra_console.app import Console
from atestra_console.crypto import canonical, raw_to_der
from atestra_console.demo import FakeGateway, seed, write_segment
from atestra_console.index import Index
from atestra_console.policy import SIG_KEY, check, sign, verify_signed
from atestra_console.signer import FileSigner, TrustAnchor
from atestra_console.storage import Exists, FolderStore
from atestra_console.verify import verify_segments

NOW = time.time()


def gateway_with(n=6):
    gw = FakeGateway()
    for i in range(n): gw.call(NOW - 3600 + i, 'Bash', f'echo {i}', 'DENIED' if i == 2 else 'ALLOWED', ('nope',) if i == 2 else ())
    return gw


class VerifyTests(unittest.TestCase):
    def test_valid_chain_of_segments(self):
        gw = gateway_with(); s1 = gw.segment(1, NOW); n = len(gw.receipts)
        gw.call(NOW, 'Read', 'x', 'ALLOWED'); s2 = gw.segment(n + 1, NOW)
        ok, msg, rs, _ = verify_segments([s2, s1, s1])  # order and a duplicate upload don't matter
        self.assertTrue(ok, msg); self.assertEqual(len(rs), len(gw.receipts))

    def test_edited_receipt_is_caught(self):
        gw = gateway_with(); s = gw.segment(1, NOW)
        s['receipts'][2]['body']['decision'] = 'TAMPERED'
        self.assertFalse(verify_segments([s])[0])

    def test_missing_segment_is_caught(self):
        gw = gateway_with(); s1 = gw.segment(1, NOW); n = len(gw.receipts)
        gw.call(NOW, 'Read', 'x', 'ALLOWED'); m = len(gw.receipts)
        gw.call(NOW, 'Read', 'y', 'ALLOWED'); s3 = gw.segment(m + 1, NOW)
        ok, msg, _, _ = verify_segments([s1, s3])
        self.assertFalse(ok); self.assertIn('missing', msg)

    def test_segment_from_another_key_is_caught(self):
        gw = gateway_with(); s1 = gw.segment(1, NOW)
        other = gateway_with(len(gw.receipts) + 3)
        s2 = other.segment(len(s1['receipts']) + 1, NOW)
        self.assertFalse(verify_segments([s1, s2])[0])

    def test_dropped_tail_receipt_is_caught(self):
        gw = gateway_with(); s = gw.segment(1, NOW)
        s['receipts'].pop(); s['count'] -= 1
        self.assertFalse(verify_segments([s])[0])


class IndexTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp(); self.store = FolderStore(self.dir)
        self.anchor = TrustAnchor(FileSigner(Path(tempfile.mkdtemp()) / 'k.pem'))

    def ix(self): i = Index(self.store, self.anchor, clock=lambda: NOW); i.refresh(True); return i

    def test_first_key_approved_then_new_key_waits(self):
        gw = gateway_with(); write_segment(self.dir, 'ana@mac', gw, gw.segment(1, NOW))
        ix = self.ix()
        self.assertEqual(ix.status(ix.chains[0])[0], 'ok')
        gw2 = gateway_with(); write_segment(self.dir, 'ana@mac', gw2, gw2.segment(1, NOW))
        ix.refresh(True)
        st = {c.fingerprint: ix.status(c)[0] for c in ix.chains}
        self.assertEqual(st[gw.fp], 'ok'); self.assertEqual(st[gw2.fp], 'new key')
        ix.approve('ana@mac', gw2.fp, 'admin@example.com'); ix.refresh(True)
        self.assertTrue(all(ix.status(c)[0] == 'ok' for c in ix.chains))

    def test_stale_and_unreadable(self):
        gw = gateway_with(); p = write_segment(self.dir, 'bo@pc', gw, gw.segment(1, NOW - 5 * 86400))
        ix = self.ix()
        self.assertEqual(ix.status(ix.chains[0])[0], 'stale')
        p.with_name('receipts-000000099-000000100-20260101T000000Z.json.gz').write_bytes(b'not gzip')
        ix = self.ix()
        self.assertEqual(ix.status(ix.chains[0])[0], 'broken')

    def test_folder_name_must_match_key(self):
        gw = gateway_with(); other = FakeGateway(); seg = gw.segment(1, NOW)
        other.fp = 'f' * 64; write_segment(self.dir, 'cy@pc', other, seg)
        ix = self.ix()
        self.assertEqual(ix.status(ix.chains[0])[0], 'broken')

    def test_store_is_create_only_and_contained(self):
        self.store.put('a/b.json', b'1')
        with self.assertRaises(Exists): self.store.put('a/b.json', b'2')
        with self.assertRaises(ValueError): self.store.put('../escape.json', b'x')


class PolicyTests(unittest.TestCase):
    def setUp(self):
        self.signer = FileSigner(Path(tempfile.mkdtemp()) / 'k.pem')
        self.pol = json.loads((Path(__file__).resolve().parents[2] / 'admin' / 'atestra-org-policy.recommended.json').read_text())

    def test_shipped_templates_pass(self):
        for name in ('recommended', 'strict'):
            p = json.loads((Path(__file__).resolve().parents[2] / 'admin' / f'atestra-org-policy.{name}.json').read_text())
            self.assertEqual(check(p), [], name)

    def test_check_finds_problems(self):
        bad = {'version': '1', 'rules': [{'tools': '(', 'match': 'x', 'decision': 'deny', 'reason': 'r'},
                                         {'match': 'x', 'decision': 'allow', 'reason': 'r'}, {'decision': 'ask'}]}
        errs = ' '.join(check(bad))
        for want in ('not a valid regular expression', 'can never allow', 'needs "match"', 'give a "reason"'): self.assertIn(want, errs)
        self.assertTrue(check({'rules': []}))  # no version

    def test_sign_verify_and_tamper(self):
        s = sign(self.pol, self.signer, 'admin@example.com')
        fp = s[SIG_KEY]['key_fingerprint']
        self.assertTrue(verify_signed(s, fp)[0])
        self.assertFalse(verify_signed(s, 'a' * 64)[0])
        t = json.loads(json.dumps(s)); t['rules'] = []
        self.assertFalse(verify_signed(t)[0])
        t = json.loads(json.dumps(s)); t[SIG_KEY]['signed_by'] = 'someone-else@example.com'
        self.assertFalse(verify_signed(t)[0])
        self.assertEqual(check(s), [])  # the plugin-facing file still checks clean with the signature in it

    def test_raw_signature_conversion(self):
        k = ec.generate_private_key(ec.SECP256R1())
        r, s_ = decode_dss_signature(k.sign(b'm', ec.ECDSA(hashes.SHA256())))
        der = raw_to_der(r.to_bytes(32, 'big') + s_.to_bytes(32, 'big'))
        k.public_key().verify(der, b'm', ec.ECDSA(hashes.SHA256()))


def b64u(b): return base64.urlsafe_b64encode(b).rstrip(b'=').decode()


def jwt(key, header, claims):
    h, p = b64u(json.dumps(header).encode()), b64u(json.dumps(claims).encode())
    r, s = decode_dss_signature(key.sign(f'{h}.{p}'.encode(), ec.ECDSA(hashes.SHA256())))
    return f'{h}.{p}.{b64u(r.to_bytes(32, "big") + s.to_bytes(32, "big"))}'


class AuthTests(unittest.TestCase):
    ARN = 'arn:aws:elasticloadbalancing:eu-west-1:123:loadbalancer/app/x/y'

    def setUp(self):
        self.key = ec.generate_private_key(ec.SECP256R1())
        self.pem = self.key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
        self.fetched = []

    def alb(self):
        def fetch(url): self.fetched.append(url); return self.pem
        return A.Auth({'ATESTRA_AUTH': 'alb', 'ATESTRA_ALB_ARN': self.ARN, 'AWS_REGION': 'eu-west-1', 'ATESTRA_ADMINS': 'boss@corp.com', 'ATESTRA_AUDITORS': '@corp.com'}, fetch)

    def test_alb_token(self):
        a = self.alb()
        tok = jwt(self.key, {'alg': 'ES256', 'kid': 'abc-1', 'signer': self.ARN}, {'email': 'Boss@corp.com', 'exp': NOW + 60})
        self.assertEqual(a.identify({'HTTP_X_AMZN_OIDC_DATA': tok}), ('boss@corp.com', 'admin'))
        self.assertEqual(self.fetched, ['https://public-keys.auth.elb.eu-west-1.amazonaws.com/abc-1'])
        tok = jwt(self.key, {'alg': 'ES256', 'kid': 'abc-1', 'signer': self.ARN}, {'email': 'dev@corp.com', 'exp': NOW + 60})
        self.assertEqual(a.identify({'HTTP_X_AMZN_OIDC_DATA': tok})[1], 'auditor')

    def test_alb_rejects(self):
        a = self.alb()
        cases = [jwt(self.key, {'alg': 'ES256', 'kid': 'k', 'signer': 'arn:other'}, {'email': 'boss@corp.com', 'exp': NOW + 60}),
                 jwt(self.key, {'alg': 'ES256', 'kid': 'k', 'signer': self.ARN}, {'email': 'boss@corp.com', 'exp': NOW - 600}),
                 jwt(ec.generate_private_key(ec.SECP256R1()), {'alg': 'ES256', 'kid': 'k', 'signer': self.ARN}, {'email': 'boss@corp.com', 'exp': NOW + 60}),
                 jwt(self.key, {'alg': 'ES256', 'kid': '../x', 'signer': self.ARN}, {'email': 'boss@corp.com', 'exp': NOW + 60}),
                 jwt(self.key, {'alg': 'ES256', 'kid': 'k', 'signer': self.ARN}, {'email': 'stranger@else.com', 'exp': NOW + 60}),
                 'garbage', '']
        for tok in cases:
            with self.assertRaises(A.Denied): a.identify({'HTTP_X_AMZN_OIDC_DATA': tok})

    def test_iap(self):
        n = self.key.public_key().public_numbers()
        jwk = {'keys': [{'kid': 'g1', 'crv': 'P-256', 'x': b64u(n.x.to_bytes(32, 'big')), 'y': b64u(n.y.to_bytes(32, 'big'))}]}
        a = A.Auth({'ATESTRA_AUTH': 'iap', 'ATESTRA_IAP_AUDIENCE': '/projects/1/locations/r/services/s', 'ATESTRA_ADMINS': 'boss@corp.com'}, lambda u: json.dumps(jwk).encode())
        good = {'email': 'boss@corp.com', 'exp': NOW + 60, 'iss': 'https://cloud.google.com/iap', 'aud': '/projects/1/locations/r/services/s'}
        self.assertEqual(a.identify({'HTTP_X_GOOG_IAP_JWT_ASSERTION': jwt(self.key, {'alg': 'ES256', 'kid': 'g1'}, good)})[1], 'admin')
        with self.assertRaises(A.Denied):
            a.identify({'HTTP_X_GOOG_IAP_JWT_ASSERTION': jwt(self.key, {'alg': 'ES256', 'kid': 'g1'}, {**good, 'aud': '/projects/1/other'})})

    def test_config_errors(self):
        with self.assertRaises(ValueError): A.Auth({'ATESTRA_AUTH': 'proxy'})
        with self.assertRaises(ValueError): A.Auth({'ATESTRA_AUTH': 'alb', 'ATESTRA_ADMINS': 'a@b.c'})
        with self.assertRaises(ValueError): A.Auth({'ATESTRA_AUTH': 'none', 'ATESTRA_ADMINS': 'a@b.c'})


class AppTests(unittest.TestCase):
    def setUp(self):
        self.dir = tempfile.mkdtemp()
        seed(self.dir, NOW)
        evil = gateway_with(); evil.call(NOW, 'Bash', '<script>alert(1)</script>', 'DENIED', ('=HYPERLINK("x")',))
        write_segment(self.dir, 'x@evil<b>', evil, evil.segment(1, NOW))
        self.env = {'ATESTRA_AUTH': 'proxy', 'ATESTRA_ADMINS': 'admin@corp.com', 'ATESTRA_AUDITORS': 'auditor@corp.com',
                    'ATESTRA_STORAGE': 'folder', 'ATESTRA_STORAGE_PATH': self.dir, 'ATESTRA_SIGNER': 'file',
                    'ATESTRA_SIGNING_KEY_FILE': str(Path(self.dir) / 'k.pem'), 'ATESTRA_SESSION_SECRET': 's'}
        self.app = Console(self.env, clock=lambda: NOW)

    def call(self, path, user='admin@corp.com', method='GET', form=None, query='', origin=None):
        body = urlencode(form or {}).encode()
        env = {'REQUEST_METHOD': method, 'PATH_INFO': path, 'QUERY_STRING': query, 'wsgi.input': io.BytesIO(body),
               'CONTENT_LENGTH': str(len(body)), 'HTTP_HOST': 'console.corp', 'HTTP_X_FORWARDED_EMAIL': user}
        if origin: env['HTTP_ORIGIN'] = origin
        out = {}
        data = b''.join(self.app(env, lambda s, h: out.update(status=s, headers=dict(h))))
        return out['status'], out['headers'], data

    def test_pages_and_headers(self):
        for p in ('/', '/machines', '/audit', '/policy', '/evidence', '/activity', '/settings'):
            st, hd, body = self.call(p)
            self.assertTrue(st.startswith('200'), (p, st))
            self.assertIn("default-src 'none'", hd['Content-Security-Policy'])
            self.assertNotIn(b'<script>', body); self.assertNotIn(b'evil<b>', body)
        self.assertIn(b'&lt;script&gt;', self.call('/audit')[2])
        self.assertTrue(self.call('/', user='nobody@else.com')[0].startswith('403'))
        self.assertTrue(self.call('/', user='')[0].startswith('403'))
        self.assertTrue(self.call('/healthz', user='')[0].startswith('200'))

    def test_role_policies_can_be_signed(self):
        self.assertEqual(check({'version': '1', 'role': 'contractor', 'rules': []}), [])
        self.assertTrue(check({'version': '1', 'role': '', 'rules': []}))

    def test_settings_pin_the_policy_key_for_machines(self):
        fp = self.app.anchor.fingerprint()
        body = self.call('/settings')[2].decode()
        self.assertIn('&quot;ATESTRA_POLICY_KEY&quot;: &quot;' + fp + '&quot;', body)
        self.assertNotIn('ATESTRA_CONSOLE_URL&quot;', body)
        app = Console({**self.env, 'ATESTRA_ORG': 'Corp <Inc>', 'ATESTRA_CONSOLE_URL': 'https://atestra.corp'}, clock=lambda: NOW)
        self.assertEqual(app.rollout_env(fp), {'ATESTRA_POLICY_KEY': fp, 'ATESTRA_ORG': 'Corp <Inc>', 'ATESTRA_CONSOLE_URL': 'https://atestra.corp'})
        self.app = app
        body = self.call('/settings')[2].decode()
        self.assertIn('Corp &lt;Inc&gt;', body); self.assertNotIn('Corp <Inc>', body)

    def test_csv_has_no_formulas(self):
        _, hd, body = self.call('/audit.csv', query='q=hyperlink')
        self.assertIn('text/csv', hd['Content-Type'])
        self.assertIn(b"'=HYPERLINK", body); self.assertNotIn(b',=HYPERLINK', body)

    def test_publish_needs_csrf_admin_and_same_origin(self):
        pol = (Path(__file__).resolve().parents[2] / 'admin' / 'atestra-org-policy.strict.json').read_text()
        self.assertTrue(self.call('/policy', method='POST', form={'policy': pol, 'do': 'publish'})[0].startswith('403'))
        tok = self.app.csrf('admin@corp.com')
        self.assertTrue(self.call('/policy', method='POST', form={'policy': pol, 'do': 'publish', 'csrf': tok}, origin='https://evil.example')[0].startswith('403'))
        self.assertTrue(self.call('/policy', user='auditor@corp.com', method='POST', form={'policy': pol, 'do': 'publish', 'csrf': self.app.csrf('auditor@corp.com')})[0].startswith('403'))
        st, _, body = self.call('/policy', method='POST', form={'policy': '{"rules": 1}', 'do': 'publish', 'csrf': tok})
        self.assertIn(b'Not published', body)
        st, hd, _ = self.call('/policy', method='POST', form={'policy': pol, 'do': 'publish', 'csrf': tok}, origin='https://console.corp')
        self.assertTrue(st.startswith('303'))
        key, cur = self.app.policies.current()
        self.assertTrue(verify_signed(cur)[0]); self.assertEqual(cur[SIG_KEY]['signed_by'], 'admin@corp.com')
        # same version, different content is refused
        changed = json.loads(pol); changed['max_calls_per_session'] = 5
        self.assertIn(b'still', self.call('/policy', method='POST', form={'policy': json.dumps(changed), 'do': 'publish', 'csrf': tok})[2])
        # emergency stop publishes a new signed version with revoked true
        self.assertTrue(self.call('/policy/stop', method='POST', form={'on': '1', 'csrf': tok})[0].startswith('303'))
        _, cur = self.app.policies.current()
        self.assertIs(cur['revoked'], True); self.assertTrue(verify_signed(cur)[0])
        st, hd, body = self.call('/policy/download')
        self.assertEqual(json.loads(body)['revoked'], True)
        self.assertTrue(self.call('/policy/download', query='key=../../etc/passwd')[0].startswith('404'))
        acts = [a['action'] for a in self.app.activity.recent()]
        self.assertIn('publish_policy', acts); self.assertIn('emergency_stop_on', acts)

    def test_evidence_pack(self):
        st, hd, data = self.call('/evidence.zip', user='auditor@corp.com')
        z = zipfile.ZipFile(io.BytesIO(data))
        names = z.namelist()
        self.assertIn('verification.json', names); self.assertIn('CONTROLS.md', names)
        ver = json.loads(z.read('verification.json'))
        self.assertEqual(sorted(m['status'] for m in ver['machines']).count('broken'), 1)
        seg = json.loads(gzip.decompress(z.read(next(n for n in names if n.startswith('backups/')))))
        self.assertEqual(seg['format'], 'atestra-segment-v1')
        self.assertEqual(self.app.activity.recent()[0]['action'], 'export_evidence_pack')

    def test_demo_is_read_only(self):
        app = Console({**self.env, 'ATESTRA_AUTH': 'demo'}, clock=lambda: NOW)
        env = {'REQUEST_METHOD': 'POST', 'PATH_INFO': '/policy', 'QUERY_STRING': '', 'wsgi.input': io.BytesIO(b''), 'CONTENT_LENGTH': '0'}
        out = {}
        app(env, lambda s, h: out.update(status=s))
        self.assertTrue(out['status'].startswith('403'))


class FindingTests(unittest.TestCase):
    """Regression tests for the security review of the console (PR 6)."""
    def setUp(self):
        self.dir = tempfile.mkdtemp(); self.records = tempfile.mkdtemp()
        self.env = {'ATESTRA_AUTH': 'proxy', 'ATESTRA_ADMINS': 'admin@corp.com', 'ATESTRA_STORAGE': 'folder', 'ATESTRA_STORAGE_PATH': self.dir,
                    'ATESTRA_CONSOLE_STORAGE': 'folder', 'ATESTRA_CONSOLE_STORAGE_PATH': self.records,
                    'ATESTRA_SIGNER': 'file', 'ATESTRA_SIGNING_KEY_FILE': str(Path(tempfile.mkdtemp()) / 'k.pem'), 'ATESTRA_SESSION_SECRET': 's'}
        self.app = Console(self.env, clock=lambda: NOW)

    def get(self, path, query=''):
        env = {'REQUEST_METHOD': 'GET', 'PATH_INFO': path, 'QUERY_STRING': query, 'wsgi.input': io.BytesIO(b''), 'CONTENT_LENGTH': '0',
               'HTTP_HOST': 'c', 'HTTP_X_FORWARDED_EMAIL': 'admin@corp.com'}
        out = {}
        body = b''.join(self.app(env, lambda st, hd: out.update(status=st)))
        return out['status'], body

    def test_console_records_live_apart_from_backups(self):
        gw = gateway_with(); write_segment(self.dir, 'ana@mac', gw, gw.segment(1, NOW))
        self.app.index.refresh(True)
        self.assertTrue(list(Path(self.records).rglob('keys/*/*.json')))
        self.assertFalse(list(Path(self.dir).rglob('atestra-console')))

    def test_forged_policy_is_never_current(self):
        pol = json.loads((Path(__file__).resolve().parents[2] / 'admin' / 'atestra-org-policy.recommended.json').read_text())
        real = self.app.policies.publish(sign(pol, self.app.signer, 'admin@corp.com'))
        attacker = FileSigner(Path(tempfile.mkdtemp()) / 'evil.pem')
        forged = sign({**pol, 'version': 'evil', 'rules': []}, attacker, 'admin@corp.com')
        p = Path(self.records) / 'atestra-console' / 'policies' / f"999999-20991231T000000Z-{forged[SIG_KEY]['policy_sha256'][:12]}.json"
        p.write_text(json.dumps(forged))
        self.assertEqual(self.app.policies.current()[0], real)
        self.assertTrue(self.get('/policy/download', 'key=' + str(p.relative_to(self.records)))[0].startswith('404'))
        st, body = self.get('/')
        self.assertIn(b'not signed by your policy key', body)
        self.assertIn(b'ignored', self.get('/policy')[1])
        # the next real publish still works and becomes current
        k = self.app.policies.publish(sign({**pol, 'version': 'next'}, self.app.signer, 'admin@corp.com'))
        self.assertEqual(self.app.policies.current()[0], k)

    def test_forged_key_approval_and_activity_are_ignored(self):
        gw = gateway_with(); write_segment(self.dir, 'ana@mac', gw, gw.segment(1, NOW))
        self.app.index.refresh(True)
        gw2 = gateway_with(); write_segment(self.dir, 'ana@mac', gw2, gw2.segment(1, NOW))
        d = Path(self.records) / 'atestra-console' / 'keys' / 'ana@mac'
        (d / f'{gw2.fp}.json').write_text(json.dumps({'machine': 'ana@mac', 'fingerprint': gw2.fp, 'approved_by': 'admin@corp.com', 'approved_at': 1}))
        a = Path(self.records) / 'atestra-console' / 'activity'; a.mkdir(parents=True, exist_ok=True)
        (a / '20991231T000000Z-deadbeef.json').write_text(json.dumps({'at': 1, 'who': 'admin@corp.com', 'action': 'publish_policy'}))
        self.app.index.refresh(True)
        st = {c.fingerprint: self.app.index.status(c)[0] for c in self.app.index.chains}
        self.assertEqual(st[gw2.fp], 'new key')
        self.assertIn(b'forged', self.get('/activity')[1])

    def test_junk_file_cannot_reset_enrolment(self):
        gw = gateway_with(); write_segment(self.dir, 'ana@mac', gw, gw.segment(1, NOW))
        self.app.index.refresh(True)
        folder = next(Path(self.dir).rglob(f'{gw.fp[:16]}'))
        junk = {'format': 'atestra-segment-v1', 'from_seq': 0, 'count': 0, 'gateway_key_fingerprint': 'f' * 64, 'exported_at': 1}
        (folder / '2026' / '01').mkdir(parents=True, exist_ok=True)
        (folder / '2026' / '01' / 'receipts-000000000-000000000-20260101T000000Z.json.gz').write_bytes(gzip.compress(json.dumps(junk).encode()))
        evil = gateway_with(); write_segment(self.dir, 'ana@mac', evil, evil.segment(1, NOW))
        self.app.index.refresh(True)
        st = {c.folder_key: self.app.index.status(c)[0] for c in self.app.index.chains}
        self.assertEqual(st[gw.fp[:16]], 'broken')
        self.assertEqual(st[evil.fp[:16]], 'new key')   # never auto-approved: the machine already had an approved key
        self.assertEqual(next(c for c in self.app.index.chains if c.folder_key == gw.fp[:16]).fingerprint, '')

    def test_first_sight_with_two_keys_waits_for_admin(self):
        a, b = gateway_with(), gateway_with()
        write_segment(self.dir, 'bo@pc', a, a.segment(1, NOW)); write_segment(self.dir, 'bo@pc', b, b.segment(1, NOW))
        self.app.index.refresh(True)
        self.assertEqual({self.app.index.status(c)[0] for c in self.app.index.chains}, {'new key'})

    def test_forged_duplicate_cannot_hide_a_stale_machine(self):
        gw = gateway_with(); seg = gw.segment(1, NOW - 5 * 86400)
        write_segment(self.dir, 'cy@pc', gw, seg)
        dup = json.loads(json.dumps(seg)); dup['exported_at'] = int(NOW)
        write_segment(self.dir, 'cy@pc', gw, dup)
        self.app.index.refresh(True)
        self.assertNotEqual(self.app.index.status(self.app.index.chains[0])[0], 'ok')

    def test_replaced_backup_is_flagged(self):
        gw = gateway_with(); write_segment(self.dir, 'dee@pc', gw, gw.segment(1, NOW))
        store = self.app.store
        store.replaced = lambda prefix: {k for k, _ in store.list(prefix)}
        self.app.index.refresh(True)
        c = self.app.index.chains[0]
        self.assertEqual(self.app.index.status(c)[0], 'broken'); self.assertIn('replaced', c.message)

    def test_malformed_backup_does_not_stop_the_rest(self):
        good = gateway_with(); write_segment(self.dir, 'ok@pc', good, good.segment(1, NOW))
        bad_dir = Path(self.dir) / 'atestra' / 'bad@pc' / ('a' * 16) / '2026' / '01'; bad_dir.mkdir(parents=True)
        nasty = [{'from_seq': 'x', 'count': 1}, {'format': 'atestra-segment-v1', 'from_seq': 1, 'count': 1, 'exported_at': 1, 'receipts': [7],
                  'gateway_public_key': 'x', 'gateway_key_fingerprint': 'a' * 64}, [1, 2], '[' * 5000 + ']' * 5000]
        for i, n in enumerate(nasty):
            raw = n.encode() if isinstance(n, str) else json.dumps(n).encode()
            (bad_dir / f'receipts-00000000{i}-00000000{i}-20260101T000000Z.json.gz').write_bytes(gzip.compress(raw))
        self.app.index.refresh(True)
        self.assertIsNone(self.app.index.error)
        st = {c.machine: self.app.index.status(c)[0] for c in self.app.index.chains}
        self.assertEqual(st, {'ok@pc': 'ok', 'bad@pc': 'broken'})

    def test_self_signed_odd_receipts_do_not_stop_refresh(self):
        good = gateway_with(); write_segment(self.dir, 'ok@pc', good, good.segment(1, NOW))
        evil = FakeGateway()
        for body in ({'kind': ['x'], 'request': 'str', 'timestamp': 'soon', 'reasons': 5},
                     {'kind': 'decision', 'request': {'action': ['a']}, 'timestamp': 1.5, 'decision': {'x': 1}},
                     {'timestamp': True, 'reasons': [{'deep': [1, 2]}], 'error': ['e']}):
            evil.append(body)
        write_segment(self.dir, 'evil@pc', evil, evil.segment(1, NOW))
        self.app.index.refresh(True)
        self.assertIsNone(self.app.index.error)
        self.assertEqual({c.machine for c in self.app.index.chains if c.ok}, {'ok@pc', 'evil@pc'})
        for p in ('/', '/audit', '/audit.csv', '/machines'): self.assertTrue(self.get(p)[0].startswith('200'), p)

    def test_memory_budget_and_unsigned_files_are_not_cached(self):
        a = gateway_with(); write_segment(self.dir, 'a@pc', a, a.segment(1, NOW))
        junk = Path(self.dir) / 'atestra' / 'j@pc' / ('b' * 16) / '2026' / '01'; junk.mkdir(parents=True)
        (junk / 'receipts-000000001-000000001-20260101T000000Z.json.gz').write_bytes(gzip.compress(json.dumps({'receipts': ['x' * 100000]}).encode()))
        ix = self.app.index; ix.refresh(True)
        self.assertEqual(len(ix.cache), 1)                       # the unsigned file is not held in memory
        big = gateway_with(40); write_segment(self.dir, 'big@pc', big, big.segment(1, NOW))
        ix.budget = sum(ix.sizes.values()) + 100                  # too small for the next machine
        ix.refresh(True)
        st = {c.machine: ix.status(c) for c in ix.chains}
        self.assertEqual(st['a@pc'][0], 'ok'); self.assertEqual(st['big@pc'][0], 'broken'); self.assertIn('budget', st['big@pc'][1])

    def test_csv_neutralises_padded_formulas_in_every_field(self):
        gw = gateway_with(); gw.call(NOW, ' =cmd|"/c calc"!A1', '\t@SUM(1)', 'DENIED', ('-2+3',), session='+x')
        write_segment(self.dir, '=evil@pc', gw, gw.segment(1, NOW))
        self.app.index.refresh(True)
        _, body = self.get('/audit.csv')
        for row in csv.reader(io.StringIO(body.decode())):
            for cell in row[1:]:
                self.assertFalse(cell.lstrip()[:1] in ('=', '+', '@') or cell[:1] in ('-', '\t'), row)


class MainFindingTests(unittest.TestCase):
    """Regression tests for the security review of main after PR 6 (findings 43 to 46)."""
    setUp, get = FindingTests.setUp, FindingTests.get

    def test_padding_outside_signed_fields_is_dropped_and_charged(self):
        evil = FakeGateway(); seg = evil.segment(1, NOW)                 # an empty, self-signed segment...
        seg['padding'] = 'x' * 3_000_000                                 # ...with unsigned padding that gzips to almost nothing
        write_segment(self.dir, 'evil@pc', evil, seg)
        ix = self.app.index; ix.refresh(True)
        (key,) = ix.cache
        self.assertNotIn('padding', ix.cache[key])
        self.assertLess(ix.used, 10_000)
        self.assertTrue(verify_segments([ix.cache[key]])[0])            # what is kept still verifies

    def test_budget_counts_whole_signed_body(self):
        evil = FakeGateway(); evil.append({'kind': 'decision', 'timestamp': int(NOW), 'blob': 'y' * 2_000_000})
        write_segment(self.dir, 'evil@pc', evil, evil.segment(1, NOW))
        ix = self.app.index; ix.refresh(True)
        self.assertGreater(ix.used, 2_000_000)
        ix.budget = 1_000_000; ix.cache.clear(); ix.sizes.clear(); ix.used = 0; ix.refresh(True)
        self.assertEqual(ix.cache, {}); self.assertIn('budget', ix.status(ix.chains[0])[1])

    def test_approved_machines_load_before_new_folders(self):
        a = gateway_with(); write_segment(self.dir, 'zz-known@pc', a, a.segment(1, NOW))
        ix = self.app.index; ix.refresh(True)
        junk = FakeGateway(); junk.append({'kind': 'decision', 'timestamp': int(NOW), 'blob': 'y' * 500_000})
        write_segment(self.dir, 'aa-new@pc', junk, junk.segment(1, NOW))
        ix.budget = ix.used + 1000; ix.cache.clear(); ix.sizes.clear(); ix.used = 0; ix.refresh(True)
        st = {c.machine: ix.status(c)[0] for c in ix.chains}
        self.assertEqual(st, {'zz-known@pc': 'ok', 'aa-new@pc': 'broken'})

    def test_out_of_range_timestamps_do_not_break_pages(self):
        good = gateway_with(); write_segment(self.dir, 'ok@pc', good, good.segment(1, NOW))
        evil = FakeGateway()
        for t in (10 ** 30, -5, 2 ** 63): evil.append({'kind': 'decision', 'decision': 'DENIED', 'timestamp': t})
        write_segment(self.dir, 'evil@pc', evil, evil.segment(1, NOW))
        self.app.index.refresh(True)
        self.assertEqual({c.machine for c in self.app.index.chains if c.ok}, {'ok@pc', 'evil@pc'})
        self.assertTrue(all(e['time'] == 0 for e in self.app.index.events if e['machine'] == 'evil@pc'))
        for p in ('/', '/audit', '/audit.csv', '/machines'): self.assertTrue(self.get(p)[0].startswith('200'), p)

    def test_out_of_range_export_time_fails_verification(self):
        evil = FakeGateway(); evil.append({'kind': 'decision', 'timestamp': 1})
        write_segment(self.dir, 'evil@pc', evil, evil.segment(1, 10 ** 12))  # signed, but year 33658
        self.app.index.refresh(True)
        self.assertEqual(self.app.index.status(self.app.index.chains[0])[0], 'broken')
        self.assertTrue(self.get('/machines')[0].startswith('200'))
        from atestra_console.app import when
        self.assertEqual(when(10 ** 30), 'invalid time')

    def test_evidence_pack_skips_oversized_and_over_budget_files(self):
        from atestra_console import evidence, index as index_mod
        good = gateway_with(); write_segment(self.dir, 'ok@pc', good, good.segment(1, NOW))
        d = Path(self.dir) / 'atestra' / 'big@pc' / ('c' * 16) / '2026' / '01'; d.mkdir(parents=True)
        (d / 'receipts-000000001-000000001-20260101T000000Z.json.gz').write_bytes(b'z' * 200_000)
        ix = self.app.index; ix.refresh(True)
        old = index_mod.MAX_OBJECT; evidence.MAX_OBJECT = 100_000
        try:
            data = evidence.build(ix, self.app.policies, self.app.activity, 'a', 'here', NOW)
        finally:
            evidence.MAX_OBJECT = old
        z = zipfile.ZipFile(io.BytesIO(data)); ver = {m['machine']: m for m in json.loads(z.read('verification.json'))['machines']}
        self.assertEqual(len(ver['big@pc']['backup_files_left_out']), 1)
        self.assertFalse(any(n.startswith('backups/big@pc') for n in z.namelist()))
        self.assertTrue(any(n.startswith('backups/ok@pc') for n in z.namelist()))
        data = evidence.build(ix, self.app.policies, self.app.activity, 'a', 'here', NOW, budget=10)
        z = zipfile.ZipFile(io.BytesIO(data))
        self.assertFalse(any(n.startswith('backups/') for n in z.namelist()))
        self.assertTrue(all(m['backup_files_left_out'] for m in json.loads(z.read('verification.json'))['machines']))

    def test_truncated_listing_never_auto_approves(self):
        from atestra_console import index as index_mod
        evil = gateway_with(); write_segment(self.dir, 'new@pc', evil, evil.segment(1, NOW))      # attacker's key, listed first
        real = gateway_with(); p = write_segment(self.dir, 'new@pc', real, real.segment(1, NOW))
        old = index_mod.MAX_TRACKED_FILES
        try:
            index_mod.MAX_TRACKED_FILES = 1                     # the second key folder falls past the cutoff
            ix = self.app.index; ix.refresh(True)
            self.assertIn('not checked', ix.warning)
            self.assertEqual([c.machine for c in ix.chains], ['new@pc'])
            self.assertIsNone(ix.chains[0].approved); self.assertEqual(ix.status(ix.chains[0])[0], 'new key')
            self.assertEqual(ix.approvals(), {})                # nothing signed
        finally:
            index_mod.MAX_TRACKED_FILES = old
        ix.refresh(True)                                         # complete listing: two keys, so still no automatic approval
        self.assertEqual(ix.approvals(), {})

    def test_too_many_files_never_aborts_the_rebuild(self):
        from atestra_console import index as index_mod
        good = gateway_with(); write_segment(self.dir, 'ok@pc', good, good.segment(1, NOW))
        d = Path(self.dir) / 'atestra' / 'flood@pc' / ('d' * 16) / '2026' / '01'; d.mkdir(parents=True)
        for i in range(30): (d / f'receipts-{i:09d}-{i:09d}-20260101T000000Z.json.gz').write_bytes(b'')
        old = (index_mod.MAX_FOLDER_FILES, index_mod.MAX_TRACKED_FILES)
        try:
            index_mod.MAX_FOLDER_FILES = 10
            ix = self.app.index; ix.refresh(True)
            self.assertIsNone(ix.error); self.assertIsNone(ix.warning)
            st = {c.machine: ix.status(c) for c in ix.chains}
            self.assertEqual(st['ok@pc'][0], 'ok'); self.assertEqual(st['flood@pc'][0], 'broken'); self.assertIn('more than 10', st['flood@pc'][1])
            index_mod.MAX_FOLDER_FILES, index_mod.MAX_TRACKED_FILES = 1000, 5
            ix.refresh(True)                                       # 'flood@pc' lists before 'ok@pc'
            self.assertIsNone(ix.error); self.assertIn('not checked', ix.warning)
            self.assertEqual(ix.status(next(c for c in ix.chains if c.machine == 'ok@pc'))[0], 'ok')   # approved, so always tracked
            self.assertIn('not checked', self.get('/')[1].decode())
        finally:
            index_mod.MAX_FOLDER_FILES, index_mod.MAX_TRACKED_FILES = old


if __name__ == '__main__':
    unittest.main()
