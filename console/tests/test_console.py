"""Console tests: backup verification, key approval, signed policy, sign-in checks and the web app.
Run from console/: python -m unittest discover -s tests"""
import base64, gzip, io, json, sys, tempfile, time, unittest, zipfile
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
from atestra_console.signer import FileSigner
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
        ok, msg, rs = verify_segments([s2, s1, s1])  # order and a duplicate upload don't matter
        self.assertTrue(ok, msg); self.assertEqual(len(rs), len(gw.receipts))

    def test_edited_receipt_is_caught(self):
        gw = gateway_with(); s = gw.segment(1, NOW)
        s['receipts'][2]['body']['decision'] = 'TAMPERED'
        self.assertFalse(verify_segments([s])[0])

    def test_missing_segment_is_caught(self):
        gw = gateway_with(); s1 = gw.segment(1, NOW); n = len(gw.receipts)
        gw.call(NOW, 'Read', 'x', 'ALLOWED'); m = len(gw.receipts)
        gw.call(NOW, 'Read', 'y', 'ALLOWED'); s3 = gw.segment(m + 1, NOW)
        ok, msg, _ = verify_segments([s1, s3])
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

    def test_first_key_approved_then_new_key_waits(self):
        gw = gateway_with(); write_segment(self.dir, 'ana@mac', gw, gw.segment(1, NOW))
        ix = Index(self.store, clock=lambda: NOW); ix.refresh(True)
        self.assertEqual(ix.status(ix.chains[0])[0], 'ok')
        gw2 = gateway_with(); write_segment(self.dir, 'ana@mac', gw2, gw2.segment(1, NOW))
        ix.refresh(True)
        st = {c.fingerprint: ix.status(c)[0] for c in ix.chains}
        self.assertEqual(st[gw.fp], 'ok'); self.assertEqual(st[gw2.fp], 'new key')
        ix.approve('ana@mac', gw2.fp, 'admin@example.com'); ix.refresh(True)
        self.assertTrue(all(ix.status(c)[0] == 'ok' for c in ix.chains))

    def test_stale_and_unreadable(self):
        gw = gateway_with(); p = write_segment(self.dir, 'bo@pc', gw, gw.segment(1, NOW - 5 * 86400))
        ix = Index(self.store, clock=lambda: NOW); ix.refresh(True)
        self.assertEqual(ix.status(ix.chains[0])[0], 'stale')
        p.with_name('receipts-000000099-000000100-20260101T000000Z.json.gz').write_bytes(b'not gzip')
        ix = Index(self.store, clock=lambda: NOW); ix.refresh(True)
        self.assertEqual(ix.status(ix.chains[0])[0], 'broken')

    def test_folder_name_must_match_key(self):
        gw = gateway_with(); other = FakeGateway(); seg = gw.segment(1, NOW)
        other.fp = 'f' * 64; write_segment(self.dir, 'cy@pc', other, seg)
        ix = Index(self.store, clock=lambda: NOW); ix.refresh(True)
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


if __name__ == '__main__':
    unittest.main()
