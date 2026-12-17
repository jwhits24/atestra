"""Who is signed in. The console never handles passwords: it sits behind your cloud's sign-in
layer, which talks to your identity provider (Okta, Entra ID, Google) and enforces MFA, then
passes a signed identity to the console.

  alb       AWS Application Load Balancer OIDC action: verifies the ES256 `x-amzn-oidc-data` JWT,
            its `signer` (must be your ALB's ARN) and expiry.
  iap       Google Identity-Aware Proxy: verifies `x-goog-iap-jwt-assertion` (ES256, issuer, audience, expiry).
  easyauth  Azure Container Apps built-in auth: the platform strips and sets X-MS-CLIENT-PRINCIPAL-NAME,
            and the app has no other way in.
  proxy     oauth2-proxy or similar on a private network (docker-compose): trusts X-Forwarded-Email.
            Only safe when nothing but the proxy can reach the console.
  demo      Fixed read-only sample user, for the public demo. Never use with real data.

Then a role: admins (ATESTRA_ADMINS) can publish policy and approve keys; auditors (ATESTRA_AUDITORS)
can read and export evidence. Entries are emails or @domain. Anyone else is refused."""
import base64, json, os, threading, time, urllib.request

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from .crypto import raw_to_der

GOOGLE_IAP_JWK = 'https://www.gstatic.com/iap/verify/public_key-jwk'
LEEWAY = 30


class Denied(Exception): pass


def _b64url(s):
    s = s.rstrip('=')
    return base64.urlsafe_b64decode(s + '=' * (-len(s) % 4))


def _fetch(url, timeout=5):
    req = urllib.request.Request(url, headers={'User-Agent': 'atestra-console'})
    with urllib.request.urlopen(req, timeout=timeout) as r: return r.read(256 * 1024)


class KeyCache:
    def __init__(self, ttl=3600):
        self.ttl, self.items, self.lock = ttl, {}, threading.Lock()

    def get(self, key, loader):
        with self.lock:
            hit = self.items.get(key)
            if hit and time.time() - hit[0] < self.ttl: return hit[1]
        val = loader()
        with self.lock: self.items[key] = (time.time(), val)
        return val


def verify_es256(token, key_for, now=None):
    """Returns (header, claims) for a valid ES256 JWT. key_for(header) returns the public key."""
    try:
        h64, p64, s64 = token.split('.')
        header, claims = json.loads(_b64url(h64)), json.loads(_b64url(p64))
    except (ValueError, AttributeError):
        raise Denied('malformed identity token')
    if header.get('alg') != 'ES256': raise Denied('identity token is not ES256')
    key = key_for(header)
    try:
        key.verify(raw_to_der(_b64url(s64)), f'{h64}.{p64}'.encode(), ec.ECDSA(hashes.SHA256()))
    except (InvalidSignature, ValueError):
        raise Denied('identity token signature invalid')
    now = now or time.time()
    if not isinstance(claims.get('exp'), (int, float)) or claims['exp'] + LEEWAY < now: raise Denied('identity token expired')
    if isinstance(claims.get('iat'), (int, float)) and claims['iat'] - LEEWAY > now: raise Denied('identity token issued in the future')
    return header, claims


class Auth:
    def __init__(self, env=os.environ, fetch=_fetch):
        self.mode = env.get('ATESTRA_AUTH', 'proxy')
        self.fetch, self.keys = fetch, KeyCache()
        self.admins = self._list(env.get('ATESTRA_ADMINS', ''))
        self.auditors = self._list(env.get('ATESTRA_AUDITORS', ''))
        self.alb_arn = env.get('ATESTRA_ALB_ARN', '')
        self.region = env.get('AWS_REGION', '')
        self.iap_audience = env.get('ATESTRA_IAP_AUDIENCE', '')
        self.proxy_header = env.get('ATESTRA_PROXY_HEADER', 'X-Forwarded-Email')
        if self.mode not in ('alb', 'iap', 'easyauth', 'proxy', 'demo'): raise ValueError(f'unknown ATESTRA_AUTH {self.mode!r}')
        if self.mode == 'alb' and not (self.alb_arn and self.region): raise ValueError('alb mode needs ATESTRA_ALB_ARN and AWS_REGION')
        if self.mode == 'iap' and not self.iap_audience: raise ValueError('iap mode needs ATESTRA_IAP_AUDIENCE')
        if self.mode != 'demo' and not self.admins: raise ValueError('set ATESTRA_ADMINS to at least one admin email')

    @staticmethod
    def _list(v): return [x.strip().lower() for x in v.split(',') if x.strip()]

    @staticmethod
    def _matches(email, entries):
        return any(email == e or (e.startswith('@') and email.endswith(e)) for e in entries)

    def role(self, email):
        if self._matches(email, self.admins): return 'admin'
        if self._matches(email, self.auditors): return 'auditor'
        return None

    def identify(self, environ):
        """Returns (email, role). Raises Denied."""
        hdr = lambda name: environ.get('HTTP_' + name.upper().replace('-', '_'), '')
        if self.mode == 'demo': return 'demo@example.com', 'auditor'
        if self.mode == 'alb': email = self._alb(hdr('x-amzn-oidc-data'))
        elif self.mode == 'iap': email = self._iap(hdr('x-goog-iap-jwt-assertion'))
        elif self.mode == 'easyauth': email = hdr('x-ms-client-principal-name')
        else: email = hdr(self.proxy_header)
        email = (email or '').strip().lower()
        if not email or '@' not in email: raise Denied('no signed-in user; the console must sit behind your sign-in layer')
        role = self.role(email)
        if not role: raise Denied(f'{email} is not an Atestra admin or auditor')
        return email, role

    def _alb(self, token):
        if not token: raise Denied('no ALB identity token')
        def key_for(h):
            if h.get('signer') != self.alb_arn: raise Denied('identity token was not signed by this load balancer')
            kid = h.get('kid', '')
            if not kid or not all(c.isalnum() or c == '-' for c in kid): raise Denied('bad key id')
            pem = self.keys.get(('alb', kid), lambda: self.fetch(f'https://public-keys.auth.elb.{self.region}.amazonaws.com/{kid}'))
            return serialization.load_pem_public_key(pem)
        _, claims = verify_es256(token, key_for)
        return claims.get('email', '')

    def _iap(self, token):
        if not token: raise Denied('no IAP identity token')
        def key_for(h):
            jwks = self.keys.get(('iap', 'jwk'), lambda: json.loads(self.fetch(GOOGLE_IAP_JWK)))
            for k in jwks.get('keys', []):
                if k.get('kid') == h.get('kid') and k.get('crv') == 'P-256':
                    return ec.EllipticCurvePublicNumbers(int.from_bytes(_b64url(k['x']), 'big'), int.from_bytes(_b64url(k['y']), 'big'), ec.SECP256R1()).public_key()
            raise Denied('unknown IAP signing key')
        _, claims = verify_es256(token, key_for)
        if claims.get('iss') != 'https://cloud.google.com/iap': raise Denied('identity token not issued by IAP')
        if claims.get('aud') != self.iap_audience: raise Denied('identity token is for a different service')
        return claims.get('email', '')
