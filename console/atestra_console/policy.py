"""Organisation policy: checking it the way the plugin will read it, signing it, and keeping every
published version.

The published file is exactly what admins install at /Library/Application Support/Atestra/policy.json
or /etc/atestra/policy.json. The signature travels inside it under `_atestra_signature`, a key the
plugin ignores today, so the same file works now and can be checked by `verify-policy` (and, later,
by the plugin itself) against the signing key fingerprint you pin."""
import json, re, time

from .storage import Exists

from .crypto import b64, canonical, fingerprint, sha256_hex, verify

SIG_KEY = '_atestra_signature'
SIG_FORMAT = 'atestra-signed-policy-v1'
ALLOWED_KEYS = {'_comment', 'version', 'revoked', 'max_calls_per_session', 'rules'}
RULE_KEYS = {'tools', 'field', 'match', 'glob', 'decision', 'reason'}


def check(policy):
    """Returns a list of problems; empty means the plugin will apply every rule as written."""
    errs = []
    if not isinstance(policy, dict): return ['the policy must be a JSON object']
    for k in sorted(set(policy) - ALLOWED_KEYS - {SIG_KEY}): errs.append(f'unknown top-level key {k!r}')
    if not isinstance(policy.get('version'), str) or not policy.get('version', '').strip():
        errs.append('"version" must be a non-empty string; change it on every edit so receipts show which policy applied')
    if 'revoked' in policy and not isinstance(policy['revoked'], bool): errs.append('"revoked" must be true or false')
    cap = policy.get('max_calls_per_session')
    if cap is not None and (not isinstance(cap, int) or isinstance(cap, bool) or cap < 1):
        errs.append('"max_calls_per_session" must be a whole number above 0, or left out')
    rules = policy.get('rules', [])
    if not isinstance(rules, list): return errs + ['"rules" must be a list']
    for i, r in enumerate(rules, 1):
        if not isinstance(r, dict): errs.append(f'rule {i} is not an object'); continue
        for k in sorted(set(r) - RULE_KEYS): errs.append(f'rule {i}: unknown key {k!r}')
        if r.get('decision') not in ('deny', 'ask'):
            errs.append(f'rule {i}: "decision" must be "deny" or "ask" (an organisation policy can never allow)')
        if 'match' not in r and 'glob' not in r: errs.append(f'rule {i}: needs "match" (a regex) or "glob" (a list of paths)')
        for k in ('tools', 'match'):
            if k in r:
                try:
                    if not isinstance(r[k], str): raise TypeError
                    re.compile(r[k])
                except (re.error, TypeError) as e:
                    errs.append(f'rule {i}: "{k}" is not a valid regular expression ({e if isinstance(e, re.error) else "not a string"})')
        if 'field' in r and not isinstance(r['field'], str): errs.append(f'rule {i}: "field" must be a string')
        if 'glob' in r and not (isinstance(r['glob'], list) and all(isinstance(g, str) for g in r['glob'])):
            errs.append(f'rule {i}: "glob" must be a list of strings')
        if not isinstance(r.get('reason'), str) or not r.get('reason'): errs.append(f'rule {i}: give a "reason"; users see it')
    return errs


def unsigned(policy): return {k: v for k, v in policy.items() if k != SIG_KEY}


def signed_payload(policy, sig):
    return {'format': SIG_FORMAT, 'policy_sha256': sha256_hex(canonical(unsigned(policy))),
            'signed_at': sig['signed_at'], 'signed_by': sig['signed_by'], 'key_fingerprint': sig['key_fingerprint']}


def sign(policy, signer, signed_by, now=None):
    policy = unsigned(policy)
    pub = signer.public_pem()
    sig = {'format': SIG_FORMAT, 'signed_at': int(now or time.time()), 'signed_by': signed_by,
           'key_fingerprint': fingerprint(pub), 'public_key': pub, 'policy_sha256': sha256_hex(canonical(policy))}
    sig['signature'] = b64(signer.sign(canonical(signed_payload(policy, sig))))
    return {**policy, SIG_KEY: sig}


def verify_signed(policy, expected_fingerprint=None):
    try:
        sig = policy[SIG_KEY]
        if sig.get('format') != SIG_FORMAT: return False, 'not an Atestra signed policy'
        fp = fingerprint(sig['public_key'])
        if fp != sig.get('key_fingerprint'): return False, 'signature names a different key'
        if expected_fingerprint and fp != expected_fingerprint.lower().replace(':', ''):
            return False, f'signed by key {fp[:16]}..., not the one you pinned'
        if sig.get('policy_sha256') != sha256_hex(canonical(unsigned(policy))): return False, 'policy was changed after signing'
        if not verify(sig['public_key'], signed_payload(policy, sig), sig['signature']): return False, 'signature invalid'
        return True, f"signed by {sig['signed_by']} with key {fp[:16]} at {time.strftime('%Y-%m-%d %H:%M UTC', time.gmtime(sig['signed_at']))}"
    except (KeyError, TypeError, ValueError, AttributeError) as e:
        return False, f'no valid signature ({type(e).__name__})'


class PolicyStore:
    """Every published version is a separate create-only object; the newest is the current one."""
    def __init__(self, store, prefix):
        self.store, self.prefix = store, prefix.rstrip('/') + '/policies/'

    def history(self):
        return sorted((k for k, _ in self.store.list(self.prefix) if re.fullmatch(r'\d{6}-[0-9TZ]+-[0-9a-f]{12}\.json', k.rsplit('/', 1)[-1])), reverse=True)

    def load(self, key): return json.loads(self.store.get(key))

    def current(self):
        h = self.history()
        return (h[0], self.load(h[0])) if h else (None, None)

    def publish(self, signed):
        """Versions are numbered so the order never depends on clocks; two admins publishing at once
        can't both take the same number because objects are create-only."""
        sig = signed[SIG_KEY]
        body = json.dumps(signed, indent=2).encode() + b'\n'
        for _ in range(5):
            h = self.history()
            n = int(h[0].rsplit('/', 1)[-1].split('-', 1)[0]) + 1 if h else 1
            key = f"{self.prefix}{n:06d}-{time.strftime('%Y%m%dT%H%M%SZ', time.gmtime(sig['signed_at']))}-{sig['policy_sha256'][:12]}.json"
            try:
                self.store.put(key, body)
                return key
            except Exists:
                continue
        raise RuntimeError('another admin is publishing; try again')
