"""Organisation policy: checking it the way the plugin will read it, signing it, and keeping every
published version.

The published file is exactly what admins install at /Library/Application Support/Atestra/policy.json
or /etc/atestra/policy.json. The signature travels inside it under `_atestra_signature`. The plugin (1.4.0 and
later) checks it against the fingerprint pinned with ATESTRA_POLICY_KEY or policy-key.txt and fails
closed on a mismatch; `verify-policy` runs the same check offline. scripts/atestra.py keeps its own
copy of this check: change both together."""
import json, re, time

from .storage import Exists

from .crypto import b64, canonical, fingerprint, sha256_hex, verify

SIG_KEY = '_atestra_signature'
SIG_FORMAT = 'atestra-signed-policy-v1'
ALLOWED_KEYS = {'_comment', 'version', 'revoked', 'max_calls_per_session', 'rules', 'role'}
RULE_KEYS = {'tools', 'field', 'match', 'glob', 'decision', 'reason'}


def check(policy):
    """Returns a list of problems; empty means the plugin will apply every rule as written."""
    errs = []
    if not isinstance(policy, dict): return ['the policy must be a JSON object']
    for k in sorted(set(policy) - ALLOWED_KEYS - {SIG_KEY}): errs.append(f'unknown top-level key {k!r}')
    if not isinstance(policy.get('version'), str) or not policy.get('version', '').strip():
        errs.append('"version" must be a non-empty string; change it on every edit so receipts show which policy applied')
    if 'role' in policy and not (isinstance(policy['role'], str) and policy['role'].strip()):
        errs.append('"role" must be a role name from roles/catalog.json, or left out')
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
    """Every published version is a separate create-only object. Only versions signed by the
    organisation's policy key count; the newest of those is the current one. Anything else found
    under the policies folder is reported, never used."""
    NAME = re.compile(r'(\d{6,9})-[0-9TZ]+-[0-9a-f]{12}\.json')

    def __init__(self, store, prefix, anchor):
        self.store, self.prefix, self.anchor = store, prefix.rstrip('/') + '/policies/', anchor

    def _number(self, key):
        m = self.NAME.fullmatch(key.rsplit('/', 1)[-1])
        return int(m.group(1)) if m else None

    def history(self):
        """All policy objects, newest number first."""
        keys = [k for k, _ in self.store.list(self.prefix) if self._number(k) is not None]
        return sorted(keys, key=self._number, reverse=True)

    def load(self, key): return json.loads(self.store.get(key))

    def check_key(self, key):
        try: pol = self.load(key)
        except Exception: return None, False, 'unreadable'
        ok, why = verify_signed(pol, self.anchor.fingerprint()) if isinstance(pol, dict) else (False, 'not a policy object')
        return pol, ok, why

    def trusted(self):
        """[(key, policy)] signed by the organisation's key, newest first."""
        out = []
        for k in self.history():
            pol, ok, _ = self.check_key(k)
            if ok: out.append((k, pol))
        return out

    def current(self):
        t = self.trusted()
        return t[0] if t else (None, None)

    def untrusted(self): return [k for k in self.history() if not self.check_key(k)[1]]

    def publish(self, signed):
        """Numbered after the highest number present, so the order never depends on clocks; two admins
        publishing at once can't both take a number because objects are create-only."""
        sig = signed[SIG_KEY]
        body = json.dumps(signed, indent=2).encode() + b'\n'
        for _ in range(5):
            nums = [self._number(k) for k in self.history()]
            n = max(nums) + 1 if nums else 1
            key = f"{self.prefix}{n:06d}-{time.strftime('%Y%m%dT%H%M%SZ', time.gmtime(sig['signed_at']))}-{sig['policy_sha256'][:12]}.json"
            try:
                self.store.put(key, body)
                return key
            except Exists:
                continue
        raise RuntimeError('another admin is publishing; try again')
