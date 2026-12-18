#!/usr/bin/env python3
"""Atestra for Claude Code: sign, policy-check and receipt every tool call.

Open source (Apache-2.0). Each tool call Claude Code wants to make is
turned into a challenge-bound action, signed by the session's agent key, checked
by the gateway against a policy the agent is not allowed to edit, and recorded
as an ECDSA-signed, hash-linked receipt. After the tool runs, a second receipt
binds the SHA-256 of its result.

Honest limits: in this plugin the agent signer and the gateway run as the same
OS user on the same machine, with software keys. That demonstrates the protocol,
the policy and the audit chain; it is not an isolation boundary and makes no
hardware claim. Atestra never approves anything on its own: an ALLOWED decision
hands the call back to Claude Code's normal permission flow.
"""
import base64, fnmatch, hashlib, json, os, re, secrets, shlex, sqlite3, sys, time
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

VERSION = '1.4.2'
AUDIENCE = 'atestra-claude-code-v1'
ASSURANCE = 'software_demo_only'
CHALLENGE_TTL = 60

# ---------------------------------------------------------------- primitives

def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=True, allow_nan=False).encode()

def sha256_hex(data): return hashlib.sha256(data).hexdigest()
def b64(value): return base64.b64encode(value).decode('ascii')
def unb64(value): return base64.b64decode(value, validate=True)

def fingerprint(public):
    """SHA-256 of the DER SubjectPublicKeyInfo: the value to pin when verifying exports offline."""
    key = serialization.load_pem_public_key(public.encode()) if isinstance(public, str) else public
    return sha256_hex(key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo))

def public_pem(key):
    return key.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()

def sign(key, payload): return b64(key.sign(canonical(payload), ec.ECDSA(hashes.SHA256())))

def verify(public, payload, signature):
    try:
        key = serialization.load_pem_public_key(public.encode())
        if not isinstance(key, ec.EllipticCurvePublicKey) or not isinstance(key.curve, ec.SECP256R1):
            return False
        key.verify(unb64(signature), canonical(payload), ec.ECDSA(hashes.SHA256()))
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False

# ---------------------------------------------------------------- redaction
# Receipts keep a short human-readable summary of each call. Credentials that appear in a command
# are masked before anything is written; the full input is still bound by its SHA-256.
# In the pattern table below, a quoted value runs to its closing quote, skipping backslash-escaped quotes
# inside "...", and to the end of the text if the quote never closes.
_DQ = r'"(?:[^"\\]|\\[\s\S])*(?:"|$)'
_SQ = r"'[^']*(?:'|$)"
_Q = f'(?:{_DQ}|{_SQ})'
_REDACTIONS = [
    (re.compile(r'-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)', re.S), '[REDACTED PRIVATE KEY]'),
    (re.compile(r'(?i)\b(bearer|basic|token)\s+[A-Za-z0-9._~+/=-]{8,}'), r'\1 [REDACTED]'),
    (re.compile(r'(?i)((?:api[_-]?key|access[_-]?key|secret|token|passw(?:or)?d|pwd|auth|credential)[\w-]*["\']?\s*[=:]\s*)(?:' + _Q + r'|[^\s"\'&;|]{4,})'), r'\1[REDACTED]'),
    (re.compile(r'(?i)(--(?:password|token|api-key|secret)[= ]\s*)(?:' + _Q + r'|\S+)'), r'\1[REDACTED]'),
    (re.compile(r'\b(?:sk-[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|github_pat_\w{20,}|AKIA[0-9A-Z]{16}|xox[abprs]-[\w-]{10,}|glpat-[\w-]{20,}|AIza[\w-]{30,})'), '[REDACTED]'),
    (re.compile(r'(://[^/\s:@]+:)[^@\s]+@'), r'\1[REDACTED]@'),
    (re.compile(r'(\s(?:-u\s*|--user[= ]\s*)"(?:[^":\\]|\\[\s\S])*:)(?:[^"\\]|\\[\s\S])*'), r'\1[REDACTED]'),
    (re.compile(r"(\s(?:-u\s*|--user[= ]\s*)'[^':]*:)[^']*"), r'\1[REDACTED]'),
    (re.compile(r'(\s(?:-u\s*|--user[= ]\s*)["\']?[^\s:"\']+:)(?:' + _Q + r'|[^\s"\']+["\']?)'), r'\1[REDACTED]'),
    (re.compile(r'(\b(?:mysql\w*|mariadb\w*)\b[^|;&\n]*?\s-p)(?!\s)(?:' + _Q + r'|\S+)'), r'\1[REDACTED]'),
    (re.compile(r'(\bsshpass\s+-p\s*)(?:' + _Q + r'|\S+)'), r'\1[REDACTED]'),
    (re.compile(r'(?i)(PGPASSWORD=|MYSQL_PWD=)(?:' + _Q + r'|\S+)'), r'\1[REDACTED]'),
]

# Whole structures that the word pass could cut in half (a PEM block's opening line, a URL's "@") are
# masked on the original text first.
_PEM = _REDACTIONS[0][0]
_URL_USERINFO = re.compile(r'(\b[A-Za-z][\w+.-]*://[^/\s:@\'"]+:)(?:' + _Q.replace('|$', '') + r'|[^@\s\'"/])+@')
_URL_WORD = re.compile(r'^((?:[\w.-]+=|--[\w-]+=)?[A-Za-z][\w+.-]*://[^/:@\s]*:)(.*)@([^@]*)$', re.S)   # also right after NAME= or --flag=

_OPS = ' \t\r\n;&|()<>`'
_KEYNAME = re.compile(r'(?i)(?:api[_-]?key|access[_-]?key|secret|token|passw(?:or)?d|pwd|auth|credential)[\w-]*["\']?\s*$')
_KEYVAL = re.compile(r'(?i)^(.*?(?:api[_-]?key|access[_-]?key|secret|token|passw(?:or)?d|pwd|auth|credential)[\w-]*["\']?\s*[=:]\s*)(.*)$', re.S)
_FLAG_NEXT = {'--password', '--passwd', '--token', '--api-key', '--secret', '-u', '--user'}

def _shell_words(s):
    """Split text into words the way a POSIX shell does: quotes, backslash escapes and backslash-newline
    continuations (outside quotes and inside "..."). Yields (start, end, value) with the raw span. An
    unclosed quote runs to the end of the text, so whatever follows it is treated as part of that word."""
    i, n = 0, len(s)
    while i < n:
        c = s[i]
        if c in ' \t\r\n': i += 1; continue
        if c in _OPS: yield i, i + 1, c; i += 1; continue
        start, val = i, []
        while i < n and s[i] not in _OPS:
            c = s[i]
            if c == '\\':
                if i + 1 < n and s[i + 1] != '\n': val.append(s[i + 1])
                i += 2
            elif c == "'":
                j = s.find("'", i + 1); j = n if j < 0 else j
                val.append(s[i + 1:j]); i = j + 1
            elif c == '"':
                i += 1
                while i < n and s[i] != '"':
                    if s[i] == '\\' and i + 1 < n:
                        if s[i + 1] == '\n': i += 2; continue
                        if s[i + 1] in '"\\$`': val.append(s[i + 1]); i += 2; continue
                    val.append(s[i]); i += 1
                i += 1
            else:
                val.append(c); i += 1
        yield start, min(i, n), ''.join(val)

def _mask_words(text):
    """Mask credentials argument by argument, after splitting the text as the shell would, so quoting,
    escapes and line breaks can't move where a password starts or ends."""
    words = list(_shell_words(text))
    out, last, ctx = [], 0, set()
    for k, (a, b, v) in enumerate(words):
        prev = words[k - 1][2] if k else ''
        prev2 = words[k - 2][2] if k > 1 else ''
        base = v.rsplit('/', 1)[-1].lower()
        if re.match(r'(?:mysql|mariadb)\w*$', base): ctx.add('mysql')
        if base == 'sshpass': ctx.add('sshpass')
        rep = None
        if prev.lower() in _FLAG_NEXT or (prev == '-p' and ctx & {'sshpass'}) \
                or (prev.lower() in ('bearer', 'basic', 'token') and len(v) >= 8) or (prev in ('=', ':') and _KEYNAME.search(prev2)) \
                or (prev[-1:] in ('=', ':') and _KEYNAME.search(prev[:-1])):
            if prev.lower() in ('-u', '--user'):
                if ':' in v: rep = v.split(':', 1)[0] + ':[REDACTED]'
            else: rep = '[REDACTED]'
        elif re.match(r'(?i)--(?:user)=', v) and ':' in v: rep = v.split(':', 1)[0] + ':[REDACTED]'
        elif ctx & {'mysql', 'sshpass'} and v.startswith('-p') and len(v) > 2: rep = '-p[REDACTED]'
        elif v.startswith('-u') and ':' in v and len(v) > 2: rep = v.split(':', 1)[0] + ':[REDACTED]'
        else:
            m, u = _KEYVAL.match(v), _URL_WORD.match(v)
            if m and m.group(2) and (not u or '://' not in m.group(1)):
                rep = m.group(1) + '[REDACTED]'      # a secret label before any URL: the whole value, URL included
            elif u:  # the whole password in https://user:password@host, whatever it contains
                m = _KEYVAL.match(u.group(3))
                rep = u.group(1) + '[REDACTED]@' + (m.group(1) + '[REDACTED]' if m and m.group(2) else u.group(3))
        if rep is not None:
            out.append(text[last:a]); out.append(rep); last = b
    out.append(text[last:])
    return ''.join(out)

def redact(text):
    text = str(text)
    # First by shell argument (exact boundaries), then the pattern table over the result for anything
    # that isn't a shell command (JSON, error output, PEM blocks, tokens with a known format). Each
    # pass can only mask more.
    text = _PEM.sub('[REDACTED PRIVATE KEY]', text)
    text = _URL_USERINFO.sub(r'\1[REDACTED]@', text)
    text = _mask_words(text)
    text = re.sub(r'(?<!\\)((?:\\\\)*)\\\r?\n', r'\1', text)
    for pattern, repl in _REDACTIONS: text = pattern.sub(repl, text)
    return text

# ---------------------------------------------------------------- storage

def data_dir():
    d = os.environ.get('CLAUDE_PLUGIN_DATA') or os.path.join(Path.home(), '.atestra')
    p = Path(d).expanduser().resolve()
    p.mkdir(parents=True, exist_ok=True)
    try: os.chmod(p, 0o700)
    except OSError: pass
    return p

def load_or_create_key(path):
    if path.exists():
        return serialization.load_pem_private_key(path.read_bytes(), password=None)
    key = ec.generate_private_key(ec.SECP256R1())
    pem = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
    # Parallel tool calls can race to create the same key: write a private temp file, then
    # link it into place atomically. The loser of the race loads the winner's key.
    tmp = path.with_name(f'.{path.name}.{os.getpid()}.{secrets.token_hex(4)}')
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, 'wb') as f: f.write(pem)
    try:
        os.link(tmp, path)
    except FileExistsError:
        return serialization.load_pem_private_key(path.read_bytes(), password=None)
    finally:
        os.unlink(tmp)
    return key

DEFAULT_POLICY = {
    "_comment": "Atestra policy. Rules run top to bottom; the first deny wins, then the first ask. "
                "'tools' is a regex on the tool name, 'field' a key of the tool input, 'match' a regex "
                "(or 'glob' a path glob). Atestra can only deny or ask; it never auto-approves.",
    "revoked": False,
    "max_calls_per_session": 500,
    "rules": [
        {"tools": "^Bash$", "field": "command", "match": r"\brm\s+(?:-\S+\s+)+(?:/|~/?|\$HOME/?|\$\{HOME\}/?)\*?(?:\s|;|&|\||$)",
         "decision": "deny", "reason": "recursive delete of root or home directory"},
        {"tools": "^Bash$", "field": "command", "match": r"(curl|wget)[^|;&]*\|\s*(sudo\s+)?(ba|z)?sh\b",
         "decision": "deny", "reason": "piping a download straight into a shell"},
        {"tools": "^Bash$", "field": "command", "match": r"\bgit\s+push\b.*(--force\b|-f\b|--force-with-lease)",
         "decision": "deny", "reason": "force push"},
        {"tools": "^Bash$", "field": "command", "match": r"\b(mkfs|dd\s+if=.*\s+of=/dev/)",
         "decision": "deny", "reason": "raw disk write"},
        {"tools": "^Bash$", "field": "command", "match": r"\b(git\s+push|npm\s+publish|cargo\s+publish|twine\s+upload|terraform\s+(apply|destroy)|kubectl\s+(apply|delete)|vercel\s+(deploy\s+)?--prod)\b",
         "decision": "ask", "reason": "publishes or changes something outside this machine"},
        {"tools": "^Bash$", "field": "command", "match": r">>?\s*\S*(\.env(\.\S+)?|\.pem|/\.ssh/\S+|/\.aws/credentials)(\s|$)",
         "decision": "deny", "reason": "shell write to a secrets or credentials file"},
        {"tools": "^Bash$", "field": "command", "match": r"\btee\b[^;&|\n]*\s[\"']?(?:\S*/)?(?:\.env(?:\.[\w-]+)?|[^\s/]+\.pem|\.ssh(?:/\S*)?|\.aws/credentials)[\"']?(?=\s|$|[;&|<>])",
         "decision": "deny", "reason": "shell write to a secrets or credentials file"},
        {"tools": "^Bash$", "field": "command", "match": r"\b(?:cp|mv|install|ln)\b[^;&|\n]*\s[\"']?(?:\S*/)?(?:\.env(?:\.[\w-]+)?|[^\s/]+\.pem|\.ssh(?:/\S*)?|\.aws/credentials)[\"']?\s*(?=$|[;&|\n])",
         "decision": "deny", "reason": "shell write to a secrets or credentials file"},
        {"tools": "^Bash$", "field": "command", "match": r"(\.ssh/id_|\.aws/credentials)",
         "decision": "ask", "reason": "touches a private key or cloud credential"},
        {"tools": "^(Write|Edit|MultiEdit|NotebookEdit)$", "field": "file_path", "glob": ["*/.env", "*/.env.*", "*.pem", "*/id_rsa*", "*/id_ed25519*", "*/.ssh/*", "*/.aws/credentials"],
         "decision": "deny", "reason": "writes to a secrets or credentials file"},
        {"tools": "^(Read)$", "field": "file_path", "glob": ["*/.ssh/id_*", "*/.aws/credentials"],
         "decision": "ask", "reason": "reads a private key or cloud credential"},
    ],
}

# An organisation policy, installed by an administrator (for example by MDM) in a folder users can't
# write, applies on top of the user's policy. It can only tighten: its rules come first, its kill switch
# wins, and the lower call cap applies. See admin/README.md.
ORG_POLICY_PATHS = ['/Library/Application Support/Atestra/policy.json', '/etc/atestra/policy.json']

def org_policy_path():
    # A file an administrator installed always wins; the environment override is only for machines
    # without one (testing, or a user trying out a template), so a user can't swap the admin's policy out.
    for c in ORG_POLICY_PATHS:
        if Path(c).exists(): return Path(c)
    override = os.environ.get('ATESTRA_ORG_POLICY')
    return Path(override) if override else None

# A signed organisation policy (published by the admin console) carries its signature in
# `_atestra_signature`. An admin pins the console's policy-key fingerprint with ATESTRA_POLICY_KEY in
# managed settings, or in policy-key.txt next to the installed policy. With a pin, only a policy that
# key signed applies; anything else fails closed. Each pin can only add a requirement.
POLICY_SIG_KEY = '_atestra_signature'
POLICY_SIG_FORMAT = 'atestra-signed-policy-v1'
POLICY_PRESETS = ('recommended', 'strict')
PLUGIN_ROOT = Path(__file__).resolve().parent.parent

def _fp(value): return re.sub(r'[\s:]', '', str(value)).lower()

def policy_key_pins():
    """(pins, problem): the policy-key fingerprints the admin pinned. A pin that is set but unreadable or
    malformed is a problem, never ignored, so a typo can't quietly switch signature checks off."""
    pins, raw = set(), []
    env = (os.environ.get('ATESTRA_POLICY_KEY') or '').strip()
    if env: raw.append(('ATESTRA_POLICY_KEY', env))
    for c in ORG_POLICY_PATHS:
        f = Path(c).with_name('policy-key.txt')
        try:
            if f.is_file(): raw.append((str(f), (f.read_text().split() or [''])[0]))
        except OSError as e:
            return pins, f'pinned policy key file {f} could not be read ({type(e).__name__})'
    for where, v in raw:
        if not re.fullmatch(r'[0-9a-f]{64}', _fp(v)):
            return pins, f'pinned policy key in {where} is not a SHA-256 fingerprint (64 hex characters)'
        pins.add(_fp(v))
    return pins, None

def verify_policy_signature(policy, pins=()):
    """(True|False|None, info, fingerprint). None means the policy carries no signature. Mirrors the
    console's verify_signed (console/atestra_console/policy.py), kept separate on purpose."""
    if POLICY_SIG_KEY not in policy: return None, 'not signed', None
    sig = policy[POLICY_SIG_KEY]
    try:
        if not isinstance(sig, dict) or sig.get('format') != POLICY_SIG_FORMAT: return False, 'not an Atestra signed policy', None
        fp = fingerprint(sig['public_key'])
        if fp != sig.get('key_fingerprint'): return False, 'signature names a different key', fp
        other = sorted(p for p in pins if p != fp)
        if other: return False, f'signed by key {fp[:16]}, not the pinned key {other[0][:16]}', fp
        body = {k: v for k, v in policy.items() if k != POLICY_SIG_KEY}
        if sig.get('policy_sha256') != sha256_hex(canonical(body)): return False, 'policy was changed after signing', fp
        payload = {'format': POLICY_SIG_FORMAT, 'policy_sha256': sig['policy_sha256'], 'signed_at': sig['signed_at'],
                   'signed_by': sig['signed_by'], 'key_fingerprint': sig['key_fingerprint']}
        if not verify(sig['public_key'], payload, sig['signature']): return False, 'signature invalid', fp
        when = datetime.fromtimestamp(int(sig['signed_at']), timezone.utc).strftime('%Y-%m-%d %H:%M UTC')
        return True, f"signed by {sig['signed_by']} with key {fp[:16]} at {when}" + ('' if pins else ' (key not pinned)'), fp
    except (KeyError, TypeError, ValueError, AttributeError, OverflowError, OSError) as e:
        return False, f'no valid signature ({type(e).__name__})', None

def _note(policy, key, msg):
    """Adds to a list-valued marker: several things can be wrong at once and every one should show."""
    return {**policy, key: policy.get(key, []) + [msg]}

def _tighten(policy, extra):
    """Adds another policy on top: its deny/ask rules first, either kill switch wins, the lower cap applies."""
    rules = [r for r in extra.get('rules', []) if isinstance(r, dict) and r.get('decision') in ('deny', 'ask')]
    caps = [c for c in (policy.get('max_calls_per_session'), extra.get('max_calls_per_session')) if isinstance(c, int) and not isinstance(c, bool)]
    return {**policy, 'rules': rules + policy.get('rules', []),
            'revoked': bool(policy.get('revoked')) or bool(extra.get('revoked')),
            'max_calls_per_session': min(caps) if caps else None}

def merge_org_policy(policy):
    pins, pin_problem = policy_key_pins()
    if pin_problem: return _note(policy, '_org_fail', pin_problem)
    path = org_policy_path()
    if not path or not path.exists():
        if pins:  # the admin expects a signed policy that hasn't arrived yet: a person decides until it does
            return _note(policy, '_org_error', 'a policy signing key is pinned but no organisation policy is installed')
        return policy
    try:
        raw = path.read_bytes()
        org = json.loads(raw)
        if not isinstance(org, dict) or not isinstance(org.get('rules', []), list): raise ValueError('not a policy object')
    except (ValueError, OSError) as e:
        msg = f'organisation policy {path} could not be read ({type(e).__name__})'
        # A broken organisation policy must not silently fall back to the user's own. With a pinned key
        # it fails closed; without one a person decides every call.
        return _note(policy, '_org_fail' if pins else '_org_error', msg)
    ok, info, fp = verify_policy_signature(org, pins)
    if ok is False or (ok is None and pins):
        return {**_note(policy, '_org_fail', f'organisation policy {path} failed its signature check: {info}'), '_org_policy': str(path)}
    out = {**_tighten(policy, org), '_org_policy': str(path), '_org_policy_sha256': sha256_hex(raw),
           '_org_signature': info if ok else 'unsigned'}
    if ok: out['_org_key'] = fp
    if isinstance(org.get('version'), str): out['_org_version'] = org['version']
    # A per-role org file (from orgmap.py settings) names its role, so MDM-deployed roles show in receipts too.
    if isinstance(org.get('role'), str) and org['role'].strip(): out['_org_role'] = org['role'].strip()
    return out

def apply_preset(policy):
    """ATESTRA_POLICY_PRESET (recommended or strict), set in managed settings, adds that shipped organisation
    policy on top, so an admin with no MDM still gets organisation rules. Only ever tightens."""
    name = (os.environ.get('ATESTRA_POLICY_PRESET') or '').strip().lower()
    if not name or name in ('none', 'off'): return policy
    if name not in POLICY_PRESETS:
        return _note(policy, '_org_error', f'ATESTRA_POLICY_PRESET {name!r} is not one of {", ".join(POLICY_PRESETS)}')
    path = PLUGIN_ROOT / 'admin' / f'atestra-org-policy.{name}.json'
    try:
        preset = json.loads(path.read_text())
        if not isinstance(preset, dict) or not isinstance(preset.get('rules', []), list): raise ValueError('not a policy object')
    except (ValueError, OSError) as e:
        return _note(policy, '_org_error', f'policy preset {name!r} could not be read ({type(e).__name__})')
    return {**_tighten(policy, preset), '_preset': name}

def org_settings():
    """ATESTRA_ORG and ATESTRA_CONSOLE_URL from managed settings: labels only, never affect decisions."""
    org = re.sub(r'[\x00-\x1f\x7f]', '', os.environ.get('ATESTRA_ORG') or '').strip()[:64]
    url = (os.environ.get('ATESTRA_CONSOLE_URL') or '').strip()
    if not re.fullmatch(r'https://[A-Za-z0-9.-]+(:\d+)?(/[A-Za-z0-9._~/%-]*)?', url) or len(url) > 200: url = ''
    return {'org': org or None, 'console_url': url.rstrip('/') or None}

def load_policy(d):
    p = d / 'policy.json'
    if not p.exists():
        p.write_text(json.dumps(DEFAULT_POLICY, indent=2) + '\n')
        os.chmod(p, 0o600)
    policy = json.loads(p.read_text())
    # A project may add restrictions in .claude/atestra.json; it can never loosen the user's policy.
    proj = Path(os.environ.get('CLAUDE_PROJECT_DIR') or os.getcwd()) / '.claude' / 'atestra.json'
    if proj.is_file():
        try:
            extra = json.loads(proj.read_text())
            rules = [r for r in extra.get('rules', []) if r.get('decision') in ('deny', 'ask')]
            policy = {**policy, 'rules': rules + policy.get('rules', [])}
        except (ValueError, OSError):
            pass
    return apply_role(apply_preset(merge_org_policy(policy)))

def apply_role(policy):
    """ATESTRA_ROLE, set per IdP group by the admin's managed settings, adds that role's deny/ask rules.
    Unset means a personal install: no role. An unknown role or an unreadable catalog fails closed."""
    role = (os.environ.get('ATESTRA_ROLE') or '').strip()
    org_role = policy.pop('_org_role', None)
    if org_role and not role:
        return {**policy, 'role': org_role}  # the org file already carries the role's rules
    if not role: return policy
    if org_role and org_role != role:
        # The environment must never pick a looser role than the one the admin installed: a person decides.
        return {**policy, 'role': f'conflict:{org_role}|{role}', 'rules': [
            {'tools': '.*', 'match': '.', 'decision': 'ask',
             'reason': f'ATESTRA_ROLE {role!r} differs from the installed organisation policy role {org_role!r}, so a person must decide'}]
            + policy.get('rules', [])}
    try:
        import importlib.util  # load by path, so nothing earlier on sys.path can stand in for it
        spec = importlib.util.spec_from_file_location('atestra_orgmap', Path(__file__).resolve().parent / 'orgmap.py')
        orgmap = importlib.util.module_from_spec(spec); spec.loader.exec_module(orgmap)
        rules = orgmap.role_rules(orgmap.load_catalog(), role)
    except Exception as e:  # unknown role, missing or broken catalog: a person decides every call
        rules = [{'tools': '.*', 'match': '.', 'decision': 'ask', 'reason': f'Atestra role {role!r} could not be loaded ({type(e).__name__}), so a person must decide'}]
    return {**policy, 'role': role, 'rules': rules + policy.get('rules', [])}

class Store:
    def __init__(self, d):
        self.path = str(d / 'atestra.db')
        with closing(sqlite3.connect(self.path, timeout=10)) as db, db:
            db.execute('PRAGMA journal_mode=WAL')
            db.executescript('''
            CREATE TABLE IF NOT EXISTS agents (id TEXT PRIMARY KEY, public_key TEXT, active INTEGER, assurance TEXT, created INTEGER);
            CREATE TABLE IF NOT EXISTS challenges (nonce TEXT PRIMARY KEY, agent TEXT, expiry INTEGER, used INTEGER DEFAULT 0);
            CREATE TABLE IF NOT EXISTS receipts (seq INTEGER PRIMARY KEY, session TEXT, tool_use_id TEXT, kind TEXT, decision TEXT, tool TEXT, body TEXT, signature TEXT);
            CREATE INDEX IF NOT EXISTS receipts_session ON receipts(session);''')
        try: os.chmod(self.path, 0o600)
        except OSError: pass

    def connect(self): return closing(sqlite3.connect(self.path, timeout=10, isolation_level=None))

# ---------------------------------------------------------------- built-in guard
# These checks run before the user's policy and cannot be removed by editing it. They keep the agent
# away from Atestra's keys, receipts and code, and stop it from switching Atestra off. They match
# text, so they are a guardrail against mistakes and casual tampering, not an isolation boundary.
READ_ONLY_TOOLS = {'Read', 'Glob', 'LS', 'NotebookRead'}
_CONFIG_PATH = re.compile(r'(?i)(?:^|/)(?:\.claude/settings(?:\.local)?\.json|\.claude\.json|\.claude/atestra\.json|managed-settings\.json|atestra/policy\.json)$')
_CONFIG_SHELL = re.compile(r'(?i)(disableAllHooks|enabledPlugins|allowManagedHooksOnly|\.claude/settings[\w.-]*\.json|\.claude\.json\b'
                           r'|\.claude/atestra\.json|application support/atestra|/etc/atestra\b|ATESTRA_(?:ORG_POLICY|POLICY_KEY|POLICY_PRESET)\b|\bclaude\s+plugins?\s+(?:disable|uninstall|remove|rm|marketplace\s+remove)\b|\.claude/plugins\b)')
_KEY_FILE = re.compile(r'(?i)\.(?:pem|key)\b|/(?:pki|agents)(?:/|"|$)|delivery-secrets')

# Where Claude Code keeps plugin secrets (Atestra's report and backup credentials among them) and its own tokens.
_CRED_STORE = re.compile(r'(?i)\.claude/\.credentials\.json|\bsecurity\s+(?:find-(?:generic|internet)-password|dump-keychain|export)\b')
# An admin may put Atestra's report credentials in managed settings.
_MANAGED = re.compile(r'(?i)managed-settings(?:\.d)?\b|application\s+support/claudecode\b|/etc/claude-code\b|\\program files\\claudecode\b')

def protected_spellings(d):
    """Ways a command can name the data folder (and the installed plugin): absolute, ~, $HOME, relative to home."""
    out = set()
    roots = [d, os.environ.get('CLAUDE_PLUGIN_DATA'), os.environ.get('CLAUDE_PLUGIN_ROOT')]
    homes = {str(Path.home()).rstrip('/'), str(Path.home().resolve()).rstrip('/')}
    for r in filter(None, roots):
        for form in {str(r).rstrip('/'), str(Path(r).resolve()).rstrip('/')}:
            out.add(form)
            for h in homes:
                if form.startswith(h + '/'):
                    rel = form[len(h) + 1:]
                    out |= {rel, '~/' + rel, '$HOME/' + rel, '${HOME}/' + rel}
    return {o.lower() for o in out if len(o) > 3}

_SAFE_CMDS = '(?:audit|verify|export|verify-export|policy|status|status-json|delivery-status|update-check)'
_SAFE_CLI = re.compile(r'^[ \t]*(?:sh|bash)[ \t]+"?([^"\s;&|`$()<>*?]+)/scripts/run\.sh"?[ \t]+' + _SAFE_CMDS +
                       r'((?:[ \t]+(?:"[^"\r\n;&|`$()<>*?]*"|[^\s"\'\\;&|`$()<>*?]+))*)[ \t]*$')

# Sends the log to destinations the user configured. Allowed to name Atestra's folders, but a person approves it.
_SEND_CLI = re.compile(_SAFE_CLI.pattern.replace(_SAFE_CMDS, '(?:delivery-now|delivery-request)', 1))
assert '(?:delivery-now|delivery-request)' in _SEND_CLI.pattern

def is_read_only_cli(cmd, pattern=_SAFE_CLI):
    """Atestra's own read-only commands (what the /atestra skills run) may name its folders."""
    if not isinstance(cmd, str) or '\n' in cmd or '\r' in cmd: return False
    m = pattern.match(cmd)
    if not m: return False
    root = os.environ.get('CLAUDE_PLUGIN_ROOT')
    if not root or os.path.realpath(os.path.expanduser(m.group(1))) != os.path.realpath(root): return False
    if re.search(r'[{}\\]', m.group(2)): return False   # brace expansion or escapes could rewrite the arguments
    try: rest = shlex.split(m.group(2))                # read the arguments the way the shell will
    except ValueError: return False
    if '--data' in rest:  # run.sh trusts --data for its venv, so only the real data folder may be named
        i = rest.index('--data')
        if i + 1 >= len(rest) or os.path.realpath(os.path.expanduser(rest[i + 1])) != str(data_dir()): return False
    return True

def protected_targets(d):
    """Absolute, lower-case paths of the data folder and installed plugin, for glob matching."""
    out = set()
    for r in filter(None, [d, os.environ.get('CLAUDE_PLUGIN_DATA'), os.environ.get('CLAUDE_PLUGIN_ROOT')]):
        out |= {str(r).rstrip('/').lower(), str(Path(r).resolve()).rstrip('/').lower()}
    return out

_DESTRUCTIVE = re.compile(r'\b(rm|mv|chmod|chown|shred|truncate|unlink|rsync)\b|-delete\b|>')

def _seg_match(name, pattern):
    """fnmatch for one path segment, with the shell's rule that a wildcard doesn't match a leading dot."""
    if name.startswith('.') and not pattern.startswith('.'): return False
    return fnmatch.fnmatchcase(name, pattern)

_BRACE_BUDGET = 65536   # characters of brace-expanded command text the glob check will build

def _glob_names(command, targets, cwd=None):
    """'deny' if a glob in a shell command could match a target folder or something inside it, 'ask' if it
    could match a folder that holds one (only for destructive commands), else None."""
    homes = {str(Path.home()).rstrip('/').lower(), str(Path.home().resolve()).rstrip('/').lower()}
    text = re.sub(r'[\'"]', '', command.lower().replace('\\\n', ' '))
    if not re.search(r'[*?\[]', text): return None   # brace expansion never adds a wildcard
    brace = re.compile(r'(\S*?)\{([^{}\s]*,[^{}\s]*)\}(\S*)')   # expand simple {a,b} the way the shell would
    for _ in range(8):
        # Work out how long the expansion would be before building it: nested or repeated brace groups
        # multiply, so past a fixed budget a person decides instead of the guard allocating the result.
        grow = sum((m.group(2).count(',') + 1) * (len(m.group(1)) + len(m.group(3)) + 1) + len(m.group(2)) - len(m.group(0))
                   for m in brace.finditer(text))
        if len(text) + grow > _BRACE_BUDGET: return 'ask'
        new = brace.sub(lambda m: ' '.join(m.group(1) + alt + m.group(3) for alt in m.group(2).split(',')), text)
        if new == text: break
        text = new
    tokens = [t for t in re.split(r'[\s;&|<>(){}=,:`]+', text) if t]
    has_glob = any(re.search(r'[*?\[]', t) for t in tokens)
    if not has_glob: return None
    if len(tokens) > 4096: return 'ask'   # too long to follow every `cd`: a person decides
    # Follow `cd DIR` conservatively. A cd may run in a subshell, after `||`, or inside `bash -c`, so an
    # earlier directory stays possible: keep every directory the command could be in, not just the last.
    possible = {os.path.normpath(cwd).lower()} if cwd else set()
    unknown = False
    for i, t in enumerate(tokens):
        if t not in ('cd', 'pushd', 'popd'): continue
        possible |= homes                       # a bare `cd` goes home
        nxt = tokens[i + 1] if i + 1 < len(tokens) and t != 'popd' else ''
        for h in ('${home}', '$home', '~'):
            if nxt == h or nxt.startswith(h + '/'): nxt = next(iter(homes)) + nxt[len(h):]
        if t == 'popd' or nxt.startswith(('$', '-')): unknown = True; continue
        if nxt.startswith('/'): possible.add(os.path.normpath(nxt))
        else: possible |= {os.path.normpath(c + '/' + nxt) for c in possible}
        if len(possible) > 64: return 'ask'
    bases = possible
    verdict = None
    for tok in tokens:
        if not re.search(r'[*?\[]', tok): continue
        variants = set()
        for h in ('${home}', '$home', '~'):
            if tok == h or tok.startswith(h + '/'): variants = {home + tok[len(h):] for home in homes}
        if not variants:
            if not tok.startswith('/') and unknown and _DESTRUCTIVE.search(text): verdict = 'ask'
            variants = {tok} if tok.startswith('/') else {b + '/' + tok for b in bases}
        for v in variants:
            psegs = [x for x in os.path.normpath(v).split('/') if x and x != '.']   # resolve ../ like the shell
            for target in targets:
                tsegs = [x for x in target.split('/') if x]
                n = min(len(psegs), len(tsegs))
                if n < 1 or not all(_seg_match(tsegs[k], psegs[k]) for k in range(n)): continue
                if len(psegs) >= len(tsegs): return 'deny'
                if re.search(r'[*?\[]', psegs[n - 1]) and _DESTRUCTIVE.search(text): verdict = 'ask'
    return verdict

# Files that hold credentials Atestra's delivery uses. Claude's tools must not read them by any route: a literal
# path, a bare file name after `cd`, a shell wildcard, or a recursive search of a folder above them.
_CRED_NAME = re.compile(r'(?i)(?<![\w-])\.credentials\.json\b')
_RECURSIVE = re.compile(r'(?i)\b(?:grep|egrep|fgrep)\b[^;&|\n]*\s-(?:\w*[rR]\w*|-recursive|-dereference-recursive)\b'
                        r'|\b(?:rg|ag|ack|ripgrep)\b|\bfind\b[^;&|\n]*-(?:exec|execdir|ok|print0|fprint)\b|\bfind\b[^;&|\n]*\|\s*xargs\b'
                        r'|\b(?:tar|zip|7z|rsync|scp)\b|\bcp\s+-\w*[rRa]|\bcat\b[^;&|\n]*\*\*')
_MANAGED_PATHS = ['/library/application support/claudecode/managed-settings.json', '/library/application support/claudecode/managed-settings.d',
                  '/etc/claude-code/managed-settings.json', '/etc/claude-code/managed-settings.d']

def _path_aliases(p):
    """Lower-case spellings of one path: as given, with links resolved, and under the home folder as $HOME spells it.
    A home reached through a link (macOS /var -> /private/var) must not hide a target from a command that names ~."""
    p = str(p)
    home, real_home = str(Path.home()).rstrip('/'), str(Path.home().resolve()).rstrip('/')
    out = {p, os.path.realpath(p)}
    for q in list(out):
        if home != real_home and (q == real_home or q.startswith(real_home + '/')): out.add(home + q[len(real_home):])
    return {q.rstrip('/').lower() or '/' for q in out}

def secret_targets(d):
    """(lower-case absolute path, verdict, reason) for each credential file to keep Claude's tools away from."""
    out = [(a, 'deny', "touches Atestra's backup and report credentials") for a in _path_aliases(d / 'delivery-secrets.json')]
    for c in {os.environ.get('CLAUDE_CONFIG_DIR') or '', str(Path.home() / '.claude')}:
        if c: out += [(a, 'deny', "reads Claude Code's credential store, which holds plugin secrets such as Atestra's report credentials")
                      for a in _path_aliases(Path(c).expanduser() / '.credentials.json')]
    if any(k.startswith('CLAUDE_PLUGIN_OPTION_') for k in os.environ):
        out += [(m, 'ask', "reads or changes managed settings, which may hold Atestra's report credentials") for m in _MANAGED_PATHS]
    return out

def _expand(tok, cwd):
    homes = [str(Path.home())]
    for h in ('${home}', '$home', '~'):
        if tok.lower() == h or tok.lower().startswith(h + '/'): return os.path.normpath(homes[0] + tok[len(h):]).lower()
    if tok.startswith('/'): return os.path.normpath(tok).lower()
    return os.path.normpath(os.path.join(cwd, tok)).lower() if cwd else None

def _unglob(path):
    """A path with a wildcard reads whatever it matches, so treat it as the folder above the first wildcard."""
    if not path: return path
    parts = path.split('/')
    for i, part in enumerate(parts):
        if re.search(r'[*?\[{]', part): return '/'.join(parts[:i]) or '/'
    return path

def _covers(scope, target):
    """True if a recursive read of `scope` reaches `target` (scope is the target or a folder above it)."""
    return bool(scope) and (target == scope or target.startswith(scope.rstrip('/') + '/'))

def _search_scopes(tool, args, cwd):
    """Folders a tool call reads recursively: the Grep tool's path (or the working folder), or the folders a
    recursive shell command (grep -r, rg, find -exec, tar, cp -r, ...) is pointed at, followed through `cd`."""
    if tool == 'Grep':
        p = args.get('path')
        return {_unglob(_expand(p, cwd)) if isinstance(p, str) and p else (os.path.normpath(cwd).lower() if cwd else None)} - {None}
    cmd = args.get('command')
    if tool != 'Bash' or not isinstance(cmd, str) or not _RECURSIVE.search(cmd): return set()
    scopes, cur = set(), cwd
    flat = re.sub(r'[\'"]', '', cmd)
    flat = re.sub(r'\bcd(?=\s*(?:$|[;&|)\n]))', 'cd ~', flat)    # a bare `cd` goes home
    flat = re.sub(r'\bcd\s+-(?=\s|$|[;&|)])', 'cd /', flat)     # `cd -` goes somewhere unknown: assume anywhere
    toks = [t for t in re.split(r'[\s;&|<>()`]+', flat) if t]
    for i, t in enumerate(toks[:4096]):
        if t == 'cd' and i + 1 < len(toks):
            cur = _unglob(_expand(toks[i + 1], cur)) or cur
        elif re.match(r'^(?:/|~|\$\{?home\}?|\.\.?(?:/|$))', t, re.I):
            scopes.add(_unglob(_expand(t, cur)))
    if cur: scopes.add(os.path.normpath(cur).lower())   # a search with no folder named reads the current one
    return scopes - {None}

def guard(tool, args, d, cwd=None):
    deny, ask = [], []
    if tool == 'Bash' and is_read_only_cli(args.get('command')):
        return deny, ask
    if tool == 'Bash' and is_read_only_cli(args.get('command'), _SEND_CLI):
        return deny, ['sends the receipt log to your configured backup and email destinations']
    blob = json.dumps(args, ensure_ascii=False).lower().replace('\\\\', '\\').replace('\\/', '/')
    # Shell quoting can split a path ('.ate''stra'), so also look at the text with quotes and backslashes removed.
    flat = re.sub(r'[\'"\\]', '', blob)
    names_us = any(sp in blob or sp in flat for sp in protected_spellings(d))
    # A glob in a shell command can name the folder without spelling it (~/.ates*, ~/.*tra, cd ~ && rm -r .a*).
    glob_hit = None
    if tool == 'Bash' and isinstance(args.get('command'), str):
        glob_hit = _glob_names(args['command'], protected_targets(d), cwd)
        if glob_hit == 'deny': names_us = True
    base = d.name.lower()
    if base.startswith(('atestra', '.atestra')) and re.search(r'(?<![\w.-])' + re.escape(base) + r'(?![\w-])', blob):
        names_us = True
    plugin_data = 'plugins/data' in flat
    # Only where a tool reads or runs something: a file path, a search path or a shell command (not text being written).
    where = ' '.join(v for v in (args.get('file_path'), args.get('path'), args.get('command')) if isinstance(v, str))
    where_flat = re.sub(r'[\'"\\]', '', where)
    targets = secret_targets(d)
    if 'delivery-secrets' in where_flat.lower():   # any spelling of the path: relative, ~, $HOME, split by quotes
        deny.append("touches Atestra's backup and report credentials")
    if _CRED_STORE.search(where) or _CRED_STORE.search(where_flat) or _CRED_NAME.search(where_flat):
        deny.append("reads Claude Code's credential store, which holds plugin secrets such as Atestra's report credentials")
    if _MANAGED.search(where_flat) and any(k.startswith('CLAUDE_PLUGIN_OPTION_') for k in os.environ):
        ask.append("reads or changes managed settings, which may hold Atestra's report credentials")
    if tool == 'Bash' and isinstance(args.get('command'), str):
        for target, verdict, reason in targets:   # a wildcard that could expand to one of them
            if _glob_names(args['command'], {target}, cwd) == 'deny' and reason not in deny + ask:
                (deny if verdict == 'deny' else ask).append(reason)
    scopes = _search_scopes(tool, args, cwd)
    if scopes:
        guarded = [t for t, _, _ in targets] + sorted(_path_aliases(d))
        if any(_covers(sc, t) for sc in scopes for t in guarded):
            ask.append("a recursive search or copy here would also read Atestra's data or credential files")
    if tool in READ_ONLY_TOOLS:
        if names_us and _KEY_FILE.search(blob):
            deny.append("reads Atestra's private keys")
    elif tool == 'Grep':
        if names_us: deny.append("searches Atestra's keys and receipts")
    else:
        if names_us or (plugin_data and 'ates' in flat):
            deny.append("touches Atestra's own policy, keys, receipts or code")
        elif plugin_data:
            ask.append("touches Claude Code plugin data")
        elif glob_hit == 'ask':
            ask.append("a wildcard could reach Atestra's folder")
        path = args.get('file_path') or args.get('notebook_path') or args.get('path')
        if isinstance(path, str) and _CONFIG_PATH.search(path.replace('\\', '/')):
            ask.append('changes Claude Code or Atestra settings (could switch Atestra off)')
        cmd = args.get('command')
        if isinstance(cmd, str) and _CONFIG_SHELL.search(cmd):
            ask.append('changes Claude Code plugins or settings (could switch Atestra off)')
    return deny, ask

# ---------------------------------------------------------------- gateway

class Gateway:
    def __init__(self, d, clock=time.time):
        self.dir, self.clock = d, clock
        self.key = load_or_create_key(d / 'gateway_receipt_key.pem')
        self.store = Store(d)
        self.policy = load_policy(d)
        self.settings = org_settings()

    def enroll(self, agent_id, public):
        with self.store.connect() as db:
            db.execute('INSERT OR IGNORE INTO agents VALUES (?,?,1,?,?)', (agent_id, public, ASSURANCE, int(self.clock())))

    def challenge(self, agent_id):
        with self.store.connect() as db:
            row = db.execute('SELECT active FROM agents WHERE id=?', (agent_id,)).fetchone()
            if not row or not row[0]: raise ValueError('unknown or revoked agent')
            now = int(self.clock())
            db.execute('DELETE FROM challenges WHERE expiry < ?', (now - 3600,))
            nonce = secrets.token_urlsafe(32)
            db.execute('INSERT INTO challenges VALUES (?,?,?,0)', (nonce, agent_id, now + CHALLENGE_TTL))
        return {'nonce': nonce, 'expires_at': now + CHALLENGE_TTL, 'audience': AUDIENCE}

    def evaluate(self, action, data_dir_str):
        tool, args = action['tool'], action['tool_input']
        reasons_deny, reasons_ask = guard(tool, args, Path(data_dir_str), action.get('cwd'))
        if self.policy.get('revoked'): reasons_deny.append('agent revoked by policy kill switch')
        admin = f"ask your admin ({self.settings['console_url']})" if self.settings['console_url'] else 'ask your admin'
        reasons_deny.extend(f'{m}; every tool call is denied until it is fixed, {admin}' for m in self.policy.get('_org_fail', []))
        reasons_ask.extend(self.policy.get('_org_error', []))
        blob = json.dumps(args)
        for i, rule in enumerate(self.policy.get('rules', []), 1):
            try:
                if not isinstance(rule, dict): raise TypeError('rule is not an object')
                if not re.search(rule.get('tools', '.*'), tool): continue
                field = rule.get('field')
                value = args.get(field) if field else blob
                if not isinstance(value, str): continue
                hit = False
                if 'match' in rule: hit = re.search(rule['match'], value) is not None
                if 'glob' in rule:
                    v = os.path.expanduser(value)
                    hit = hit or any(fnmatch.fnmatch(v, os.path.expanduser(g)) for g in rule['glob'])
            except (re.error, TypeError, ValueError, AttributeError) as e:
                # A broken rule must not silently drop a restriction: hand the call to the human.
                reasons_ask.append(f'policy rule {i} is invalid ({type(e).__name__}), so a person must decide')
                continue
            if hit:
                (reasons_deny if rule.get('decision') == 'deny' else reasons_ask).append(str(rule.get('reason', 'policy rule')))
        return reasons_deny, reasons_ask

    def authorize(self, request, signature):
        keys = {'agent', 'nonce', 'expires_at', 'audience', 'action'}
        if not isinstance(request, dict) or set(request) != keys: raise ValueError('invalid request schema')
        now = int(self.clock())
        with self.store.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            try:
                agent = db.execute('SELECT public_key, active, assurance FROM agents WHERE id=?', (request['agent'],)).fetchone()
                if not agent or not verify(agent[0], request, signature): raise ValueError('invalid agent signature')
                ch = db.execute('SELECT agent, expiry, used FROM challenges WHERE nonce=?', (request['nonce'],)).fetchone()
                if not ch or ch != (request['agent'], request['expires_at'], 0) or now >= ch[1] or request['audience'] != AUDIENCE:
                    raise ValueError('invalid, expired or replayed challenge')
                db.execute('UPDATE challenges SET used=1 WHERE nonce=?', (request['nonce'],))
                action = request['action']
                deny, ask = self.evaluate(action, str(self.dir))
                if not agent[1]: deny.append('agent revoked')
                cap = self.policy.get('max_calls_per_session')
                if isinstance(cap, int):
                    n = db.execute("SELECT COUNT(*) FROM receipts WHERE session=? AND kind='decision'", (action['session'],)).fetchone()[0]
                    if n >= cap: deny.append(f'session exceeded {cap} tool calls')
                decision = 'DENIED' if deny else 'ASK_HUMAN' if ask else 'ALLOWED'
                body = {
                    'kind': 'decision', 'decision': decision, 'reasons': deny or ask,
                    'request': {**request, 'action': {k: v for k, v in action.items() if k != 'tool_input'}},
                    'agent_signature': signature, 'key_assurance': agent[2],
                    'policy_sha256': sha256_hex(canonical(self.policy)), 'timestamp': now,
                }
                if self.policy.get('role'): body['role'] = self.policy['role']
                if self.settings['org']: body['org'] = self.settings['org']
                if self.policy.get('_org_version'): body['org_policy_version'] = self.policy['_org_version']
                if self.policy.get('_org_key'): body['org_policy_key'] = self.policy['_org_key']
                receipt = self._append(db, body, action['session'], action.get('tool_use_id'), action['tool'])
                db.execute('COMMIT')
                return receipt
            except Exception:
                db.execute('ROLLBACK')
                raise

    def record_result(self, session, tool_use_id, tool, response, failed=False, outcome=None):
        with self.store.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            prior = db.execute("SELECT seq FROM receipts WHERE tool_use_id=? AND kind='decision' ORDER BY seq DESC LIMIT 1", (tool_use_id,)).fetchone()
            body = {'kind': 'result', 'decision': outcome or ('FAILED' if failed else 'EXECUTED'), 'session': session, 'tool_use_id': tool_use_id, 'tool': tool,
                    'decision_seq': prior[0] if prior else None,
                    'result_sha256': sha256_hex(canonical(response)), 'timestamp': int(self.clock())}
            if failed:
                body['error_excerpt'] = redact(response)[:300]
            receipt = self._append(db, body, session, tool_use_id, tool)
            db.execute('COMMIT')
            return receipt

    def _append(self, db, body, session, tool_use_id, tool):
        prior = db.execute('SELECT seq, body, signature FROM receipts ORDER BY seq DESC LIMIT 1').fetchone()
        body = {**body, 'seq': prior[0] + 1 if prior else 1,
                'previous_hash': sha256_hex(canonical({'body': json.loads(prior[1]), 'signature': prior[2]})) if prior else None}
        sig = sign(self.key, body)
        db.execute('INSERT INTO receipts VALUES (?,?,?,?,?,?,?,?)',
                   (body['seq'], session, tool_use_id, body['kind'], body['decision'], tool, canonical(body).decode(), sig))
        return {'body': body, 'signature': sig}

    def receipts(self, session=None):
        with self.store.connect() as db:
            q = 'SELECT body, signature FROM receipts' + (' WHERE session=?' if session else '') + ' ORDER BY seq'
            return [{'body': json.loads(b), 'signature': s} for b, s in db.execute(q, (session,) if session else ())]

def verify_chain(receipts, public, start_seq=1, prev=None):
    for i, r in enumerate(receipts, start_seq):
        if r['body']['seq'] != i: return False, f'gap or reorder at seq {i}'
        if r['body']['previous_hash'] != prev: return False, f'broken hash link at seq {i}'
        if not verify(public, r['body'], r['signature']): return False, f'bad gateway signature at seq {i}'
        prev = sha256_hex(canonical(r))
    return True, prev

# ---------------------------------------------------------------- agent side

def agent_for_session(d, gw, session):
    """One agent identity per Claude Code session, enrolled with the gateway on first use."""
    safe = re.sub(r'[^A-Za-z0-9_-]', '', session)[:64] or 'default'
    kdir = d / 'agents'; kdir.mkdir(exist_ok=True)
    key = load_or_create_key(kdir / f'{safe}.pem')
    agent_id = f'claude-code:{safe}'
    gw.enroll(agent_id, public_pem(key.public_key()))
    return agent_id, key

def summarize(tool, args):
    for f in ('command', 'file_path', 'url', 'pattern', 'path', 'query'):
        if isinstance(args.get(f), str): return redact(args[f])[:200]
    try:
        return redact(json.dumps(args, sort_keys=True, separators=(',', ':')))[:200] if args else ''
    except (TypeError, ValueError):
        return ''

def hook_pre(event):
    d = data_dir(); gw = Gateway(d)
    session = event.get('session_id') or 'unknown'
    tool = event.get('tool_name', ''); args = event.get('tool_input') or {}
    agent_id, key = agent_for_session(d, gw, session)
    ch = gw.challenge(agent_id)
    action = {'type': 'tool_call', 'session': session, 'tool_use_id': event.get('tool_use_id'), 'tool': tool,
              'tool_input': args, 'tool_input_sha256': sha256_hex(canonical(args)),
              'summary': summarize(tool, args), 'cwd': event.get('cwd')}
    request = {'agent': agent_id, **ch, 'action': action}
    receipt = gw.authorize(request, sign(key, request))
    b = receipt['body']
    if b['decision'] == 'ALLOWED':
        return None  # defer to Claude Code's own permission flow; Atestra never auto-approves
    why = '; '.join(b['reasons'])
    return {'hookSpecificOutput': {
        'hookEventName': 'PreToolUse',
        'permissionDecision': 'deny' if b['decision'] == 'DENIED' else 'ask',
        'permissionDecisionReason': (f"Atestra denied: {why}" if b['decision'] == 'DENIED' else f"Atestra wants your approval: {why}") + f" (receipt #{b['seq']})",
    }}

def hook_denied(event):
    """PermissionDenied: Claude Code itself refused a call Atestra had passed (auto mode). Close its receipt."""
    d = data_dir(); gw = Gateway(d)
    gw.record_result(event.get('session_id') or 'unknown', event.get('tool_use_id'), event.get('tool_name', ''),
                     event.get('reason') or 'refused by Claude Code', failed=True, outcome='REFUSED_BY_CLAUDE_CODE')
    return None

def hook_post(event, failed=False):
    d = data_dir(); gw = Gateway(d)
    gw.record_result(event.get('session_id') or 'unknown', event.get('tool_use_id'), event.get('tool_name', ''),
                     event.get('error') if failed else event.get('tool_response'), failed=failed)
    return None

# ---------------------------------------------------------------- CLI

def one_line(text): return ' '.join(str(text).split())

def cmd_audit(args):
    d = data_dir(); gw = Gateway(d)
    session = None; n = 20
    for a in args:
        if a.isdigit(): n = int(a)
        elif a == '--all': session = None
        else: session = a
    rs = gw.receipts(session)
    ok, info = verify_chain(gw.receipts(), public_pem(gw.key.public_key()))
    counts = {}
    for r in rs: counts[r['body']['decision']] = counts.get(r['body']['decision'], 0) + 1
    print(f'Atestra receipts: {len(rs)}' + (f' in session {session}' if session else ' (all sessions)'))
    print('  ' + ', '.join(f'{k} {v}' for k, v in sorted(counts.items())) if counts else '  none yet')
    print(f"Chain: {'VALID' if ok else 'INVALID'}" + (f' (head {info[:16]}...)' if ok and info else f' ({info})' if not ok else ''))
    print(f'Key assurance: {ASSURANCE} for this hook layer; the MCP tools\' gateway reports software_persistent_key. Both are software keys on this machine; no hardware claim.')
    closed = {r['body'].get('decision_seq') for r in rs if r['body']['kind'] == 'result'}
    print(f'\nLast {min(n, len(rs))}:')
    for r in rs[-n:]:
        b = r['body']; t = datetime.fromtimestamp(b['timestamp'], timezone.utc).strftime('%Y-%m-%d %H:%M:%SZ')
        if b['kind'] == 'decision':
            a = b['request']['action']
            extra = f" -- {one_line('; '.join(b['reasons']))[:120]}" if b['reasons'] else ''
            if b['decision'] != 'DENIED' and b['seq'] not in closed:
                extra += ' [no result: refused at the prompt, interrupted, or still running]'
            print(f"  #{b['seq']:<5} {t}  {b['decision']:<9} {a['tool']}: {one_line(a.get('summary', ''))[:90]}{extra}")
        elif b['kind'] == 'delivery':
            what = (f"receipts {b.get('from_seq')}-{b.get('to_seq')} to {b.get('destination')}" if b['decision'] == 'BACKED_UP'
                    else f"report by {b.get('destination')}" if b['decision'] == 'REPORT_SENT'
                    else f"{b.get('count')} call(s) (#{b.get('from_seq')}-#{b.get('to_seq')}) to {b.get('destination')}" if b['decision'] == 'ALERT_SENT'
                    else f"{b.get('destination')}: {one_line(b.get('error', ''))[:100]}")
            print(f"  #{b['seq']:<5} {t}  {b['decision']:<9} {what}")
        else:
            if b['decision'] in ('FAILED', 'REFUSED_BY_CLAUDE_CODE'):
                label = 'FAILED   ' if b['decision'] == 'FAILED' else 'REFUSED  '
                print(f"  #{b['seq']:<5} {t}  {label} {b['tool']} (decision #{b['decision_seq']}): {one_line(b.get('error_excerpt', ''))[:120]}")
            else:
                print(f"  #{b['seq']:<5} {t}  EXECUTED  {b['tool']} (result sha256 {b['result_sha256'][:12]}..., decision #{b['decision_seq']})")

def cmd_verify(args):
    d = data_dir(); gw = Gateway(d)
    rs = gw.receipts(); pub = public_pem(gw.key.public_key())
    ok, info = verify_chain(rs, pub)
    if ok:
        print(f'VALID: {len(rs)} receipts, head {(info or "none")[:16]}..., gateway key fingerprint {fingerprint(pub)}')
        print('Record the count, head and fingerprint somewhere Claude cannot write; a later export that disagrees means receipts were removed.')
    else:
        print('INVALID', info)
    return 0 if ok else 1

def make_bundle(gw):
    rs = gw.receipts()
    pub = public_pem(gw.key.public_key())
    head = sha256_hex(canonical(rs[-1])) if rs else None
    checkpoint = {'format': 'atestra-receipts-v1', 'audience': AUDIENCE, 'count': len(rs), 'head_hash': head,
                  'gateway_key_fingerprint': fingerprint(pub), 'exported_at': int(gw.clock()), 'atestra_version': VERSION}
    return {**checkpoint, 'gateway_public_key': pub, 'checkpoint_signature': sign(gw.key, checkpoint), 'receipts': rs}

CHECKPOINT_KEYS = ('format', 'audience', 'count', 'head_hash', 'gateway_key_fingerprint', 'exported_at', 'atestra_version')

def verify_bundle(bundle, expected_fingerprint=None):
    """Check an exported bundle with nothing but the bundle (and, ideally, a key fingerprint you recorded earlier)."""
    try:
        pub = bundle['gateway_public_key']
        fp = fingerprint(pub)
        if expected_fingerprint and fp != expected_fingerprint.lower().replace(':', ''):
            return False, f'gateway key fingerprint {fp[:16]}... does not match the one you pinned'
        if bundle.get('gateway_key_fingerprint') != fp: return False, 'bundle names a different gateway key'
        checkpoint = {k: bundle.get(k) for k in CHECKPOINT_KEYS}
        if not verify(pub, checkpoint, bundle.get('checkpoint_signature', '')): return False, 'checkpoint signature invalid'
        rs = bundle['receipts']
        if len(rs) != bundle['count']: return False, f"bundle says {bundle['count']} receipts but holds {len(rs)} (truncated or padded)"
        ok, info = verify_chain(rs, pub)
        if not ok: return False, info
        if info != bundle['head_hash']: return False, 'last receipt does not match the signed head hash'
        return True, f"{len(rs)} receipts, head {(info or 'none')[:16]}, key {fp[:16]}"
    except (KeyError, TypeError, ValueError, AttributeError) as e:
        return False, f'malformed bundle ({type(e).__name__})'

def cmd_export(args):
    d = data_dir(); gw = Gateway(d)
    json.dump(make_bundle(gw), sys.stdout, indent=1)
    print()

def _load_bundle(path):
    import gzip
    with open(path, 'rb') as f: raw = f.read()
    if raw[:2] == b'\x1f\x8b': raw = gzip.decompress(raw)
    return json.loads(raw)

def cmd_verify_export(args):
    """verify-export FILE | DIR | SEGMENT... [--fingerprint HEX]: a full export, or backup segments that must join up."""
    fp = args[args.index('--fingerprint') + 1] if '--fingerprint' in args else None
    paths = [a for i, a in enumerate(args) if a != '--fingerprint' and (i == 0 or args[i - 1] != '--fingerprint')]
    if not paths: print('usage: verify-export FILE|DIR [MORE FILES] [--fingerprint HEX]', file=sys.stderr); return 2
    base = Path(os.environ.get('ATESTRA_CALLER_CWD') or os.getcwd())   # run.sh runs from /, so resolve against the caller's folder
    files = []
    for p in (base / Path(x).expanduser() for x in paths):
        files += sorted(x for x in p.rglob('*') if x.is_file() and x.name.startswith('receipts-')) if p.is_dir() else [p]
    bundles = [_load_bundle(f) for f in files]
    if len(bundles) == 1 and bundles[0].get('format') != 'atestra-segment-v1':
        ok, info = verify_bundle(bundles[0], fp)
    else:
        ok, info = _delivery().verify_segments(bundles, fp)
    print(('VALID ' if ok else 'INVALID ') + info + ('' if fp else ' (no --fingerprint given: key not pinned)'))
    return 0 if ok else 1

def cmd_policy(args):
    d = data_dir(); load_policy(d)
    merged = load_policy(d)
    print(f'Policy file: {d / "policy.json"}')
    for line in org_lines(merged): print(line)
    print('Project additions (deny/ask only): .claude/atestra.json\n')
    print((d / 'policy.json').read_text())

def org_lines(policy):
    """What the organisation layer is doing, for /atestra:policy and /atestra:status."""
    out, cfg = [], org_settings()
    if cfg['org']: out.append(f"Organisation: {cfg['org']}")
    if cfg['console_url']: out.append(f"Admin console: {cfg['console_url']}")
    pins, _ = policy_key_pins()
    if policy.get('_org_policy'):
        v = f" version {policy['_org_version']}" if policy.get('_org_version') else ''
        out.append(f"Organisation policy{v} (applies on top, can only tighten): {policy['_org_policy']}")
        if policy.get('_org_signature'): out.append(f"  Signature: {policy['_org_signature']}")
    elif not pins and not policy.get('_org_fail'):
        out.append('Organisation policy: none installed')
    if pins: out.append(f"Pinned policy key: {', '.join(p[:16] for p in sorted(pins))}")
    if policy.get('_preset'): out.append(f"Policy preset from your admin: {policy['_preset']} (applies on top, can only tighten)")
    for m in policy.get('_org_fail', []): out.append(f'  FAILED CLOSED (every tool call is denied): {m}')
    for m in policy.get('_org_error', []): out.append(f'  ERROR (every tool call asks you first): {m}')
    return out

def cmd_status(args):
    d = data_dir(); gw = Gateway(d)
    print(f'Atestra {VERSION} for Claude Code')
    print(f'Data: {d}')
    for line in org_lines(gw.policy): print(line)
    print(f"Gateway receipt key fingerprint: {fingerprint(public_pem(gw.key.public_key()))}")
    print(f"Kill switch: {'ON (all tool calls denied)' if gw.policy.get('revoked') else 'off'}")
    if gw.policy.get('_org_fail'): print('Organisation policy check: FAILED, all tool calls denied (see above)')
    print(f"Role: {gw.policy.get('role') or 'none (personal install; set by your admin through ATESTRA_ROLE)'}")
    print(f'Assurance: {ASSURANCE}')

def cmd_status_json(args):
    """One JSON line for the Atestra console band: counts, chain state, kill switch. Read-only."""
    d = data_dir(); gw = Gateway(d)
    session = args[0] if args else None
    rs = gw.receipts(); pub = public_pem(gw.key.public_key())
    ok, info = verify_chain(rs, pub)
    mine = [r['body'] for r in rs if session and (r['body'].get('session') == session or
            (r['body'].get('request') or {}).get('action', {}).get('session') == session)]
    counts = {}
    for b in mine:
        if b['kind'] == 'decision': counts[b['decision']] = counts.get(b['decision'], 0) + 1
    recent = []
    for b in mine[-8:]:
        if b['kind'] == 'decision':
            a = b['request']['action']
            recent.append({'seq': b['seq'], 'decision': b['decision'], 'tool': a['tool'], 'summary': one_line(a.get('summary', ''))[:80],
                           'reasons': b['reasons']})
    print(json.dumps({'version': VERSION, 'on': not gw.policy.get('revoked'), 'org_policy': gw.policy.get('_org_policy'), 'chain_valid': ok, 'receipts': len(rs),
                      'session_counts': counts, 'recent': recent, 'policy_sha256': sha256_hex(canonical(gw.policy))[:12],
                      'key_fingerprint': fingerprint(pub)[:16], 'assurance': ASSURANCE, 'role': gw.policy.get('role'),
                      'org': gw.settings['org'], 'console_url': gw.settings['console_url'], 'org_policy_version': gw.policy.get('_org_version'),
                      'org_policy_signed': gw.policy.get('_org_key') is not None, 'policy_preset': gw.policy.get('_preset'),
                      'org_policy_failed': bool(gw.policy.get('_org_fail'))}))

UPDATE_URL = 'https://raw.githubusercontent.com/jwhits24/atestra/main/.claude-plugin/plugin.json'
PYPI_URL = 'https://pypi.org/pypi'

def _vkey(v):
    return tuple(int(x) if x.isdigit() else -1 for x in re.split(r'[.+-]', str(v)))

def _get_json(url, timeout=8):
    import urllib.request
    req = urllib.request.Request(url, headers={'Accept': 'application/json', 'User-Agent': f'atestra/{VERSION}'})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.load(r)

def update_report(fetch=_get_json, installed=None):
    """Read-only: newest published Atestra version, and PyPI advisories against the packages this Python has."""
    from importlib.metadata import version as pkg_version, PackageNotFoundError
    rep = {'installed': VERSION, 'latest': None, 'update_available': False, 'packages': [], 'errors': []}
    try:
        rep['latest'] = str(fetch(UPDATE_URL)['version'])
        rep['update_available'] = _vkey(rep['latest']) > _vkey(VERSION)
    except Exception as e:
        rep['errors'].append(f'could not read the latest Atestra version: {type(e).__name__}')
    for name in ('cryptography', 'mcp'):
        try: have = installed[name] if installed is not None else pkg_version(name)
        except (KeyError, PackageNotFoundError): continue
        if not have: continue
        entry = {'name': name, 'version': have, 'advisories': []}
        try:
            vulns = fetch(f'{PYPI_URL}/{name}/{have}/json').get('vulnerabilities') or []
            entry['advisories'] = [{'id': v.get('id'), 'fixed_in': v.get('fixed_in') or []} for v in vulns if not v.get('withdrawn')]
        except Exception as e:
            entry['error'] = type(e).__name__
            rep['errors'].append(f'could not check {name} {have} for advisories: {type(e).__name__}')
        rep['packages'].append(entry)
    return rep

def cmd_update_check(args):
    rep = update_report()
    if '--json' in args: print(json.dumps(rep)); return 0
    print(f"Atestra installed: {rep['installed']}")
    if rep['latest']:
        print(f"Latest published: {rep['latest']}" + ('  (update available)' if rep['update_available'] else '  (up to date)'))
    for p in rep['packages']:
        adv = ', '.join(f"{a['id']} (fixed in {', '.join(a['fixed_in']) or 'no release yet'})" for a in p['advisories'])
        print(f"{p['name']} {p['version']}: " + (f'ADVISORY {adv}' if adv else 'check failed' if p.get('error') else 'no known advisories'))
    for e in rep['errors']: print(f'Note: {e}')
    return 0

def _delivery():
    """Load scripts/delivery.py by its exact path (run.sh runs Python with -I, so the script folder isn't on sys.path)."""
    if 'delivery' in sys.modules: return sys.modules['delivery']
    import importlib.util
    sys.modules.setdefault('atestra', sys.modules[__name__])
    spec = importlib.util.spec_from_file_location('delivery', Path(__file__).resolve().with_name('delivery.py'))
    mod = importlib.util.module_from_spec(spec); sys.modules['delivery'] = mod
    spec.loader.exec_module(mod)
    return mod

def main(argv):
    sys.modules.setdefault('atestra', sys.modules[__name__])  # delivery.py imports this module by name
    if not argv: print(__doc__); return 0
    cmd, rest = argv[0], argv[1:]
    if cmd in ('pre', 'post', 'post-failure', 'denied'):
        try:
            event = json.load(sys.stdin)
            if not isinstance(event, dict): raise ValueError('hook input is not a JSON object')
            if cmd == 'pre': out = hook_pre(event)
            elif cmd == 'denied': out = hook_denied(event)
            else: out = hook_post(event, failed=(cmd == 'post-failure'))
        except Exception as e:  # never silently allow: an Atestra failure hands the call to the human
            if cmd != 'pre':
                print(f'Atestra could not record a result receipt: {e}', file=sys.stderr); return 0
            out = {'hookSpecificOutput': {'hookEventName': 'PreToolUse', 'permissionDecision': 'ask',
                   'permissionDecisionReason': f'Atestra gateway error, asking you instead: {e}'}}
        if out: print(json.dumps(out))
        return 0
    if cmd.startswith('delivery-'):
        delivery = _delivery()
        fn = delivery.COMMANDS.get(cmd)
        if not fn: print(f'unknown command {cmd}', file=sys.stderr); return 2
        return fn(rest) or 0
    fn = {'audit': cmd_audit, 'verify': cmd_verify, 'export': cmd_export, 'verify-export': cmd_verify_export,
          'policy': cmd_policy, 'status': cmd_status, 'status-json': cmd_status_json,
          'update-check': cmd_update_check}.get(cmd)
    if not fn: print(f'unknown command {cmd}', file=sys.stderr); return 2
    return fn(rest) or 0

if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
