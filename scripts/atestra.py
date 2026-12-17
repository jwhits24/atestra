#!/usr/bin/env python3
"""Atestra for Claude Code: sign, policy-check and receipt every tool call.

Research prototype (Apache-2.0). Each tool call Claude Code wants to make is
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
import base64, fnmatch, hashlib, json, os, re, secrets, sqlite3, sys, time
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

VERSION = '0.3.0'
AUDIENCE = 'atestra-claude-code-v1'
ASSURANCE = 'software_demo_only'
CHALLENGE_TTL = 60

# ---------------------------------------------------------------- primitives

def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=True, allow_nan=False).encode()

def sha256_hex(data): return hashlib.sha256(data).hexdigest()
def b64(value): return base64.b64encode(value).decode('ascii')
def unb64(value): return base64.b64decode(value, validate=True)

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
        {"tools": "^Bash$", "field": "command", "match": r"(\.ssh/id_|\.aws/credentials)",
         "decision": "ask", "reason": "touches a private key or cloud credential"},
        {"tools": "^(Write|Edit|MultiEdit|NotebookEdit)$", "field": "file_path", "glob": ["*/.env", "*/.env.*", "*.pem", "*/id_rsa*", "*/id_ed25519*", "*/.ssh/*", "*/.aws/credentials"],
         "decision": "deny", "reason": "writes to a secrets or credentials file"},
        {"tools": "^(Read)$", "field": "file_path", "glob": ["*/.ssh/id_*", "*/.aws/credentials"],
         "decision": "ask", "reason": "reads a private key or cloud credential"},
    ],
}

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
    return policy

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

# ---------------------------------------------------------------- gateway

class Gateway:
    def __init__(self, d, clock=time.time):
        self.dir, self.clock = d, clock
        self.key = load_or_create_key(d / 'gateway_receipt_key.pem')
        self.store = Store(d)
        self.policy = load_policy(d)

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
        reasons_deny, reasons_ask = [], []
        if self.policy.get('revoked'): reasons_deny.append('agent revoked by policy kill switch')
        # Built-in, non-removable: the agent may not touch Atestra's own keys, policy or receipts.
        blob = json.dumps(args)
        if data_dir_str in blob and tool not in ('Read', 'Grep', 'Glob', 'LS'):
            reasons_deny.append("touches Atestra's own policy, keys or receipts")
        for rule in self.policy.get('rules', []):
            try:
                if not re.search(rule.get('tools', '.*'), tool): continue
                field = rule.get('field')
                value = args.get(field) if field else blob
                if not isinstance(value, str): continue
                hit = False
                if 'match' in rule: hit = re.search(rule['match'], value) is not None
                if 'glob' in rule:
                    v = os.path.expanduser(value)
                    hit = hit or any(fnmatch.fnmatch(v, os.path.expanduser(g)) for g in rule['glob'])
            except re.error:
                continue
            if hit:
                (reasons_deny if rule.get('decision') == 'deny' else reasons_ask).append(rule.get('reason', 'policy rule'))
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
                receipt = self._append(db, body, action['session'], action.get('tool_use_id'), action['tool'])
                db.execute('COMMIT')
                return receipt
            except Exception:
                db.execute('ROLLBACK')
                raise

    def record_result(self, session, tool_use_id, tool, response, failed=False):
        with self.store.connect() as db:
            db.execute('BEGIN IMMEDIATE')
            prior = db.execute("SELECT seq FROM receipts WHERE tool_use_id=? AND kind='decision' ORDER BY seq DESC LIMIT 1", (tool_use_id,)).fetchone()
            body = {'kind': 'result', 'decision': 'FAILED' if failed else 'EXECUTED', 'session': session, 'tool_use_id': tool_use_id, 'tool': tool,
                    'decision_seq': prior[0] if prior else None,
                    'result_sha256': sha256_hex(canonical(response)), 'timestamp': int(self.clock())}
            if failed:
                body['error_excerpt'] = str(response)[:300]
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

def verify_chain(receipts, public):
    prev = None
    for i, r in enumerate(receipts, 1):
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
        if isinstance(args.get(f), str): return args[f][:200]
    try:
        return json.dumps(args, sort_keys=True, separators=(',', ':'))[:200] if args else ''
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
    print(f'\nLast {min(n, len(rs))}:')
    for r in rs[-n:]:
        b = r['body']; t = datetime.fromtimestamp(b['timestamp'], timezone.utc).strftime('%Y-%m-%d %H:%M:%SZ')
        if b['kind'] == 'decision':
            a = b['request']['action']
            extra = f" -- {'; '.join(b['reasons'])}" if b['reasons'] else ''
            print(f"  #{b['seq']:<5} {t}  {b['decision']:<9} {a['tool']}: {one_line(a.get('summary', ''))[:90]}{extra}")
        else:
            if b['decision'] == 'FAILED':
                print(f"  #{b['seq']:<5} {t}  FAILED    {b['tool']} (decision #{b['decision_seq']}): {one_line(b.get('error_excerpt', ''))[:120]}")
            else:
                print(f"  #{b['seq']:<5} {t}  EXECUTED  {b['tool']} (result sha256 {b['result_sha256'][:12]}..., decision #{b['decision_seq']})")

def cmd_verify(args):
    d = data_dir(); gw = Gateway(d)
    ok, info = verify_chain(gw.receipts(), public_pem(gw.key.public_key()))
    print('VALID' if ok else 'INVALID', info or '')
    return 0 if ok else 1

def cmd_export(args):
    d = data_dir(); gw = Gateway(d)
    json.dump({'gateway_public_key': public_pem(gw.key.public_key()), 'audience': AUDIENCE, 'receipts': gw.receipts()}, sys.stdout, indent=1)
    print()

def cmd_policy(args):
    d = data_dir(); load_policy(d)
    print(f'Policy file: {d / "policy.json"}')
    print(f'Project additions (deny/ask only): .claude/atestra.json\n')
    print((d / 'policy.json').read_text())

def cmd_status(args):
    d = data_dir(); gw = Gateway(d)
    print(f'Atestra {VERSION} for Claude Code')
    print(f'Data: {d}')
    print(f"Gateway receipt key fingerprint: {sha256_hex(public_pem(gw.key.public_key()).encode())[:16]}")
    print(f"Kill switch: {'ON (all tool calls denied)' if gw.policy.get('revoked') else 'off'}")
    print(f'Assurance: {ASSURANCE}')

def main(argv):
    if not argv: print(__doc__); return 0
    cmd, rest = argv[0], argv[1:]
    if cmd in ('pre', 'post', 'post-failure'):
        event = json.load(sys.stdin)
        try:
            out = hook_pre(event) if cmd == 'pre' else hook_post(event, failed=(cmd == 'post-failure'))
        except Exception as e:  # never silently allow: an Atestra failure hands the call to the human
            if cmd != 'pre':
                print(f'Atestra could not record a result receipt: {e}', file=sys.stderr); return 0
            out = {'hookSpecificOutput': {'hookEventName': 'PreToolUse', 'permissionDecision': 'ask',
                   'permissionDecisionReason': f'Atestra gateway error, asking you instead: {e}'}}
        if out: print(json.dumps(out))
        return 0
    fn = {'audit': cmd_audit, 'verify': cmd_verify, 'export': cmd_export, 'policy': cmd_policy, 'status': cmd_status}.get(cmd)
    if not fn: print(f'unknown command {cmd}', file=sys.stderr); return 2
    return fn(rest) or 0

if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
