"""Authorization gateway core: registry, challenges, policy and signed receipts. No real payment integrations.

This module has no network code. `service.py` wraps it in an mTLS HTTP server; the original
in-process use (demo.py, tests/test_gateway.py) still works unchanged.
"""
from contextlib import closing
import base64, hashlib, json, secrets, sqlite3, time
from datetime import datetime, timezone
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.exceptions import InvalidSignature
import schema, policy as policies

LEGACY_AUDIENCE = 'atestra-local-v1'
CHALLENGE_TTL = 60
MAX_OUTSTANDING_CHALLENGES = 20
ASSURANCE_CLASSES = {'software_demo_only', 'software_persistent_key', 'operator_enrolled_tpm_unattested'}


class AuthorizationError(ValueError):
    """Request rejected before a decision receipt (bad signature, replay, expiry, unknown agent)."""


class RateLimited(AuthorizationError):
    pass


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=True, allow_nan=False).encode()

def b64(value): return base64.b64encode(value).decode('ascii')
def unb64(value): return base64.b64decode(value, validate=True)
def public_pem(key): return key.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()
def verify(public, payload, signature):
    try:
        key = serialization.load_pem_public_key(public.encode())
        if not isinstance(key, ec.EllipticCurvePublicKey) or not isinstance(key.curve, ec.SECP256R1): return False
        key.verify(unb64(signature), canonical(payload), ec.ECDSA(hashes.SHA256()))
        return True
    except (InvalidSignature, ValueError, TypeError): return False

def receipt_hash(receipt):
    return hashlib.sha256(canonical({'body': receipt['body'], 'signature': receipt['signature']})).hexdigest()


SCHEMA_SQL = '''
CREATE TABLE IF NOT EXISTS challenges (nonce TEXT PRIMARY KEY, agent TEXT NOT NULL, expiry INTEGER NOT NULL, used INTEGER NOT NULL DEFAULT 0);
CREATE INDEX IF NOT EXISTS challenges_agent ON challenges(agent, used, expiry);
CREATE TABLE IF NOT EXISTS receipts (seq INTEGER PRIMARY KEY, day TEXT, agent TEXT, tool TEXT, amount INTEGER, decision TEXT, body TEXT NOT NULL, signature TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS executions (auth_seq INTEGER PRIMARY KEY, receipt_seq INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS agents (id TEXT PRIMARY KEY, public_key TEXT NOT NULL, active INTEGER NOT NULL, policy TEXT NOT NULL,
    assurance TEXT NOT NULL, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL);
'''


def connect(path):
    db = sqlite3.connect(str(path), timeout=30, isolation_level=None)
    db.execute('PRAGMA busy_timeout=30000')
    return db


def init_db(path):
    with closing(connect(path)) as db:
        db.execute('PRAGMA journal_mode=WAL')
        db.executescript(SCHEMA_SQL)


class DictRegistry:
    """In-memory registry, used by the in-process demo and v0.1 unit tests."""
    def __init__(self, agents): self.agents = agents
    def get(self, agent_id, db=None): return self.agents.get(agent_id)


class SqliteRegistry:
    """Durable registry in the gateway database. Read on every request, so revocation is immediate."""
    def __init__(self, path, clock=time.time): self.path, self.clock = str(path), clock

    def get(self, agent_id, db=None):
        def read(conn):
            return conn.execute('SELECT public_key,active,policy,assurance FROM agents WHERE id=?', (agent_id,)).fetchone()
        row = read(db) if db is not None else self._with(read)
        if not row: return None
        return {'public_key': row[0], 'active': bool(row[1]), 'assurance': row[3], 'policy': json.loads(row[2])}

    def enroll(self, agent_id, public_key, policy, assurance):
        if not schema.is_id(agent_id): raise schema.SchemaError('invalid agent id')
        policy = policies.check_policy(policies.normalize_policy(policy))
        if assurance not in ASSURANCE_CLASSES: raise schema.SchemaError('unknown assurance class')
        key = serialization.load_pem_public_key(public_key.encode())
        if not isinstance(key, ec.EllipticCurvePublicKey) or not isinstance(key.curve, ec.SECP256R1):
            raise schema.SchemaError('agent key must be ECDSA P-256')
        now = int(self.clock())
        def write(db):
            db.execute('BEGIN IMMEDIATE')
            if db.execute('SELECT 1 FROM agents WHERE id=?', (agent_id,)).fetchone():
                db.execute('ROLLBACK'); raise ValueError('agent already enrolled; revoke and enroll under a new id')
            db.execute('INSERT INTO agents VALUES (?,?,?,?,?,?,?)', (agent_id, public_pem(key), 1, canonical(policy).decode(), assurance, now, now))
            db.execute('COMMIT')
        self._with(write)

    def set_active(self, agent_id, active):
        def write(db):
            cur = db.execute('UPDATE agents SET active=?, updated_at=? WHERE id=?', (int(active), int(self.clock()), agent_id))
            if cur.rowcount != 1: raise ValueError('unknown agent')
        self._with(write)

    def list(self):
        return self._with(lambda db: [{'id': r[0], 'active': bool(r[1]), 'assurance': r[2], 'policy': json.loads(r[3])}
                                      for r in db.execute('SELECT id,active,assurance,policy FROM agents ORDER BY id')])

    def _with(self, fn):
        with closing(connect(self.path)) as db: return fn(db)


class Gateway:
    def __init__(self, path, receipt_key, agents=None, clock=time.time, audience=LEGACY_AUDIENCE):
        self.path, self.key, self.clock, self.audience = str(path), receipt_key, clock, audience
        init_db(self.path)
        self.registry = DictRegistry(agents) if agents is not None else SqliteRegistry(self.path, clock)

    # -- challenges -------------------------------------------------------
    def challenge(self, agent_id):
        if not schema.is_id(agent_id): raise AuthorizationError('unknown or revoked agent')
        now = int(self.clock())
        with closing(connect(self.path)) as db:
            db.execute('BEGIN IMMEDIATE')
            try:
                agent = self.registry.get(agent_id, db)
                if not agent or not agent['active']: raise AuthorizationError('unknown or revoked agent')
                db.execute('DELETE FROM challenges WHERE expiry<=?', (now,))
                outstanding = db.execute('SELECT COUNT(*) FROM challenges WHERE agent=? AND used=0', (agent_id,)).fetchone()[0]
                if outstanding >= MAX_OUTSTANDING_CHALLENGES: raise RateLimited('too many outstanding challenges')
                nonce = secrets.token_urlsafe(32); expiry = now + CHALLENGE_TTL
                db.execute('INSERT INTO challenges VALUES (?,?,?,0)', (nonce, agent_id, expiry))
                db.execute('COMMIT')
            except BaseException:
                db.execute('ROLLBACK'); raise
        return {'nonce': nonce, 'expires_at': expiry, 'audience': self.audience}

    # -- authorization ----------------------------------------------------
    def authorize(self, request, signature):
        schema.check_request(request); schema.check_signature(signature)
        now = int(self.clock())
        day = datetime.fromtimestamp(now, timezone.utc).date().isoformat()
        with closing(connect(self.path)) as db:
            db.execute('BEGIN IMMEDIATE')
            try:
                # Registry read inside the transaction so a concurrent revoke cannot interleave.
                agent = self.registry.get(request['agent'], db)
                challenge = db.execute('SELECT agent,expiry,used FROM challenges WHERE nonce=?', (request['nonce'],)).fetchone()
                # One attempt per challenge: a challenge issued to this agent is consumed even if the attempt fails.
                if challenge and challenge[0] == request['agent'] and challenge[2] == 0:
                    db.execute('UPDATE challenges SET used=1 WHERE nonce=?', (request['nonce'],))
                error = None
                if not agent or not verify(agent['public_key'], request, signature):
                    error = 'invalid agent signature'
                elif (not challenge or challenge != (request['agent'], request['expires_at'], 0) or now >= challenge[1]
                        or request['audience'] != self.audience):
                    error = 'invalid, expired or replayed challenge'
                if error:
                    db.execute('COMMIT'); raise AuthorizationError(error)
                rules = policies.normalize_policy(agent.get('policy', agent))
                tool, arguments = policies.normalize_call(request)
                spent = db.execute("SELECT COALESCE(SUM(amount),0) FROM receipts WHERE day=? AND agent=? AND tool=? AND decision='ALLOWED'", (day, request['agent'], tool)).fetchone()[0]
                reasons = ([] if agent['active'] else ['agent revoked']) + policies.evaluate(rules, tool, arguments, spent)
                decision = 'DENIED' if reasons else 'ALLOWED'
                policy_record = {k: v for k, v in agent.items() if k != 'public_key'}
                receipt = self._append(db, now, day, request['agent'], tool, policies.daily_amount(rules, tool, arguments) if decision == 'ALLOWED' else 0, decision, {
                    'type': 'authorization', 'request': request, 'agent_signature': signature, 'decision': decision,
                    'reasons': reasons, 'key_assurance': agent['assurance'],
                    'policy_sha256': hashlib.sha256(canonical(policy_record)).hexdigest(), 'execution': 'mock_only'})
                db.execute('COMMIT')
                return receipt
            except AuthorizationError: raise
            except BaseException:
                db.execute('ROLLBACK'); raise

    def record_execution(self, auth_seq, outcome, detail):
        """Append a linked receipt for the downstream result. At most one per authorization."""
        if outcome not in ('EXECUTED', 'EXECUTION_FAILED'): raise ValueError('invalid outcome')
        now = int(self.clock()); day = datetime.fromtimestamp(now, timezone.utc).date().isoformat()
        with closing(connect(self.path)) as db:
            db.execute('BEGIN IMMEDIATE')
            try:
                row = db.execute('SELECT agent,decision,tool FROM receipts WHERE seq=?', (auth_seq,)).fetchone()
                if not row or row[1] != 'ALLOWED': raise ValueError('no allowed authorization with that seq')
                if db.execute('SELECT 1 FROM executions WHERE auth_seq=?', (auth_seq,)).fetchone(): raise ValueError('execution already recorded')
                receipt = self._append(db, now, day, row[0], row[2], 0, outcome, {
                    'type': 'execution', 'authorization_seq': auth_seq, 'outcome': outcome, 'detail': detail})
                db.execute('INSERT INTO executions VALUES (?,?)', (auth_seq, receipt['body']['seq']))
                db.execute('COMMIT')
                return receipt
            except BaseException:
                db.execute('ROLLBACK'); raise

    def _append(self, db, now, day, agent, tool, amount, decision, fields):
        prior = db.execute('SELECT seq,body,signature FROM receipts ORDER BY seq DESC LIMIT 1').fetchone()
        previous = receipt_hash({'body': json.loads(prior[1]), 'signature': prior[2]}) if prior else None
        body = {'seq': prior[0] + 1 if prior else 1, 'previous_hash': previous, 'timestamp': now, 'gateway_audience': self.audience, **fields}
        signed = b64(self.key.sign(canonical(body), ec.ECDSA(hashes.SHA256())))
        db.execute('INSERT INTO receipts VALUES (?,?,?,?,?,?,?,?)', (body['seq'], day, agent, tool, amount, decision, canonical(body).decode(), signed))
        return {'body': body, 'signature': signed}

    def audit(self):
        with closing(connect(self.path)) as db:
            return [{'body': json.loads(b), 'signature': s} for b, s in db.execute('SELECT body,signature FROM receipts ORDER BY seq')]


def verify_audit(receipts, public, expected_head=None):
    prev = None
    for i, r in enumerate(receipts, 1):
        if r['body']['seq'] != i or r['body']['previous_hash'] != prev or not verify(public, r['body'], r['signature']): return False
        prev = receipt_hash(r)
    return expected_head is None or prev == expected_head
