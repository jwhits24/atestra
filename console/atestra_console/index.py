"""Builds the console's view from the backups in your storage. Nothing here is trusted until it
verifies: every backup file must carry a valid gateway signature, a machine's files must join into
one chain, and the gateway key must be approved for that machine by a record signed with your
organisation's policy key. The first key a machine ever shows is approved automatically; once a
machine has any approval, every other key waits for an admin."""
import gzip, io, json, re, threading, time
from dataclasses import dataclass, field

from .storage import Exists
from .verify import verify_segments

MAX_OBJECT = 64 * 1024 * 1024
NAME = re.compile(r'receipts-\d+-\d+-[0-9TZ]+\.json(\.gz)?$')
FP16 = re.compile(r'^[0-9a-f]{16}$')


@dataclass
class Chain:
    machine: str
    folder_key: str                      # the 16-hex key folder, as uploaded; only a label
    fingerprint: str = ''                # set only when every file in the folder verifies
    ok: bool = False
    message: str = ''
    receipts: list = field(default_factory=list)
    objects: list = field(default_factory=list)
    last_export: int = 0                 # from verified files only
    approved: dict = None                # signed approval record, or None

    @property
    def label(self): return self.fingerprint or self.folder_key

    @property
    def last_activity(self):
        return max([r['body'].get('timestamp', 0) for r in self.receipts[-50:] if isinstance(r['body'].get('timestamp'), int)] + [0])


def flatten(machine, fp, r):
    b = r['body']; a = (b.get('request') or {}).get('action') or {}
    s = lambda v: v if isinstance(v, str) else ('' if v is None else str(v))
    reasons = b.get('reasons') if isinstance(b.get('reasons'), list) else ([b['error']] if b.get('error') else [])
    return {'machine': machine, 'key': fp[:16], 'seq': b.get('seq'), 'kind': s(b.get('kind')), 'decision': s(b.get('decision')),
            'time': b.get('timestamp') if isinstance(b.get('timestamp'), int) else 0,
            'tool': s(a.get('tool') or b.get('tool')), 'summary': s(a.get('summary') or b.get('destination')),
            'reasons': [s(x) for x in reasons], 'session': s(a.get('session') or b.get('session')),
            'policy': s(b.get('policy_sha256'))[:12]}


def safe(name): return re.sub(r'[^A-Za-z0-9_.@-]', '-', name)[:120] or 'machine'


class Index:
    def __init__(self, store, anchor, backup_prefix='atestra/', console_store=None, console_prefix='atestra-console/',
                 refresh_seconds=60, stale_hours=48, clock=time.time):
        self.store, self.anchor, self.backup_prefix = store, anchor, backup_prefix.strip('/') + '/'
        self.console_store = console_store or store
        self.keys_prefix = console_prefix.strip('/') + '/keys/'
        self.refresh_seconds, self.stale_hours, self.clock = refresh_seconds, stale_hours, clock
        self.cache, self.unreadable = {}, {}
        self.chains, self.events, self.loaded_at, self.error = [], [], 0, None
        self.forged_records = 0
        self.lock = threading.Lock()

    def _read(self, key, size):
        if size > MAX_OBJECT: raise ValueError('object too large')
        raw = self.store.get(key)
        if key.endswith('.gz'):
            with gzip.GzipFile(fileobj=io.BytesIO(raw)) as g: raw = g.read(MAX_OBJECT + 1)
        if len(raw) > MAX_OBJECT: raise ValueError('object too large')
        return json.loads(raw)

    def approvals(self):
        """{machine folder: {fingerprint: record}} from records signed with the policy key only."""
        out, forged = {}, 0
        for k, _ in self.console_store.list(self.keys_prefix):
            parts = k[len(self.keys_prefix):].split('/')
            if len(parts) != 2 or not parts[1].endswith('.json'): continue
            try: rec = json.loads(self.console_store.get(k))
            except Exception: forged += 1; continue
            if (isinstance(rec, dict) and self.anchor.verify_record(rec) and safe(str(rec.get('machine', ''))) == parts[0]
                    and rec.get('fingerprint') == parts[1][:-5]):
                out.setdefault(parts[0], {})[rec['fingerprint']] = rec
            else:
                forged += 1
        self.forged_records = forged
        return out

    def approve(self, machine, fp, by, note='approved by an admin'):
        rec = self.anchor.sign_record({'machine': machine, 'fingerprint': fp, 'approved_by': by, 'approved_at': int(self.clock()), 'note': note})
        try: self.console_store.put(f'{self.keys_prefix}{safe(machine)}/{fp}.json', json.dumps(rec, indent=2).encode())
        except Exists: pass
        self.loaded_at = 0
        return rec

    def refresh(self, force=False):
        with self.lock:
            if not force and self.clock() - self.loaded_at < self.refresh_seconds: return
            try:
                self._rebuild()
                self.error = None
            except Exception as e:  # storage unreachable: shown on every page; the last good view stays up
                self.error = f'could not read storage ({type(e).__name__}: {str(e)[:200]})'
            self.loaded_at = self.clock()

    def _chain(self, machine, fp16, keys, replaced, approvals):
        c = Chain(machine, fp16, objects=sorted(keys))
        try:
            segs = [self.cache[k] for k in keys if k in self.cache]
            unread = [k for k in keys if k not in self.cache]
            over = [k for k in keys if k in replaced]
            if over:
                c.message = f'{len(over)} backup file(s) were replaced after upload'
            elif unread:
                c.message = f'{len(unread)} backup file(s) could not be read'
            else:
                ok, msg, receipts, good = verify_segments(segs)
                c.message = msg
                if ok and not good[0]['gateway_key_fingerprint'].startswith(fp16):
                    c.message = 'folder name does not match the gateway key inside'
                elif ok:
                    c.ok, c.receipts, c.fingerprint = True, receipts, good[0]['gateway_key_fingerprint']
                    c.last_export = max(s['exported_at'] for s in good)
                    c.approved = approvals.get(safe(machine), {}).get(c.fingerprint)
        except Exception as e:  # one bad folder must never stop the rest of the organisation's view
            c.ok, c.message = False, f'could not check these backups ({type(e).__name__})'
        return c

    def _rebuild(self):
        groups = {}
        for key, size in self.store.list(self.backup_prefix):
            rest = key[len(self.backup_prefix):].split('/')
            if len(rest) < 3 or not NAME.search(rest[-1]) or not FP16.match(rest[1]): continue
            if key not in self.cache and key not in self.unreadable:
                try:
                    seg = self._read(key, size)
                    if isinstance(seg, dict): self.cache[key] = seg
                    else: self.unreadable[key] = 'not an object'
                except Exception as e: self.unreadable[key] = type(e).__name__
            groups.setdefault((rest[0], rest[1]), []).append(key)
        replaced = self.store.replaced(self.backup_prefix) if hasattr(self.store, 'replaced') else set()
        approvals = self.approvals()
        chains = [self._chain(m, fp16, keys, replaced, approvals) for (m, fp16), keys in sorted(groups.items())]
        # Trust on first use, decided by durable signed approvals for the machine, not by what loaded this time:
        # a machine that has ever had a key approved never gets another key approved automatically.
        for machine in sorted({c.machine for c in chains}):
            if approvals.get(safe(machine)): continue
            mine = [c for c in chains if c.machine == machine]
            if len(mine) == 1 and mine[0].ok:
                mine[0].approved = self.approve(machine, mine[0].fingerprint, 'console', 'first key seen for this machine')
        events = [flatten(c.machine, c.fingerprint, r) for c in chains if c.ok for r in c.receipts]
        events.sort(key=lambda e: (e['time'], e['seq'] if isinstance(e['seq'], int) else 0), reverse=True)
        self.chains, self.events = chains, events

    def status(self, c):
        if not c.ok: return 'broken', c.message
        if not c.approved: return 'new key', 'this gateway key is not approved for this machine; approve it only if you know why the machine has a new key'
        if self.clock() - c.last_export > self.stale_hours * 3600:
            return 'stale', f'no backup for over {self.stale_hours} hours'
        return 'ok', c.message
