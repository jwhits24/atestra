"""Builds the console's view from the backups in your storage. Nothing here is trusted until it
verifies: every backup file must carry a valid gateway signature, a machine's files must join into
one chain, and the gateway key must be approved for that machine by a record signed with your
organisation's policy key. The first key a machine ever shows is approved automatically; once a
machine has any approval, every other key waits for an admin."""
import gzip, io, json, re, threading, time
from dataclasses import dataclass, field

from .storage import Exists
from .verify import verify_segment, verify_segments

MAX_OBJECT = 16 * 1024 * 1024          # one backup file, compressed or not (a day of heavy use is well under 1 MB)
DEFAULT_BUDGET = 512 * 1024 * 1024     # all backups held in memory; past it, files are left out and their machines marked broken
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
    events: list = field(default_factory=list)  # audit-log rows, newest first

    @property
    def label(self): return self.fingerprint or self.folder_key

    @property
    def last_activity(self):
        return max([e['time'] for e in self.events[:50]] + [0])


def flatten(machine, fp, r):
    """One audit-log row. Receipt bodies are only as trustworthy as the machine that signed them, so
    every field is checked for type and anything odd becomes text."""
    b = r['body'] if isinstance(r, dict) and isinstance(r.get('body'), dict) else {}
    req = b.get('request') if isinstance(b.get('request'), dict) else {}
    a = req.get('action') if isinstance(req.get('action'), dict) else {}
    s = lambda v: v if isinstance(v, str) else ('' if v is None else str(v)[:500])
    num = lambda v: v if isinstance(v, int) and not isinstance(v, bool) else 0
    reasons = b.get('reasons') if isinstance(b.get('reasons'), list) else ([b['error']] if b.get('error') else [])
    return {'machine': machine, 'key': fp[:16], 'seq': num(b.get('seq')), 'kind': s(b.get('kind')), 'decision': s(b.get('decision')),
            'time': num(b.get('timestamp')), 'tool': s(a.get('tool') or b.get('tool')), 'summary': s(a.get('summary') or b.get('destination')),
            'reasons': [s(x) for x in reasons[:20]], 'session': s(a.get('session') or b.get('session')),
            'policy': s(b.get('policy_sha256'))[:12]}


def safe(name): return re.sub(r'[^A-Za-z0-9_.@-]', '-', name)[:120] or 'machine'


class Index:
    def __init__(self, store, anchor, backup_prefix='atestra/', console_store=None, console_prefix='atestra-console/',
                 refresh_seconds=60, stale_hours=48, clock=time.time, budget=DEFAULT_BUDGET):
        self.store, self.anchor, self.backup_prefix = store, anchor, backup_prefix.strip('/') + '/'
        self.console_store = console_store or store
        self.keys_prefix = console_prefix.strip('/') + '/keys/'
        self.refresh_seconds, self.stale_hours, self.clock = refresh_seconds, stale_hours, clock
        self.cache, self.unreadable, self.sizes, self.budget = {}, {}, {}, budget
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
                c.message = f'{len(unread)} backup file(s) left out: {self.unreadable.get(unread[0], "could not be read")}'
            else:
                ok, msg, receipts, good = verify_segments(segs)
                c.message = msg
                if ok and not good[0]['gateway_key_fingerprint'].startswith(fp16):
                    c.message = 'folder name does not match the gateway key inside'
                elif ok:
                    fp = good[0]['gateway_key_fingerprint']
                    c.events = sorted((flatten(machine, fp, r) for r in receipts), key=lambda e: (e['time'], e['seq']), reverse=True)
                    c.ok, c.receipts, c.fingerprint = True, receipts, fp
                    c.last_export = max(s['exported_at'] for s in good)
                    c.approved = approvals.get(safe(machine), {}).get(c.fingerprint)
        except Exception as e:  # one bad folder must never stop the rest of the organisation's view
            c.ok, c.message, c.receipts, c.events, c.fingerprint = False, f'could not check these backups ({type(e).__name__})', [], [], ''
        return c

    def _load(self, key, size):
        """Reads, checks and caches one backup file. Only files that verify on their own are kept in memory,
        and only while the total stays under the budget; anything else is remembered as a short reason."""
        if key in self.cache or key in self.unreadable: return
        if size > MAX_OBJECT: self.unreadable[key] = 'file too large'; return
        if sum(self.sizes.values()) + size > self.budget: self.unreadable[key] = 'over the memory budget'; return
        try:
            seg = self._read(key, size)
        except Exception as e:
            self.unreadable[key] = type(e).__name__; return
        ok, info = verify_segment(seg) if isinstance(seg, dict) else (False, 'not a JSON object')
        if not ok: self.unreadable[key] = f'fails verification: {info}'; return
        weight = len(json.dumps(seg['receipts'], separators=(',', ':')))
        if sum(self.sizes.values()) + weight > self.budget: self.unreadable[key] = 'over the memory budget'; return
        self.cache[key], self.sizes[key] = seg, weight

    def _rebuild(self):
        groups, listed = {}, set()
        for key, size in self.store.list(self.backup_prefix):
            rest = key[len(self.backup_prefix):].split('/')
            if len(rest) < 3 or not NAME.search(rest[-1]) or not FP16.match(rest[1]): continue
            listed.add(key)
            if len(listed) > 200000: raise ValueError('more than 200,000 backup files; archive older ones')
            self._load(key, size)
            groups.setdefault((rest[0], rest[1]), []).append(key)
        for k in [k for k in self.cache if k not in listed]: self.cache.pop(k); self.sizes.pop(k, None)
        for k in [k for k in self.unreadable if k not in listed]: self.unreadable.pop(k)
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
        events = [e for c in chains if c.ok for e in c.events]
        events.sort(key=lambda e: (e['time'], e['seq']), reverse=True)
        self.chains, self.events = chains, events

    def status(self, c):
        if not c.ok: return 'broken', c.message
        if not c.approved: return 'new key', 'this gateway key is not approved for this machine; approve it only if you know why the machine has a new key'
        if self.clock() - c.last_export > self.stale_hours * 3600:
            return 'stale', f'no backup for over {self.stale_hours} hours'
        return 'ok', c.message
