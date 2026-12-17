"""Builds the console's view from the backups in your storage. Nothing here is trusted until it
verifies: each machine's segments must carry valid gateway signatures and join into one chain, and
the gateway key must be one an admin has approved for that machine (the first key seen is approved
automatically and recorded)."""
import gzip, json, re, threading, time
from dataclasses import dataclass, field

from .storage import Exists
from .verify import verify_segments

MAX_OBJECT = 64 * 1024 * 1024
NAME = re.compile(r'receipts-\d+-\d+-[0-9TZ]+\.json(\.gz)?$')


@dataclass
class Chain:
    machine: str
    fingerprint: str = ''
    ok: bool = False
    message: str = ''
    receipts: list = field(default_factory=list)
    objects: list = field(default_factory=list)
    last_export: int = 0
    approved: dict = None  # approval record, or None while waiting for an admin

    @property
    def last_activity(self): return max([r['body'].get('timestamp', 0) for r in self.receipts[-50:]] + [0])


def flatten(machine, fp, r):
    b = r['body']; a = (b.get('request') or {}).get('action') or {}
    return {'machine': machine, 'key': fp[:16], 'seq': b.get('seq'), 'kind': b.get('kind'), 'decision': b.get('decision'),
            'time': b.get('timestamp', 0), 'tool': a.get('tool') or b.get('tool') or '', 'summary': a.get('summary') or b.get('destination') or '',
            'reasons': b.get('reasons') or ([b['error']] if b.get('error') else []), 'session': a.get('session') or b.get('session') or '',
            'policy': (b.get('policy_sha256') or '')[:12]}


def safe(name): return re.sub(r'[^A-Za-z0-9_.@-]', '-', name)[:120] or 'machine'


class Index:
    def __init__(self, store, backup_prefix='atestra/', console_prefix='atestra-console/', refresh_seconds=60, stale_hours=48, clock=time.time):
        self.store, self.backup_prefix = store, backup_prefix.strip('/') + '/'
        self.keys_prefix = console_prefix.strip('/') + '/keys/'
        self.refresh_seconds, self.stale_hours, self.clock = refresh_seconds, stale_hours, clock
        self.cache, self.unreadable = {}, {}
        self.chains, self.events, self.loaded_at, self.error = [], [], 0, None
        self.lock = threading.Lock()

    def _read(self, key, size):
        if size > MAX_OBJECT: raise ValueError('object too large')
        raw = self.store.get(key)
        if key.endswith('.gz'):
            with gzip.GzipFile(fileobj=__import__('io').BytesIO(raw)) as g: raw = g.read(MAX_OBJECT + 1)
        if len(raw) > MAX_OBJECT: raise ValueError('object too large')
        return json.loads(raw)

    def approvals(self):
        out = {}
        for k, _ in self.store.list(self.keys_prefix):
            parts = k[len(self.keys_prefix):].split('/')
            if len(parts) == 2 and parts[1].endswith('.json'):
                try: out[(parts[0], parts[1][:-5])] = json.loads(self.store.get(k))
                except ValueError: pass
        return out

    def approve(self, machine, fp, by, note='approved by an admin'):
        rec = {'machine': machine, 'fingerprint': fp, 'approved_by': by, 'approved_at': int(self.clock()), 'note': note}
        try: self.store.put(f'{self.keys_prefix}{safe(machine)}/{fp}.json', json.dumps(rec, indent=2).encode())
        except Exists: pass
        self.loaded_at = 0
        return rec

    def refresh(self, force=False):
        with self.lock:
            if not force and self.clock() - self.loaded_at < self.refresh_seconds: return
            try:
                self._rebuild()
                self.error = None
            except Exception as e:  # shown on every page; the last good view stays up
                self.error = f'could not read storage ({type(e).__name__}: {str(e)[:200]})'
            self.loaded_at = self.clock()

    def _rebuild(self):
        groups = {}
        for key, size in self.store.list(self.backup_prefix):
            rest = key[len(self.backup_prefix):].split('/')
            if len(rest) < 3 or not NAME.search(rest[-1]): continue
            if key not in self.cache and key not in self.unreadable:
                try: self.cache[key] = self._read(key, size)
                except (ValueError, OSError, EOFError) as e: self.unreadable[key] = type(e).__name__
            groups.setdefault((rest[0], rest[1]), []).append(key)
        approvals = self.approvals()
        chains = []
        for (machine, fp16), keys in sorted(groups.items()):
            segs = [self.cache[k] for k in keys if k in self.cache and isinstance(self.cache[k], dict)]
            bad = [k for k in keys if k in self.unreadable or not isinstance(self.cache.get(k), dict)]
            ok, msg, receipts = verify_segments(segs)
            fp = next((s.get('gateway_key_fingerprint') for s in segs if isinstance(s.get('gateway_key_fingerprint'), str)), '')
            if ok and not fp.startswith(fp16): ok, msg = False, 'folder name does not match the gateway key inside'
            if bad: ok, msg = False, f'{len(bad)} backup file(s) could not be read'
            c = Chain(machine, fp, ok, msg, receipts, sorted(keys), max([s.get('exported_at', 0) for s in segs if isinstance(s.get('exported_at'), int)] + [0]))
            c.approved = approvals.get((safe(machine), fp))
            chains.append(c)
        # Trust on first use: a machine's first valid key is approved automatically; any later key waits for an admin.
        for machine in {c.machine for c in chains}:
            mine = [c for c in chains if c.machine == machine]
            if c_ok := [c for c in mine if c.ok]:
                if not any(c.approved for c in mine):
                    first = min(c_ok, key=lambda c: min([r['body'].get('timestamp', 0) for r in c.receipts[:1]] + [c.last_export]))
                    first.approved = self.approve(machine, first.fingerprint, 'console', 'first key seen for this machine')
        events = [flatten(c.machine, c.fingerprint, r) for c in chains if c.ok for r in c.receipts]
        events.sort(key=lambda e: (e['time'], e['seq']), reverse=True)
        self.chains, self.events = chains, events

    def status(self, c):
        if not c.ok: return 'broken', c.message
        if not c.approved: return 'new key', 'a new gateway key appeared for this machine; approve it if the machine was reinstalled'
        if self.clock() - c.last_export > self.stale_hours * 3600:
            return 'stale', f'no backup for over {self.stale_hours} hours'
        return 'ok', c.message
