"""Admin activity: one create-only record per console action (who, what, when)."""
import json, secrets, time


class Activity:
    def __init__(self, store, console_prefix, clock=time.time):
        self.store, self.prefix, self.clock = store, console_prefix.strip('/') + '/activity/', clock

    def record(self, who, action, **details):
        t = self.clock()
        rec = {'at': int(t), 'who': who, 'action': action, **details}
        self.store.put(f"{self.prefix}{time.strftime('%Y%m%dT%H%M%SZ', time.gmtime(t))}-{secrets.token_hex(4)}.json", json.dumps(rec).encode())
        return rec

    def keys(self): return sorted((k for k, _ in self.store.list(self.prefix)), reverse=True)

    def recent(self, n=200):
        out = []
        for k in self.keys()[:n]:
            try: out.append(json.loads(self.store.get(k)))
            except ValueError: pass
        return out
