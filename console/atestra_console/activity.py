"""Admin activity: one create-only record per console action (who, what, when), signed with the
organisation's policy key so a record written by anyone else is shown as forged."""
import json, secrets, time


class Activity:
    def __init__(self, store, console_prefix, anchor, clock=time.time):
        self.store, self.prefix, self.anchor, self.clock = store, console_prefix.strip('/') + '/activity/', anchor, clock

    def record(self, who, action, **details):
        t = self.clock()
        rec = self.anchor.sign_record({'at': int(t), 'who': who, 'action': action, **details})
        self.store.put(f"{self.prefix}{time.strftime('%Y%m%dT%H%M%SZ', time.gmtime(t))}-{secrets.token_hex(4)}.json", json.dumps(rec).encode())
        return rec

    def keys(self): return sorted((k for k, _ in self.store.list(self.prefix)), reverse=True)

    def recent(self, n=200):
        """Newest first; each with 'verified' False if it was not signed by the policy key."""
        out = []
        for k in self.keys()[:n]:
            try: rec = json.loads(self.store.get(k))
            except Exception: rec = None
            if not isinstance(rec, dict): rec = {'action': 'unreadable record', 'object': k}
            out.append({**rec, 'verified': self.anchor.verify_record(rec)})
        return out
