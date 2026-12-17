"""Evidence pack: one zip an auditor can check without the console or network access."""
import io, json, time, zipfile

from . import __version__
from .index import MAX_OBJECT, safe

EXPORT_BUDGET = 256 * 1024 * 1024   # backup bytes copied into one pack; the rest are listed, not copied

README = """Atestra evidence pack
=====================

Generated {generated} by {who} from {source} (Atestra console {version}).

What is inside
- verification.json   Each machine's gateway key, whether its backups verify as one unbroken
                      signed chain, receipt counts and who approved the key.
- backups/            The backup files exactly as the machines uploaded them
                      (atestra-segment-v1, gzipped JSON, signed by each machine's gateway key).
- policies/           Every organisation policy published from the console, each signed by the
                      organisation's policy key (held in your cloud key service).
- activity/           What admins did in the console: publishing policy, approving keys, exports.
                      Each record is signed with the organisation's policy key.
- CONTROLS.md         Which records support which control. Supporting evidence only: these
                      records do not by themselves make a system compliant with any standard.

How to check it yourself
- Backups: from the Atestra plugin repository, run
      sh scripts/run.sh verify-export backups/<machine>/<key> --fingerprint <full key fingerprint>
  using the fingerprint from verification.json, ideally compared with one recorded elsewhere
  (for example the machine's first daily report).
- Policies: python -m atestra_console verify-policy policies/<file> --fingerprint <policy key fingerprint>
  (the fingerprint is in policies/INDEX.json; compare it with the one you recorded when you set up)
"""

CONTROLS = """# Records and the controls they support

| Control | What supports it | Where |
| :- | :- | :- |
| ISO/IEC 42001 A.6.2.8 (AI system event logs) | Signed, hash-linked receipt of every tool call decision and result | backups/, verification.json |
| ISO/IEC 42001 A.6.2.6 (operation and monitoring) | Denials, approval requests and their reasons; per-machine backup health | backups/, verification.json |
| ISO/IEC 42001 A.9 (use of AI systems) / A.2 (policies) | Organisation policy versions, who signed each and when | policies/ |
| EU AI Act Art. 12 (record keeping) | Automatically generated logs over the system's operation | backups/ |
| EU AI Act Art. 14(4)(e) (ability to stop) | Kill switch publications (`revoked: true`) and the denials that followed | policies/, backups/ |
| EU AI Act Art. 19 and 26(6) (keep logs at least six months) | Backups in write-once storage with a retention period of at least 6 months (see your storage settings) | your bucket's retention settings |
| EU AI Act Art. 26(2) (people assigned to oversight) | Console admins and their actions | activity/ |

Atestra supports evidence for these controls. It is not a certification and has not been independently audited.
"""


def build(index, policies, activity, who, source, now=None, budget=EXPORT_BUDGET):
    now = now or time.time()
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, 'w', zipfile.ZIP_DEFLATED) as z:
        z.writestr('README.txt', README.format(generated=time.strftime('%Y-%m-%d %H:%M UTC', time.gmtime(now)), who=who, source=source, version=__version__))
        z.writestr('CONTROLS.md', CONTROLS)
        summary, copied = [], 0
        # Verified machines first, so junk in broken folders can't use up the pack's budget.
        for c in sorted(index.chains, key=lambda c: not c.ok):
            st, why = index.status(c)
            left_out = []
            for k in c.objects:
                name = k.rsplit('/', 1)[-1]
                size = index.listed_sizes.get(k)
                if size is None or size > MAX_OBJECT: left_out.append({'file': name, 'reason': 'larger than a backup file can be'}); continue
                if copied + size > budget: left_out.append({'file': name, 'reason': 'evidence pack size limit reached; copy it from storage'}); continue
                data = index.store.get(k)
                if len(data) > MAX_OBJECT: left_out.append({'file': name, 'reason': 'larger than a backup file can be'}); continue
                copied += len(data)
                z.writestr(f'backups/{safe(c.machine)}/{c.folder_key}/{name}', data)
            summary.append({'machine': c.machine, 'gateway_key_fingerprint': c.fingerprint or None, 'key_folder': c.folder_key, 'status': st, 'detail': why,
                            'receipts': len(c.receipts), 'backup_files': len(c.objects), 'last_backup': c.last_export, 'key_approval': c.approved,
                            'backup_files_left_out': left_out})
        z.writestr('verification.json', json.dumps({'generated_at': int(now), 'machines': summary}, indent=2))
        pol = []
        for k in policies.history():
            data = policies.store.get(k)
            _, ok, why = policies.check_key(k)
            pol.append({'file': k.rsplit('/', 1)[-1], 'signed_by_organisation_key': ok, 'detail': why})
            z.writestr(f'policies/{k.rsplit("/", 1)[-1]}', data)
        z.writestr('policies/INDEX.json', json.dumps({'organisation_policy_key_fingerprint': policies.anchor.fingerprint(), 'versions': pol}, indent=2))
        for k in activity.keys():
            z.writestr(f'activity/{k.rsplit("/", 1)[-1]}', activity.store.get(k))
    return buf.getvalue()
