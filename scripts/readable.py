"""Readable versions of Atestra's receipt log: an HTML report page and a CSV for Excel or Google Sheets.

Open source (Apache-2.0). Standard library only. The signed JSON stays the record of truth; these are views of it,
and the page says whether the chain behind it verified.
"""
import csv, html, io, json
from datetime import datetime, timezone

import atestra as A

VERBS = {'Bash': 'Ran a command', 'Read': 'Read a file', 'Write': 'Wrote a file', 'Edit': 'Edited a file',
         'MultiEdit': 'Edited a file', 'NotebookEdit': 'Edited a notebook', 'Grep': 'Searched files', 'Glob': 'Listed files',
         'LS': 'Listed a folder', 'WebFetch': 'Opened a web page', 'WebSearch': 'Searched the web', 'Task': 'Started a sub-agent',
         'Agent': 'Started a sub-agent', 'TodoWrite': 'Updated its to-do list'}
DECISION_LABEL = {'ALLOWED': 'Allowed', 'ASK_HUMAN': 'Asked a person', 'DENIED': 'Blocked'}

def _t(ts, fmt='%Y-%m-%d %H:%M:%S UTC'):
    try: return datetime.fromtimestamp(ts, timezone.utc).strftime(fmt) if ts else ''
    except (OverflowError, OSError, ValueError, TypeError): return 'invalid time'

def _num(v): return v if isinstance(v, (int, float)) and not isinstance(v, bool) else 0
def _str(v): return v if isinstance(v, str) else ('' if v is None else json.dumps(v, default=str)[:500])
def _dict(v): return v if isinstance(v, dict) else {}

def what(tool):
    if tool.startswith('mcp__'):
        parts = tool.split('__')
        return f"Used the {parts[-1].replace('_', ' ')} tool" + (f" ({parts[1].replace('plugin_', '').replace('_', ' ')})" if len(parts) > 2 else '')
    return VERBS.get(tool, f'Used {tool}')

def rows(receipts, details=True):
    """One row per tool call: the decision joined with what happened after it."""
    results = {}
    for r in receipts:
        b = _dict(r.get('body') if isinstance(r, dict) else None)
        if b.get('kind') == 'result' and b.get('decision_seq'): results[_num(b['decision_seq'])] = b
    out = []
    # Receipts are treated as untrusted here: a report is still built (and marked invalid) when the chain
    # fails verification, so every field is type-checked and only known decision codes become CSS classes.
    for r in receipts:
        b = _dict(r.get('body') if isinstance(r, dict) else None)
        if b.get('kind') != 'decision': continue
        a = _dict(_dict(b.get('request')).get('action'))
        res = results.get(_num(b.get('seq')))
        code = b.get('decision') if b.get('decision') in DECISION_LABEL else 'OTHER'
        rd = _str((res or {}).get('decision'))
        if code == 'DENIED': outcome = 'Not run (blocked)'
        elif res and rd == 'EXECUTED': outcome = 'Approved by a person, then ran' if code == 'ASK_HUMAN' else 'Ran'
        elif res and rd == 'FAILED': outcome = 'Ran, failed'
        elif res and rd == 'REFUSED_BY_CLAUDE_CODE': outcome = 'Refused by Claude Code'
        else: outcome = 'Not run (declined, interrupted or still running)' if code == 'ASK_HUMAN' else 'No result recorded'
        reasons = b.get('reasons') if isinstance(b.get('reasons'), list) else []
        out.append({'receipt': int(_num(b.get('seq'))), 'time': _t(_num(b.get('timestamp'))), 'timestamp': _num(b.get('timestamp')), 'session': _str(a.get('session')),
                    'tool': _str(a.get('tool')), 'action': what(_str(a.get('tool'))), 'detail': A.one_line(_str(a.get('summary')))[:200] if details else '(details off)',
                    'decision': DECISION_LABEL.get(code, _str(b.get('decision'))), 'decision_code': code,
                    'reason': A.one_line('; '.join(_str(x) for x in reasons)), 'outcome': outcome,
                    'result_sha256': _str((res or {}).get('result_sha256')), 'folder': _str(a.get('cwd')) if details else ''})
    return out

CSV_FIELDS = [('receipt', 'Receipt #'), ('time', 'Time (UTC)'), ('session', 'Session'), ('action', 'What Claude did'), ('tool', 'Tool'),
              ('detail', 'Command or file (secrets masked)'), ('decision', 'Atestra decision'), ('reason', 'Reason'),
              ('outcome', 'Outcome'), ('folder', 'Project folder'), ('result_sha256', 'Result SHA-256')]

def to_csv(rs):
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow([label for _, label in CSV_FIELDS])
    for r in rs:
        # A leading = + - @ would run as a formula in Excel or Sheets; prefix it so commands stay text.
        w.writerow(["'" + str(r[k]) if str(r[k])[:1] and str(r[k])[0] in '=+-@\t\r' else r[k] for k, _ in CSV_FIELDS])
    return '\ufeff' + buf.getvalue()   # BOM so Excel opens it as UTF-8

CSS = """
:root{--navy:#0f2a47;--teal:#2f7a6b;--ink:#1b1b1b;--muted:#5c6670;--line:#dfe1e2;--bg:#f7f8f9;--red:#b50909;--amber:#8a5300;--green:#1f6f43;--link:#1a4480}
*{box-sizing:border-box}body{margin:0;font:16px/1.5 "Public Sans",-apple-system,"Segoe UI",Roboto,Helvetica,Arial,sans-serif;color:var(--ink);background:var(--bg)}
.wrap{max-width:1080px;margin:0 auto;padding:32px 24px 64px}
header{background:#fff;border-bottom:1px solid var(--line)}header .wrap{padding:20px 24px;display:flex;justify-content:space-between;align-items:center;gap:16px;flex-wrap:wrap}
.brand{font-weight:800;font-size:20px;letter-spacing:-.02em;color:var(--navy)}.brand small{display:block;font-weight:500;font-size:13px;color:var(--muted);letter-spacing:0}
.eyebrow{color:var(--teal);font-weight:700;font-size:13px;text-transform:uppercase;letter-spacing:.06em;margin:0 0 6px}
h1{font-size:32px;line-height:1.15;letter-spacing:-.02em;margin:0 0 8px;font-weight:800}h2{font-size:22px;letter-spacing:-.01em;margin:40px 0 12px;font-weight:800}
.lede{color:var(--muted);margin:0 0 24px;font-size:17px}
.badge{display:inline-flex;align-items:center;gap:8px;border-radius:999px;padding:6px 14px;font-weight:700;font-size:14px}
.badge.ok{background:#e3f3e9;color:var(--green)}.badge.bad{background:#fbe3e3;color:var(--red)}
.verify{background:#fff;border:1px solid var(--line);border-left:6px solid var(--green);border-radius:16px;padding:20px 24px;margin:0 0 24px}
.verify.bad{border-left-color:var(--red)}.verify p{margin:6px 0 0;color:var(--muted);font-size:14px}
.tiles{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:12px;margin:0 0 8px}
.tile{background:#fff;border:1px solid var(--line);border-radius:16px;padding:16px 20px}.tile .n{font-size:34px;font-weight:800;letter-spacing:-.02em;line-height:1.1}
.tile .l{color:var(--muted);font-size:14px}.tile.red .n{color:var(--red)}.tile.amber .n{color:var(--amber)}.tile.green .n{color:var(--green)}
table{width:100%;border-collapse:collapse;background:#fff;border:1px solid var(--line);border-radius:16px;overflow:hidden;font-size:14px}
th,td{text-align:left;padding:10px 12px;border-bottom:1px solid var(--line);vertical-align:top}th{background:#f0f2f4;font-size:13px;color:var(--muted);font-weight:700}
tr:last-child td{border-bottom:0}td code{font:13px/1.4 "JetBrains Mono",ui-monospace,Menlo,Consolas,monospace;background:#f3f4f6;border-radius:6px;padding:2px 6px;overflow-wrap:anywhere}
.tag{display:inline-block;border-radius:999px;padding:2px 10px;font-weight:700;font-size:12px;white-space:nowrap}
.tag.ALLOWED{background:#e3f3e9;color:var(--green)}.tag.ASK_HUMAN{background:#fff1d6;color:var(--amber)}.tag.DENIED{background:#fbe3e3;color:var(--red)}
.muted{color:var(--muted)}.small{font-size:13px}details{background:#fff;border:1px solid var(--line);border-radius:16px;padding:14px 20px;margin-top:12px}
summary{cursor:pointer;font-weight:700}pre{font:12px/1.5 "JetBrains Mono",ui-monospace,Menlo,monospace;white-space:pre-wrap;word-break:break-all;background:#0f2a47;color:#e8eef5;border-radius:12px;padding:14px}
.session{margin:24px 0 8px;font-weight:700}.note{font-size:13px;color:var(--muted);margin-top:40px;border-top:1px solid var(--line);padding-top:16px}
a{color:var(--link)}@media print{body{background:#fff}.verify,.tile,table,details{break-inside:avoid}}
"""

def to_html(receipts, *, machine, period_start=None, period_end=None, chain_ok=True, chain_info='', fingerprint='',
            backups=(), checkpoint=None, source_note='', details=True):
    rs = rows(receipts, details)
    e = html.escape
    counts = {k: sum(1 for r in rs if r['decision_code'] == k) for k in ('ALLOWED', 'ASK_HUMAN', 'DENIED')}
    ran = sum(1 for r in rs if r['outcome'].startswith(('Ran', 'Approved')))
    flagged = [r for r in rs if r['decision_code'] != 'ALLOWED']
    start = period_start or (rs[0]['timestamp'] if rs else 0)
    end = period_end or (rs[-1]['timestamp'] if rs else 0)
    sessions = []
    for r in rs:
        if not sessions or sessions[-1][0] != r['session']: sessions.append((r['session'], []))
        sessions[-1][1].append(r)
    out = [f'<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">',
           f'<title>Atestra report: {e(machine)}, {_t(start, "%d %b %Y")}</title><style>{CSS}</style></head><body>',
           '<header><div class="wrap"><div class="brand">Atestra<small>Signed record of what Claude Code did on this machine</small></div>',
           f'<span class="badge {"ok" if chain_ok else "bad"}">{"✓ Verified" if chain_ok else "✗ Verification failed"}</span></div></header>',
           '<main class="wrap">', '<p class="eyebrow">Activity report</p>', f'<h1>{e(machine)}</h1>',
           f'<p class="lede">{_t(start, "%A %d %B %Y, %H:%M")} to {_t(end, "%H:%M UTC" if _t(start, "%Y-%m-%d") == _t(end, "%Y-%m-%d") else "%A %d %B %Y, %H:%M UTC")} · {len(rs)} tool calls in {len(sessions)} Claude Code session{"s" if len(sessions) != 1 else ""}</p>']
    if chain_ok:
        out.append(f'<div class="verify"><strong>✓ This record is intact.</strong> All {len(receipts)} receipts behind this page '
                   f'(a decision before each tool call and a result after the ones that ran, plus backup records) carry a valid signature and link to the one before, so none were changed, removed or reordered after they were written.'
                   f'<p>Gateway key fingerprint <code>{e(fingerprint[:16])}…</code>. Compare it with the one in your first report from this machine.</p></div>')
    else:
        out.append(f'<div class="verify bad"><strong>✗ This record failed verification:</strong> {e(chain_info)}. '
                   'Receipts were changed, removed or reordered after they were written. Treat this machine\'s log as untrusted and investigate.</div>')
    out.append('<div class="tiles">'
               f'<div class="tile"><div class="n">{len(rs)}</div><div class="l">tool calls checked</div></div>'
               f'<div class="tile green"><div class="n">{counts["ALLOWED"]}</div><div class="l">allowed</div></div>'
               f'<div class="tile amber"><div class="n">{counts["ASK_HUMAN"]}</div><div class="l">sent to a person to approve</div></div>'
               f'<div class="tile red"><div class="n">{counts["DENIED"]}</div><div class="l">blocked</div></div>'
               f'<div class="tile"><div class="n">{ran}</div><div class="l">actually ran</div></div></div>')
    out.append('<h2>Needs a look</h2>')
    if flagged:
        out.append('<p class="muted small">Calls Atestra blocked or sent to a person, with its reason and what happened next.</p>'
                   '<table><thead><tr><th>Time</th><th>What Claude tried</th><th>Decision</th><th>Why</th><th>What happened</th></tr></thead><tbody>')
        for r in flagged:
            out.append(f'<tr><td class="small">{_t(r["timestamp"], "%H:%M:%S")}<br><span class="muted">#{e(str(r["receipt"]))}</span></td>'
                       f'<td>{e(r["action"])}<br><code>{e(r["detail"])}</code></td><td><span class="tag {e(r["decision_code"])}">{e(r["decision"])}</span></td>'
                       f'<td>{e(r["reason"])}</td><td>{e(r["outcome"])}</td></tr>')
        out.append('</tbody></table>')
    else:
        out.append('<p>Nothing was blocked or sent for approval in this period.</p>')
    out.append('<h2>Everything Claude did</h2>')
    for sid, items in sessions:
        out.append(f'<p class="session">Session <code>{e(sid[:12])}</code> <span class="muted small">· {_t(items[0]["timestamp"], "%H:%M")} to {_t(items[-1]["timestamp"], "%H:%M")} · {len(items)} calls · {e(items[0]["folder"])}</span></p>'
                   '<table><thead><tr><th>Time</th><th>What Claude did</th><th>Command or file</th><th>Decision</th><th>Outcome</th></tr></thead><tbody>')
        for r in items:
            out.append(f'<tr><td class="small">{_t(r["timestamp"], "%H:%M:%S")}</td><td>{e(r["action"])}</td><td><code>{e(r["detail"])}</code></td>'
                       f'<td><span class="tag {e(r["decision_code"])}">{e(r["decision"])}</span></td><td class="small">{e(r["outcome"])}</td></tr>')
        out.append('</tbody></table>')
    if backups:
        out.append('<h2>Backups</h2><table><thead><tr><th>Destination</th><th>Last backup</th><th>Receipts</th><th>Status</th></tr></thead><tbody>')
        for b in backups:
            out.append(f'<tr><td>{e(b["name"])}</td><td class="small">{e(b["when"])}</td><td>{e(b["range"])}</td><td>{e(b["status"])}</td></tr>')
        out.append('</tbody></table>')
    if checkpoint:
        out.append('<details><summary>Technical details: signed checkpoint</summary><p class="small muted">Keep this. A later log from this machine '
                   'with fewer receipts, or a different head hash at the same count, means receipts were removed or rewritten. '
                   f'To check the backup files yourself: <code>sh scripts/run.sh verify-export FOLDER --fingerprint {e(fingerprint)}</code></p>'
                   f'<pre>{e(json.dumps(checkpoint, indent=1))}</pre></details>')
    out.append('<p class="note">Commands and file paths are shown with passwords, tokens and keys masked; file contents and tool output are never stored, '
               'only their SHA-256 fingerprints. This page is a readable view of the signed JSON record, which is what the verification above checks. '
               'Atestra supports evidence for event logging and monitoring controls (ISO/IEC 42001 A.6.2.6, A.6.2.8; EU AI Act Art. 12 and 26); '
               f'it does not by itself make a system compliant. {e(source_note)}</p></main></body></html>')
    return '\n'.join(out)
