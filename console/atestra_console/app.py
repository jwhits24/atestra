"""The console web app (plain WSGI, no framework). Every page is server-rendered HTML with no
scripts, so the Content-Security-Policy can forbid all of them."""
import csv, hmac, hashlib, io, json, os, secrets, time, urllib.parse
from collections import Counter
from html import escape
from pathlib import Path

from . import __version__, signer as signer_mod, storage as storage_mod
from .activity import Activity
from .auth import Auth, Denied
from .evidence import build as build_evidence
from .index import Index
from .policy import SIG_KEY, PolicyStore, check, sign, unsigned, verify_signed

HERE = Path(__file__).parent
PAGE_SIZE = 100
NAV = [('/', 'Overview'), ('/machines', 'Machines'), ('/audit', 'Audit log'), ('/policy', 'Policy'),
       ('/evidence', 'Evidence'), ('/activity', 'Admin activity'), ('/settings', 'Settings')]
DECISION_TAG = {'ALLOWED': 'ok', 'EXECUTED': 'ok', 'DENIED': 'bad', 'ASK_HUMAN': 'warn', 'FAILED': 'warn',
                'REFUSED_BY_CLAUDE_CODE': 'warn', 'BACKUP_FAILED': 'bad', 'REPORT_FAILED': 'bad'}
STATUS_TAG = {'ok': 'ok', 'broken': 'bad', 'new key': 'warn', 'stale': 'warn'}


def h(v): return escape(str(v), quote=True)
def when(ts):
    if not ts: return 'never'
    try: return time.strftime('%Y-%m-%d %H:%M UTC', time.gmtime(ts))
    except (OverflowError, OSError, ValueError, TypeError): return 'invalid time'
def tag(text, kind): return f'<span class="tag tag-{kind}">{h(text)}</span>'


class Response:
    def __init__(self, body=b'', status='200 OK', ctype='text/html; charset=utf-8', headers=()):
        self.body = body.encode() if isinstance(body, str) else body
        self.status, self.headers = status, [('Content-Type', ctype), *headers]


def redirect(to): return Response('', '303 See Other', headers=[('Location', to)])


class Console:
    def __init__(self, env=os.environ, store=None, signer=None, auth=None, clock=time.time, console_store=None):
        self.env, self.clock = env, clock
        self.store = store or storage_mod.from_env(env)
        self.console_store = console_store or storage_mod.console_from_env(env, self.store)
        self.signer = signer or signer_mod.from_env(env)
        self.anchor = signer_mod.TrustAnchor(self.signer)
        self.auth = auth or Auth(env)
        self.demo = self.auth.mode == 'demo'
        cp = env.get('ATESTRA_CONSOLE_PREFIX', 'atestra-console/')
        self.index = Index(self.store, self.anchor, env.get('ATESTRA_BACKUP_PREFIX', 'atestra/'), self.console_store, cp,
                           int(env.get('ATESTRA_REFRESH_SECONDS', '60')), int(env.get('ATESTRA_STALE_HOURS', '48')), clock)
        self.policies = PolicyStore(self.console_store, cp, self.anchor)
        self.activity = Activity(self.console_store, cp, self.anchor, clock)
        self.secret = (env.get('ATESTRA_SESSION_SECRET') or secrets.token_hex(32)).encode()
        self.templates = {}
        for name in ('recommended', 'strict'):
            for d in (Path(env.get('ATESTRA_ADMIN_KIT', '/app/admin')), HERE.parent.parent / 'admin'):
                f = d / f'atestra-org-policy.{name}.json'
                if f.is_file(): self.templates[name] = f.read_text(); break

    # ------------------------------------------------------------------ plumbing

    def __call__(self, environ, start_response):
        try:
            resp = self.handle(environ)
        except Exception as e:  # never leak a traceback to the browser
            import traceback; traceback.print_exc()
            resp = Response(self.page('Something went wrong', f'<p>The console hit an error ({h(type(e).__name__)}). Details are in the server log.</p>', None, None), '500 Internal Server Error')
        headers = resp.headers + [
            ('Content-Security-Policy', "default-src 'none'; style-src 'self'; img-src 'self' data:; form-action 'self'; frame-ancestors 'none'; base-uri 'none'"),
            ('X-Content-Type-Options', 'nosniff'), ('Referrer-Policy', 'same-origin'), ('X-Frame-Options', 'DENY'),
            ('Cache-Control', 'no-store'), ('Content-Length', str(len(resp.body)))]
        start_response(resp.status, headers)
        return [resp.body]

    def handle(self, environ):
        path, method = environ.get('PATH_INFO') or '/', environ['REQUEST_METHOD']
        if path == '/healthz': return Response('ok', ctype='text/plain')
        if path == '/static/console.css': return Response((HERE / 'static' / 'console.css').read_bytes(), ctype='text/css', headers=[('Cache-Control', 'max-age=3600')])
        try:
            user, role = self.auth.identify(environ)
        except Denied as e:
            return Response(self.page('Access refused', f'<p>{h(e)}.</p><p>Ask an Atestra admin to add you, or sign in again.</p>', None, None), '403 Forbidden')
        q = urllib.parse.parse_qs(environ.get('QUERY_STRING', ''))
        form = {}
        if method == 'POST':
            if self.demo: return Response(self.page('Read-only demo', '<p>This is a demo with sample data. Changes are switched off.</p>', user, role), '403 Forbidden')
            n = int(environ.get('CONTENT_LENGTH') or 0)
            if n > 512 * 1024: return Response('too large', '413 Payload Too Large', 'text/plain')
            form = {k: v[0] for k, v in urllib.parse.parse_qs(environ['wsgi.input'].read(n).decode('utf-8', 'replace'), keep_blank_values=True).items()}
            origin = environ.get('HTTP_ORIGIN')
            host = environ.get('HTTP_X_FORWARDED_HOST') or environ.get('HTTP_HOST', '')
            if origin and origin != 'null' and urllib.parse.urlparse(origin).netloc != host:
                return Response('cross-site request refused', '403 Forbidden', 'text/plain')
            if not hmac.compare_digest(form.get('csrf', ''), self.csrf(user)):
                return Response('form expired; go back, reload and try again', '403 Forbidden', 'text/plain')
            if role != 'admin': return Response(self.page('Admins only', '<p>Auditors can view and export, not change.</p>', user, role), '403 Forbidden')
        self.index.refresh()
        routes = {
            ('GET', '/'): self.overview, ('GET', '/machines'): self.machines, ('POST', '/machines/approve'): self.approve,
            ('GET', '/audit'): self.audit, ('GET', '/audit.csv'): self.audit_csv,
            ('GET', '/policy'): self.policy, ('POST', '/policy'): self.policy_post, ('GET', '/policy/download'): self.policy_download,
            ('POST', '/policy/stop'): self.policy_stop,
            ('GET', '/evidence'): self.evidence, ('GET', '/evidence.zip'): self.evidence_zip,
            ('GET', '/activity'): self.activity_page, ('GET', '/settings'): self.settings,
        }
        fn = routes.get((method, path))
        if not fn: return Response(self.page('Not found', '<p>No such page.</p>', user, role), '404 Not Found')
        return fn(user=user, role=role, q=q, form=form)

    def csrf(self, user): return hmac.new(self.secret, user.encode(), hashlib.sha256).hexdigest()[:32]
    def hidden(self, user): return f'<input type="hidden" name="csrf" value="{h(self.csrf(user))}">'

    def page(self, title, body, user, role, active=None):
        nav = ''.join(f'<a href="{href}"{" aria-current=page" if href == active else ""}>{h(t)}</a>' for href, t in NAV) if user else ''
        banner = ''
        if self.demo: banner += '<div class="banner banner-info">Public demo with sample data. Run your own console in your cloud to see your organisation\'s records.</div>'
        if user and self.index.warning: banner += f'<div class="banner banner-bad">{h(self.index.warning)}.</div>'
        if user and self.index.error: banner += f'<div class="banner banner-bad">{h(self.index.error)}. Showing the last records that loaded.</div>'
        who = f'<span class="who">{h(user)} · {h(role)}</span>' if user else ''
        return f'''<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{h(title)} · Atestra console</title><link rel="stylesheet" href="/static/console.css"></head><body>
<a class="skip" href="#main">Skip to content</a>
<header class="top"><div class="wrap"><a class="brand" href="/">Atestra <span>console</span></a>{who}</div></header>
{banner}<div class="wrap layout"><nav aria-label="Console">{nav}</nav><main id="main"><h1>{h(title)}</h1>{body}</main></div>
<footer class="wrap foot">Atestra console {__version__} · Apache-2.0 · <a href="https://github.com/jwhits24/atestra">Source</a> · Supports evidence for ISO/IEC 42001 and EU AI Act controls; not a certification.</footer>
</body></html>'''

    def ok(self, title, body, user, role, active): return Response(self.page(title, body, user, role, active))

    # ------------------------------------------------------------------ pages

    def overview(self, user, role, **_):
        ix = self.index
        statuses = Counter(ix.status(c)[0] for c in ix.chains)
        machines = len({c.machine for c in ix.chains})
        week = self.clock() - 7 * 86400
        recent = [e for e in ix.events if e['time'] >= week and e['kind'] == 'decision']
        tally = Counter(e['decision'] for e in recent)
        key, pol = self.policies.current()
        if pol:
            ok, why = verify_signed(pol, self.anchor.fingerprint())
            stopped = pol.get('revoked') is True
            pol_html = (f'<p>Version <strong>{h(pol.get("version"))}</strong>, {len(pol.get("rules", []))} rules. {h(why) if ok else tag("signature invalid", "bad")}</p>'
                        + (f'<p>{tag("Emergency stop is on", "bad")} Every tool call on machines with this policy installed is denied.</p>' if stopped else ''))
        else:
            pol_html = '<p>No policy published from the console yet. <a href="/policy">Publish one</a>.</p>'
        attention = [c for c in ix.chains if ix.status(c)[0] != 'ok']
        forged = len(self.policies.untrusted()) + ix.forged_records
        if forged:
            pol_html += (f'<div class="banner-inline bad"><strong>{forged} record(s) in the console\'s storage were not signed by your policy key</strong> '
                         'and are ignored. Something other than this console wrote there; check who can write to that storage.</div>')
        att = ''.join(f'<li>{tag(ix.status(c)[0], STATUS_TAG[ix.status(c)[0]])} <a href="/machines#{h(c.machine)}">{h(c.machine)}</a>: {h(ix.status(c)[1])}</li>' for c in attention[:10])
        denials = [e for e in ix.events if e['decision'] in ('DENIED', 'ASK_HUMAN')][:10]
        body = f'''
<div class="cards">
 <div class="card"><div class="eyebrow">Machines</div><div class="big">{machines}</div><div>{statuses.get("ok", 0)} healthy</div></div>
 <div class="card"><div class="eyebrow">Need attention</div><div class="big">{len(attention)}</div><div>broken, new key or stale</div></div>
 <div class="card"><div class="eyebrow">Tool calls, 7 days</div><div class="big">{len(recent)}</div><div>{tally.get("DENIED", 0)} denied · {tally.get("ASK_HUMAN", 0)} sent for approval</div></div>
</div>
<h2>Organisation policy</h2>{pol_html}
<h2>Needs attention</h2>{"<ul class=plain>" + att + "</ul>" if att else "<p>Nothing. Every machine's backups verify and are recent.</p>"}
<h2>Latest denials and approval requests</h2>{self.event_table(denials) if denials else "<p>None yet.</p>"}
<p><a href="/audit?decision=DENIED">All denials</a> · <a href="/audit">Full audit log</a></p>'''
        return self.ok('Overview', body, user, role, '/')

    def event_table(self, events):
        rows = ''.join(
            f'<tr><td>{h(when(e["time"]))}</td><td>{h(e["machine"])}</td><td><code>{h(e["tool"])}</code></td>'
            f'<td class="wrapcell"><code>{h(e["summary"])}</code></td><td>{tag(e["decision"] or e["kind"], DECISION_TAG.get(e["decision"], "plain"))}</td>'
            f'<td class="wrapcell">{h("; ".join(e["reasons"]))}</td><td>#{h(e["seq"])}</td></tr>' for e in events)
        return f'<div class="scroll"><table><thead><tr><th>Time</th><th>Machine</th><th>Tool</th><th>Call</th><th>Decision</th><th>Reason</th><th>Receipt</th></tr></thead><tbody>{rows}</tbody></table></div>'

    def machines(self, user, role, **_):
        ix, rows = self.index, ''
        for c in sorted(ix.chains, key=lambda c: (ix.status(c)[0] == 'ok', c.machine)):
            st, why = ix.status(c)
            action = ''
            if st == 'new key' and role == 'admin':
                action = (f'<form method="post" action="/machines/approve">{self.hidden(user)}<input type="hidden" name="machine" value="{h(c.machine)}">'
                          f'<input type="hidden" name="fingerprint" value="{h(c.fingerprint)}"><button class="btn-small">Approve key</button></form>')
            appr = (('automatic, first key seen' if c.approved['approved_by'] == 'console' else h(c.approved['approved_by'])) + f', {h(when(c.approved["approved_at"]))}') if c.approved else 'not approved'
            rows += (f'<tr id="{h(c.machine)}"><td>{h(c.machine)}</td><td><code title="{h(c.label)}">{h(c.label[:16])}</code></td>'
                     f'<td>{tag(st, STATUS_TAG[st])}<div class="small">{h(why)}</div></td><td>{len(c.receipts)}</td>'
                     f'<td>{h(when(c.last_export))}</td><td>{h(when(c.last_activity))}</td><td class="small">{appr}</td><td>{action}</td></tr>')
        body = ('<p>One row per machine and gateway key, built from the backups in your storage. A machine is healthy when its backups verify as one unbroken signed chain, its key is approved, and it backed up recently.</p>'
                '<p class="small">A new key for a known machine usually means Atestra was reinstalled, but it also starts a fresh history, so check with the machine\'s owner before approving.</p>'
                + (f'<div class="scroll"><table><thead><tr><th>Machine</th><th>Gateway key</th><th>Status</th><th>Receipts</th><th>Last backup</th><th>Last activity</th><th>Key approved</th><th></th></tr></thead><tbody>{rows}</tbody></table></div>'
                   if rows else f'<p>No backups found under <code>{h(ix.backup_prefix)}</code> in {h(self.store.describe())}. See <a href="/settings">Settings</a> for the managed settings that turn backups on.</p>'))
        return self.ok('Machines', body, user, role, '/machines')

    def approve(self, user, role, form, **_):
        m, fp = form.get('machine', ''), form.get('fingerprint', '')
        if not any(c.machine == m and c.fingerprint == fp and c.ok for c in self.index.chains):
            return Response('no such verified key', '400 Bad Request', 'text/plain')
        self.index.approve(m, fp, user)
        self.activity.record(user, 'approve_gateway_key', machine=m, fingerprint=fp)
        return redirect('/machines')

    def filtered(self, q):
        text = (q.get('q', [''])[0]).lower()
        dec, mach = q.get('decision', [''])[0], q.get('machine', [''])[0]
        out = self.index.events
        if dec: out = [e for e in out if e['decision'] == dec]
        if mach: out = [e for e in out if e['machine'] == mach]
        if text: out = [e for e in out if text in (e['tool'] + ' ' + e['summary'] + ' ' + ' '.join(e['reasons']) + ' ' + e['machine']).lower()]
        return out, text, dec, mach

    def audit(self, user, role, q, **_):
        events, text, dec, mach = self.filtered(q)
        try: page = max(1, int(q.get('page', ['1'])[0]))
        except ValueError: page = 1
        shown = events[(page - 1) * PAGE_SIZE: page * PAGE_SIZE]
        decisions = sorted({e['decision'] for e in self.index.events if e['decision']})
        machines = sorted({e['machine'] for e in self.index.events})
        opt = lambda vals, cur: ''.join(f'<option value="{h(v)}"{" selected" if v == cur else ""}>{h(v)}</option>' for v in vals)
        qs = urllib.parse.urlencode({k: v for k, v in (('q', text), ('decision', dec), ('machine', mach)) if v})
        pager = ''
        if page > 1: pager += f'<a href="/audit?{qs}&page={page - 1}">Newer</a> '
        if page * PAGE_SIZE < len(events): pager += f'<a href="/audit?{qs}&page={page + 1}">Older</a>'
        body = f'''<p>Every receipt from verified backups, newest first. Receipts from backups that fail verification are left out; see <a href="/machines">Machines</a>.</p>
<form class="filters" method="get" action="/audit"><label>Search <input name="q" value="{h(text)}"></label>
<label>Decision <select name="decision"><option value="">Any</option>{opt(decisions, dec)}</select></label>
<label>Machine <select name="machine"><option value="">Any</option>{opt(machines, mach)}</select></label><button>Filter</button></form>
<p>{len(events)} receipts. <a href="/audit.csv?{qs}">Download CSV</a></p>{self.event_table(shown)}<p class="pager">{pager}</p>'''
        return self.ok('Audit log', body, user, role, '/audit')

    def audit_csv(self, user, role, q, **_):
        events = self.filtered(q)[0]
        buf = io.StringIO(); w = csv.writer(buf)
        w.writerow(['time_utc', 'machine', 'gateway_key', 'receipt', 'kind', 'decision', 'tool', 'call', 'reasons', 'session', 'policy_sha256'])
        def clean(v):  # no spreadsheet formulas, whatever the field and however it is padded
            v = '' if v is None else str(v)
            v = v.replace('\r', ' ').replace('\n', ' ')
            return "'" + v if v[:1] in ('=', '+', '-', '@', '\t', ' ', '|', '%') or v.lstrip()[:1] in ('=', '+', '-', '@') else v
        for e in events:
            w.writerow([clean(x) for x in (when(e['time']), e['machine'], e['key'], e['seq'], e['kind'], e['decision'], e['tool'], e['summary'], '; '.join(e['reasons']), e['session'], e['policy'])])
        self.activity.record(user, 'export_audit_csv', rows=len(events)) if not self.demo else None
        return Response(buf.getvalue(), ctype='text/csv; charset=utf-8', headers=[('Content-Disposition', 'attachment; filename="atestra-audit.csv"')])

    def policy(self, user, role, q=None, draft=None, problems=None, notice='', **_):
        key, pol = self.policies.current()
        if pol:
            ok, why = verify_signed(pol, self.anchor.fingerprint())
            cur = (f'<p>{tag("signed", "ok") if ok else tag("signature invalid", "bad")} {h(why)}</p>'
                   f'<p>Version <strong>{h(pol.get("version"))}</strong>{" · " + tag("emergency stop on", "bad") if pol.get("revoked") else ""} · <a href="/policy/download">Download policy.json for your MDM</a></p>')
        else:
            cur = '<p>Nothing published yet. Start from a template below.</p>'
        tmpl = q.get('template', [''])[0] if q else ''
        if draft is None:
            draft = self.templates.get(tmpl) or (json.dumps(unsigned(pol), indent=2) if pol else self.templates.get('recommended', '{}'))
        probs = ''.join(f'<li>{h(p)}</li>' for p in problems or [])
        edit = ''
        if role == 'admin':
            edit = f'''<h2>Edit and publish</h2>
<p>Start from <a href="/policy?template=recommended">recommended</a> or <a href="/policy?template=strict">strict</a>. An organisation policy can only deny or ask; it can never allow. Change <code>version</code> on every edit.</p>
{"<div class='banner-inline bad'><strong>Not published:</strong><ul>" + probs + "</ul></div>" if probs else ""}{notice}
<form method="post" action="/policy">{self.hidden(user)}<label for="policy">Policy JSON</label>
<textarea id="policy" name="policy" rows="24" spellcheck="false">{h(draft)}</textarea>
<div class="buttons"><button name="do" value="check" class="secondary">Check</button><button name="do" value="publish">Sign and publish</button></div></form>
<h2>Emergency stop</h2><p>Publishes the current policy with <code>"revoked": true</code>. Once your MDM installs it, every Atestra tool call on those machines is denied until you publish a policy without it.</p>
<form method="post" action="/policy/stop">{self.hidden(user)}<input type="hidden" name="on" value="{"0" if pol and pol.get("revoked") else "1"}">
<button class="danger">{"Turn emergency stop off" if pol and pol.get("revoked") else "Turn emergency stop on"}</button></form>'''
        hist = ''
        for k in self.policies.history()[:50]:
            _, ok, why = self.policies.check_key(k)
            name = h(k.rsplit('/', 1)[-1])
            hist += (f'<li><a href="/policy/download?key={urllib.parse.quote(k)}">{name}</a></li>' if ok
                     else f'<li>{name} {tag("ignored: not signed by your policy key", "bad")} <span class="small">{h(why)}</span></li>')
        body = f'''<p>The organisation policy is installed on each machine by your MDM at <code>/Library/Application Support/Atestra/policy.json</code> (macOS) or <code>/etc/atestra/policy.json</code> (Linux). The console signs each version with your policy key in your cloud's key service and keeps every version. Machines whose managed settings pin that key (see <a href="/settings">Settings</a>) refuse any policy it didn't sign.</p>
<h2>Current policy</h2>{cur}{edit}<h2>History</h2>{"<ul>" + hist + "</ul>" if hist else "<p>No versions yet.</p>"}'''
        return self.ok('Policy', body, user, role, '/policy')

    def _publish(self, user, policy, action):
        signed = sign(policy, self.signer, user, self.clock())
        key = self.policies.publish(signed)
        self.activity.record(user, action, version=policy.get('version'), policy_sha256=signed[SIG_KEY]['policy_sha256'], object=key, revoked=bool(policy.get('revoked')))
        return key

    def policy_post(self, user, role, form, **kw):
        text = form.get('policy', '')
        try: pol = json.loads(text)
        except ValueError as e: return self.policy(user, role, draft=text, problems=[f'not valid JSON: {e}'])
        problems = check(pol)
        _, cur = self.policies.current()
        if not problems and cur and pol.get('version') == cur.get('version') and unsigned(pol) != unsigned(cur):
            problems.append(f'"version" is still {cur.get("version")!r}; change it so receipts show which policy applied')
        if problems or form.get('do') != 'publish':
            notice = '' if problems else '<div class="banner-inline ok">No problems found. The plugin will apply every rule as written.</div>'
            return self.policy(user, role, draft=text, problems=problems, notice=notice)
        self._publish(user, unsigned(pol), 'publish_policy')
        return redirect('/policy')

    def policy_stop(self, user, role, form, **_):
        _, cur = self.policies.current()
        base = unsigned(cur) if cur else json.loads(self.templates.get('recommended', '{"rules": []}'))
        on = form.get('on') == '1'
        pol = {**base, 'revoked': on, 'version': f"{time.strftime('%Y-%m-%d', time.gmtime(self.clock()))}.{'stop' if on else 'resume'}-{secrets.token_hex(2)}"}
        self._publish(user, pol, 'emergency_stop_on' if on else 'emergency_stop_off')
        return redirect('/policy')

    def policy_download(self, user, role, q, **_):
        key = q.get('key', [''])[0] or self.policies.current()[0]
        if not key or key not in {k for k, _ in self.policies.trusted()}: return Response('no such signed policy', '404 Not Found', 'text/plain')
        return Response(self.console_store.get(key), ctype='application/json', headers=[('Content-Disposition', 'attachment; filename="policy.json"')])

    def evidence(self, user, role, **_):
        body = f'''<p>One zip with everything an auditor needs, checkable offline without this console:</p>
<ul><li>Every machine's backup files as uploaded, and whether each verifies as one unbroken signed chain</li>
<li>Every published organisation policy with its signature</li><li>Admin activity in this console</li>
<li>A control index for ISO/IEC 42001 and the EU AI Act, with instructions to verify</li></ul>
<p><a class="button" href="/evidence.zip">Download evidence pack</a></p>
<p class="small">Atestra supports evidence for these controls. The pack does not by itself make a system compliant with any standard.</p>'''
        return self.ok('Evidence', body, user, role, '/evidence')

    def evidence_zip(self, user, role, **_):
        data = build_evidence(self.index, self.policies, self.activity, user, self.store.describe(), self.clock())
        if not self.demo: self.activity.record(user, 'export_evidence_pack', bytes=len(data), sha256=hashlib.sha256(data).hexdigest())
        name = f"atestra-evidence-{time.strftime('%Y%m%d', time.gmtime(self.clock()))}.zip"
        return Response(data, ctype='application/zip', headers=[('Content-Disposition', f'attachment; filename="{name}"')])

    def activity_page(self, user, role, **_):
        from .records import SIG
        hide = ('at', 'who', 'action', 'verified', SIG)
        when_ = lambda v: when(v) if isinstance(v, int) else '?'
        rows = ''.join(f'<tr><td>{h(when_(a.get("at")))}</td><td>{h(a.get("who"))}</td><td>{h(a.get("action"))}'
                       f'{"" if a["verified"] else " " + tag("forged: not signed by your policy key", "bad")}</td>'
                       f'<td class="wrapcell small"><code>{h(json.dumps({k: v for k, v in a.items() if k not in hide}, default=str))}</code></td></tr>'
                       for a in self.activity.recent())
        body = ('<p>Every change and export made in this console. Records are write-once in your storage.</p>'
                + (f'<div class="scroll"><table><thead><tr><th>Time</th><th>Who</th><th>Action</th><th>Details</th></tr></thead><tbody>{rows}</tbody></table></div>' if rows else '<p>Nothing yet.</p>'))
        return self.ok('Admin activity', body, user, role, '/activity')

    def settings(self, user, role, **_):
        s = signer_mod.describe(self.signer)
        snippet = json.dumps({'pluginConfigs': {'atestra@atestra': {'options': self.rollout_options()}}}, indent=2)
        env_snippet = json.dumps({'env': self.rollout_env(s.get('fingerprint'))}, indent=2)
        body = f'''<p>The console is configured by its deployment (environment variables in your template), not from this page.</p>
<table class="kv"><tbody>
<tr><th>Backups</th><td>{h(self.store.describe())}, under <code>{h(self.index.backup_prefix)}</code></td></tr>
<tr><th>Console records</th><td>{h(self.console_store.describe())}{"" if self.console_store is not self.store else " (same storage: machines' credentials must not be able to write under the console prefix)"}</td></tr>
<tr><th>Policy signing key</th><td>{h(s["kind"])}: <code>{h(s["key_id"])}</code><br>Fingerprint <code>{h(s.get("fingerprint", "unavailable: " + s.get("error", "")))}</code></td></tr>
<tr><th>Sign-in</th><td>{h(self.auth.mode)}</td></tr>
<tr><th>Admins</th><td>{h(", ".join(self.auth.admins) or "none")}</td></tr>
<tr><th>Auditors</th><td>{h(", ".join(self.auth.auditors) or "none")}</td></tr>
<tr><th>Stale after</th><td>{self.index.stale_hours} hours without a backup</td></tr>
<tr><th>Last refresh</th><td>{h(when(self.index.loaded_at))}</td></tr>
</tbody></table>
<h2>Point your machines at this storage</h2>
<p>Add these options to the Atestra entry in your Claude Code managed settings (see <a href="https://github.com/jwhits24/atestra/blob/main/admin/REPORTING.md">the admin guide</a>). Use a credential that can only write new objects; never the console's own identity.</p>
<pre>{h(snippet)}</pre>
<h2>Make machines check the policy signature</h2>
<p>Add these to the <code>env</code> of the same managed settings. <code>ATESTRA_POLICY_KEY</code> pins this console's policy key: from then on Atestra (1.4.0 and later) applies an organisation policy only if this key signed it, and denies every tool call if the installed file is unsigned, altered or signed by another key. With MDM you can instead put the fingerprint alone in <code>policy-key.txt</code> next to the installed <code>policy.json</code>. Install the signed policy first: until it arrives, a pinned machine asks a person about every call.</p>
<pre>{h(env_snippet)}</pre>
<p><code>ATESTRA_ORG</code> and <code>ATESTRA_CONSOLE_URL</code> only label receipts, reports and error messages. No MDM? Add <code>"ATESTRA_POLICY_PRESET": "recommended"</code> (or <code>"strict"</code>) to apply the shipped preset on every machine without installing a file. Every layer can only tighten.</p>
<p>Record the policy key fingerprint above somewhere this console can't change. Anyone can then check a policy file with <code>python -m atestra_console verify-policy policy.json --fingerprint &lt;fingerprint&gt;</code>.</p>'''
        return self.ok('Settings', body, user, role, '/settings')

    def rollout_env(self, fp):
        """The managed-settings `env` that connects machines to this console's policy key."""
        env = {'ATESTRA_POLICY_KEY': fp or 'POLICY-KEY-FINGERPRINT-FROM-ABOVE'}
        if self.env.get('ATESTRA_ORG'): env['ATESTRA_ORG'] = self.env['ATESTRA_ORG']
        if self.env.get('ATESTRA_CONSOLE_URL'): env['ATESTRA_CONSOLE_URL'] = self.env['ATESTRA_CONSOLE_URL']
        return env

    def rollout_options(self):
        kind = self.env.get('ATESTRA_STORAGE', 'folder')
        if kind == 's3':
            return {'backup_type': 's3', 'backup_target': self.env.get('ATESTRA_BUCKET'), 'backup_region': self.env.get('ATESTRA_S3_REGION') or self.env.get('AWS_REGION', ''),
                    'backup_access_key_id': 'WRITE-ONLY-KEY-ID', 'backup_secret': 'WRITE-ONLY-SECRET', 'backup_object_lock_days': 190}
        if kind == 'gcs':
            return {'backup_type': 's3', 'backup_target': self.env.get('ATESTRA_BUCKET'), 'backup_region': 'auto', 'backup_endpoint': 'https://storage.googleapis.com',
                    'backup_access_key_id': 'HMAC-ACCESS-ID', 'backup_secret': 'HMAC-SECRET'}
        if kind == 'azure_blob':
            return {'backup_type': 'azure_blob', 'backup_target': self.env.get('ATESTRA_AZURE_CONTAINER_URL'), 'backup_secret': 'SAS-TOKEN-CREATE-AND-WRITE-ONLY'}
        return {'backup_type': 'folder', 'backup_target': '/path/to/shared/folder'}
