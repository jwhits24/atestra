"""Atestra log delivery: cloud backups of the signed receipt log, daily reports and real-time alerts.

Open source (Apache-2.0). Standard library only (plus Atestra itself), so nothing extra is installed.

What it does
  * Backups: every N hours the receipts written since the last backup are packed into a signed segment
    (`atestra-segment-v1`, gzipped) and uploaded to your own storage. Segments chain to each other by
    hash, so a folder of them verifies offline with `verify-export`, and a missing segment is detected.
  * Reports (daily by default) by email and/or Slack: tool calls by decision, denials and approval
    requests with reasons, whether the chain verifies, backup health, and a signed checkpoint (receipt
    count, head hash, key fingerprint). A checkpoint kept where Claude can't write is what lets an admin
    notice receipts being removed later.
  * Real-time action log: denied calls and approval requests (or every call) are posted to Slack within
    seconds, and optionally emailed in short batches.
  * Every backup, report and alert is itself written to the receipt chain (kind `delivery`).

Destinations
  s3          Amazon S3 and anything that speaks the S3 API with SigV4: Google Cloud Storage (HMAC keys,
              endpoint https://storage.googleapis.com), Cloudflare R2, Backblaze B2, Wasabi, DigitalOcean
              Spaces, MinIO. Optional S3 Object Lock retention for write-once storage.
  azure_blob  Azure Blob Storage, with a container SAS token that only needs create/write permission.
  folder      Any folder: a synced Dropbox, OneDrive, Google Drive or iCloud folder, or a network share.

Where the settings come from (first match wins)
  1. Plugin options. An admin can set them for everyone in Claude Code managed settings under
     pluginConfigs["atestra@atestra"].options, and employees can't change them; a person can also set
     them in /plugin (Configure options), with secrets kept in Claude Code's credential store. Claude Code
     hands them to Atestra's hooks as CLAUDE_PLUGIN_OPTION_* variables, which Claude's Bash tool never sees.
  2. `sh scripts/run.sh delivery-setup`, run by a person in their own terminal: delivery.json plus
     delivery-secrets.json (mode 0600) in the plugin data folder, which Atestra's guard keeps Claude out of.
  Secrets never go into receipts, reports or error messages. This is a same-user guard, not an isolation
  boundary, so use least-privilege credentials: write-only to one bucket or container, an SMTP app
  password, and a Slack webhook for one channel.
"""
import base64, fcntl, getpass, gzip, hashlib, hmac, json, os, re, smtplib, socket, ssl, sys, time
import urllib.error, urllib.parse, urllib.request
from contextlib import contextmanager
from datetime import datetime, timezone
from email.message import EmailMessage
from email.utils import formatdate, make_msgid
from pathlib import Path

import atestra as A

CONFIG = 'delivery.json'
SECRETS = 'delivery-secrets.json'
STATE = 'delivery-state.json'
REQUEST = '.delivery-request'
SEGMENT_FORMAT = 'atestra-segment-v1'
TIMEOUT = 30
FORCE_GAP = 300   # seconds between on-demand sends
MAX_ERROR = 300
NAME_RE = re.compile(r'^[a-z0-9][a-z0-9_-]{0,39}$')
LOCAL_HOSTS = {'localhost', '127.0.0.1', '::1'}
REALTIME_LEVELS = {'off': set(), 'denied': {'DENIED'}, 'denied_and_approvals': {'DENIED', 'ASK_HUMAN'},
                   'all': {'DENIED', 'ASK_HUMAN', 'ALLOWED'}}
OPTION_PREFIX = 'CLAUDE_PLUGIN_OPTION_'

# ---------------------------------------------------------------- config

def _read_json(path, default):
    try: return json.loads(path.read_text())
    except FileNotFoundError: return default

def _write_private(path, data):
    """Write JSON readable only by this user, atomically."""
    tmp = path.with_name(f'.{path.name}.{os.getpid()}')
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, 'w') as f: f.write(json.dumps(data, indent=2) + '\n')
    os.replace(tmp, path)

def load_state(d): return _read_json(d / STATE, {})

def _is_local(host): return (host or '').lower().strip('[]') in LOCAL_HOSTS

def _list(value):
    if isinstance(value, list): return [str(v).strip() for v in value if str(v).strip()]
    value = str(value or '').strip()
    if value.startswith('['):
        try: return _list(json.loads(value))
        except ValueError: pass
    return [v.strip() for v in re.split(r'[,;\n]', value) if v.strip()]

def _num(value, default):
    try: return float(value) if str(value).strip() else default
    except (TypeError, ValueError): return default

def _bool(value, default):
    v = str(value).strip().lower()
    return default if not v else v in ('1', 'true', 'yes', 'on')

def config_from_options(env):
    """Build (config, secrets) from Claude Code plugin options (CLAUDE_PLUGIN_OPTION_*), or None if none are set."""
    o = {k[len(OPTION_PREFIX):].lower(): str(v).strip() for k, v in env.items() if k.startswith(OPTION_PREFIX) and str(v).strip()}
    kind = o.get('backup_type', 'none').lower()
    if not (o.get('report_email_to') or o.get('slack_webhook_url') or kind != 'none'):
        return None
    cfg = {'source': 'plugin options (set by your organization or in /plugin)', 'machine_label': o.get('machine_label', ''),
           'report_every_hours': _num(o.get('report_every_hours'), 24),
           'include_details': _bool(o.get('include_details', ''), True),
           'readable': _bool(o.get('readable_copies', ''), True),
           'realtime': {'events': o.get('realtime_events') or 'denied_and_approvals',
                        'email': _bool(o.get('realtime_email', ''), False)}}
    sec = {}
    if o.get('report_email_to'):
        cfg['email'] = {'enabled': True, 'to': _list(o['report_email_to']), 'from': o.get('report_email_from', ''),
                        'smtp_host': o.get('smtp_host', ''), 'port': int(_num(o.get('smtp_port'), 0)) or None,
                        'security': (o.get('smtp_security') or 'starttls').lower(), 'username': o.get('smtp_username', '')}
        if o.get('smtp_password'): sec['email'] = {'password': o['smtp_password']}
    if o.get('slack_webhook_url'):
        cfg['slack'] = {'enabled': True}
        sec['slack'] = {'webhook_url': o['slack_webhook_url']}
    if kind != 'none':
        dest = {'name': 'org', 'type': kind, 'prefix': o.get('backup_prefix') or 'atestra/'}
        target = o.get('backup_target', '')
        if kind == 's3':
            dest.update({'bucket': target, 'region': o.get('backup_region') or 'us-east-1'})
            if o.get('backup_endpoint'): dest['endpoint'] = o['backup_endpoint']
            if _num(o.get('backup_object_lock_days'), 0) > 0:
                dest.update({'object_lock_mode': (o.get('backup_object_lock_mode') or 'GOVERNANCE').upper(),
                             'object_lock_days': int(_num(o['backup_object_lock_days'], 0))})
            sec['org'] = {'access_key_id': o.get('backup_access_key_id', ''), 'secret_access_key': o.get('backup_secret', '')}
        elif kind == 'azure_blob':
            dest['container_url'] = target
            sec['org'] = {'sas_token': o.get('backup_secret', '')}
        elif kind == 'folder':
            dest['path'] = target
        cfg['backup'] = {'enabled': True, 'every_hours': _num(o.get('backup_every_hours'), 24), 'destinations': [dest]}
    return cfg, sec

def effective_config(d, env=None):
    """(config, secrets): plugin options win over the local files."""
    from_opts = config_from_options(os.environ if env is None else env)
    if from_opts: return from_opts
    cfg = _read_json(d / CONFIG, {})
    if cfg: cfg = {**cfg, 'source': str(d / CONFIG)}
    return cfg, _read_json(d / SECRETS, {})

def label(cfg):
    if cfg.get('machine_label'): return cfg['machine_label']
    try: user = getpass.getuser()
    except Exception: user = 'user'
    return f'{user}@{socket.gethostname()}'

def validate_config(cfg, sec=None):
    """Return a list of problems; an empty list means the config is usable."""
    problems = []
    backup = cfg.get('backup') or {}
    names = set()
    for i, dest in enumerate(backup.get('destinations') or [], 1):
        name, kind = dest.get('name'), dest.get('type')
        where = f'backup destination {i} ({name or "unnamed"})'
        if not isinstance(name, str) or not NAME_RE.match(name): problems.append(f'{where}: name must be lower-case letters, digits, - or _')
        elif name in names: problems.append(f'{where}: name used twice')
        names.add(name)
        if kind == 's3':
            if not dest.get('bucket'): problems.append(f'{where}: bucket is required')
            if not dest.get('region'): problems.append(f'{where}: region is required (use "auto" for R2 and Google Cloud Storage)')
            ep = urllib.parse.urlsplit(s3_endpoint(dest))
            if ep.scheme != 'https' and not _is_local(ep.hostname): problems.append(f'{where}: endpoint must use https')
            mode = dest.get('object_lock_mode')
            if mode and mode not in ('GOVERNANCE', 'COMPLIANCE'): problems.append(f'{where}: object_lock_mode must be GOVERNANCE or COMPLIANCE')
        elif kind == 'azure_blob':
            u = urllib.parse.urlsplit(dest.get('container_url') or '')
            if u.scheme != 'https' and not _is_local(u.hostname): problems.append(f'{where}: container_url must be an https URL')
            if u.query: problems.append(f'{where}: put the SAS token in the secret, not in container_url')
        elif kind == 'folder':
            if not dest.get('path'): problems.append(f'{where}: path is required')
        else:
            problems.append(f'{where}: type must be s3, azure_blob or folder')
    email = cfg.get('email') or {}
    if email.get('enabled'):
        if not email.get('smtp_host'): problems.append('email: smtp_host is required')
        if email.get('security', 'starttls') not in ('starttls', 'ssl', 'none'): problems.append('email: security must be starttls, ssl or none')
        if email.get('security') == 'none' and not _is_local(email.get('smtp_host')):
            problems.append('email: security "none" is only allowed for an SMTP relay on this machine')
        if not email.get('from') or not _list(email.get('to')): problems.append('email: from and to addresses are required')
    if (cfg.get('slack') or {}).get('enabled') and sec is not None:
        u = urllib.parse.urlsplit((sec.get('slack') or {}).get('webhook_url') or '')
        if u.scheme != 'https' and not _is_local(u.hostname): problems.append('slack: the webhook URL must be https')
    rt = (cfg.get('realtime') or {}).get('events', 'off')
    if rt not in REALTIME_LEVELS: problems.append(f'realtime events must be one of {", ".join(REALTIME_LEVELS)}')
    return problems

# ---------------------------------------------------------------- segments

def make_segment(gw, from_seq):
    """A signed bundle of receipts seq >= from_seq that links to the receipt before it."""
    rs = [r for r in gw.receipts() if r['body']['seq'] >= from_seq]
    prev_hash = None
    if from_seq > 1:
        with gw.store.connect() as db:
            row = db.execute('SELECT body, signature FROM receipts WHERE seq=?', (from_seq - 1,)).fetchone()
        if not row: raise ValueError(f'receipt {from_seq - 1} is missing, so the segment cannot be linked')
        prev_hash = A.sha256_hex(A.canonical({'body': json.loads(row[0]), 'signature': row[1]}))
    pub = A.public_pem(gw.key.public_key())
    checkpoint = {'format': SEGMENT_FORMAT, 'audience': A.AUDIENCE, 'from_seq': from_seq, 'count': len(rs),
                  'previous_hash': prev_hash, 'head_hash': A.sha256_hex(A.canonical(rs[-1])) if rs else prev_hash,
                  'gateway_key_fingerprint': A.fingerprint(pub), 'exported_at': int(gw.clock()), 'atestra_version': A.VERSION}
    return {**checkpoint, 'gateway_public_key': pub, 'checkpoint_signature': A.sign(gw.key, checkpoint), 'receipts': rs}

SEGMENT_KEYS = ('format', 'audience', 'from_seq', 'count', 'previous_hash', 'head_hash', 'gateway_key_fingerprint', 'exported_at', 'atestra_version')

def verify_segment(seg, expected_fingerprint=None):
    try:
        pub = seg['gateway_public_key']; fp = A.fingerprint(pub)
        if expected_fingerprint and fp != expected_fingerprint.lower().replace(':', ''):
            return False, f'gateway key fingerprint {fp[:16]}... does not match the one you pinned'
        if seg.get('gateway_key_fingerprint') != fp: return False, 'segment names a different gateway key'
        if not A.verify(pub, {k: seg.get(k) for k in SEGMENT_KEYS}, seg.get('checkpoint_signature', '')):
            return False, 'checkpoint signature invalid'
        rs = seg['receipts']
        if len(rs) != seg['count']: return False, f"segment says {seg['count']} receipts but holds {len(rs)}"
        ok, info = A.verify_chain(rs, pub, start_seq=seg['from_seq'], prev=seg['previous_hash'])
        if not ok: return False, info
        if (info if rs else seg['previous_hash']) != seg['head_hash']: return False, 'last receipt does not match the signed head hash'
        return True, info if rs else seg['previous_hash']
    except (KeyError, TypeError, ValueError, AttributeError) as e:
        return False, f'malformed segment ({type(e).__name__})'

def verify_segments(segments, expected_fingerprint=None):
    """Check that segments verify one by one and join into one unbroken chain from receipt 1."""
    segs = sorted(segments, key=lambda s: s.get('from_seq', 0) if isinstance(s, dict) else 0)
    expect_seq, head, fp, total = 1, None, None, 0
    for s in segs:
        ok, info = verify_segment(s, expected_fingerprint)
        if not ok: return False, f"segment from receipt {s.get('from_seq')}: {info}"
        if fp and s['gateway_key_fingerprint'] != fp: return False, f"segment from receipt {s['from_seq']} is signed by a different key"
        fp = s['gateway_key_fingerprint']
        if s['from_seq'] != expect_seq or s['previous_hash'] != head:
            return False, f'receipts {expect_seq} to {s["from_seq"] - 1} are missing (a segment was removed or never uploaded)' \
                if s['from_seq'] > expect_seq else f"segment from receipt {s['from_seq']} overlaps or does not link to the one before it"
        expect_seq += s['count']; head = s['head_hash']; total += s['count']
    if not segs: return False, 'no segments'
    return True, f'{total} receipts in {len(segs)} segments, head {(head or "none")[:16]}, key {(fp or "")[:16]}'

# ---------------------------------------------------------------- uploads

def _clean_error(e, *secrets_to_hide):
    """Error text without query strings (SAS tokens) or any secret value."""
    text = f'{type(e).__name__}: {e}'
    if isinstance(e, urllib.error.HTTPError):
        try: detail = e.read(400).decode('utf-8', 'replace')
        except Exception: detail = ''
        code = re.search(r'<Code>([^<]{1,80})</Code>', detail)
        text = f'HTTP {e.code} {e.reason}' + (f' ({code.group(1)})' if code else '')
    text = re.sub(r'\?[^\s\'"]*', '?[REDACTED]', text)
    for s in secrets_to_hide:
        if s: text = text.replace(str(s), '[REDACTED]')
    return A.redact(text)[:MAX_ERROR]

def _http_put(url, body, headers, method='PUT'):
    req = urllib.request.Request(url, data=body, method=method, headers=headers)
    ctx = ssl.create_default_context() if url.startswith('https:') else None
    # Never follow redirects with credentials attached.
    opener = urllib.request.build_opener(urllib.request.HTTPSHandler(context=ctx), _NoRedirect)
    with opener.open(req, timeout=TIMEOUT) as resp:
        return resp.status, dict(resp.headers)

class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **kw): return None

def s3_endpoint(dest):
    if dest.get('endpoint'): return dest['endpoint'].rstrip('/')
    return f"https://s3.{dest.get('region')}.amazonaws.com"

def s3_url(dest, key):
    ep = urllib.parse.urlsplit(s3_endpoint(dest))
    qkey = urllib.parse.quote(key, safe='/-_.~')
    style = dest.get('addressing') or ('virtual' if ep.hostname and ep.hostname.endswith('amazonaws.com') else 'path')
    if style == 'virtual':
        return f'{ep.scheme}://{dest["bucket"]}.{ep.netloc}/{qkey}'
    return f'{ep.scheme}://{ep.netloc}{ep.path}/{dest["bucket"]}/{qkey}'

def sigv4_headers(method, url, body, region, access_key, secret_key, extra=None, now=None, service='s3'):
    """AWS Signature Version 4 headers for one request (stdlib only)."""
    t = now or datetime.now(timezone.utc)
    amz_date, day = t.strftime('%Y%m%dT%H%M%SZ'), t.strftime('%Y%m%d')
    u = urllib.parse.urlsplit(url)
    payload_hash = hashlib.sha256(body).hexdigest()
    headers = {'host': u.netloc, 'x-amz-date': amz_date, 'x-amz-content-sha256': payload_hash}
    headers.update({k.lower(): str(v).strip() for k, v in (extra or {}).items()})
    signed = sorted(headers)
    canonical_query = '&'.join(f'{urllib.parse.quote(k, safe="-_.~")}={urllib.parse.quote(v, safe="-_.~")}'
                               for k, v in sorted(urllib.parse.parse_qsl(u.query, keep_blank_values=True)))
    canonical_request = '\n'.join([method, u.path or '/', canonical_query,
                                   ''.join(f'{k}:{headers[k]}\n' for k in signed), ';'.join(signed), payload_hash])
    scope = f'{day}/{region}/{service}/aws4_request'
    to_sign = '\n'.join(['AWS4-HMAC-SHA256', amz_date, scope, hashlib.sha256(canonical_request.encode()).hexdigest()])
    k = ('AWS4' + secret_key).encode()
    for part in (day, region, service, 'aws4_request'):
        k = hmac.new(k, part.encode(), hashlib.sha256).digest()
    sig = hmac.new(k, to_sign.encode(), hashlib.sha256).hexdigest()
    headers['authorization'] = f'AWS4-HMAC-SHA256 Credential={access_key}/{scope}, SignedHeaders={";".join(signed)}, Signature={sig}'
    del headers['host']  # urllib sets Host itself
    return headers

def upload_s3(dest, secret, key, body, now=None, content_type='application/gzip'):
    extra = {'content-type': content_type, 'content-md5': base64.b64encode(hashlib.md5(body).digest()).decode()}
    if dest.get('object_lock_mode') and dest.get('object_lock_days'):
        until = datetime.fromtimestamp(time.time() + int(dest['object_lock_days']) * 86400, timezone.utc)
        extra['x-amz-object-lock-mode'] = dest['object_lock_mode']
        extra['x-amz-object-lock-retain-until-date'] = until.strftime('%Y-%m-%dT%H:%M:%SZ')
    if dest.get('storage_class'): extra['x-amz-storage-class'] = dest['storage_class']
    url = s3_url(dest, key)
    headers = sigv4_headers('PUT', url, body, dest['region'], secret['access_key_id'], secret['secret_access_key'], extra, now)
    _http_put(url, body, headers)
    return url

def upload_azure(dest, secret, key, body, content_type='application/gzip'):
    sas = (secret.get('sas_token') or '').lstrip('?')
    if not sas: raise ValueError('no SAS token in the secrets file')
    base = dest['container_url'].rstrip('/') + '/' + urllib.parse.quote(key, safe='/-_.~')
    _http_put(base + '?' + sas, body, {'x-ms-blob-type': 'BlockBlob', 'x-ms-version': '2021-08-06',
                                       'Content-Type': content_type,
                                       'Content-MD5': base64.b64encode(hashlib.md5(body).digest()).decode()})
    return base

def upload_folder(dest, key, body):
    root = Path(os.path.expanduser(dest['path']))
    target = root / key
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp = target.with_name('.' + target.name + '.part')
    with open(tmp, 'wb') as f: f.write(body); f.flush(); os.fsync(f.fileno())
    os.replace(tmp, target)
    return str(target)

def upload(dest, secrets_all, key, body, content_type='application/gzip'):
    secret = secrets_all.get(dest['name']) or {}
    kind = dest['type']
    if kind == 's3':
        if not secret.get('access_key_id') or not secret.get('secret_access_key'): raise ValueError('no access key in the secrets file')
        return upload_s3(dest, secret, key, body, content_type=content_type)
    if kind == 'azure_blob': return upload_azure(dest, secret, key, body, content_type)
    if kind == 'folder': return upload_folder(dest, key, body)
    raise ValueError(f'unknown destination type {kind}')

def object_key(dest, cfg, seg):
    prefix = (dest.get('prefix') or 'atestra/').strip('/')
    host = re.sub(r'[^A-Za-z0-9_.@-]', '-', label(cfg))[:80] or 'machine'
    t = datetime.fromtimestamp(seg['exported_at'], timezone.utc)
    last = seg['from_seq'] + seg['count'] - 1
    name = f"receipts-{seg['from_seq']:09d}-{last:09d}-{t.strftime('%Y%m%dT%H%M%SZ')}.json.gz"
    return f"{prefix}/{host}/{seg['gateway_key_fingerprint'][:16]}/{t:%Y}/{t:%m}/{name}".lstrip('/')

# ---------------------------------------------------------------- readable copies

def _readable():
    """Load scripts/readable.py by its exact path (same reason as atestra._delivery)."""
    if 'readable' in sys.modules: return sys.modules['readable']
    import importlib.util
    spec = importlib.util.spec_from_file_location('readable', Path(__file__).resolve().with_name('readable.py'))
    mod = importlib.util.module_from_spec(spec); sys.modules['readable'] = mod
    spec.loader.exec_module(mod)
    return mod

def readable_on(cfg): return cfg.get('readable', True) is not False

def _safe_name(cfg): return re.sub(r'[^A-Za-z0-9_.@-]', '-', label(cfg))[:80] or 'machine'

def readable_files(receipts, cfg, *, chain_ok, chain_info, fingerprint, start=None, end=None, backups=(), checkpoint=None, note=''):
    """(html_bytes, csv_bytes) for a set of receipts: a report page and a spreadsheet of every tool call."""
    R = _readable(); details = cfg.get('include_details', True)
    page = R.to_html(receipts, machine=label(cfg), period_start=start, period_end=end, chain_ok=chain_ok, chain_info=chain_info,
                     fingerprint=fingerprint, backups=backups, checkpoint=checkpoint, source_note=note, details=details)
    return page.encode(), R.to_csv(R.rows(receipts, details=details)).encode()

# ---------------------------------------------------------------- Slack and email

def post_slack(sec, text):
    url = (sec.get('slack') or {}).get('webhook_url') or ''
    if not url: raise ValueError('no Slack webhook URL')
    body = json.dumps({'text': text[:3800], 'unfurl_links': False, 'unfurl_media': False}).encode()
    _http_put(url, body, {'Content-Type': 'application/json'}, method='POST')

def send_email(email_cfg, secret, subject, text, attachments=()):
    msg = EmailMessage()
    to = _list(email_cfg['to'])
    msg['Subject'] = subject; msg['From'] = email_cfg['from']
    msg['To'] = ', '.join(to); msg['Date'] = formatdate(localtime=False); msg['Message-ID'] = make_msgid(domain='atestra.local')
    msg.set_content(text)
    for name, data, mime in attachments:
        maintype, subtype = mime.split('/')
        if maintype == 'text':   # as UTF-8 text, so mail clients show accents and symbols correctly
            msg.add_attachment(data.decode('utf-8'), subtype=subtype, charset='utf-8', cte='base64', filename=name)
        else:
            msg.add_attachment(data, maintype=maintype, subtype=subtype, filename=name)
    host, sec = email_cfg['smtp_host'], email_cfg.get('security', 'starttls')
    port = int(email_cfg.get('port') or (465 if sec == 'ssl' else 587))
    ctx = ssl.create_default_context()
    smtp = smtplib.SMTP_SSL(host, port, timeout=TIMEOUT, context=ctx) if sec == 'ssl' else smtplib.SMTP(host, port, timeout=TIMEOUT)
    try:
        if sec == 'starttls': smtp.starttls(context=ctx)
        if email_cfg.get('username'): smtp.login(email_cfg['username'], secret.get('password') or '')
        smtp.send_message(msg, to_addrs=to)
    finally:
        try: smtp.quit()
        except Exception: pass

def _secret_values(sec):
    return [v for group in sec.values() if isinstance(group, dict) for v in group.values() if v]

# ---------------------------------------------------------------- running deliveries

@contextmanager
def _lock(d):
    f = open(d / '.delivery.lock', 'w')
    try:
        try: fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError: yield False; return
        yield True
    finally:
        f.close()

def record(gw, body):
    """Write a delivery receipt into the main chain."""
    with gw.store.connect() as db:
        db.execute('BEGIN IMMEDIATE')
        try:
            r = gw._append(db, {'kind': 'delivery', 'timestamp': int(gw.clock()), **body}, 'atestra-delivery', None, 'atestra.delivery')
            db.execute('COMMIT'); return r
        except Exception:
            db.execute('ROLLBACK'); raise

def _fmt(ts): return datetime.fromtimestamp(ts, timezone.utc).strftime('%Y-%m-%d %H:%M UTC') if ts else 'never'

def run_backups(gw, cfg, sec, state, force=False):
    results = []
    backup = cfg.get('backup') or {}
    if not backup.get('enabled') and not force: return results
    rs = gw.receipts(); total = len(rs)
    every = float(backup.get('every_hours', 24)) * 3600
    for dest in backup.get('destinations') or []:
        st = state.setdefault('backup', {}).setdefault(dest['name'], {})
        from_seq = int(st.get('next_seq', 1))
        if from_seq > total or (not force and not _pending(rs, st)): continue   # nothing new but our own delivery receipts
        if not force and time.time() - st.get('last_attempt', 0) < every: continue
        st['last_attempt'] = int(time.time())
        try:
            seg = make_segment(gw, from_seq)
            body = gzip.compress(json.dumps(seg, separators=(',', ':')).encode(), mtime=0)
            key = object_key(dest, cfg, seg)
            where = upload(dest, sec, key, body)
            to_seq = from_seq + seg['count'] - 1
            st.update({'next_seq': to_seq + 1, 'last_ok': int(time.time()), 'last_object': key, 'error': None})
            record(gw, {'decision': 'BACKED_UP', 'destination': dest['name'], 'destination_type': dest['type'], 'object': key,
                        'from_seq': from_seq, 'to_seq': to_seq, 'segment_head_hash': seg['head_hash'],
                        'object_sha256': hashlib.sha256(body).hexdigest()})
            msg = f'receipts {from_seq}-{to_seq} to {_safe_where(where)}'
            if readable_on(cfg):
                try:
                    ok, info = verify_segment(seg)
                    page, sheet = readable_files(seg['receipts'], cfg, chain_ok=ok, chain_info=info, fingerprint=seg['gateway_key_fingerprint'],
                                                 checkpoint={k: seg[k] for k in SEGMENT_KEYS} | {'checkpoint_signature': seg['checkpoint_signature']},
                                                 note=f'Readable copy of {key.rsplit("/", 1)[-1]}; that signed file is the record.')
                    # Beside the segment, named report-* and activity-* so verify-export (which reads receipts-*) skips them.
                    folder, _, name = key.rpartition('/')
                    span = name[len('receipts-'):-len('.json.gz')]
                    pre = folder + '/' if folder else ''
                    upload(dest, sec, f'{pre}report-{span}.html', page, 'text/html; charset=utf-8')
                    upload(dest, sec, f'{pre}activity-{span}.csv', sheet, 'text/csv; charset=utf-8')
                    st.pop('readable_error', None); msg += ', with a readable .html and .csv'
                except Exception as e:   # the signed segment is the backup; a failed readable copy doesn't undo it
                    st['readable_error'] = err = _clean_error(e, *_secret_values(sec))
                    msg += f' (readable copy failed: {err})'
            results.append((f"backup {dest['name']}", True, msg))
        except Exception as e:
            err = _clean_error(e, *_secret_values(sec))
            st.update({'error': err, 'last_error_at': int(time.time())})
            record(gw, {'decision': 'BACKUP_FAILED', 'destination': dest['name'], 'destination_type': dest['type'], 'error': err})
            results.append((f"backup {dest['name']}", False, err))
    return results

def _pending(rs, st):
    """Receipts not yet backed up, not counting the delivery receipts that backups and reports write themselves."""
    start = int(st.get('next_seq', 1))
    return sum(1 for r in rs if r['body']['seq'] >= start and r['body']['kind'] != 'delivery')

def _safe_where(where): return re.sub(r'\?.*$', '', where)

def _decision_line(b, details=True):
    a = b['request']['action']
    line = f"#{b['seq']} {_fmt(b['timestamp'])} {b['decision']} {a['tool']}"
    if details: line += f": {A.one_line(a.get('summary', ''))[:100]}"
    if b.get('reasons'): line += f" (reason: {A.one_line('; '.join(b['reasons']))[:160]})"
    return line

def build_report(gw, cfg, state, since):
    """(subject, text, slack_text, signed_checkpoint, chain_ok) for the period since `since`."""
    rs = gw.receipts()
    pub = A.public_pem(gw.key.public_key())
    ok, info = A.verify_chain(rs, pub)
    period = [r['body'] for r in rs if r['body'].get('timestamp', 0) >= since]
    counts = {}
    for b in period:
        if b['kind'] == 'decision': counts[b['decision']] = counts.get(b['decision'], 0) + 1
    head = A.sha256_hex(A.canonical(rs[-1])) if rs else None
    checkpoint = {'format': 'atestra-report-checkpoint-v1', 'audience': A.AUDIENCE, 'machine': label(cfg), 'count': len(rs),
                  'head_hash': head, 'gateway_key_fingerprint': A.fingerprint(pub), 'reported_at': int(gw.clock()),
                  'atestra_version': A.VERSION}
    signed = {**checkpoint, 'checkpoint_signature': A.sign(gw.key, checkpoint)}
    who = label(cfg)
    chain = 'VALID' if ok else f'INVALID: {info}'
    tally = ', '.join(f'{v} {k.lower()}' for k, v in sorted(counts.items())) or 'no tool calls'
    backups = []
    for dest in (cfg.get('backup') or {}).get('destinations') or []:
        st = (state.get('backup') or {}).get(dest['name'], {})
        behind = _pending(rs, st)
        backups.append(f"{dest['name']} ({dest['type']}): last success {_fmt(st.get('last_ok'))}, {behind} receipts not yet backed up"
                       + (f"; last error: {st['error']}" if st.get('error') else ''))
    flagged = [b for b in period if b['kind'] == 'decision' and b['decision'] != 'ALLOWED']
    details = cfg.get('include_details', True)
    org = A.org_settings()
    lines = [f'Atestra report for {who}' + (f" ({org['org']})" if org['org'] else ''), f'Period: {_fmt(since)} to {_fmt(time.time())}']
    if org['console_url']: lines.append(f"Admin console: {org['console_url']}")
    if gw.policy.get('_org_policy') or gw.policy.get('_org_fail'):
        lines.append('Organisation policy: ' + ('FAILED its check, all tool calls denied' if gw.policy.get('_org_fail') else
                     f"{gw.policy.get('_org_version') or 'unversioned'}, {gw.policy.get('_org_signature') or 'unsigned'}"))
    if gw.policy.get('_preset'): lines.append(f"Policy preset: {gw.policy['_preset']}")
    lines += ['',
             f'Receipt chain: {chain}', f"Kill switch: {'ON (all tool calls denied)' if gw.policy.get('revoked') else 'off'}", '',
             'Tool calls this period:'] + ([f'  {k:<10} {v}' for k, v in sorted(counts.items())] or ['  none'])
    if flagged:
        lines += ['', 'Denied or sent for approval (most recent 25' + ('; secrets masked):' if details else '; details off):')]
        lines += ['  ' + _decision_line(b, details) for b in flagged[-25:]]
    lines += ['', 'Backups:'] + (['  ' + x for x in backups] or ['  none configured'])
    lines += ['', 'Signed checkpoint (keep it: a later log with fewer receipts or a different head means tampering):',
              json.dumps(signed, indent=1), '',
              f'Check a backup or export offline: sh scripts/run.sh verify-export FILE_OR_FOLDER --fingerprint {A.fingerprint(pub)}', '',
              'Atestra records evidence; it does not by itself make a system compliant with ISO/IEC 42001 or the EU AI Act.']
    subject = f"[Atestra] {'ALERT: receipt chain INVALID' if not ok else 'Report'} for {who}: {tally}"
    slack = [f"*Atestra {'ALERT, receipt chain INVALID' if not ok else 'report'}* for `{who}`" + (f" ({org['org']})" if org['org'] else '') + f" ({_fmt(since)} to {_fmt(time.time())})",
             f'Tool calls: {tally}', f'Receipt chain: {chain}; {len(rs)} receipts, head `{(head or "none")[:16]}`, key `{A.fingerprint(pub)[:16]}`']
    if flagged:
        slack += ['Recent denials and approval requests:'] + ['• ' + _decision_line(b, details) for b in flagged[-10:]]
    if gw.policy.get('_org_fail'): slack += ['*Organisation policy FAILED its check: all tool calls on this machine are denied.*']
    if backups: slack += ['Backups: ' + '; '.join(backups)]
    if org['console_url']: slack += [f"Admin console: {org['console_url']}"]
    return subject, '\n'.join(lines) + '\n', '\n'.join(slack), signed, ok

def report_attachments(gw, cfg, state, since, signed):
    """The daily email's readable report page and CSV for the period since `since`."""
    rs = gw.receipts(); pub = A.public_pem(gw.key.public_key())
    ok, info = A.verify_chain(rs, pub)
    period = [r for r in rs if r['body'].get('timestamp', 0) >= since]
    backups = []
    for dest in (cfg.get('backup') or {}).get('destinations') or []:
        st = (state.get('backup') or {}).get(dest['name'], {})
        last = st.get('next_seq', 1) - 1
        backups.append({'name': f"{dest['name']} ({dest['type']})", 'when': _fmt(st.get('last_ok')),
                        'range': f'1 to {last}' if last > 0 else 'none yet',
                        'status': f"Failed: {st['error']}" if st.get('error') else f'{_pending(rs, st)} new receipts waiting'})
    now = gw.clock()
    page, sheet = readable_files(period, cfg, chain_ok=ok, chain_info=info, fingerprint=A.fingerprint(pub), start=since, end=now,
                                 backups=backups, checkpoint=signed, note='Attached to the Atestra report email.')
    day = datetime.fromtimestamp(now, timezone.utc).strftime('%Y-%m-%d')
    return [(f'atestra-report-{_safe_name(cfg)}-{day}.html', page, 'text/html'),
            (f'atestra-activity-{_safe_name(cfg)}-{day}.csv', sheet, 'text/csv')]

def run_report(gw, cfg, sec, state, force=False):
    email, slack = cfg.get('email') or {}, cfg.get('slack') or {}
    channels = [c for c, on in (('email', email.get('enabled')), ('slack', slack.get('enabled'))) if on]
    if not channels: return [('report', False, 'no email or Slack destination is set up')] if force else []
    st = state.setdefault('report', {})
    every = float(cfg.get('report_every_hours') or email.get('every_hours') or 24) * 3600
    chain_ok = A.verify_chain(gw.receipts(), A.public_pem(gw.key.public_key()))[0]
    alert = not chain_ok and not st.get('alerted_invalid')
    if not st.get('last_attempt') and not force and not alert:
        st['last_attempt'] = int(time.time())  # first run after setup: start the clock, report at the end of the period
        return []
    if not force and not alert and time.time() - st.get('last_attempt', 0) < every: return []
    st['last_attempt'] = int(time.time())
    since = st.get('last_ok') or (time.time() - every)
    subject, text, slack_text, signed, ok = build_report(gw, cfg, state, since)
    out = []
    for ch in channels:
        try:
            if ch == 'email':
                atts = [('atestra-checkpoint.json', json.dumps(signed, indent=1).encode(), 'application/json')]
                if readable_on(cfg):
                    try: atts = report_attachments(gw, cfg, state, since, signed) + atts
                    except Exception as e: text += f'\n(The readable report could not be built: {_clean_error(e)})\n'
                seg = None
                if email.get('attach_segment'):
                    seg = make_segment(gw, max(1, int(st.get('next_seq', 1))))
                    atts.append(('atestra-receipts.json.gz', gzip.compress(json.dumps(seg).encode(), mtime=0), 'application/gzip'))
                send_email(email, sec.get('email') or {}, subject, text, atts)
                if seg: st['next_seq'] = seg['from_seq'] + seg['count']   # only once the mail with them went out
                what = f"report emailed to {len(_list(email['to']))} recipient(s)"
            else:
                post_slack(sec, slack_text)
                what = 'report posted to Slack'
            record(gw, {'decision': 'REPORT_SENT', 'destination': ch, 'checkpoint_count': signed['count'],
                        'checkpoint_head_hash': signed['head_hash']})
            out.append((f'report {ch}', True, what))
        except Exception as e:
            err = _clean_error(e, *_secret_values(sec))
            st[f'error_{ch}'] = err
            record(gw, {'decision': 'REPORT_FAILED', 'destination': ch, 'error': err})
            out.append((f'report {ch}', False, err))
    for name, ok_, _ in out:
        if ok_: st.pop('error_' + name.split()[-1], None)
    if any(ok_ for _, ok_, _ in out):
        st.update({'last_ok': int(time.time()), 'alerted_invalid': not ok})
    return out

def run_realtime(gw, cfg, sec, state):
    """Send new denials/approval requests (or all calls) to Slack now, and to email in short batches."""
    rt = cfg.get('realtime') or {}
    wanted = REALTIME_LEVELS.get(rt.get('events', 'off'), set())
    slack_on = (cfg.get('slack') or {}).get('enabled')
    email_on = rt.get('email') and (cfg.get('email') or {}).get('enabled')
    if not wanted or not (slack_on or email_on): return []
    st = state.setdefault('realtime', {})
    rs = gw.receipts()
    if 'next_seq' not in st:  # first run: don't replay old history, but do send the last few minutes
        recent = [r['body']['seq'] for r in rs if r['body'].get('timestamp', 0) >= time.time() - 300]
        st['next_seq'] = st['email_next_seq'] = recent[0] if recent else len(rs) + 1
    out, details, who = [], cfg.get('include_details', True), label(cfg)
    def pick(start): return [r['body'] for r in rs if r['body']['seq'] >= start and r['body']['kind'] == 'decision' and r['body']['decision'] in wanted]
    if slack_on:
        new = pick(int(st['next_seq']))
        if new:
            lines = [f'*Atestra* `{who}`: {len(new)} new tool call(s)'] + ['• ' + _decision_line(b, details) for b in new[:20]]
            if len(new) > 20: lines.append(f'…and {len(new) - 20} more (see /atestra:audit)')
            try:
                post_slack(sec, '\n'.join(lines))
                record(gw, {'decision': 'ALERT_SENT', 'destination': 'slack', 'from_seq': new[0]['seq'], 'to_seq': new[-1]['seq'], 'count': len(new)})
                st['next_seq'] = len(rs) + 1; st.pop('error_slack', None)
                out.append(('realtime slack', True, f'{len(new)} call(s) posted'))
            except Exception as e:
                err = _clean_error(e, *_secret_values(sec)); st['error_slack'] = err
                out.append(('realtime slack', False, err))
        else:
            st['next_seq'] = len(rs) + 1
    if email_on:
        gap = float(rt.get('email_min_minutes', 5)) * 60
        new = pick(int(st.get('email_next_seq', len(rs) + 1)))
        if new and time.time() - st.get('email_last', 0) >= gap:
            text = '\n'.join([f'Atestra real-time log for {who}', ''] + [_decision_line(b, details) for b in new[:100]]
                             + ([f'...and {len(new) - 100} more'] if len(new) > 100 else []) + ['', 'Full log: /atestra:audit --all'])
            kinds = sorted({b['decision'].lower() for b in new})
            try:
                send_email(cfg['email'], sec.get('email') or {}, f"[Atestra] {who}: {len(new)} {'/'.join(kinds)}", text + '\n')
                record(gw, {'decision': 'ALERT_SENT', 'destination': 'email', 'from_seq': new[0]['seq'], 'to_seq': new[-1]['seq'], 'count': len(new)})
                st['email_next_seq'] = len(rs) + 1; st['email_last'] = int(time.time()); st.pop('error_email', None)
                out.append(('realtime email', True, f'{len(new)} call(s) emailed'))
            except Exception as e:
                err = _clean_error(e, *_secret_values(sec)); st['error_email'] = err
                out.append(('realtime email', False, err))
        elif not new:
            st['email_next_seq'] = len(rs) + 1
    return out

def deliver(d, force_backup=False, force_report=False, env=None):
    cfg, sec = effective_config(d, env)
    req = d / REQUEST
    if req.exists():  # /atestra:report asked for a send; the hooks carry the options, so they do it
        wants = req.read_text().split()
        force_backup = force_backup or 'backup' in wants; force_report = force_report or 'report' in wants
    if not cfg: return [('setup', False, 'nothing configured')]
    problems = validate_config(cfg, sec)
    if problems: return [('config', False, p) for p in problems]
    marker = d / '.delivery-pending'
    with _lock(d) as got:
        if not got:
            marker.touch(); return [('lock', True, 'another delivery is running; it will pick this up')]
        gw = A.Gateway(d); state = load_state(d); out = []
        if force_backup or force_report:   # an on-demand send at most every few minutes, so repeated requests can't flood anyone
            if time.time() - state.get('last_forced', 0) < FORCE_GAP:
                force_backup = force_report = False
                out.append(('request', True, f'a send was requested less than {FORCE_GAP // 60} minutes ago; following the normal schedule'))
            else:
                state['last_forced'] = int(time.time())
        try:
            try: req.unlink()
            except FileNotFoundError: pass
            for i in range(5):
                try: marker.unlink()
                except FileNotFoundError: pass
                out += run_realtime(gw, cfg, sec, state)
                if i == 0:
                    out += run_backups(gw, cfg, sec, state, force_backup)
                    out += run_report(gw, cfg, sec, state, force_report)
                _write_private(d / STATE, state)
                if not marker.exists(): break
        finally:
            _write_private(d / STATE, state)
    flag = d / '.realtime-all'
    if (cfg.get('realtime') or {}).get('events') == 'all': flag.touch()
    elif flag.exists(): flag.unlink()
    return out

# ---------------------------------------------------------------- CLI

def cmd_due(args):
    """Hook entry point (runs detached): send whatever is due. Never blocks or fails a session."""
    d = A.data_dir()
    try:
        for name, ok, msg in deliver(d):
            if not ok and name != 'setup': print(f'{_fmt(time.time())} Atestra delivery {name}: {msg}', file=sys.stderr)
    except Exception as e:
        print(f'{_fmt(time.time())} Atestra delivery error: {_clean_error(e)}', file=sys.stderr)
    return 0

def cmd_request(args):
    """From /atestra:report: ask the hooks (which hold the settings) to send a report and backup now."""
    d = A.data_dir()
    (d / REQUEST).write_text('report backup\n')
    cfg, _ = effective_config(d)
    if cfg and cfg.get('source') == str(d / CONFIG):
        for name, ok, msg in deliver(d, True, True): print(f"{'OK    ' if ok else 'FAILED'} {name}: {msg}")
    else:
        print('Queued: Atestra will send a report and a backup with your organization\'s settings at the next tool call or when the session ends.')
    return 0

def cmd_now(args):
    """For a person at a terminal: send now with the settings from delivery-setup."""
    d = A.data_dir()
    which = set(args) & {'backup', 'report'} or {'backup', 'report'}
    results = deliver(d, force_backup='backup' in which, force_report='report' in which)
    for name, ok, msg in results: print(f"{'OK    ' if ok else 'FAILED'} {name}: {msg}")
    if not results: print('Nothing to send: no new receipts.')
    return 0 if all(ok for _, ok, _ in results) else 1

def cmd_status(args):
    d = A.data_dir(); cfg, sec = effective_config(d); state = load_state(d)
    if not cfg:
        print('Log delivery: not set up.')
        print('  Organizations: set Atestra\'s plugin options in Claude Code managed settings (see admin/REPORTING.md).')
        print('  Individuals: /plugin, select Atestra, Configure options; or run this in your own terminal, not through Claude:')
        print(f'    sh "{Path(__file__).resolve().parent}/run.sh" delivery-setup')
        return 0
    print(f"Settings from: {cfg.get('source')}  (this machine reports as {label(cfg)})")
    for p in validate_config(cfg, sec): print(f'Config problem: {p}')
    rs = A.Gateway(d).receipts()
    b = cfg.get('backup') or {}
    print(f"Backups: {'on' if b.get('enabled') else 'off'}, every {b.get('every_hours', 24):g} h")
    for dest in b.get('destinations') or []:
        st = (state.get('backup') or {}).get(dest['name'], {})
        where = {'s3': lambda: f"s3 bucket {dest.get('bucket')} at {s3_endpoint(dest)}",
                 'azure_blob': lambda: f"azure container {dest.get('container_url')}",
                 'folder': lambda: f"folder {dest.get('path')}"}.get(dest['type'], lambda: dest['type'])()
        lock = f", object lock {dest['object_lock_mode']} {dest.get('object_lock_days')} days" if dest.get('object_lock_mode') else ''
        creds = ('no credentials needed' if dest['type'] == 'folder' else
                 'credentials set' if any((sec.get(dest['name']) or {}).values()) else 'NO CREDENTIALS')
        print(f"  {dest['name']}: {where}{lock}; {creds}; last success {_fmt(st.get('last_ok'))}; "
              f"{_pending(rs, st)} receipts pending" + (f"; last error: {st['error']}" if st.get('error') else ''))
    rep = state.get('report') or {}
    e, s = cfg.get('email') or {}, cfg.get('slack') or {}
    chans = ([f"email via {e.get('smtp_host')} to {len(_list(e.get('to')))} recipient(s)"] if e.get('enabled') else []) + (['Slack'] if s.get('enabled') else [])
    print(f"Reports: {', '.join(chans) or 'off'}, every {float(cfg.get('report_every_hours') or e.get('every_hours') or 24):g} h; last sent {_fmt(rep.get('last_ok'))}"
          + ''.join(f"; last {k[6:]} error: {v}" for k, v in rep.items() if k.startswith('error_')))
    rt = cfg.get('realtime') or {}
    rst = state.get('realtime') or {}
    print(f"Real-time log: {rt.get('events', 'off')}" + (' to Slack' if s.get('enabled') else '') + (' and email (batched)' if rt.get('email') and e.get('enabled') else '')
          + ''.join(f"; last {k[6:]} error: {v}" for k, v in rst.items() if k.startswith('error_')))
    return 0

def _ask(prompt, default=None, choices=None):
    while True:
        v = input(f"{prompt}{f' [{default}]' if default is not None else ''}: ").strip() or (default or '')
        if not choices or v in choices: return v
        print(f"  choose one of: {', '.join(choices)}")

def cmd_setup(args):
    """Interactive setup, for a person at a terminal. Refuses to run without one."""
    if not sys.stdin.isatty() or os.environ.get('CLAUDECODE'):
        print('delivery-setup asks for credentials, so run it yourself in a terminal outside Claude Code:', file=sys.stderr)
        print(f'  sh "{Path(__file__).resolve().parent}/run.sh" delivery-setup', file=sys.stderr)
        return 2
    d = A.data_dir()
    cfg, sec = _read_json(d / CONFIG, {}), _read_json(d / SECRETS, {})
    print('Atestra log delivery setup. Secrets are stored in', d / SECRETS, '(mode 0600) and never written to receipts.')
    print('Use least-privilege credentials: write-only to one bucket or container, an SMTP app password, one Slack channel.\n')
    cfg['machine_label'] = _ask('Name for this machine in reports and object names', cfg.get('machine_label') or label({}))
    while _ask('Add a backup destination? (y/n)', 'n', ['y', 'n']) == 'y':
        kind = _ask('Type: s3 (AWS, Google Cloud Storage, R2, B2, Wasabi, MinIO), azure_blob, or folder', 's3', ['s3', 'azure_blob', 'folder'])
        name = _ask('Short name (lower-case)', kind.replace('_', '-'))
        dest = {'name': name, 'type': kind}
        if kind == 's3':
            dest['bucket'] = _ask('Bucket')
            dest['region'] = _ask('Region ("auto" for R2 or Google Cloud Storage)', 'us-east-1')
            ep = _ask('Endpoint URL (blank for AWS; https://storage.googleapis.com for Google)', '')
            if ep: dest['endpoint'] = ep
            dest['prefix'] = _ask('Key prefix', 'atestra/')
            if _ask('Bucket has S3 Object Lock and you want write-once retention? (y/n)', 'n', ['y', 'n']) == 'y':
                dest['object_lock_mode'] = _ask('Mode', 'GOVERNANCE', ['GOVERNANCE', 'COMPLIANCE'])
                dest['object_lock_days'] = int(_ask('Retention days (EU AI Act Art. 19 and 26(6) ask for at least 6 months)', '190'))
            sec[name] = {'access_key_id': _ask('Access key ID'), 'secret_access_key': getpass.getpass('Secret access key (hidden): ')}
        elif kind == 'azure_blob':
            dest['container_url'] = _ask('Container URL, without the token (https://ACCOUNT.blob.core.windows.net/CONTAINER)')
            dest['prefix'] = _ask('Blob prefix', 'atestra/')
            sec[name] = {'sas_token': getpass.getpass('Container SAS token with create+write only (hidden): ').lstrip('?')}
        else:
            dest['path'] = _ask('Folder (a synced Dropbox/OneDrive/Google Drive/iCloud folder works)')
            dest['prefix'] = ''
        backup = cfg.setdefault('backup', {})
        backup['destinations'] = [x for x in backup.get('destinations') or [] if x.get('name') != name] + [dest]
        backup['enabled'] = True
        backup['every_hours'] = float(_ask('Back up every how many hours', str(backup.get('every_hours', 24))))
    if _ask('Send reports by email? (y/n)', 'y' if cfg.get('email') else 'n', ['y', 'n']) == 'y':
        e = cfg.setdefault('email', {})
        e['smtp_host'] = _ask('SMTP server', e.get('smtp_host'))
        e['security'] = _ask('Security', e.get('security', 'starttls'), ['starttls', 'ssl', 'none'])
        e['port'] = int(_ask('Port', str(e.get('port') or (465 if e['security'] == 'ssl' else 587))))
        e['username'] = _ask('SMTP username (blank for none)', e.get('username', ''))
        if e['username']: sec['email'] = {'password': getpass.getpass('SMTP password or app password (hidden): ')}
        e['from'] = _ask('From address', e.get('from'))
        e['to'] = _list(_ask('Send to (comma-separated)', ','.join(_list(e.get('to')))))
        e['attach_segment'] = _ask('Attach the new receipts as a verifiable file too? (y/n)', 'n', ['y', 'n']) == 'y'
        e['enabled'] = True
    if _ask('Post to Slack? (y/n)', 'y' if cfg.get('slack') else 'n', ['y', 'n']) == 'y':
        sec['slack'] = {'webhook_url': getpass.getpass('Slack incoming webhook URL (hidden): ').strip()}
        cfg['slack'] = {'enabled': True}
    if cfg.get('email') or cfg.get('slack'):
        cfg['report_every_hours'] = float(_ask('Send a report every how many hours (24 = daily)', str(cfg.get('report_every_hours', 24))))
        rt = cfg.setdefault('realtime', {})
        rt['events'] = _ask('Real-time log: which calls (off, denied, denied_and_approvals, all)', rt.get('events', 'denied_and_approvals'), list(REALTIME_LEVELS))
        if cfg.get('email'): rt['email'] = _ask('Also email the real-time log, in batches at most every 5 minutes? (y/n)', 'n', ['y', 'n']) == 'y'
        cfg['include_details'] = _ask('Include command and path summaries (secrets masked)? (y/n)', 'y', ['y', 'n']) == 'y'
    problems = validate_config(cfg, sec)
    for p in problems: print('Problem:', p)
    if problems: print('Not saved. Run setup again.'); return 1
    _write_private(d / CONFIG, cfg); _write_private(d / SECRETS, sec)
    print(f'\nSaved {d / CONFIG}.')
    if _ask('Send a backup and a test report now? (y/n)', 'y', ['y', 'n']) == 'y':
        return cmd_now([])
    return 0

COMMANDS = {'delivery-due': cmd_due, 'delivery-now': cmd_now, 'delivery-status': cmd_status,
            'delivery-setup': cmd_setup, 'delivery-request': cmd_request}
