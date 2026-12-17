#!/usr/bin/env python3
"""Daily maintenance check for Atestra. Standard library only; read-only.

Reads the dependency pins from scripts/run.sh (the single place the plugin's venv is
pinned) and asks PyPI for:
  - published security advisories against each pinned version (PyPI's JSON API carries
    the OSV advisories for every release), and
  - the newest release of each package.
It also asks the npm registry for the newest Claude Code release and compares it with the
release Atestra was last validated against (maintenance/versions.json).

Usage:
  python3 -I maintenance/check_updates.py [--json FILE] [--markdown FILE] [--github-output FILE] [--exit-code]

With --exit-code it exits 10 when something needs attention (an advisory, a newer
release, or a Claude Code release not yet validated), 0 otherwise. Network errors are
reported as "unknown" and also count as needing attention, so a silent outage can't hide
an advisory.
"""
import json, re, sys, urllib.request
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PYPI = 'https://pypi.org/pypi'
NPM_CLAUDE = 'https://registry.npmjs.org/@anthropic-ai/claude-code/latest'
PIN_RE = re.compile(r'^[A-Z_]+_SPEC="([A-Za-z0-9_.-]+)==([0-9][0-9A-Za-z.]*)"', re.M)

def fetch_json(url, timeout=20):
    req = urllib.request.Request(url, headers={'Accept': 'application/json', 'User-Agent': 'atestra-maintenance'})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.load(r)

def read_pins(root=ROOT):
    """{'cryptography': '51.0.1', 'mcp': '2.3.0'} from scripts/run.sh."""
    pins = dict(PIN_RE.findall((root / 'scripts' / 'run.sh').read_text()))
    if not pins: raise SystemExit('no *_SPEC="name==version" pins found in scripts/run.sh')
    return pins

def vkey(v):
    """Sort key for plain release versions (1.2.10 > 1.2.9). Pre-release tags sort before the release."""
    parts = []
    for p in re.split(r'[.+-]', str(v)):
        m = re.match(r'^(\d+)(.*)$', p)
        parts.append((int(m.group(1)), m.group(2) == '', m.group(2)) if m else (-1, False, p))
    return tuple(parts)

def newer(a, b): return vkey(a) > vkey(b)

def check(root=ROOT, fetch=fetch_json):
    pins = read_pins(root)
    report = {'checked_at': datetime.now(timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ'), 'packages': [], 'claude_code': {}, 'actions': []}
    for name, pinned in sorted(pins.items()):
        entry = {'name': name, 'pinned': pinned, 'latest': None, 'advisories': [], 'error': None}
        try:
            entry['latest'] = fetch(f'{PYPI}/{name}/json')['info']['version']
            vulns = fetch(f'{PYPI}/{name}/{pinned}/json').get('vulnerabilities') or []
            entry['advisories'] = [{'id': v.get('id'), 'aliases': v.get('aliases') or [], 'fixed_in': v.get('fixed_in') or [],
                                    'summary': (v.get('summary') or v.get('details') or '').strip().splitlines()[0][:200] if (v.get('summary') or v.get('details')) else '',
                                    'link': v.get('link')} for v in vulns if not v.get('withdrawn')]
        except Exception as e:  # report, don't hide
            entry['error'] = f'{type(e).__name__}: {e}'
        if entry['error']:
            report['actions'].append({'kind': 'unknown', 'package': name, 'detail': f'could not check {name}: {entry["error"]}'})
        for a in entry['advisories']:
            fixed = [f for f in a['fixed_in'] if newer(f, pinned)]
            target = max(fixed, key=vkey) if fixed else entry['latest']
            report['actions'].append({'kind': 'security', 'package': name, 'from': pinned, 'to': target,
                                      'detail': f"{name}=={pinned} has advisory {a['id']} ({', '.join(a['aliases']) or 'no aliases'}); fixed in {', '.join(a['fixed_in']) or 'no fixed release yet'}"})
        if entry['latest'] and newer(entry['latest'], pinned):
            report['actions'].append({'kind': 'update', 'package': name, 'from': pinned, 'to': entry['latest'],
                                      'detail': f"{name} {entry['latest']} is out (pinned {pinned})"})
        report['packages'].append(entry)
    tested_file = root / 'maintenance' / 'versions.json'
    tested = json.loads(tested_file.read_text()).get('claude_code_tested') if tested_file.exists() else None
    cc = {'tested': tested, 'latest': None, 'error': None}
    try:
        cc['latest'] = fetch(NPM_CLAUDE)['version']
    except Exception as e:
        cc['error'] = f'{type(e).__name__}: {e}'
        report['actions'].append({'kind': 'unknown', 'package': 'claude-code', 'detail': f'could not check Claude Code: {cc["error"]}'})
    if cc['latest'] and (not tested or newer(cc['latest'], tested)):
        report['actions'].append({'kind': 'claude-code', 'package': 'claude-code', 'from': tested, 'to': cc['latest'],
                                  'detail': f"Claude Code {cc['latest']} is out; Atestra last validated on {tested}"})
    report['claude_code'] = cc
    kinds = {a['kind'] for a in report['actions']}
    report['status'] = 'security' if 'security' in kinds else 'action' if kinds else 'ok'
    return report

def markdown(report):
    title = {'security': 'Security advisory affects a pinned dependency', 'action': 'Updates available', 'ok': 'All clear'}[report['status']]
    lines = [f"## Atestra daily maintenance: {title}", '', f"Checked {report['checked_at']}.", '',
             '| Package | Pinned | Latest | Advisories |', '| :- | :- | :- | :- |']
    for p in report['packages']:
        adv = ', '.join(a['id'] for a in p['advisories']) or ('check failed' if p['error'] else 'none')
        lines.append(f"| {p['name']} | {p['pinned']} | {p['latest'] or '?'} | {adv} |")
    cc = report['claude_code']
    lines.append(f"| Claude Code | validated {cc.get('tested') or '?'} | {cc.get('latest') or '?'} | n/a |")
    lines.append('')
    if report['actions']:
        lines.append('### Needs attention')
        lines += [f"- **{a['kind']}**: {a['detail']}" for a in report['actions']]
    else:
        lines.append('Nothing to do today.')
    return '\n'.join(lines) + '\n'

def main(argv):
    args = {}; it = iter(argv)
    for a in it:
        if a in ('--json', '--markdown', '--github-output'): args[a] = next(it, None)
        elif a == '--exit-code': args[a] = True
        else: print(__doc__); return 2
    report = check()
    md = markdown(report)
    if args.get('--json'): Path(args['--json']).write_text(json.dumps(report, indent=2) + '\n')
    if args.get('--markdown'): Path(args['--markdown']).write_text(md)
    if args.get('--github-output'):
        with open(args['--github-output'], 'a') as f:
            f.write(f"status={report['status']}\naction_needed={'true' if report['actions'] else 'false'}\n")
    if not (args.get('--json') or args.get('--markdown')): print(md)
    return 10 if args.get('--exit-code') and report['actions'] else 0

if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
