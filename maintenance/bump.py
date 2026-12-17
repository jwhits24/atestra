#!/usr/bin/env python3
"""Apply a patch release: move dependency pins and bump Atestra's version everywhere it appears.

Claude Code only updates an installed plugin when the version in plugin.json changes, so
every fix that should reach users needs a version bump. This script keeps the copies in
step (plugin.json, scripts/atestra.py, server/atestra_mcp.py) and writes the CHANGELOG entry.

  python3 -I maintenance/bump.py --pin cryptography==52.0.1 --note "Fixes GHSA-xxxx" [--release patch|minor|none]
  python3 -I maintenance/bump.py --claude-code-tested 2.1.400 --release none

Pins are changed only where the exact old `name==version` text appears, in the files listed
in PIN_FILES; the script fails if scripts/run.sh does not end up with the new pin.
"""
import json, re, sys
from datetime import date
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
PIN_FILES = ['scripts/run.sh', '.github/requirements/ci.in', 'README.md', 'SECURITY.md']
# CI installs from a hash-locked file built from ci.in; after a pin moves, rebuild it with:
CI_LOCK_CMD = 'uv pip compile --universal --python-version 3.10 --generate-hashes .github/requirements/ci.in -o .github/requirements/ci.txt'
VERSION_SITES = [  # (file, regex with one group around the version)
    ('.claude-plugin/plugin.json', r'("version":\s*")(\d+\.\d+\.\d+)(")'),
    ('scripts/atestra.py', r"(^VERSION = ')(\d+\.\d+\.\d+)(')"),
    ('server/atestra_mcp.py', r"(version=')(\d+\.\d+\.\d+)(')"),
]

def current_version(root):
    return json.loads((root / '.claude-plugin/plugin.json').read_text())['version']

def next_version(v, kind):
    major, minor, patch = (int(x) for x in v.split('.'))
    return {'patch': f'{major}.{minor}.{patch + 1}', 'minor': f'{major}.{minor + 1}.0', 'none': v}[kind]

def set_version(root, new):
    for rel, rx in VERSION_SITES:
        p = root / rel; text = p.read_text()
        out, n = re.subn(rx, lambda m: m.group(1) + new + m.group(3), text, count=1, flags=re.M)
        if n != 1: raise SystemExit(f'version string not found in {rel}')
        p.write_text(out)

def set_pin(root, name, new):
    run = (root / 'scripts/run.sh').read_text()
    m = re.search(rf'"{re.escape(name)}==([0-9][0-9A-Za-z.]*)"', run)
    if not m: raise SystemExit(f'{name} is not pinned in scripts/run.sh')
    old = m.group(1)
    if old == new: return None
    for rel in PIN_FILES:
        p = root / rel
        if p.exists(): p.write_text(p.read_text().replace(f'{name}=={old}', f'{name}=={new}'))
    if f'"{name}=={new}"' not in (root / 'scripts/run.sh').read_text(): raise SystemExit(f'failed to pin {name}=={new}')
    return old

def add_changelog(root, version, notes):
    p = root / 'CHANGELOG.md'; text = p.read_text()
    head = f'## {version} — {date.today().isoformat()}'
    if re.search(rf'^## {re.escape(version)}\b', text, re.M):
        raise SystemExit(f'CHANGELOG already has an entry for {version}')
    entry = head + '\n\n' + '\n'.join(f'- {n}' for n in notes) + '\n\n'
    i = text.find('\n## ')
    p.write_text(text[:i + 1] + entry + text[i + 1:] if i >= 0 else text + '\n' + entry)

def main(argv, root=ROOT):
    pins, notes, release, cc = [], [], 'patch', None
    it = iter(argv)
    for a in it:
        if a == '--pin': pins.append(next(it))
        elif a == '--note': notes.append(next(it))
        elif a == '--release': release = next(it)
        elif a == '--claude-code-tested': cc = next(it)
        else: print(__doc__); return 2
    if release not in ('patch', 'minor', 'none'): print('--release must be patch, minor or none'); return 2
    auto = []
    for spec in pins:
        name, _, ver = spec.partition('==')
        if not (name and re.fullmatch(r'[0-9][0-9A-Za-z.]*', ver)): print(f'bad --pin {spec!r}, want name==version'); return 2
        old = set_pin(root, name, ver)
        if old: auto.append(f'Dependency: `{name}` {old} → {ver}.')
    if cc:
        vf = root / 'maintenance/versions.json'; data = json.loads(vf.read_text()) if vf.exists() else {}
        data['claude_code_tested'] = cc; vf.write_text(json.dumps(data, indent=2) + '\n')
        auto.append(f'Checked against Claude Code {cc}.')
    old_v = current_version(root); new_v = next_version(old_v, release)
    if release != 'none':
        if not (notes or auto): print('a release needs at least one --note or --pin'); return 2
        set_version(root, new_v)
        add_changelog(root, new_v, notes + auto)
    if auto and pins: print(f'Pins moved: rebuild the CI lock file with `{CI_LOCK_CMD}`', file=sys.stderr)
    print(json.dumps({'version': new_v, 'previous': old_v, 'changes': notes + auto}))
    return 0

if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
