#!/usr/bin/env python3
"""Atestra org mapping: give every employee an Atestra role from your identity provider, automatically.

Admins with hundreds of people should not set permissions one person at a time. This tool reads your
directory (a SCIM 2.0 export or a CSV), applies an ordered mapping of IdP groups and attributes to the
roles in roles/catalog.json, and produces what you need to roll it out through Claude Code's
group-based managed settings.

Commands (no network access, no third-party packages):
  orgmap.py validate --mapping FILE                      check a mapping against the role catalog
  orgmap.py plan     --mapping FILE --directory FILE     who gets which role, and why
                     [--review-csv OUT] [--json]         (OUT is an access review file for recertification)
  orgmap.py settings --mapping FILE --out DIR            one managed-settings configuration per role,
                     [--directory FILE]                  a catch-all, the ranking, and member lists
  orgmap.py diff     --mapping FILE --before FILE --after FILE   joiners, movers and leavers
  orgmap.py role     NAME                                show one role's rules

All commands also take --catalog FILE (default: roles/catalog.json next to this script).

How a role reaches a person's machine: each role becomes one group configuration in claude.ai
Organization settings > Claude Code > Managed settings. A member of several groups gets the
highest-ranked configuration, so roles are ranked most restrictive first. Each configuration
installs Atestra, sets ATESTRA_ROLE (so Atestra adds the role's rules and records the role in every
receipt), and carries the role's Claude Code permission rules, which users cannot override.
"""
import csv, json, os, re, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_CATALOG = ROOT / 'roles' / 'catalog.json'
ENTERPRISE = 'urn:ietf:params:scim:schemas:extension:enterprise:2.0:User'
FIELDS = ('groups', 'department', 'division', 'costCenter', 'organization', 'title', 'userType', 'email', 'employeeType')
MARKETPLACE = {'atestra': {'source': {'source': 'url', 'url': 'https://atestra.io/marketplace.json'}}}
GROUP_PREFIX = 'atestra-role-'

class MappingError(ValueError):
    pass

# ---------------------------------------------------------------- catalog

def load_catalog(path=None):
    cat = json.loads(Path(path or DEFAULT_CATALOG).read_text())
    roles = cat.get('roles')
    if not isinstance(roles, dict) or not roles: raise MappingError('catalog has no roles')
    return cat

def role_rules(catalog, name, _seen=None):
    """A role's Atestra rules, its inherited role's rules after it. Only deny and ask rules are returned."""
    seen = _seen or set()
    if name in seen: raise MappingError(f'role inheritance loops at {name}')
    seen.add(name)
    role = catalog['roles'].get(name)
    if role is None: raise MappingError(f'unknown role {name}')
    rules = [r for r in role.get('atestra_rules', []) if isinstance(r, dict) and r.get('decision') in ('deny', 'ask')]
    if role.get('inherits'): rules += role_rules(catalog, role['inherits'], seen)
    return rules

def role_permissions(catalog, name, _seen=None):
    """Claude Code permission rules for a role: the baseline, the inherited role's, then its own."""
    seen = _seen or set()
    if name in seen: raise MappingError(f'role inheritance loops at {name}')
    seen.add(name)
    role = catalog['roles'][name]
    base = role_permissions(catalog, role['inherits'], seen) if role.get('inherits') else dict(catalog.get('baseline_claude_permissions', {}))
    out = {k: (list(v) if isinstance(v, list) else v) for k, v in base.items()}
    for k, v in role.get('claude_permissions', {}).items():
        if isinstance(v, list):
            out[k] = list(dict.fromkeys(out.get(k, []) + v))
        else:
            out[k] = v
    return out

# ---------------------------------------------------------------- mapping

def _compile(value, where):
    if not isinstance(value, str): raise MappingError(f'{where}: pattern must be a string')
    try:
        return re.compile(value, re.IGNORECASE)
    except re.error as e:
        raise MappingError(f'{where}: invalid pattern {value!r} ({e})')

def load_mapping(path, catalog):
    m = json.loads(Path(path).read_text())
    roles = catalog['roles']
    default = m.get('default_role', 'restricted')
    if default not in roles: raise MappingError(f'default_role {default!r} is not in the catalog')
    rules = []
    for i, r in enumerate(m.get('rules', []), 1):
        where = f"rule {i} ({r.get('name', 'unnamed')})"
        if r.get('role') not in roles: raise MappingError(f"{where}: unknown role {r.get('role')!r}")
        when = r.get('when')
        if isinstance(when, dict): when = [when]
        if not isinstance(when, list) or not when: raise MappingError(f'{where}: needs a non-empty "when" list')
        conds = []
        for j, c in enumerate(when, 1):
            if not isinstance(c, dict) or not c: raise MappingError(f'{where}, condition {j}: must be a non-empty object')
            bad = set(c) - set(FIELDS)
            if bad: raise MappingError(f'{where}, condition {j}: unknown field(s) {sorted(bad)}; use {list(FIELDS)}')
            conds.append({k: _compile(v, f'{where}, condition {j}, {k}') for k, v in c.items()})
        rules.append({'name': r.get('name') or f'rule {i}', 'role': r['role'], 'when': conds})
    return {'default_role': default, 'rules': rules}

def _cond_hit(cond, person):
    for field, rx in cond.items():
        if field == 'groups':
            if not any(rx.fullmatch(g.strip()) for g in person.get('groups', [])): return False
        else:
            v = person.get(field)
            if not isinstance(v, str) or not rx.fullmatch(v.strip()): return False
    return True

def assign(person, mapping, catalog):
    """First matching rule wins. Also reports every other rule that matched, and separation-of-duty clashes."""
    hits = [r for r in mapping['rules'] if any(_cond_hit(c, person) for c in r['when'])]
    if hits:
        role, rule = hits[0]['role'], hits[0]['name']
    else:
        role, rule = mapping['default_role'], 'default (no rule matched)'
    matched_roles = list(dict.fromkeys(h['role'] for h in hits))
    clashes = []
    for sod in catalog.get('separation_of_duties', []):
        pair = sod.get('roles', [])
        if len(pair) == 2 and all(p in matched_roles for p in pair):
            clashes.append(f"{pair[0]} + {pair[1]}: {sod.get('why', 'separation of duties')}")
    return {'role': role, 'rule': rule, 'also_matched': [h['role'] for h in hits[1:] if h['role'] != role], 'sod_conflicts': clashes}

# ---------------------------------------------------------------- directory input

def csv_cell(v):
    """Directory fields are written by employees (their own name, title, department), so a cell that a
    spreadsheet would run as a formula is prefixed with ' to keep it text, however it is padded."""
    v = '' if v is None else str(v)
    v = v.replace('\r', ' ').replace('\n', ' ')
    stripped = v.lstrip(' \t\x00\x01\x02\x03\x04\x05\x06\x07\x08\x0b\x0c\x0e\x0f\x10\x11\x12\x13\x14\x15\x16\x17\x18\x19\x1a\x1b\x1c\x1d\x1e\x1f\xa0\u3000')
    return "'" + v if stripped[:1] in ('=', '+', '-', '@', '|', '%') or v[:1] in ('\t', '\r') else v

def _split_groups(value):
    return [g.strip() for g in re.split(r'[;|]', value or '') if g.strip()]

def _truthy(v):
    if isinstance(v, bool): return v
    return str(v).strip().lower() not in ('false', '0', 'no', 'inactive', 'disabled', 'suspended', 'deprovisioned')

def _from_scim(u):
    ent = u.get(ENTERPRISE) or {}
    emails = u.get('emails') or []
    primary = next((e.get('value') for e in emails if isinstance(e, dict) and e.get('primary')), None)
    email = primary or next((e.get('value') for e in emails if isinstance(e, dict) and e.get('value')), None) or u.get('userName')
    groups = [g.get('display') or g.get('value') for g in (u.get('groups') or []) if isinstance(g, dict)]
    name = u.get('displayName') or ' '.join(filter(None, [(u.get('name') or {}).get('givenName'), (u.get('name') or {}).get('familyName')]))
    return {'id': u.get('id') or email, 'email': email, 'name': name, 'title': u.get('title'), 'userType': u.get('userType'),
            'employeeType': ent.get('employeeType') or u.get('employeeType'),
            'department': ent.get('department'), 'division': ent.get('division'), 'costCenter': ent.get('costCenter'),
            'organization': ent.get('organization'), 'groups': [g for g in groups if g], 'active': _truthy(u.get('active', True))}

def _from_csv_row(row):
    row = {(k or '').strip(): (v or '').strip() for k, v in row.items()}
    get = lambda *names: next((row[n] for n in names if row.get(n)), '')
    email = get('email', 'mail', 'userName', 'upn')
    return {'id': get('id', 'employeeNumber') or email, 'email': email, 'name': get('name', 'displayName'), 'title': get('title', 'jobTitle'),
            'userType': get('userType'), 'employeeType': get('employeeType'), 'department': get('department'), 'division': get('division'),
            'costCenter': get('costCenter'), 'organization': get('organization', 'company'), 'groups': _split_groups(get('groups')),
            'active': _truthy(row.get('active', 'true') or 'true')}

def load_directory(path):
    """A SCIM ListResponse or list of SCIM Users (JSON), or a CSV with an email column. Groups may also come as
    SCIM Group resources with members, which are joined back onto users."""
    text = Path(path).read_text(encoding='utf-8-sig')
    if text.lstrip()[:1] in '[{':
        data = json.loads(text)
        resources = data.get('Resources', []) if isinstance(data, dict) else data
        users = [r for r in resources if isinstance(r, dict) and ('userName' in r or 'emails' in r)]
        groups = [r for r in resources if isinstance(r, dict) and 'members' in r and 'userName' not in r]
        people = [_from_scim(u) for u in users]
        by_id = {u.get('id'): p for u, p in zip(users, people) if u.get('id')}
        for g in groups:
            for mem in g.get('members') or []:
                p = by_id.get(mem.get('value')) if isinstance(mem, dict) else None
                if p is not None and g.get('displayName') and g['displayName'] not in p['groups']:
                    p['groups'].append(g['displayName'])
    else:
        people = [_from_csv_row(r) for r in csv.DictReader(text.splitlines())]
    seen, out = set(), []
    for p in people:
        key = (p.get('email') or p.get('id') or '').lower()
        if not key: raise MappingError('a directory entry has no email, userName or id')
        if key in seen: raise MappingError(f'duplicate directory entry {key}')
        seen.add(key); out.append(p)
    return out

# ---------------------------------------------------------------- outputs

def plan(people, mapping, catalog):
    rows, inactive = [], []
    for p in people:
        if not p['active']:
            inactive.append(p); continue
        a = assign(p, mapping, catalog)
        rows.append({**a, 'email': p['email'], 'name': p.get('name') or '', 'department': p.get('department') or '',
                     'title': p.get('title') or '', 'groups': p.get('groups', [])})
    counts = {}
    for r in rows: counts[r['role']] = counts.get(r['role'], 0) + 1
    return {'people': rows, 'counts': counts, 'inactive': [p['email'] for p in inactive],
            'unmatched': [r['email'] for r in rows if r['rule'].startswith('default')],
            'sod_conflicts': [r for r in rows if r['sod_conflicts']]}

def ranking(catalog):
    """Most restrictive first, so anyone left in two role groups gets the tighter one (fail safe)."""
    return sorted(catalog['roles'], key=lambda n: (-int(catalog['roles'][n].get('level', 0)), n))

def admin_baseline():
    """The admin kit's managed settings (admin/managed-settings.json): every role's configuration starts from it."""
    p = ROOT / 'admin' / 'managed-settings.json'
    if p.is_file(): return json.loads(p.read_text())
    return {'extraKnownMarketplaces': MARKETPLACE, 'enabledPlugins': {'atestra@atestra': True}, 'permissions': {}}

def managed_settings(catalog, role, marketplace_url=None):
    s = json.loads(json.dumps(admin_baseline()))
    if marketplace_url:
        s['extraKnownMarketplaces'] = {'atestra': {'source': {'source': 'url', 'url': marketplace_url}}}
    perms = s.get('permissions', {})
    for k, v in role_permissions(catalog, role).items():
        perms[k] = list(dict.fromkeys(perms.get(k, []) + v)) if isinstance(v, list) else v
    s['permissions'] = perms
    s['env'] = {**s.get('env', {}), 'ATESTRA_ROLE': role}
    return s

def org_policy(catalog, role):
    """The role as an Atestra organisation policy file, for fleets that deploy per-role files by MDM instead."""
    base_path = ROOT / 'admin' / 'atestra-org-policy.recommended.json'
    base = json.loads(base_path.read_text()) if base_path.is_file() else {}
    out = {'_comment': f"Atestra organisation policy for the {role} role: the role's rules from roles/catalog.json, then the "
                       "admin kit's recommended policy. Install at /Library/Application Support/Atestra/policy.json (macOS) "
                       "or /etc/atestra/policy.json (Linux).",
           'version': f"role-{role}-catalog-v{catalog.get('version', 1)}+{base.get('version', 'none')}", 'role': role,
           'revoked': False, 'rules': role_rules(catalog, role) + [r for r in base.get('rules', []) if isinstance(r, dict)]}
    if isinstance(base.get('max_calls_per_session'), int): out['max_calls_per_session'] = base['max_calls_per_session']
    return out

def write_settings(catalog, mapping, out, people=None, marketplace_url=None):
    out = Path(out); out.mkdir(parents=True, exist_ok=True)
    order = ranking(catalog)
    for role in order:
        (out / f'{role}.json').write_text(json.dumps(managed_settings(catalog, role, marketplace_url), indent=2) + '\n')
    (out / 'org-policies').mkdir(exist_ok=True)
    for role in order:
        (out / 'org-policies' / f'{role}.json').write_text(json.dumps(org_policy(catalog, role), indent=2) + '\n')
    (out / 'everyone-else.json').write_text(json.dumps(managed_settings(catalog, mapping['default_role'], marketplace_url), indent=2) + '\n')
    result = plan(people, mapping, catalog) if people is not None else None
    if result:
        for role in order:
            members = [r['email'] for r in result['people'] if r['role'] == role]
            (out / f'{GROUP_PREFIX}{role}.members.csv').write_text('email\n' + ''.join(f'{m}\n' for m in members))
    lines = ['Atestra role rollout', '',
             'In claude.ai: Organization settings > Claude Code > Managed settings (Enterprise plan, Owner role).',
             f'1. In your identity provider, create one group per role named {GROUP_PREFIX}<role> and sync it with SCIM.',
             '   Prefer dynamic group rules on department, title and userType (Okta group rules, Entra dynamic groups)',
             '   so joiners and movers are placed automatically.' + (' Member lists are in *.members.csv.' if result else ''),
             '2. Add a configuration for each group and paste in the matching <role>.json.',
             f"3. Set 'Everyone else' to everyone-else.json (role: {mapping['default_role']}).",
             '4. Rank the configurations in this order (top = highest rank, most restrictive):']
    lines += [f'     {i}. {GROUP_PREFIX}{r}  ({catalog["roles"][r].get("title", r)})' for i, r in enumerate(order, 1)]
    lines += ['5. Use Check effective settings on one member of each group, then switch to group-based configurations.',
              '', 'No Enterprise group settings? Deploy org-policies/<role>.json by MDM to each machine group instead',
              '(see admin/README.md for the path). Atestra then applies the role without ATESTRA_ROLE.',
              '', 'Configurations do not merge, so every file already holds the full baseline. Re-run this command after',
              'changing roles/catalog.json and paste the files again.']
    (out / 'ROLLOUT.txt').write_text('\n'.join(lines) + '\n')
    return order, result

def diff(before, after, mapping, catalog):
    b = {p['email'].lower(): p for p in before}; a = {p['email'].lower(): p for p in after}
    role = lambda p: assign(p, mapping, catalog)['role'] if p['active'] else None
    joiners, movers, leavers = [], [], []
    for k, p in a.items():
        old = b.get(k); new_role = role(p)
        old_role = role(old) if old else None
        if new_role and not old_role: joiners.append({'email': p['email'], 'role': new_role})
        elif old_role and not new_role: leavers.append({'email': p['email'], 'role': old_role})
        elif old_role != new_role: movers.append({'email': p['email'], 'from': old_role, 'to': new_role})
    for k, p in b.items():
        if k not in a and role(p): leavers.append({'email': p['email'], 'role': role(p)})
    return {'joiners': joiners, 'movers': movers, 'leavers': leavers}

# ---------------------------------------------------------------- CLI

def _opts(argv, flags=('--json',)):
    opts, rest, i = {}, [], 0
    while i < len(argv):
        x = argv[i]
        if x in flags: opts[x[2:]] = True; i += 1
        elif x.startswith('--'):
            if i + 1 >= len(argv): raise MappingError(f'{x} needs a value')
            opts[x[2:].replace('-', '_')] = argv[i + 1]; i += 2
        else: rest.append(x); i += 1
    return opts, rest

def _need(opts, *names):
    missing = [n for n in names if not opts.get(n)]
    if missing: raise MappingError('missing ' + ', '.join('--' + n.replace('_', '-') for n in missing))

def main(argv):
    if not argv or argv[0] in ('-h', '--help', 'help'): print(__doc__); return 0
    cmd, (opts, rest) = argv[0], _opts(argv[1:])
    try:
        catalog = load_catalog(opts.get('catalog'))
        if cmd == 'role':
            if not rest: raise MappingError('role needs a name: ' + ', '.join(catalog['roles']))
            name = rest[0]; r = catalog['roles'].get(name)
            if r is None: raise MappingError(f'unknown role {name}')
            print(json.dumps({'role': name, 'title': r.get('title'), 'for': r.get('for'), 'level': r.get('level'),
                              'atestra_rules': role_rules(catalog, name), 'claude_permissions': role_permissions(catalog, name)}, indent=2))
            return 0
        _need(opts, 'mapping'); mapping = load_mapping(opts['mapping'], catalog)
        for n in catalog['roles']: role_rules(catalog, n)  # catches inheritance loops and unknown parents
        if cmd == 'validate':
            print(f"Mapping OK: {len(mapping['rules'])} rules, default role {mapping['default_role']}, "
                  f"{len(catalog['roles'])} roles in the catalog.")
            if catalog['roles'][mapping['default_role']].get('level', 0) < max(r.get('level', 0) for r in catalog['roles'].values()):
                print(f"Warning: default role {mapping['default_role']} is not the most restrictive role. "
                      'Unplaced people should get least privilege.')
            return 0
        if cmd == 'plan':
            _need(opts, 'directory')
            res = plan(load_directory(opts['directory']), mapping, catalog)
            if opts.get('review_csv'):
                with open(opts['review_csv'], 'w', newline='') as f:
                    w = csv.writer(f)
                    w.writerow(['email', 'name', 'department', 'title', 'groups', 'role', 'matched_rule', 'also_matched', 'sod_conflicts', 'reviewer_decision'])
                    for r in res['people']:
                        w.writerow([csv_cell(v) for v in (r['email'], r['name'], r['department'], r['title'], ';'.join(r['groups']), r['role'], r['rule'],
                                                         ';'.join(r['also_matched']), ' | '.join(r['sod_conflicts']), '')])
            # The exit status is the separation-of-duties gate, whatever the output format.
            if opts.get('json'): print(json.dumps(res, indent=2)); return 1 if res['sod_conflicts'] else 0
            total = len(res['people'])
            print(f"{total} active people mapped, {len(res['inactive'])} inactive skipped.\n")
            for role in ranking(catalog):
                if res['counts'].get(role): print(f"  {role:<14} {res['counts'][role]:>5}  {catalog['roles'][role].get('title', '')}")
            if res['unmatched']:
                print(f"\n{len(res['unmatched'])} placed by default ({mapping['default_role']}); review these or add a rule:")
                for e in res['unmatched'][:20]: print(f'  {e}')
                if len(res['unmatched']) > 20: print(f"  ... and {len(res['unmatched']) - 20} more (see --review-csv)")
            if res['sod_conflicts']:
                print(f"\n{len(res['sod_conflicts'])} separation-of-duties conflicts (fix group membership before rollout):")
                for r in res['sod_conflicts']: print(f"  {r['email']}: {'; '.join(r['sod_conflicts'])}")
            if res['inactive']: print(f"\nInactive in the directory (should have no Claude access): {', '.join(res['inactive'][:10])}"
                                      + (' ...' if len(res['inactive']) > 10 else ''))
            return 1 if res['sod_conflicts'] else 0
        if cmd == 'settings':
            _need(opts, 'out')
            people = load_directory(opts['directory']) if opts.get('directory') else None
            order, res = write_settings(catalog, mapping, opts['out'], people, opts.get('marketplace_url'))
            print(f"Wrote {len(order)} role configurations, everyone-else.json and ROLLOUT.txt to {opts['out']}.")
            if res and res['sod_conflicts']: print(f"Warning: {len(res['sod_conflicts'])} separation-of-duties conflicts; run plan for details.")
            return 0
        if cmd == 'diff':
            _need(opts, 'before', 'after')
            res = diff(load_directory(opts['before']), load_directory(opts['after']), mapping, catalog)
            if opts.get('json'): print(json.dumps(res, indent=2)); return 0
            print(f"Joiners {len(res['joiners'])}, movers {len(res['movers'])}, leavers {len(res['leavers'])}")
            for j in res['joiners']: print(f"  + {j['email']} -> {j['role']}")
            for m in res['movers']: print(f"  ~ {m['email']}: {m['from']} -> {m['to']}")
            for l in res['leavers']: print(f"  - {l['email']} (was {l['role']})")
            return 0
        raise MappingError(f'unknown command {cmd}')
    except (MappingError, OSError, ValueError) as e:
        print(f'orgmap: {e}', file=sys.stderr); return 2

if __name__ == '__main__':
    sys.exit(main(sys.argv[1:]))
