"""Per-tool policy: which tools an agent may call, with exact argument constraints and optional daily totals.

Policy format (stored as JSON in the registry):
{
  "tools": {
    "create_purchase_order": {
      "args": {
        "vendor":       {"type": "string",  "enum": ["approved-supplier"]},
        "amount_cents": {"type": "integer", "min": 1, "max": 500000},
        "memo":         {"type": "string",  "max_length": 200}
      },
      "daily_total": {"arg": "amount_cents", "max": 2000000}
    }
  }
}
A call is allowed only if the tool is listed, the argument names match the declared set exactly, every
value satisfies its constraint, and the daily total (if any) would not be exceeded. Anything else is denied.

The v0.1 policy shape ({"vendors", "max_cents", "daily_cents"}) and request shape ({"action", "vendor",
"amount_cents"}) are still accepted and mapped onto a "purchase" tool.
"""
import schema

LEGACY_TOOL = 'purchase'
ARG_TYPES = {'string', 'integer', 'boolean'}
MAX_ARGS = 16
MAX_STRING = 1024


def legacy_to_tools(policy):
    return {'tools': {LEGACY_TOOL: {
        'args': {'vendor': {'type': 'string', 'enum': list(policy['vendors'])},
                 'amount_cents': {'type': 'integer', 'min': 1, 'max': policy['max_cents']}},
        'daily_total': {'arg': 'amount_cents', 'max': policy['daily_cents']}}}}


def normalize_policy(policy):
    if isinstance(policy, dict) and 'tools' not in policy and {'vendors', 'max_cents', 'daily_cents'} <= set(policy):
        return legacy_to_tools(policy)
    return policy


def normalize_call(request):
    """Return (tool, arguments) for either request shape. The signature always covers the original request."""
    if 'tool' in request: return request['tool'], request['arguments']
    if request['action'] != 'purchase': return request['action'], {'vendor': request['vendor'], 'amount_cents': request['amount_cents']}
    return LEGACY_TOOL, {'vendor': request['vendor'], 'amount_cents': request['amount_cents']}


def check_policy(policy):
    """Validate a tool policy before it enters the registry."""
    if not isinstance(policy, dict) or set(policy) != {'tools'} or not isinstance(policy['tools'], dict) or len(policy['tools']) > 64:
        raise schema.SchemaError('policy must be {"tools": {...}}')
    for tool, rule in policy['tools'].items():
        if not schema.is_id(tool) or not isinstance(rule, dict) or not set(rule) <= {'args', 'daily_total'}:
            raise schema.SchemaError(f'invalid rule for tool {tool!r}')
        args = rule.get('args', {})
        if not isinstance(args, dict) or len(args) > MAX_ARGS: raise schema.SchemaError(f'invalid args for {tool!r}')
        for name, c in args.items():
            if not schema.is_id(name) or not isinstance(c, dict) or c.get('type') not in ARG_TYPES:
                raise schema.SchemaError(f'invalid constraint {tool}.{name}')
            allowed = {'type', 'enum'} | ({'min', 'max'} if c['type'] == 'integer' else {'max_length'} if c['type'] == 'string' else set())
            if not set(c) <= allowed: raise schema.SchemaError(f'unknown constraint keys in {tool}.{name}')
            if 'enum' in c and (not isinstance(c['enum'], list) or len(c['enum']) > 100 or not all(_type_ok(c['type'], v) for v in c['enum'])):
                raise schema.SchemaError(f'invalid enum in {tool}.{name}')
            for k in ('min', 'max', 'max_length'):
                if k in c and not schema.is_int(c[k], -schema.MAX_AMOUNT_CENTS, schema.MAX_AMOUNT_CENTS):
                    raise schema.SchemaError(f'invalid {k} in {tool}.{name}')
        dt = rule.get('daily_total')
        if dt is not None and (not isinstance(dt, dict) or set(dt) != {'arg', 'max'} or args.get(dt['arg'], {}).get('type') != 'integer'
                               or not schema.is_int(dt['max'], 0, schema.MAX_AMOUNT_CENTS)):
            raise schema.SchemaError(f'invalid daily_total for {tool!r}')
    return policy


def _type_ok(t, v):
    if t == 'string': return isinstance(v, str) and len(v) <= MAX_STRING
    if t == 'integer': return type(v) is int and abs(v) <= schema.MAX_AMOUNT_CENTS
    return type(v) is bool


def daily_amount(policy, tool, arguments):
    """The amount this call adds to its tool's daily total, or 0 if the tool has none."""
    rule = policy.get('tools', {}).get(tool) or {}
    dt = rule.get('daily_total')
    if not dt: return 0
    v = arguments.get(dt['arg'])
    return v if type(v) is int else 0


def evaluate(policy, tool, arguments, spent_today):
    """Return a list of denial reasons (empty means allowed)."""
    rule = policy.get('tools', {}).get(tool)
    if rule is None: return ['tool not permitted']
    reasons = []
    args = rule.get('args', {})
    if set(arguments) != set(args):
        reasons.append('arguments do not match the permitted set')
    for name, c in args.items():
        if name not in arguments: continue
        v = arguments[name]
        if not _type_ok(c['type'], v): reasons.append(f'{name}: wrong type'); continue
        if 'enum' in c and v not in c['enum']:
            reasons.append(f'{name} not approved')
        if ('min' in c and v < c['min']) or ('max' in c and v > c['max']):
            reasons.append('transaction limit or invalid amount' if tool == LEGACY_TOOL else f'{name} outside permitted range')
        if 'max_length' in c and len(v) > c['max_length']: reasons.append(f'{name}: too long')
    dt = rule.get('daily_total')
    if dt and type(arguments.get(dt['arg'])) is int and arguments[dt['arg']] + spent_today > dt['max']:
        reasons.append('daily limit exceeded')
    return reasons
