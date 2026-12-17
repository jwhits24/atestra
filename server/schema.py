"""Strict input limits for everything that crosses a process boundary."""
import json, re

MAX_BODY_BYTES = 4096
MAX_SIGNATURE_B64 = 200          # DER P-256 signatures are at most 72 bytes (96 chars base64)
MAX_AMOUNT_CENTS = 10**12        # far above any policy; keeps integers in a sane range
ID_RE = re.compile(r'^[a-z0-9][a-z0-9._-]{0,63}$')          # agent ids, vendors, actions
NONCE_RE = re.compile(r'^[A-Za-z0-9_-]{43}$')               # secrets.token_urlsafe(32)
B64_RE = re.compile(r'^[A-Za-z0-9+/]+={0,2}$')
LEGACY_REQUEST_KEYS = {'agent', 'nonce', 'expires_at', 'audience', 'action', 'vendor', 'amount_cents'}
TOOL_REQUEST_KEYS = {'agent', 'nonce', 'expires_at', 'audience', 'tool', 'arguments'}
MAX_ARGUMENTS = 16
MAX_ARG_STRING = 1024


class SchemaError(ValueError):
    pass


def _no_duplicates(pairs):
    out = {}
    for k, v in pairs:
        if k in out:
            raise SchemaError('duplicate JSON key')
        out[k] = v
    return out


def _reject_constant(name):
    raise SchemaError('non-finite number')


def parse_json(raw):
    """Parse a request body: size cap, UTF-8, no duplicate keys, no NaN/Infinity."""
    if not isinstance(raw, (bytes, bytearray)) or len(raw) > MAX_BODY_BYTES:
        raise SchemaError('body too large')
    try:
        return json.loads(raw.decode('utf-8'), object_pairs_hook=_no_duplicates, parse_constant=_reject_constant)
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError):
        raise SchemaError('malformed JSON')


def is_id(value):
    return isinstance(value, str) and ID_RE.fullmatch(value) is not None


def is_int(value, lo, hi):
    return type(value) is int and lo <= value <= hi


def check_signature(value):
    if not isinstance(value, str) or not 0 < len(value) <= MAX_SIGNATURE_B64 or not B64_RE.fullmatch(value):
        raise SchemaError('invalid signature encoding')
    return value


def check_arguments(arguments):
    if not isinstance(arguments, dict) or len(arguments) > MAX_ARGUMENTS:
        raise SchemaError('invalid arguments')
    for k, v in arguments.items():
        if not is_id(k): raise SchemaError('invalid argument name')
        if isinstance(v, bool): continue
        if isinstance(v, str) and len(v) <= MAX_ARG_STRING: continue
        if is_int(v, -MAX_AMOUNT_CENTS, MAX_AMOUNT_CENTS): continue
        raise SchemaError('argument values must be short strings, bounded integers or booleans')
    return arguments


def check_request(request):
    """Validate a signed request (tool-call shape, or the v0.1 purchase shape). Policy decisions happen later."""
    if not isinstance(request, dict) or set(request) not in (TOOL_REQUEST_KEYS, LEGACY_REQUEST_KEYS):
        raise SchemaError('invalid request schema')
    if not is_id(request['agent']):
        raise SchemaError('invalid identifier')
    if not isinstance(request['nonce'], str) or not NONCE_RE.fullmatch(request['nonce']):
        raise SchemaError('invalid nonce')
    if not isinstance(request['audience'], str) or len(request['audience']) > 64:
        raise SchemaError('invalid audience')
    if not is_int(request['expires_at'], 0, 2**41):
        raise SchemaError('invalid expiry')
    if 'tool' in request:
        if not is_id(request['tool']): raise SchemaError('invalid tool name')
        check_arguments(request['arguments'])
    else:
        if not is_id(request['action']) or not is_id(request['vendor']): raise SchemaError('invalid identifier')
        if not is_int(request['amount_cents'], -MAX_AMOUNT_CENTS, MAX_AMOUNT_CENTS): raise SchemaError('invalid amount')
    return request
