"""Checks atestra-segment-v1 backups: each segment's signed checkpoint, the receipts inside it,
and that a machine's segments join into one unbroken chain from receipt 1."""
from .crypto import canonical, fingerprint, sha256_hex, verify

SEGMENT_FORMAT = 'atestra-segment-v1'
MAX_TIMESTAMP = 253402300799           # 9999-12-31 23:59:59 UTC, the last second every platform can format
SEGMENT_KEYS = ('format', 'audience', 'from_seq', 'count', 'previous_hash', 'head_hash',
                'gateway_key_fingerprint', 'exported_at', 'atestra_version')


def verify_chain(receipts, public, start_seq=1, prev=None):
    for i, r in enumerate(receipts, start_seq):
        if r['body']['seq'] != i: return False, f'gap or reorder at receipt {i}'
        if r['body']['previous_hash'] != prev: return False, f'broken hash link at receipt {i}'
        if not verify(public, r['body'], r['signature']): return False, f'bad gateway signature at receipt {i}'
        prev = sha256_hex(canonical(r))
    return True, prev


def verify_segment(seg):
    try:
        for k in ('from_seq', 'count', 'exported_at'):
            if not isinstance(seg.get(k), int) or isinstance(seg.get(k), bool): return False, f'"{k}" is not a whole number'
        if seg['from_seq'] < 1 or seg['count'] < 0: return False, 'impossible receipt range'
        if not 0 <= seg['exported_at'] <= MAX_TIMESTAMP: return False, 'export time out of range'
        if seg.get('format') != SEGMENT_FORMAT: return False, f"unknown format {seg.get('format')!r}"
        pub = seg['gateway_public_key']; fp = fingerprint(pub)
        if seg.get('gateway_key_fingerprint') != fp: return False, 'segment names a different gateway key'
        if not verify(pub, {k: seg.get(k) for k in SEGMENT_KEYS}, seg.get('checkpoint_signature', '')):
            return False, 'checkpoint signature invalid'
        rs = seg['receipts']
        if not isinstance(rs, list) or len(rs) != seg['count']:
            return False, f"segment says {seg['count']} receipts but holds {len(rs) if isinstance(rs, list) else 'none'}"
        ok, info = verify_chain(rs, pub, start_seq=seg['from_seq'], prev=seg['previous_hash'])
        if not ok: return False, info
        if (info if rs else seg['previous_hash']) != seg['head_hash']: return False, 'last receipt does not match the signed head hash'
        return True, seg['head_hash']
    except (KeyError, TypeError, ValueError, AttributeError) as e:
        return False, f'malformed segment ({type(e).__name__})'


def verify_segments(segments):
    """Returns (ok, message, receipts, verified_segments). Every segment is verified on its own first, so
    nothing unsigned (a junk file, a forged duplicate) can affect the result except by breaking it.
    Verified segments must share one key and link from receipt 1 with no gaps; an exact re-upload of a
    verified segment is tolerated."""
    good, bad = [], []
    for s in segments:
        ok, info = verify_segment(s) if isinstance(s, dict) else (False, 'not a JSON object')
        (good if ok else bad).append((s, info))
    if bad:
        s, info = bad[0]
        where = s.get('from_seq') if isinstance(s, dict) and isinstance(s.get('from_seq'), int) else '?'
        return False, f'{len(bad)} backup file(s) fail verification (first, from receipt {where}: {info})', [], []
    if not good: return False, 'no backups', [], []
    seen, segs = set(), []
    for s, _ in sorted(good, key=lambda g: (g[0]['from_seq'], g[0]['count'])):
        k = (s['from_seq'], s['count'], s['head_hash'], s['checkpoint_signature'])
        if k in seen: continue
        seen.add(k); segs.append(s)
    fps = {s['gateway_key_fingerprint'] for s in segs}
    if len(fps) > 1: return False, 'backups in this folder are signed by different gateway keys', [], []
    expect, head, receipts = 1, None, []
    for s in segs:
        if s['from_seq'] != expect or s['previous_hash'] != head:
            if s['from_seq'] > expect:
                return False, f"receipts {expect} to {s['from_seq'] - 1} are missing (a backup was removed or never uploaded)", [], []
            return False, f"backup from receipt {s['from_seq']} overlaps or does not link to the one before it", [], []
        expect += s['count']; head = s['head_hash']; receipts.extend(s['receipts'])
    return True, f'{len(receipts)} receipts in {len(segs)} backups, unbroken', receipts, segs
