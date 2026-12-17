"""Checks atestra-segment-v1 backups: each segment's signed checkpoint, the receipts inside it,
and that a machine's segments join into one unbroken chain from receipt 1."""
from .crypto import canonical, fingerprint, sha256_hex, verify

SEGMENT_FORMAT = 'atestra-segment-v1'
SEGMENT_KEYS = ('format', 'audience', 'from_seq', 'count', 'previous_hash', 'head_hash',
                'gateway_key_fingerprint', 'exported_at', 'atestra_version')


def verify_chain(receipts, public, start_seq=1, prev=None):
    for i, r in enumerate(receipts, start_seq):
        if r['body']['seq'] != i: return False, f'gap or reorder at receipt {i}'
        if r['body']['previous_hash'] != prev: return False, f'broken hash link at receipt {i}'
        if not verify(public, r['body'], r['signature']): return False, f'bad gateway signature at receipt {i}'
        prev = sha256_hex(canonical(r))
    return True, prev


def verify_segment(seg, expected_fingerprint=None):
    try:
        if seg.get('format') != SEGMENT_FORMAT: return False, f"unknown format {seg.get('format')!r}"
        pub = seg['gateway_public_key']; fp = fingerprint(pub)
        if expected_fingerprint and fp != expected_fingerprint: return False, 'signed by a different gateway key'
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
    """Returns (ok, message, receipts). Segments must share one key and link from receipt 1 with no gaps.
    Identical duplicates (the same segment uploaded twice) are tolerated."""
    seen, segs = set(), []
    for s in sorted(segments, key=lambda s: (s.get('from_seq', 0), s.get('count', 0)) if isinstance(s, dict) else (0, 0)):
        k = (s.get('from_seq'), s.get('count'), s.get('head_hash'))
        if k in seen: continue
        seen.add(k); segs.append(s)
    if not segs: return False, 'no backups', []
    expect, head, fp, receipts = 1, None, None, []
    for s in segs:
        ok, info = verify_segment(s, fp)
        if not ok: return False, f"backup from receipt {s.get('from_seq')}: {info}", receipts
        fp = s['gateway_key_fingerprint']
        if s['from_seq'] != expect or s['previous_hash'] != head:
            if s['from_seq'] > expect:
                return False, f"receipts {expect} to {s['from_seq'] - 1} are missing (a backup was removed or never uploaded)", receipts
            return False, f"backup from receipt {s['from_seq']} overlaps or does not link to the one before it", receipts
        expect += s['count']; head = s['head_hash']; receipts.extend(s['receipts'])
    return True, f'{len(receipts)} receipts in {len(segs)} backups, unbroken', receipts
