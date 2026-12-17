"""Console records (key approvals, admin activity) carry a signature from the organisation's policy
key, so a record that anyone else wrote into storage is never trusted, even if they could write there."""
from .crypto import b64, canonical, fingerprint, verify

SIG = '_atestra_record_signature'


def unsigned(rec): return {k: v for k, v in rec.items() if k != SIG}


def sign(rec, signer, public_pem):
    rec = unsigned(rec)
    return {**rec, SIG: {'key_fingerprint': fingerprint(public_pem), 'signature': b64(signer.sign(canonical(rec)))}}


def verify_record(rec, public_pem):
    try:
        s = rec[SIG]
        return s.get('key_fingerprint') == fingerprint(public_pem) and verify(public_pem, unsigned(rec), s['signature'])
    except (KeyError, TypeError, AttributeError, ValueError):
        return False
