"""Primitives shared with the plugin (scripts/atestra.py). Kept as an independent copy on purpose:
the console verifies what the plugin wrote without importing the plugin's code."""
import base64, hashlib, json

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(',', ':'), ensure_ascii=True, allow_nan=False).encode()


def sha256_hex(data): return hashlib.sha256(data).hexdigest()
def b64(value): return base64.b64encode(value).decode('ascii')
def unb64(value): return base64.b64decode(value, validate=True)


def load_public(pem):
    key = serialization.load_pem_public_key(pem.encode() if isinstance(pem, str) else pem)
    if not isinstance(key, ec.EllipticCurvePublicKey) or not isinstance(key.curve, ec.SECP256R1):
        raise ValueError('not an ECDSA P-256 public key')
    return key


def fingerprint(public):
    key = load_public(public) if isinstance(public, (str, bytes)) else public
    return sha256_hex(key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo))


def public_pem(key):
    return key.public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()


def verify(public, payload, signature):
    try:
        load_public(public).verify(unb64(signature), canonical(payload), ec.ECDSA(hashes.SHA256()))
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False


def raw_to_der(sig):
    """JOSE-style r||s (Azure Key Vault ES256) to the DER form the rest of Atestra uses."""
    if len(sig) != 64: raise ValueError('expected a 64-byte P-256 signature')
    return encode_dss_signature(int.from_bytes(sig[:32], 'big'), int.from_bytes(sig[32:], 'big'))
