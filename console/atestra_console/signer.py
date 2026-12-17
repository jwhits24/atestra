"""Signs published organisation policies with a key the console never holds.

In the cloud templates the key lives in AWS KMS, GCP Cloud KMS or Azure Key Vault (ECDSA P-256,
non-exportable); the console's identity may only ask for signatures. `file` is for local
docker-compose trials only. Every signer returns a DER ECDSA signature over SHA-256 of the message,
the same form the plugin's receipts use."""
import hashlib, os
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

from .crypto import fingerprint, public_pem, raw_to_der


class FileSigner:
    kind = 'local key file (trial only)'

    def __init__(self, path):
        p = Path(path)
        if not p.exists():
            p.parent.mkdir(parents=True, exist_ok=True)
            k = ec.generate_private_key(ec.SECP256R1())
            fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, 'wb') as f:
                f.write(k.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
        self.key = serialization.load_pem_private_key(p.read_bytes(), None)
        self.key_id = str(p)

    def public_pem(self): return public_pem(self.key.public_key())
    def sign(self, message): return self.key.sign(message, ec.ECDSA(hashes.SHA256()))


class AwsKmsSigner:
    kind = 'AWS KMS'

    def __init__(self, key_id, region=None):
        import boto3
        self.kms, self.key_id = boto3.client('kms', region_name=region or None), key_id

    def public_pem(self):
        der = self.kms.get_public_key(KeyId=self.key_id)['PublicKey']
        return public_pem(serialization.load_der_public_key(der))

    def sign(self, message):
        return self.kms.sign(KeyId=self.key_id, Message=hashlib.sha256(message).digest(), MessageType='DIGEST',
                             SigningAlgorithm='ECDSA_SHA_256')['Signature']


class GcpKmsSigner:
    kind = 'Google Cloud KMS'

    def __init__(self, key_version):
        from google.cloud import kms
        self.client, self.key_id = kms.KeyManagementServiceClient(), key_version

    def public_pem(self): return self.client.get_public_key(request={'name': self.key_id}).pem

    def sign(self, message):
        return self.client.asymmetric_sign(request={'name': self.key_id, 'digest': {'sha256': hashlib.sha256(message).digest()}}).signature


class AzureKeyVaultSigner:
    kind = 'Azure Key Vault'

    def __init__(self, key_id):
        from azure.identity import DefaultAzureCredential
        from azure.keyvault.keys.crypto import CryptographyClient
        self.cred, self.key_id = DefaultAzureCredential(), key_id
        self.client = CryptographyClient(key_id, credential=self.cred)

    def public_pem(self):
        from azure.keyvault.keys import KeyClient
        vault, _, rest = self.key_id.partition('/keys/')
        name, _, version = rest.partition('/')
        jwk = KeyClient(vault, self.cred).get_key(name, version or None).key
        nums = ec.EllipticCurvePublicNumbers(int.from_bytes(jwk.x, 'big'), int.from_bytes(jwk.y, 'big'), ec.SECP256R1())
        return public_pem(nums.public_key())

    def sign(self, message):
        from azure.keyvault.keys.crypto import SignatureAlgorithm
        return raw_to_der(self.client.sign(SignatureAlgorithm.es256, hashlib.sha256(message).digest()).signature)


def from_env(env=os.environ):
    kind = env.get('ATESTRA_SIGNER', 'file')
    if kind == 'file': return FileSigner(env.get('ATESTRA_SIGNING_KEY_FILE', '/data/atestra-console/policy-signing-key.pem'))
    if kind == 'aws_kms': return AwsKmsSigner(env['ATESTRA_KMS_KEY_ID'], env.get('AWS_REGION'))
    if kind == 'gcp_kms': return GcpKmsSigner(env['ATESTRA_KMS_KEY_ID'])
    if kind == 'azure_keyvault': return AzureKeyVaultSigner(env['ATESTRA_KMS_KEY_ID'])
    raise ValueError(f'ATESTRA_SIGNER must be file, aws_kms, gcp_kms or azure_keyvault, not {kind!r}')


def describe(signer):
    try:
        return {'kind': signer.kind, 'key_id': signer.key_id, 'fingerprint': fingerprint(signer.public_pem())}
    except Exception as e:  # shown on the settings page; never fatal
        return {'kind': signer.kind, 'key_id': signer.key_id, 'error': type(e).__name__}


class TrustAnchor:
    """The organisation's policy key as the console's root of trust: it signs policies and console
    records, and only things it signed are believed. The public key is fetched once and cached."""
    def __init__(self, signer):
        self.signer, self._pem = signer, None

    def public_pem(self):
        if self._pem is None: self._pem = self.signer.public_pem()
        return self._pem

    def fingerprint(self): return fingerprint(self.public_pem())

    def sign_record(self, rec):
        from .records import sign
        return sign(rec, self.signer, self.public_pem())

    def verify_record(self, rec):
        from .records import verify_record
        try: return verify_record(rec, self.public_pem())
        except Exception: return False
