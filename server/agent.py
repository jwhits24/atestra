"""Software development signer and optional physical TPM signer."""
import subprocess, tempfile
from pathlib import Path
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from gateway import canonical, b64, public_pem

class SoftwareSigner:
    def __init__(self, key=None): self.key=key or ec.generate_private_key(ec.SECP256R1())
    @property
    def public(self): return public_pem(self.key.public_key())
    def sign(self, request): return b64(self.key.sign(canonical(request),ec.ECDSA(hashes.SHA256())))

class TPMSigner:
    """Requires tpm2-tools and administrator-provisioned P-256 signing handle."""
    def __init__(self, handle='0x81010020'): self.handle=handle
    @property
    def public(self):
        with tempfile.TemporaryDirectory() as tmp:
            out=Path(tmp)/'pub.pem'
            subprocess.run(['tpm2_readpublic','-c',self.handle,'-f','pem','-o',str(out)],check=True,stdout=subprocess.DEVNULL)
            return out.read_text()
    def sign(self, request):
        with tempfile.TemporaryDirectory() as tmp:
            msg=Path(tmp)/'message'; sig=Path(tmp)/'signature'
            msg.write_bytes(canonical(request))
            subprocess.run(['tpm2_sign','-c',self.handle,'-g','sha256','-s','ecdsa','-f','plain','-o',str(sig),str(msg)],check=True,stdout=subprocess.DEVNULL)
            return b64(sig.read_bytes())

def make_request(challenge, agent, vendor, amount_cents, action='purchase'):
    return {**challenge,'agent':agent,'vendor':vendor,'amount_cents':amount_cents,'action':action}
