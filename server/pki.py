"""Local development PKI for mutual TLS. Not a production CA: keys are files on disk.

Two CAs keep roles apart:
  agent CA   -> issues agent client certs (CN "agent:<id>") and auditor certs (CN "auditor:<name>")
  service CA -> issues the gateway and downstream server certs, and the gateway's client cert
                (CN "service:gateway") used only to reach the downstream resource.
The gateway trusts only the agent CA for clients; the downstream trusts only the service CA and
additionally requires CN "service:gateway", so an agent certificate can never reach the downstream.
"""
import datetime, ipaddress, os
from pathlib import Path
from cryptography import x509
from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec

GATEWAY_CLIENT_CN = 'service:gateway'


def write_private(path, key, passphrase=None):
    path = Path(path); path.parent.mkdir(parents=True, exist_ok=True)
    enc = serialization.BestAvailableEncryption(passphrase) if passphrase else serialization.NoEncryption()
    data = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, enc)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, 'wb') as f: f.write(data)
    os.chmod(path, 0o600)


def load_private(path, passphrase=None):
    path = Path(path)
    if os.name == 'posix' and path.stat().st_mode & 0o077:
        raise PermissionError(f'{path} must not be readable by group or others (chmod 600)')
    key = serialization.load_pem_private_key(path.read_bytes(), passphrase)
    if not isinstance(key, ec.EllipticCurvePrivateKey) or not isinstance(key.curve, ec.SECP256R1):
        raise ValueError('expected an ECDSA P-256 private key')
    return key


def _name(cn): return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, cn)])


def _cert(subject_cn, key, issuer_cert, issuer_key, *, ca=False, server_names=(), client=False, server=False, days=30):
    now = datetime.datetime.now(datetime.timezone.utc)
    b = (x509.CertificateBuilder().subject_name(_name(subject_cn))
         .issuer_name(issuer_cert.subject if issuer_cert else _name(subject_cn))
         .public_key(key.public_key()).serial_number(x509.random_serial_number())
         .not_valid_before(now - datetime.timedelta(minutes=5)).not_valid_after(now + datetime.timedelta(days=days))
         .add_extension(x509.BasicConstraints(ca=ca, path_length=0 if ca else None), critical=True)
         .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
         .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key((issuer_key or key).public_key()), critical=False))
    if ca:
        b = b.add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), critical=True)
    else:
        b = b.add_extension(x509.KeyUsage(True, False, False, False, False, False, False, False, False), critical=True)
        usages = ([ExtendedKeyUsageOID.CLIENT_AUTH] if client else []) + ([ExtendedKeyUsageOID.SERVER_AUTH] if server else [])
        b = b.add_extension(x509.ExtendedKeyUsage(usages), critical=False)
    if server_names:
        sans = [x509.IPAddress(ipaddress.ip_address(n)) if n.replace('.', '').isdigit() else x509.DNSName(n) for n in server_names]
        b = b.add_extension(x509.SubjectAlternativeName(sans), critical=False)
    return b.sign(issuer_key or key, hashes.SHA256())


def _write_cert(path, cert):
    Path(path).parent.mkdir(parents=True, exist_ok=True)
    Path(path).write_bytes(cert.public_bytes(serialization.Encoding.PEM))


def make_ca(directory, name):
    key = ec.generate_private_key(ec.SECP256R1())
    cert = _cert(f'Atestra dev {name} CA', key, None, None, ca=True, days=365)
    write_private(Path(directory) / f'{name}-ca.key', key); _write_cert(Path(directory) / f'{name}-ca.crt', cert)


def issue(ca_dir, ca_name, out_prefix, cn, *, client=False, server=False, server_names=()):
    ca_dir = Path(ca_dir)
    ca_key = load_private(ca_dir / f'{ca_name}-ca.key')
    ca_cert = x509.load_pem_x509_certificate((ca_dir / f'{ca_name}-ca.crt').read_bytes())
    key = ec.generate_private_key(ec.SECP256R1())
    cert = _cert(cn, key, ca_cert, ca_key, client=client, server=server, server_names=server_names)
    write_private(f'{out_prefix}.key', key); _write_cert(f'{out_prefix}.crt', cert)


def peer_cn(peercert):
    """Extract the subject CN from ssl.SSLSocket.getpeercert() output."""
    for rdn in (peercert or {}).get('subject', ()):
        for k, v in rdn:
            if k == 'commonName': return v
    return None
