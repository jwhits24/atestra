"""Offline administration: create a workspace, enroll and revoke agents, verify the audit log.

The admin works directly on the gateway's files (no network endpoint), so there is no remote admin surface.
"""
import argparse, json, sys
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric import ec
import pki, tools_catalog
from gateway import Gateway, SqliteRegistry, init_db, public_pem, verify_audit

DEFAULT_AUDIENCE = 'atestra-gateway-v1'


class Workspace:
    """All state for one local Atestra install lives under one directory."""
    def __init__(self, home):
        self.home = Path(home)
        self.pki = self.home / 'pki'
        self.gw = self.home / 'gateway'
        self.ds = self.home / 'downstream'
        self.db = self.gw / 'gateway.db'
        self.receipt_key = self.gw / 'receipt-signing.key'
        self.receipt_pub = self.gw / 'receipt-signing.pub.pem'
        self.config = self.home / 'config.json'

    def agent_dir(self, agent_id): return self.home / 'agents' / agent_id
    def exists(self): return self.config.exists()
    def settings(self): return json.loads(self.config.read_text())

    def registry(self): return SqliteRegistry(self.db)

    def gateway(self):
        return Gateway(self.db, pki.load_private(self.receipt_key), audience=self.settings()['audience'])


def init(home, audience=DEFAULT_AUDIENCE):
    ws = Workspace(home)
    if ws.exists(): raise SystemExit(f'{ws.home} is already initialised')
    ws.home.mkdir(parents=True, exist_ok=True)
    pki.make_ca(ws.pki, 'agent'); pki.make_ca(ws.pki, 'service')
    names = ('localhost', '127.0.0.1')
    pki.issue(ws.pki, 'service', ws.gw / 'tls-server', 'gateway', server=True, server_names=names)
    pki.issue(ws.pki, 'service', ws.gw / 'tls-client', pki.GATEWAY_CLIENT_CN, client=True)
    pki.issue(ws.pki, 'service', ws.ds / 'tls-server', 'downstream', server=True, server_names=names)
    key = ec.generate_private_key(ec.SECP256R1())
    pki.write_private(ws.receipt_key, key)
    ws.receipt_pub.write_text(public_pem(key.public_key()))
    # The downstream gets its own copy of the gateway's receipt *public* key and nothing else from the gateway.
    (ws.ds / 'gateway-receipt.pub.pem').write_text(public_pem(key.public_key()))
    init_db(ws.db)
    ws.config.write_text(json.dumps({'audience': audience}, indent=2))
    return ws


def create_agent(home, agent_id, policy=None):
    """Generate an agent signing key and TLS cert, and enroll its public key with a policy.

    In a real deployment the agent would generate its own key and send only the public key.
    Here both sides live on one machine so people can try it with one command.
    Writes <home>/agents/<id>/{signing.key, tls-client.crt, tls-client.key, gateway-ca.crt}; returns that directory.
    policy defaults to tools_catalog.DEMO_POLICY.
    """
    ws = Workspace(home); d = ws.agent_dir(agent_id)
    key = ec.generate_private_key(ec.SECP256R1())
    ws.registry().enroll(agent_id, public_pem(key.public_key()), policy or tools_catalog.DEMO_POLICY, 'software_persistent_key')
    pki.write_private(d / 'signing.key', key)
    pki.issue(ws.pki, 'agent', d / 'tls-client', f'agent:{agent_id}', client=True)
    (d / 'gateway-ca.crt').write_bytes((ws.pki / 'service-ca.crt').read_bytes())
    return d


def issue_auditor(home, name):
    ws = Workspace(home); d = ws.home / 'auditors' / name
    pki.issue(ws.pki, 'agent', d / 'tls-client', f'auditor:{name}', client=True)
    (d / 'gateway-ca.crt').write_bytes((ws.pki / 'service-ca.crt').read_bytes())
    return d


def audit_report(home):
    ws = Workspace(home)
    receipts = ws.gateway().audit()
    ok = verify_audit(receipts, ws.receipt_pub.read_text())
    return receipts, ok


def main(argv=None):
    p = argparse.ArgumentParser(prog='atestra-admin', description=__doc__)
    p.add_argument('--home', default='atestra-home', help='workspace directory (default: ./atestra-home)')
    sub = p.add_subparsers(dest='cmd', required=True)
    sub.add_parser('init')
    a = sub.add_parser('add-agent'); a.add_argument('agent_id'); a.add_argument('--policy', help='policy JSON file (default: demo policy)')
    au = sub.add_parser('add-auditor'); au.add_argument('name')
    r = sub.add_parser('revoke'); r.add_argument('agent_id')
    r = sub.add_parser('reinstate'); r.add_argument('agent_id')
    sub.add_parser('list')
    sub.add_parser('audit')
    args = p.parse_args(argv)
    if args.cmd == 'init':
        ws = init(args.home); print(f'Initialised {ws.home}')
    elif args.cmd == 'add-agent':
        policy = json.loads(Path(args.policy).read_text()) if args.policy else None
        d = create_agent(args.home, args.agent_id, policy); print(f'Enrolled {args.agent_id}; credentials in {d}')
    elif args.cmd == 'add-auditor':
        print(f'Auditor credentials in {issue_auditor(args.home, args.name)}')
    elif args.cmd in ('revoke', 'reinstate'):
        Workspace(args.home).registry().set_active(args.agent_id, args.cmd == 'reinstate'); print(f'{args.agent_id}: {args.cmd}d')
    elif args.cmd == 'list':
        for a in Workspace(args.home).registry().list(): print(json.dumps(a))
    elif args.cmd == 'audit':
        receipts, ok = audit_report(args.home)
        for r in receipts:
            b = r['body']; req = b.get('request', {})
            print(b['seq'], b['type'], req.get('agent', ''), req.get('tool', req.get('action', '')), b.get('decision') or b.get('outcome'), b.get('reasons') or b.get('detail', ''))
        print('Audit chain valid:', ok); sys.exit(0 if ok else 1)


if __name__ == '__main__': main()
