"""Gateway service: the authorization gateway in its own process, behind mutual TLS.

Run: python service.py --home DIR --downstream https://127.0.0.1:PORT [--port 0]

Endpoints (JSON over HTTPS, TLS 1.3, client certificate required):
  POST /v1/challenge  {"agent": id}                    -> {"nonce", "expires_at", "audience"}
  POST /v1/authorize  {"request": {...}, "signature"}  -> {"authorization": receipt, "execution": receipt|null, "result": obj|null, "error": str|null}
  GET  /v1/audit                                       -> {"receipts": [...]}   (auditor certificates only)
  GET  /v1/health                                      -> {"ok": true}
An agent certificate (CN "agent:<id>") may only request challenges and authorizations for that same <id>.
"""
import argparse, hashlib, json, sys
from pathlib import Path
import pki, schema, tlsserver
from admin import Workspace
from gateway import AuthorizationError, RateLimited, canonical


def make_handler(gateway, forward):
    class Handler(tlsserver.JSONHandler):
        routes = {('POST', '/v1/challenge'): 'challenge', ('POST', '/v1/authorize'): 'authorize',
                  ('GET', '/v1/audit'): 'audit', ('GET', '/v1/health'): 'health'}

        def _agent(self, cn):
            if not cn.startswith('agent:'): raise tlsserver.HTTPError(403, 'agent certificate required')
            return cn[len('agent:'):]

        def health(self, cn, body): return {'ok': True}

        def challenge(self, cn, body):
            if not isinstance(body, dict) or set(body) != {'agent'}: raise schema.SchemaError('expected {"agent": id}')
            if body['agent'] != self._agent(cn): raise tlsserver.HTTPError(403, 'certificate does not match agent')
            return gateway.challenge(body['agent'])

        def authorize(self, cn, body):
            if not isinstance(body, dict) or set(body) != {'request', 'signature'}: raise schema.SchemaError('expected {"request", "signature"}')
            request = schema.check_request(body['request'])
            if request['agent'] != self._agent(cn): raise tlsserver.HTTPError(403, 'certificate does not match agent')
            receipt = gateway.authorize(request, body['signature'])
            out = {'authorization': receipt, 'execution': None, 'result': None, 'error': None}
            if receipt['body']['decision'] != 'ALLOWED' or forward is None: return out
            try:
                status, reply = forward(receipt)
                ok = status == 200 and isinstance(reply, dict) and 'result' in reply
                detail = {'status': status}
                if ok: out['result'] = reply['result']; detail['result_sha256'] = hashlib.sha256(canonical(reply['result'])).hexdigest()
                else: out['error'] = (reply or {}).get('error', 'downstream error'); detail['error'] = out['error']
            except OSError as e:
                ok = False; out['error'] = 'downstream unreachable'; detail = {'error': f'{type(e).__name__}'}
            out['execution'] = gateway.record_execution(receipt['body']['seq'], 'EXECUTED' if ok else 'EXECUTION_FAILED', detail)
            return out

        def audit(self, cn, body):
            if not cn.startswith('auditor:'): raise tlsserver.HTTPError(403, 'auditor certificate required')
            return {'receipts': gateway.audit()}

        def map_error(self, e):
            if isinstance(e, RateLimited): return 429, {'error': str(e)}
            if isinstance(e, AuthorizationError): return 403, {'error': str(e)}
            return super().map_error(e)
    return Handler


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument('--home', required=True); p.add_argument('--host', default='127.0.0.1'); p.add_argument('--port', type=int, default=0)
    p.add_argument('--downstream', help='https URL of the downstream service; omit to authorize without executing')
    p.add_argument('--quiet', action='store_true')
    a = p.parse_args(argv)
    ws = Workspace(a.home)
    if not ws.exists(): sys.exit(f'{ws.home} is not initialised; run: python admin.py --home {ws.home} init')
    gateway = ws.gateway()
    forward = None
    if a.downstream:
        dctx = tlsserver.client_context(ws.gw / 'tls-client.crt', ws.gw / 'tls-client.key', ws.pki / 'service-ca.crt')
        forward = lambda receipt: tlsserver.call(a.downstream, dctx, 'POST', '/v1/execute', {'receipt': receipt})
    # Clients must present a certificate from the agent CA (agents and auditors).
    ctx = tlsserver.server_context(ws.gw / 'tls-server.crt', ws.gw / 'tls-server.key', ws.pki / 'agent-ca.crt')
    tlsserver.serve(make_handler(gateway, forward), a.host, a.port, ctx, quiet=a.quiet)


if __name__ == '__main__': main()
