"""Mock downstream resource (procurement system). Only the gateway can reach it, and only with a fresh,
gateway-signed ALLOWED authorization receipt that has not been executed before. No money moves.

Run: python downstream.py --home DIR [--port 0]
"""
import argparse, json, secrets, sys, time
from contextlib import closing
from pathlib import Path
import tlsserver, tools_catalog
from gateway import verify, connect
from pki import GATEWAY_CLIENT_CN

MAX_RECEIPT_AGE = 120
MAX_BODY = 16384


def init_store(path):
    with closing(connect(path)) as db:
        db.execute('PRAGMA journal_mode=WAL')
        db.executescript('''CREATE TABLE IF NOT EXISTS executed (audience TEXT, seq INTEGER, at INTEGER, PRIMARY KEY (audience, seq));
        CREATE TABLE IF NOT EXISTS orders (order_id TEXT PRIMARY KEY, vendor TEXT, amount_cents INTEGER, description TEXT,
            agent TEXT, status TEXT, created_at INTEGER, authorization_seq INTEGER);''')


class Downstream:
    def __init__(self, db_path, gateway_receipt_pub, audience, clock=time.time):
        self.db, self.pub, self.audience, self.clock = str(db_path), gateway_receipt_pub, audience, clock
        init_store(self.db)

    def execute(self, receipt):
        """Verify the gateway's receipt, consume it, and run the tool it authorizes."""
        if not isinstance(receipt, dict) or set(receipt) != {'body', 'signature'} or not isinstance(receipt['body'], dict):
            raise PermissionError('malformed receipt')
        body = receipt['body']; now = int(self.clock())
        if not verify(self.pub, body, receipt['signature']): raise PermissionError('receipt not signed by the gateway')
        if body.get('type') != 'authorization' or body.get('decision') != 'ALLOWED': raise PermissionError('receipt does not allow execution')
        if body.get('gateway_audience') != self.audience: raise PermissionError('receipt is for another gateway')
        if not isinstance(body.get('timestamp'), int) or not 0 <= now - body['timestamp'] <= MAX_RECEIPT_AGE: raise PermissionError('receipt too old')
        request = body.get('request') or {}
        if 'tool' not in request: raise PermissionError('receipt is not a tool call')
        tool, args = request['tool'], request['arguments']
        tools_catalog.validate_arguments(tool, args)   # the downstream checks shape again; it does not trust the gateway's parsing
        with closing(connect(self.db)) as db:
            db.execute('BEGIN IMMEDIATE')
            try:
                try: db.execute('INSERT INTO executed VALUES (?,?,?)', (self.audience, body['seq'], now))
                except Exception: raise PermissionError('receipt already executed')
                result = self._run(db, tool, args, request['agent'], body['seq'], now)
                db.execute('COMMIT')
                return result
            except BaseException:
                db.execute('ROLLBACK'); raise

    def _run(self, db, tool, args, agent, seq, now):
        if tool == 'list_vendors':
            return {'vendors': tools_catalog.MOCK_VENDORS}
        if tool == 'list_purchase_orders':
            rows = db.execute('SELECT order_id,vendor,amount_cents,description,status FROM orders WHERE agent=? ORDER BY created_at', (agent,))
            return {'purchase_orders': [dict(zip(('order_id', 'vendor', 'amount_cents', 'description', 'status'), r)) for r in rows]}
        if tool == 'create_purchase_order':
            if args['vendor'] not in tools_catalog.MOCK_VENDORS: raise LookupError('unknown vendor')
            order_id = 'PO-' + secrets.token_hex(4).upper()
            db.execute('INSERT INTO orders VALUES (?,?,?,?,?,?,?,?)', (order_id, args['vendor'], args['amount_cents'], args['description'], agent, 'open', now, seq))
            return {'order_id': order_id, 'status': 'open', 'vendor': args['vendor'], 'amount_cents': args['amount_cents'], 'note': 'mock only, no money moved'}
        if tool == 'cancel_purchase_order':
            cur = db.execute("UPDATE orders SET status='cancelled' WHERE order_id=? AND agent=? AND status='open'", (args['order_id'], agent))
            if cur.rowcount != 1: raise LookupError('no open order with that id')
            return {'order_id': args['order_id'], 'status': 'cancelled'}
        raise LookupError('unknown tool')


def make_handler(ds):
    class Handler(tlsserver.JSONHandler):
        routes = {('POST', '/v1/execute'): 'execute', ('GET', '/v1/health'): 'health'}
        max_body = MAX_BODY

        def _gateway_only(self, cn):
            if cn != GATEWAY_CLIENT_CN: raise tlsserver.HTTPError(403, 'only the gateway may call this service')

        def health(self, cn, body):
            self._gateway_only(cn); return {'ok': True}

        def execute(self, cn, body):
            self._gateway_only(cn)
            if not isinstance(body, dict) or set(body) != {'receipt'}: raise tlsserver.HTTPError(400, 'expected {"receipt": ...}')
            return {'result': ds.execute(body['receipt'])}

        def map_error(self, e):
            if isinstance(e, PermissionError): return 403, {'error': str(e)}
            if isinstance(e, (LookupError, ValueError)): return 422, {'error': str(e)}
            return super().map_error(e)
    return Handler


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--home', required=True); p.add_argument('--host', default='127.0.0.1'); p.add_argument('--port', type=int, default=0)
    p.add_argument('--quiet', action='store_true')
    a = p.parse_args(argv)
    home = Path(a.home); d = home / 'downstream'
    audience = json.loads((home / 'config.json').read_text())['audience']
    ds = Downstream(d / 'downstream.db', (d / 'gateway-receipt.pub.pem').read_text(), audience)
    # Trusts only the service CA, and then only the gateway's CN.
    ctx = tlsserver.server_context(d / 'tls-server.crt', d / 'tls-server.key', home / 'pki' / 'service-ca.crt')
    tlsserver.serve(make_handler(ds), a.host, a.port, ctx, quiet=a.quiet)


if __name__ == '__main__': main()
