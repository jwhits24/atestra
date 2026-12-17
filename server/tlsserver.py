"""Small mutual-TLS JSON server and client helpers shared by the gateway and downstream services (stdlib only)."""
import http.client, json, ssl, sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import schema
from pki import peer_cn

SOCKET_TIMEOUT = 10


class HTTPError(Exception):
    def __init__(self, status, message): super().__init__(message); self.status = status


def server_context(cert, key, client_ca):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.verify_mode = ssl.CERT_REQUIRED          # no client certificate, no connection
    ctx.load_verify_locations(cafile=str(client_ca))
    ctx.load_cert_chain(str(cert), str(key))
    return ctx


def client_context(cert, key, server_ca):
    ctx = ssl.create_default_context(ssl.Purpose.SERVER_AUTH, cafile=str(server_ca))
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_cert_chain(str(cert), str(key))
    return ctx


class JSONHandler(BaseHTTPRequestHandler):
    """Subclasses set `routes = {('POST', '/path'): 'method_name'}`; methods get (cn, body) and return a dict."""
    routes = {}
    max_body = schema.MAX_BODY_BYTES
    protocol_version = 'HTTP/1.1'
    server_version = 'atestra'
    sys_version = ''

    def setup(self):
        self.request.settimeout(SOCKET_TIMEOUT)
        self.request.do_handshake()   # handshake runs in the worker thread, not the accept loop
        super().setup()

    def do_GET(self): self._dispatch('GET')
    def do_POST(self): self._dispatch('POST')

    def _dispatch(self, verb):
        try:
            name = self.routes.get((verb, self.path))
            if not name: raise HTTPError(404, 'not found')
            cn = peer_cn(self.connection.getpeercert())
            if not cn: raise HTTPError(403, 'client certificate required')
            body = None
            if verb == 'POST':
                if self.headers.get('Transfer-Encoding'): raise HTTPError(411, 'length required')
                length = self.headers.get('Content-Length', '')
                if not length.isdigit(): raise HTTPError(411, 'length required')
                if int(length) > self.max_body: raise HTTPError(413, 'body too large')
                if (self.headers.get('Content-Type') or '').split(';')[0].strip() != 'application/json':
                    raise HTTPError(415, 'expected application/json')
                body = schema.parse_json(self.rfile.read(int(length)))
            self._send(200, getattr(self, name)(cn, body))
        except HTTPError as e: self._send(e.status, {'error': str(e)})
        except schema.SchemaError as e: self._send(400, {'error': str(e)})
        except Exception as e: self._send(*self.map_error(e))

    def map_error(self, e):
        print(f'internal error: {type(e).__name__}: {e}', file=sys.stderr)
        return 500, {'error': 'internal error'}

    def _send(self, status, payload):
        data = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header('Content-Type', 'application/json'); self.send_header('Content-Length', str(len(data)))
        self.end_headers(); self.wfile.write(data)

    def log_message(self, fmt, *args):
        sys.stderr.write('%s %s\n' % (self.address_string(), fmt % args))


class _Server(ThreadingHTTPServer):
    daemon_threads = True
    def handle_error(self, request, client_address):
        exc = sys.exc_info()[1]
        if isinstance(exc, (ssl.SSLError, ConnectionError, TimeoutError)):   # failed handshakes, e.g. no client cert
            if not getattr(self, 'quiet', False): sys.stderr.write(f'{client_address[0]} connection rejected: {type(exc).__name__}\n')
            return
        super().handle_error(request, client_address)


def serve(handler_cls, host, port, ctx, quiet=False):
    server = _Server((host, port), handler_cls); server.quiet = quiet
    server.daemon_threads = True
    server.socket = ctx.wrap_socket(server.socket, server_side=True, do_handshake_on_connect=False)
    if quiet: handler_cls.log_message = lambda *a: None
    print(f'LISTENING {server.server_address[1]}', flush=True)
    try: server.serve_forever()
    except KeyboardInterrupt: pass
    finally: server.server_close()


def call(base_url, ctx, method, path, payload=None, timeout=SOCKET_TIMEOUT):
    """Return (status, json) from a mutual-TLS JSON endpoint."""
    u = http.client.urlsplit(base_url)
    if u.scheme != 'https': raise ValueError('https only')
    conn = http.client.HTTPSConnection(u.hostname, u.port, context=ctx, timeout=timeout)
    try:
        data = None if payload is None else json.dumps(payload).encode()
        conn.request(method, path, body=data, headers={'Content-Type': 'application/json'} if data is not None else {})
        resp = conn.getresponse()
        raw = resp.read(1 << 20)
        return resp.status, json.loads(raw) if raw else None
    finally:
        conn.close()
