"""python -m atestra_console [serve | demo | verify-policy FILE --fingerprint FP]"""
import argparse, json, os, sys, tempfile


def main(argv=None):
    p = argparse.ArgumentParser(prog='atestra_console')
    sub = p.add_subparsers(dest='cmd')
    s = sub.add_parser('serve', help='run the console (configured by ATESTRA_* environment variables)')
    s.add_argument('--host', default=os.environ.get('HOST', '0.0.0.0')); s.add_argument('--port', type=int, default=int(os.environ.get('PORT', '8080')))
    d = sub.add_parser('demo', help='run a read-only demo with generated sample data')
    d.add_argument('--host', default='127.0.0.1'); d.add_argument('--port', type=int, default=int(os.environ.get('PORT', '8080')))
    v = sub.add_parser('verify-policy', help='check a published policy file offline')
    v.add_argument('file'); v.add_argument('--fingerprint', help='policy signing key fingerprint you recorded')
    a = p.parse_args(argv)
    if a.cmd == 'verify-policy':
        from .policy import verify_signed
        ok, why = verify_signed(json.load(open(a.file)), a.fingerprint)
        print(('VALID: ' if ok else 'INVALID: ') + why)
        if ok and not a.fingerprint: print('Warning: no --fingerprint given, so this only shows the file is self-consistent.')
        return 0 if ok else 1
    if a.cmd == 'demo':
        from .demo import seed
        root = tempfile.mkdtemp(prefix='atestra-demo-'); seed(root)
        os.environ.update({'ATESTRA_AUTH': 'demo', 'ATESTRA_STORAGE': 'folder', 'ATESTRA_STORAGE_PATH': root,
                           'ATESTRA_SIGNER': 'file', 'ATESTRA_SIGNING_KEY_FILE': os.path.join(root, 'demo-key.pem')})
    elif a.cmd != 'serve':
        p.print_help(); return 2
    from waitress import serve
    from .app import Console
    app = Console(os.environ)
    if a.cmd == 'demo' and 'recommended' in app.templates:
        from .policy import sign
        app.policies.publish(sign(json.loads(app.templates['recommended']), app.signer, 'security-lead@example.com'))
    print(f'Atestra console on http://{a.host}:{a.port} (sign-in: {app.auth.mode}, storage: {app.store.describe()})', flush=True)
    kw = {}
    if app.auth.mode != 'demo':  # the console is only reachable through your load balancer or proxy
        kw = dict(trusted_proxy='*', trusted_proxy_count=1, trusted_proxy_headers={'x-forwarded-proto', 'x-forwarded-host'})
    serve(app, host=a.host, port=a.port, threads=8, clear_untrusted_proxy_headers=True, **kw)
    return 0


if __name__ == '__main__':
    sys.exit(main())
