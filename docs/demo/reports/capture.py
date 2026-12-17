import asyncio, json, os, sys, time, threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from aiosmtpd.controller import Controller
OUT=sys.argv[1]; os.makedirs(OUT+"/slack",exist_ok=True); os.makedirs(OUT+"/mail",exist_ok=True)
class H(BaseHTTPRequestHandler):
    def do_POST(self):
        b=self.rfile.read(int(self.headers['Content-Length']))
        open(f"{OUT}/slack/{time.time():.3f}.json","wb").write(b)
        self.send_response(200); self.end_headers(); self.wfile.write(b"ok")
    def log_message(self,*a): pass
class M:
    async def handle_DATA(self, server, session, envelope):
        open(f"{OUT}/mail/{time.time():.3f}.eml","wb").write(envelope.original_content); return '250 OK'
c=Controller(M(),hostname='127.0.0.1',port=8025); c.start()
HTTPServer(('127.0.0.1',8026),H).serve_forever()
