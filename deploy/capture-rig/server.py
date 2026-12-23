import http.server, ssl, socket, json, threading, hashlib, sys, socketserver, time
class H(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    def log_message(self, *a): pass
    def do_GET(self):
        if self.path.startswith("/big"):
            n = int(self.path.split("=")[1]) if "=" in self.path else 64
            self.send_response(200); self.send_header("Content-Length", str(n << 20)); self.end_headers()
            blk = bytes(range(256)) * 4096  # 1 MiB, deterministic
            for _ in range(n): self.wfile.write(blk)
            return
        if self.path.startswith("/sse"):
            self.send_response(200); self.send_header("Content-Type", "text/event-stream"); self.send_header("Connection", "close"); self.end_headers()
            for i in range(600):
                self.wfile.write(b"data: tick %d\n\n" % i); self.wfile.flush(); time.sleep(0.5)
            return
        a = self.headers.get("Authorization", "")
        body = json.dumps({"auth_is_real": a == "Bearer " + REAL, "auth_is_placeholder": "proxymanaged" in a, "sni": getattr(self.connection, "sni", None), "peer": self.client_address[0]}).encode() + b"\n"
        self.send_response(200); self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
REAL = open("/opt/sp-rig/real.txt").read().strip()
class S6(socketserver.ThreadingMixIn, http.server.HTTPServer):
    address_family = socket.AF_INET6; daemon_threads = True
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.load_cert_chain("/opt/sp-rig/srv.pem", "/opt/sp-rig/srv.key")
def sni_cb(sock, name, c): sock.sni = name
ctx.sni_callback = sni_cb
def https(addr):
    s = S6((addr, 443), H); s.socket = ctx.wrap_socket(s.socket, server_side=True); s.serve_forever()
def raw(addr, banner):
    # echoes; with a banner, speaks first
    ls = socket.socket(socket.AF_INET); ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); ls.bind((addr, 443)); ls.listen(64)
    def one(c):
        try:
            if banner: c.sendall(banner)
            while True:
                b = c.recv(65536)
                if not b: break
                c.sendall(b)
            c.shutdown(socket.SHUT_WR)
        except OSError: pass
        finally: c.close()
    while True:
        c, _ = ls.accept(); threading.Thread(target=one, args=(c,), daemon=True).start()
threading.Thread(target=https, args=("::ffff:203.0.113.10",), daemon=True).start()
threading.Thread(target=https, args=("2001:db8:1::10",), daemon=True).start()
threading.Thread(target=https, args=("::ffff:10.99.1.10",), daemon=True).start()
threading.Thread(target=raw, args=("203.0.113.20", b""), daemon=True).start()
threading.Thread(target=raw, args=("203.0.113.30", b"220 rig ready\r\n"), daemon=True).start()
threading.Event().wait()
