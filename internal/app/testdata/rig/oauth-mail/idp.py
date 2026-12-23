"""An OAuth identity provider for the XOAUTH2 rig: a token endpoint
(HTTPS, 8443) whose refresh tokens rotate and are good once, starting
from the one in /smtp/oauth-rt, and an introspection endpoint (HTTP,
8080) for Dovecot. One JSON line per request in /out/oauth-idp.log."""

import json
import secrets
import ssl
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

lock = threading.Lock()
state = {"rt": None, "at": set(), "reused": 0, "renewed": 0}


def log(d):
    with open("/out/oauth-idp.log", "a") as f:
        f.write(json.dumps(d) + "\n")


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def answer(self, code, doc):
        b = json.dumps(doc).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def do_GET(self):
        self.answer(200 if self.path == "/ready" else 404, {})

    def do_POST(self):
        form = urllib.parse.parse_qs(self.rfile.read(int(self.headers.get("Content-Length", 0))).decode())
        get = lambda k: form.get(k, [""])[0]
        with lock:
            if state["rt"] is None:
                state["rt"] = open("/smtp/oauth-rt").read().strip()
            if self.path == "/token":
                if get("grant_type") != "refresh_token" or get("client_id") != "rig-client" or get("refresh_token") != state["rt"]:
                    state["reused"] += 1
                    log({"id": "token", "ok": False, "reused": state["reused"]})
                    return self.answer(400, {"error": "invalid_grant"})
                at, state["rt"] = "rig-at-" + secrets.token_hex(12), "rig-rt-" + secrets.token_hex(12)
                state["at"].add(at)
                state["renewed"] += 1
                log({"id": "token", "ok": True, "renewed": state["renewed"]})
                return self.answer(200, {"access_token": at, "expires_in": 3600, "refresh_token": state["rt"]})
            if self.path == "/introspect":
                ok = get("token") in state["at"]
                log({"id": "introspect", "active": ok})
                return self.answer(200, {"active": True, "username": "bot@rig.invalid"} if ok else {"active": False})
        self.answer(404, {})


def main():
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain("/certs/server.crt", "/certs/server.key")
    tls = ThreadingHTTPServer(("0.0.0.0", 8443), H)
    tls.socket = ctx.wrap_socket(tls.socket, server_side=True)
    threading.Thread(target=ThreadingHTTPServer(("0.0.0.0", 8080), H).serve_forever, daemon=True).start()
    tls.serve_forever()


main()
