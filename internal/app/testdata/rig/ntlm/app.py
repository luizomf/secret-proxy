"""An HTTP server that takes NTLM logins (Windows' connection-bound
challenge-response), checked by pyspnego's NTLM acceptor, an
implementation of MS-NLMP independent of the proxy's: NTLMv2 responses,
the MIC, and under /epa the channel binding of its own TLS certificate
(Extended Protection), against an account in /rig/users
(NTLM_USER_FILE). A
connection that logged in stays logged in, as IIS's does. One JSON line
per request in /out/ntlm.log, with the request's X-Rig-Id as "id" and
the client's port as "peer" (which connection it came on). A
login under /redir is answered with a 302."""

import base64
import hashlib
import http.server
import json
import ssl
import threading

import spnego
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from spnego.channel_bindings import GssChannelBindings

lock = threading.Lock()
with open("/certs/server.crt", "rb") as f:
    cert = x509.load_pem_x509_certificate(f.read())
# tls-server-end-point (RFC 5929): the certificate's hash, SHA-256 for
# an ECDSA-SHA256 one.
CBT = GssChannelBindings(application_data=b"tls-server-end-point:" + hashlib.sha256(cert.public_bytes(serialization.Encoding.DER)).digest())


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log(self, out):
        out["id"] = self.headers.get("X-Rig-Id", "")
        out["peer"] = self.client_address[1]
        with lock, open("/out/ntlm.log", "a") as f:
            f.write(json.dumps(out) + "\n")

    def answer(self, code, body, hdr=None):
        b = body.encode()
        self.send_response(code)
        for k, v in (hdr or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def do_GET(self):
        if self.path == "/ready":
            return self.answer(200, "ok\n")
        user = getattr(self, "user", None)
        auth = self.headers.get("Authorization", "")
        scheme, _, tok = auth.partition(" ")
        if user and not auth:
            self.log({"user": user, "path": self.path, "conn": "authenticated"})
            return self.answer(200, "user=%s path=%s\n" % (user, self.path))
        if scheme not in ("NTLM", "Negotiate") or not tok:
            self.ctx = None
            return self.answer(401, "login\n", {"WWW-Authenticate": "NTLM"})
        try:
            raw = base64.b64decode(tok)
            if raw[8:12] == b"\x01\x00\x00\x00":
                # /epa requires the channel binding (IIS's Extended
                # Protection "Required"); elsewhere it is optional, as
                # curl sends none.
                self.ctx = spnego.server(protocol="ntlm", channel_bindings=CBT if self.path.startswith("/epa") else None)
            out = self.ctx.step(raw)
        except Exception as e:  # what IIS would answer 401 for
            self.ctx = None
            self.log({"err": type(e).__name__ + ": " + str(e)})
            return self.answer(401, "bad login\n", {"WWW-Authenticate": "NTLM"})
        if out:
            return self.answer(401, "challenge\n", {"WWW-Authenticate": "%s %s" % (scheme, base64.b64encode(out).decode())})
        self.user = self.ctx.client_principal
        self.log({"user": self.user, "path": self.path, "conn": "login"})
        if self.path.startswith("/redir"):  # a login answered with a redirect, as portals do
            return self.answer(302, "user=%s path=%s\n" % (self.user, self.path), {"Location": "/b"})
        return self.answer(200, "user=%s path=%s\n" % (self.user, self.path))

    def log_message(self, *a):
        pass


srv = http.server.ThreadingHTTPServer(("0.0.0.0", 8443), Handler)
tls = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
tls.load_cert_chain("/certs/server.crt", "/certs/server.key")
srv.socket = tls.wrap_socket(srv.socket, server_side=True)
srv.serve_forever()
