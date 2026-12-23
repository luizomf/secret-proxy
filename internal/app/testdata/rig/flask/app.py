"""Flask's (Werkzeug's) view of a request, one JSON line in /out/flask.log
(form fields, multipart text fields and files included),
plus the standard library's SimpleCookie, which other frameworks use."""

import hashlib
import http.cookies
import json
import threading

from flask import Flask, request

app = Flask(__name__)
lock = threading.Lock()

# Past this, a body isn't logged whole: the raw body is skipped (Werkzeug
# streams a multipart file to disk instead) and a file is logged as its
# length and SHA-256.
BIG = 8 << 20


def file_view(f):
    h, n = hashlib.sha256(), 0
    first = f.read(BIG + 1)
    if len(first) <= BIG:
        return first.decode("utf-8", "replace")
    h.update(first)
    n = len(first)
    while chunk := f.read(1 << 20):
        h.update(chunk)
        n += len(chunk)
    return "len:%d sha256:%s" % (n, h.hexdigest())


@app.route("/meta")
def meta():
    # Header names as written here, over HTTP/1.1.
    return "ok\n", 200, [("x-amz-meta-sha256", "abc"), ("X-lower-MIXED", "v")]


@app.route("/", defaults={"p": ""}, methods=["GET", "POST", "PUT"])
@app.route("/<path:p>", methods=["GET", "POST", "PUT"])
def echo(p):
    big = (request.content_length or 0) > BIG
    raw = b"" if big else request.get_data(cache=True)
    out = {
        "id": [request.headers.get("X-Rig-Id", "")],
        "raw.proto": [request.environ.get("SERVER_PROTOCOL", "")],
        "raw.uri": [request.environ.get("REQUEST_URI", "")],
        "raw.cookie": [request.environ.get("HTTP_COOKIE", "")],
        "raw.content_type": [request.environ.get("CONTENT_TYPE", "")],
        "raw.body": ["(%d bytes, not logged)" % request.content_length] if big else [raw.decode("utf-8", "replace")],
        "path": [request.path],
    }
    for k in request.args:
        out["query." + k] = request.args.getlist(k)
    for k in request.form:
        out["form." + k] = request.form.getlist(k)
    for k in request.files:
        out["files." + k] = [file_view(f) for f in request.files.getlist(k)]
    for k in request.values:
        out["values." + k] = request.values.getlist(k)
    for k, v in request.cookies.items(multi=True):
        out.setdefault("cookie." + k, []).append(v)
    sc = http.cookies.SimpleCookie()
    try:
        sc.load(request.environ.get("HTTP_COOKIE", ""))
    except http.cookies.CookieError:
        pass
    for k, m in sc.items():
        out["simplecookie." + k] = [m.value]
    doc = None if big else request.get_json(silent=True)
    if isinstance(doc, dict):
        for k, v in doc.items():
            out["json." + k] = [v if isinstance(v, str) else json.dumps(v)]
    with lock, open("/out/flask.log", "a") as f:
        f.write(json.dumps(out) + "\n")
    return "ok\n"


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8443, threaded=True,
            ssl_context=("/certs/server.crt", "/certs/server.key"))
