"""An API that checks what the proxy computes with libraries real servers
use: PyJWT verifies the JWTs it signs, PyNaCl (libsodium) opens the boxes
it seals as GitHub's secrets API would, pyotp checks the TOTP codes it
makes, google-crc32c checks a Secret Manager payload's checksum as
Google's API does, and request signatures are checked as the APIs' docs
describe them (OCI's HTTP signatures with cryptography; a Binance, an
OKX and a GitHub-webhook HMAC). One JSON line per request in
/out/pyapi.log, with the request's X-Rig-Id as "id"."""

import base64
import email.utils
import hashlib
import hmac
import json
import os
import threading
import time
from datetime import datetime, timezone

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding

import binascii

import google_crc32c
import jwt
import pyotp
from flask import Flask, request
from nacl.public import PrivateKey, SealedBox

app = Flask(__name__)
lock = threading.Lock()


def log(out):
    out["id"] = request.headers.get("X-Rig-Id", "")
    with lock, open("/out/pyapi.log", "a") as f:
        f.write(json.dumps(out) + "\n")


# The repository's key pair, as GitHub holds it.
repo_key = PrivateKey.generate()


@app.route("/repos/<path:repo>/secrets/public-key")
def public_key(repo):
    return {"key_id": "RIGK1", "key": base64.b64encode(bytes(repo_key.public_key)).decode()}


@app.route("/repos/<path:repo>/secrets/<name>", methods=["PUT"])
def put_secret(repo, name):
    """GitHub's PUT of a secret: libsodium opens encrypted_value."""
    doc = request.get_json()
    out = {"key_id": doc.get("key_id", ""), "auth": request.headers.get("Authorization", "")}
    try:
        out["plain"] = SealedBox(repo_key).decrypt(base64.b64decode(doc["encrypted_value"])).decode()
    except Exception as e:  # GitHub would store a value no workflow can read
        out["err"] = type(e).__name__
    log(out)
    return ({}, 201) if "plain" in out else ({"message": "bad box"}, 422)


# Secret Manager's versions, as stored: name -> decoded bytes.
versions = {}


@app.route("/v1/projects/<p>/secrets/<name>:addVersion", methods=["POST"])
def add_version(p, name):
    """Secret Manager's addVersion: payload.data is bytes in base64 (either
    alphabet, as protobuf's JSON reads it), payload.dataCrc32c, when given,
    must be their CRC32C."""
    payload = request.get_json().get("payload", {})
    out = {}
    try:
        data = base64.b64decode(payload["data"].replace("-", "+").replace("_", "/"), validate=True)
    except (KeyError, binascii.Error) as e:
        out["err"] = type(e).__name__
        log(out)
        return {"error": {"code": 400, "message": "Invalid value at 'payload.data'"}}, 400
    out["plain"] = data.decode("latin-1")
    if "dataCrc32c" in payload and int(payload["dataCrc32c"]) != google_crc32c.value(data):
        out["err"] = "checksum mismatch"
        log(out)
        return {"error": {"code": 400, "message": "Checksum mismatch"}}, 400
    versions[name] = data
    log(out)
    return {"name": "projects/%s/secrets/%s/versions/1" % (p, name), "state": "ENABLED",
            "clientSpecifiedPayloadChecksum": "dataCrc32c" in payload}


@app.route("/v1/projects/<p>/secrets/<name>/versions/latest:access")
def access_version(p, name):
    data = versions[name]
    return {"name": "projects/%s/secrets/%s/versions/1" % (p, name),
            "payload": {"data": base64.b64encode(data).decode(), "dataCrc32c": str(google_crc32c.value(data))}}


@app.route("/login/oauth/access_token", methods=["POST"])
def oauth_token():
    """GitHub's OAuth token endpoint: form-encoded unless asked for JSON."""
    ok = request.form.get("client_secret") == "cs-RIGREAL-client-secret-0123456789"
    log({"ok": str(ok)})
    if not ok:
        return "error=incorrect_client_credentials", 200, {"Content-Type": "application/x-www-form-urlencoded; charset=utf-8"}
    return ("access_token=gho_" "RIGREALTOKEN%2Bx&scope=repo&token_type=bearer", 200,
            {"Content-Type": "application/x-www-form-urlencoded; charset=utf-8"})


@app.route("/user")
def gh_user():
    ok = request.headers.get("Authorization") == "Bearer gho_RIGREALTOKEN+x"
    log({"ok": str(ok)})
    return ({"login": "rig"}, 200) if ok else ({"message": "Bad credentials"}, 401)


@app.route("/ready")
def ready():
    return "ok\n"


@app.route("/jwt", methods=["GET", "POST"])
def check_jwt():
    """A Bearer JWT (a GitHub App, APNs), or a form's client_assertion
    (Azure's certificate credential), verified with the public key the
    test wrote to /out/jwt/<kid>.pem; aud checked when ?aud= names one."""
    auth = request.headers.get("Authorization", "")
    tok = auth.removeprefix("Bearer ") if auth.startswith("Bearer ") else request.form.get("client_assertion", "")
    out = {"ok": False}
    try:
        hdr = jwt.get_unverified_header(tok)
        with open("/out/jwt/%s.pem" % hdr["kid"].replace("/", "_")) as f:
            key = f.read()
        aud = request.args.get("aud")
        claims = jwt.decode(tok, key, algorithms=[hdr["alg"]], audience=aud,
                            options={"require": ["iat", "exp", "iss"], "verify_aud": aud is not None})
        out.update(ok=True, alg=hdr["alg"], iss=str(claims["iss"]), life=str(claims["exp"] - claims["iat"]))
    except Exception as e:  # what the server would answer 401 for
        out["err"] = type(e).__name__ + ": " + str(e)
    log(out)
    return ("ok\n", 200) if out["ok"] else ("bad jwt\n", 401)


@app.route("/totp", methods=["POST"])
def check_totp():
    """A login's 2FA step: the code in a JSON body's "otp" or a form's
    "otp", verified by pyotp against the seed the test wrote to
    /out/totp/<name>.txt (the seed itself never travels), with the
    parameters ?name=&algorithm=&digits=&period= name, and one period
    of drift either way, as servers allow."""
    args = request.args
    code = (request.get_json(silent=True) or {}).get("otp") or request.form.get("otp", "")
    out = {"ok": False, "len": str(len(code))}
    try:
        with open("/out/totp/%s.txt" % args["name"].replace("/", "_")) as f:
            seed = f.read().strip()
        totp = pyotp.TOTP(seed, digits=int(args.get("digits", 6)), interval=int(args.get("period", 30)),
                          digest=getattr(hashlib, args.get("algorithm", "SHA1").lower()))
        out["ok"] = totp.verify(code, valid_window=1)
    except Exception as e:  # what the server would answer 401 for
        out["err"] = type(e).__name__ + ": " + str(e)
    log(out)
    return ("ok\n", 200) if out["ok"] else ("bad code\n", 401)


def oci_fail(why):
    log({"ok": False, "err": why})
    return {"code": "NotAuthenticated", "message": why}, 401


@app.route("/oci/<path:rest>", methods=["GET", "HEAD", "DELETE", "PUT", "POST", "PATCH"])
def oci(rest):
    """OCI's request signature, as its docs specify it: Signature
    version 1, rsa-sha256, keyId TENANCY/USER/FINGERPRINT naming a key
    the test wrote to /out/oci/<fingerprint>.pem, the required headers
    (a body's too, but for an object PUT), x-content-sha256 matching the
    body, a date within 5 minutes."""
    auth = request.headers.get("Authorization", "")
    if not auth.startswith("Signature "):
        return oci_fail("no Signature")
    params = {}
    for part in auth[len("Signature "):].split(","):
        k, _, v = part.strip().partition("=")
        params[k] = v.strip('"')
    if params.get("version") != "1" or params.get("algorithm") != "rsa-sha256":
        return oci_fail("version or algorithm")
    signed = params.get("headers", "date").split()
    need = ["(request-target)", "host"]
    body = request.get_data()
    obj_put = request.method == "PUT" and "/o/" in rest
    if request.method in ("PUT", "POST", "PATCH") and not obj_put:
        need += ["content-length", "content-type", "x-content-sha256"]
        if request.headers.get("x-content-sha256") != base64.b64encode(hashlib.sha256(body).digest()).decode():
            return oci_fail("x-content-sha256 is not the body's")
    if not all(h in signed for h in need) or not ("date" in signed or "x-date" in signed):
        return oci_fail("required headers not signed: %s" % signed)
    date = request.headers.get("x-date") or request.headers.get("date")
    if abs(time.time() - email.utils.parsedate_to_datetime(date).timestamp()) > 300:
        return oci_fail("date skew")
    fp = params.get("keyId", "").split("/")[-1]
    try:
        with open("/out/oci/%s.pem" % fp.replace(":", "")) as f:
            key = serialization.load_pem_public_key(f.read().encode())
    except OSError:
        return oci_fail("no key with fingerprint " + fp)
    lines = []
    for h in signed:
        if h == "(request-target)":
            lines.append("(request-target): %s %s" % (request.method.lower(), request.full_path.rstrip("?")))
        else:
            lines.append("%s: %s" % (h, request.headers.get(h, "")))
    try:
        key.verify(base64.b64decode(params["signature"]), "\n".join(lines).encode(), padding.PKCS1v15(), hashes.SHA256())
    except Exception as e:
        return oci_fail("signature: " + type(e).__name__)
    log({"ok": True, "method": request.method, "fp": fp, "size": len(body), "md5": hashlib.md5(body).hexdigest()})
    if rest in ("n", "n/"):
        return json.dumps("rigns"), 200, {"Content-Type": "application/json"}
    return {"ok": True, "size": len(body)}, 200, {"opc-content-md5": base64.b64encode(hashlib.md5(body).digest()).decode(), "ETag": "rig"}


def hmac_secret(name):
    with open("/out/hmac/" + name) as f:
        return f.read().strip()


def hmac_result(ok, why=""):
    log({"ok": ok, "err": why, "key": request.headers.get("X-MBX-APIKEY") or request.headers.get("OK-ACCESS-KEY", "")})
    return ({"ok": True}, 200) if ok else ({"msg": "Signature for this request is not valid. " + why}, 400)


@app.route("/binance/api/v3/order", methods=["GET", "POST"])
def binance():
    """Binance's SIGNED endpoints: signature (in the query or the form
    body) = hex HMAC-SHA256 of the query string followed by the body,
    the signature left out, the API key in X-MBX-APIKEY, timestamp
    within recvWindow."""
    def unsigned(raw):
        return "&".join(p for p in raw.split("&") if p and not p.startswith("signature="))
    body = request.get_data(as_text=True)  # before request.values parses (and drains) the form
    sig = request.values.get("signature", "")
    total = unsigned(request.query_string.decode()) + unsigned(body)
    ts = int(request.values.get("timestamp", "0"))
    if abs(time.time() * 1000 - ts) > int(request.values.get("recvWindow", "5000")):
        return hmac_result(False, "timestamp outside recvWindow")
    if request.headers.get("X-MBX-APIKEY") != hmac_secret("binance-key"):
        return hmac_result(False, "API key")
    want = hmac.new(hmac_secret("binance-secret").encode(), total.encode(), hashlib.sha256).hexdigest()
    return hmac_result(hmac.compare_digest(want, sig), "mismatch")


@app.route("/okx/<path:rest>", methods=["GET", "POST"])
def okx(rest):
    """OKX's v5 signature: base64 HMAC-SHA256 of timestamp + method +
    requestPath (with its query) + body, in OK-ACCESS-SIGN."""
    ts = request.headers.get("OK-ACCESS-TIMESTAMP", "")
    t = datetime.strptime(ts, "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=timezone.utc).timestamp()
    if abs(time.time() - t) > 30:
        return hmac_result(False, "timestamp")
    if request.headers.get("OK-ACCESS-KEY") != hmac_secret("okx-key"):
        return hmac_result(False, "API key")
    msg = ts + request.method + request.full_path.rstrip("?") + request.get_data(as_text=True)
    want = base64.b64encode(hmac.new(hmac_secret("okx-secret").encode(), msg.encode(), hashlib.sha256).digest()).decode()
    return hmac_result(hmac.compare_digest(want, request.headers.get("OK-ACCESS-SIGN", "")), "mismatch")


@app.route("/hook", methods=["POST"])
def hook():
    """A webhook receiver checking X-Hub-Signature-256 as GitHub's docs
    say: sha256= and the hex HMAC-SHA256 of the raw body, whose token
    must be the real one."""
    if (request.get_json(silent=True) or {}).get("token") != hmac_secret("hook-token"):
        return hmac_result(False, "token")
    want = "sha256=" + hmac.new(hmac_secret("hook-secret").encode(), request.get_data(), hashlib.sha256).hexdigest()
    return hmac_result(hmac.compare_digest(want, request.headers.get("X-Hub-Signature-256", "")), "mismatch")


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=8443, threaded=True,
            ssl_context=("/certs/server.crt", "/certs/server.key"))
