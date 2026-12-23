"""A gRPC server (grpcio, HTTP/2 only), with no generated code: methods
take and return raw bytes. rig.Echo/Echo writes one JSON line per call
to /out/grpc.log (the id and the authorization metadata it read), answers
"echo:<request>" and sends that authorization back as trailing metadata;
rig.Echo/Chat answers each message of a stream as it arrives.
rig.Auth/Check answers only "Bearer " + AUTH_KEY, else UNAUTHENTICATED
in grpc-status (HTTP 200), as a token-checking gRPC API does. Secret
Manager's AddSecretVersion (its real service and method names) logs the
request message it read, base64, and answers a SecretVersion."""

import base64
import json
from concurrent import futures

import grpc


def echo(request, context):
    md = dict(context.invocation_metadata())
    auth = md.get("authorization", "")
    with open("/out/grpc.log", "a") as f:
        f.write(json.dumps({"id": md.get("x-rig-id", ""), "authorization": auth}) + "\n")
    context.set_trailing_metadata((("x-echo-auth", auth),))
    return b"echo:" + request


# The key rig.Auth/Check takes: a made-up test value (rig_check_test.go).
AUTH_KEY = "rig-grpc-key-not-a-secret"


def check(request, context):
    md = dict(context.invocation_metadata())
    if md.get("authorization", "") != "Bearer " + AUTH_KEY:
        context.abort(grpc.StatusCode.UNAUTHENTICATED, "bad token")
    return b""


def add_secret_version(request, context):
    md = dict(context.invocation_metadata())
    with open("/out/grpc.log", "a") as f:
        f.write(json.dumps({"id": md.get("x-rig-id", ""), "request": base64.b64encode(request).decode()}) + "\n")
    name = b"projects/p/secrets/s/versions/1"
    return b"\n" + bytes([len(name)]) + name


def chat(requests, context):
    for r in requests:
        yield b"echo:" + r


def main():
    server = grpc.server(futures.ThreadPoolExecutor(max_workers=8))
    server.add_generic_rpc_handlers((grpc.method_handlers_generic_handler("rig.Echo", {
        "Echo": grpc.unary_unary_rpc_method_handler(echo),
        "Chat": grpc.stream_stream_rpc_method_handler(chat),
    }), grpc.method_handlers_generic_handler("rig.Auth", {
        "Check": grpc.unary_unary_rpc_method_handler(check),
    }), grpc.method_handlers_generic_handler("google.cloud.secretmanager.v1.SecretManagerService", {
        "AddSecretVersion": grpc.unary_unary_rpc_method_handler(add_secret_version),
    })))
    with open("/certs/server.key", "rb") as k, open("/certs/server.crt", "rb") as c:
        creds = grpc.ssl_server_credentials([(k.read(), c.read())])
    server.add_secure_port("0.0.0.0:8443", creds)
    server.start()
    server.wait_for_termination()


main()
