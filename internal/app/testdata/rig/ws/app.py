"""A WebSocket server (the websockets library, which agrees to
permessage-deflate when a client offers it): one JSON line per
connection in /out/ws.log with the first message as it read it and the
extensions it agreed to, and one per later message (id "ID#N"); every message is echoed back as "echo:<msg>",
padded past 64 KiB when it asks for it ("pad")."""

import asyncio
import http
import json
import ssl

from websockets.asyncio.server import serve


async def handler(ws):
    first = await ws.recv()
    out = {
        "id": ws.request.headers.get("X-Rig-Id", ""),
        "raw.first": first if isinstance(first, str) else first.decode("latin-1"),
        "binary": not isinstance(first, str),
        "extensions": [e.name for e in ws.protocol.extensions],
    }
    try:
        doc = json.loads(first)
        if isinstance(doc, dict):
            for k, v in doc.items():
                out["json." + k] = v if isinstance(v, str) else json.dumps(v)
    except ValueError:
        pass
    with open("/out/ws.log", "a") as f:
        f.write(json.dumps(out) + "\n")
    msg = first
    n = 1
    while True:
        if n > 1:  # a later message: its own line, id "ID#N"
            later = {"id": out["id"] + "#" + str(n), "raw": msg if isinstance(msg, str) else msg.decode("latin-1")}
            try:
                doc = json.loads(later["raw"])
                if isinstance(doc, dict):
                    for k, v in doc.items():
                        later["json." + k] = v if isinstance(v, str) else json.dumps(v)
            except ValueError:
                pass
            with open("/out/ws.log", "a") as f:
                f.write(json.dumps(later) + "\n")
        n += 1
        text = msg if isinstance(msg, str) else msg.decode("latin-1")
        reply = "echo:" + text
        if "pad" in text:
            reply += "x" * 70000
        await ws.send(reply)
        try:
            msg = await ws.recv()
        except Exception:
            return


def ready(conn, request):
    if request.path == "/ready":
        return conn.respond(http.HTTPStatus.OK, "ok\n")


async def main():
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain("/certs/server.crt", "/certs/server.key")
    async with serve(handler, "0.0.0.0", 8443, ssl=ctx, process_request=ready):
        await asyncio.Future()


asyncio.run(main())
