"""boto3 through the proxy against the rig's MinIO: credentials are the
placeholders in the environment; every line is "ok NAME" or "FAIL NAME ...".
"""

import hashlib
import io
import os
import sys
import time
import urllib.error
import urllib.request

import boto3
from botocore.config import Config

EP = os.environ["ENDPOINT"]
BUCKET = os.environ.get("BUCKET", "rigbkt")
modes = set()


def note_mode(request, **_):
    m = request.headers.get("X-Amz-Content-Sha256", b"(none)")
    m = m.decode() if isinstance(m, bytes) else m
    modes.add("<hex>" if len(m) == 64 and "-" not in m else m)


def client(**cfg):
    c = boto3.client("s3", endpoint_url=EP, config=Config(retries={"max_attempts": 1}, **cfg))
    c.meta.events.register("before-send.s3.*", note_mode)
    return c


def check(name, fn):
    try:
        fn()
        print("ok   boto3:", name, flush=True)
    except Exception as e:  # noqa: BLE001
        print("FAIL boto3:", name, repr(e)[:400], flush=True)


s3 = client()
key = "boto3/dir/a b+c/ü%=?&;,$@!*'().txt"  # spaces, plus, unicode, reserved chars


def nasty_key():
    s3.put_object(Bucket=BUCKET, Key=key, Body=b"nasty")
    assert s3.get_object(Bucket=BUCKET, Key=key)["Body"].read() == b"nasty"
    got = [o["Key"] for o in s3.list_objects_v2(Bucket=BUCKET, Prefix="boto3/dir/a b")["Contents"]]
    assert got == [key], got


def multipart():
    from boto3.s3.transfer import TransferConfig

    data = os.urandom(64 << 20)
    s3.upload_fileobj(io.BytesIO(data), BUCKET, "boto3/multipart",
                      Config=TransferConfig(multipart_threshold=8 << 20, multipart_chunksize=8 << 20))
    out = io.BytesIO()
    s3.download_fileobj(BUCKET, "boto3/multipart", out)
    assert hashlib.sha256(out.getvalue()).digest() == hashlib.sha256(data).digest()


def presigned():
    # boto3 presigns with SigV2 unless told otherwise: the proxy refuses it.
    url = s3.generate_presigned_url("get_object", Params={"Bucket": BUCKET, "Key": "x"}, ExpiresIn=300)
    try:
        urllib.request.urlopen(url, timeout=30)
        raise AssertionError("SigV2 presigned URL not refused")
    except urllib.error.HTTPError as e:
        assert e.code == 403 and b"SigV2" in e.read(), e
    v4 = client(signature_version="s3v4")
    url = v4.generate_presigned_url("put_object", Params={"Bucket": BUCKET, "Key": "boto3/presigned"}, ExpiresIn=300)
    req = urllib.request.Request(url, data=b"via presigned PUT", method="PUT")
    assert urllib.request.urlopen(req, timeout=30).status == 200
    url = v4.generate_presigned_url("get_object", Params={"Bucket": BUCKET, "Key": "boto3/presigned"}, ExpiresIn=300)
    assert urllib.request.urlopen(url, timeout=30).read() == b"via presigned PUT"


def virtual_hosted():
    v = client(s3={"addressing_style": "virtual"})
    v.put_object(Bucket=BUCKET, Key="boto3/virtual", Body=b"v")
    assert v.get_object(Bucket=BUCKET, Key="boto3/virtual")["Body"].read() == b"v"


def metadata():
    # S3 and MinIO store user metadata keys in lowercase and send them so
    # (MinIO over HTTP/1.1: x-amz-meta-sha256); botocore keeps the case it
    # gets, so through the proxy they must come back the same.
    s3.put_object(Bucket=BUCKET, Key="boto3/meta", Body=b"m", Metadata={"sha256": "abc", "MixedCase": "v"})
    got = s3.head_object(Bucket=BUCKET, Key="boto3/meta")["Metadata"]
    assert got == {"sha256": "abc", "mixedcase": "v"}, sorted(got)
    got = s3.get_object(Bucket=BUCKET, Key="boto3/meta")["Metadata"]
    assert got == {"sha256": "abc", "mixedcase": "v"}, sorted(got)


class Stall(io.BytesIO):
    """A body that stops for STALL seconds once 4 MiB have been read."""

    def __init__(self, data, after, secs):
        super().__init__(data)
        self.after, self.secs, self.done = after, secs, False

    def read(self, n=-1):
        if not self.done and self.tell() >= self.after:
            self.done = True
            time.sleep(self.secs)
        if not self.done and n is not None and n > 0:
            n = min(n, self.after - self.tell()) or n
        return super().read(n)


def stall():
    secs = int(os.environ.get("STALL", "25"))
    data = os.urandom(16 << 20)
    t = time.time()
    s3.put_object(Bucket=BUCKET, Key="boto3/stalled", Body=Stall(data, 4 << 20, secs))
    took = time.time() - t
    assert took >= secs, f"took {took:.0f}s; the stall didn't happen"
    head = s3.head_object(Bucket=BUCKET, Key="boto3/stalled")
    assert head["ContentLength"] == len(data)
    print(f"     boto3: stalled upload took {took:.0f}s", flush=True)


tests = {"nasty key": nasty_key, "multipart 64 MiB": multipart, "presigned PUT and GET": presigned,
         "virtual-hosted style": virtual_hosted, "body stalls past 20 s": stall,
         "user metadata keys as stored": metadata}
only = sys.argv[1:]
for name, fn in tests.items():
    if not only or name in only:
        check(name, fn)
print("     boto3: x-amz-content-sha256 modes:", sorted(modes), flush=True)
