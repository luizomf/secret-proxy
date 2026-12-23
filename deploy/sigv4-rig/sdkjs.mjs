// aws-sdk-js v3 through the proxy against the rig's MinIO (placeholders in
// the environment). Every line is "ok NAME" or "FAIL NAME ...".
import { S3Client, PutObjectCommand, GetObjectCommand } from "@aws-sdk/client-s3";
import { Upload } from "@aws-sdk/lib-storage";
import { createHash, randomBytes } from "node:crypto";
import https from "node:https";

const Bucket = process.env.BUCKET || "rigbkt";
const modes = new Set();
// The SDK makes its own agent, which ignores HTTPS_PROXY (and
// NODE_USE_ENV_PROXY): hand it one that doesn't (Node 24.5+).
const s3 = new S3Client({
  endpoint: process.env.ENDPOINT, region: "us-east-1", forcePathStyle: true, maxAttempts: 1,
  requestHandler: { httpsAgent: new https.Agent({ proxyEnv: process.env, keepAlive: true }) },
});
s3.middlewareStack.add((next) => async (args) => {
  const m = args.request.headers["x-amz-content-sha256"] ?? "(none)";
  modes.add(/^[0-9a-f]{64}$/.test(m) ? "<hex>" : m);
  return next(args);
}, { step: "finalizeRequest", priority: "low", name: "noteMode" });

async function check(name, fn) {
  try {
    await fn();
    console.log("ok   sdk-js:", name);
  } catch (e) {
    console.log("FAIL sdk-js:", name, String(e).slice(0, 400));
  }
}

await check("put and get", async () => {
  await s3.send(new PutObjectCommand({ Bucket, Key: "sdkjs/small key.txt", Body: "hello from js" }));
  const got = await (await s3.send(new GetObjectCommand({ Bucket, Key: "sdkjs/small key.txt" }))).Body.transformToString();
  if (got !== "hello from js") throw new Error("got " + got);
});
await check("multipart 40 MiB (lib-storage)", async () => {
  const data = randomBytes(40 << 20);
  await new Upload({ client: s3, params: { Bucket, Key: "sdkjs/multipart", Body: data }, partSize: 8 << 20, queueSize: 4 }).done();
  const got = Buffer.from(await (await s3.send(new GetObjectCommand({ Bucket, Key: "sdkjs/multipart" }))).Body.transformToByteArray());
  const h = (b) => createHash("sha256").update(b).digest("hex");
  if (h(got) !== h(data)) throw new Error("content differs");
});
console.log("     sdk-js: x-amz-content-sha256 modes:", [...modes].sort().join(", "));
