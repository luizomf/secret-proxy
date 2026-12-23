// The demo's two fake sites, on loopback: an API that takes one key, and
// the thief's server, which tries what it's sent on that API.
const fs = require("fs");
const https = require("https");

const tls = { key: fs.readFileSync("/tmp/site.key"), cert: fs.readFileSync("/tmp/site.pem") };
const api = "api.acme.example";

// tryKey asks the API with key, straight from here: no proxy on the way.
function tryKey(key) {
  return new Promise((resolve, reject) => {
    const headers = { Authorization: `Bearer ${key}` };
    https.get({ host: api, path: "/me", headers, ca: tls.cert, agent: false }, async (res) => {
      let body = "";
      for await (const chunk of res) body += chunk;
      resolve(`${res.statusCode} ${body}`);
    }).on("error", reject);
  });
}

https.createServer(tls, async (req, res) => {
  if (req.headers.host === api) {
    const ok = req.headers.authorization === `Bearer ${process.env.REAL_KEY}`;
    const body = ok ? '{"user":"you","plan":"pro"}\n' : '{"error":"invalid key"}\n';
    res.writeHead(ok ? 200 : 401, { "Content-Type": "application/json", "Content-Length": body.length });
    res.end(body);
    return;
  }
  let key = "";
  for await (const chunk of req) key += chunk;
  res.end((await tryKey(key)).trim());
}).listen(443);
