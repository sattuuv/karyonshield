// Demo: node examples/demo.mjs  →  try /, /.env, /search?q=' OR '1'='1
import { createServer } from "node:http";
import { createShield } from "../src/index.mjs";
const shield = createShield({ mode: "block", onEvent: (e) => console.log("[shield]", e.action, e.path, e.score, e.reasons.map(r => r.rule).join(",")) });
createServer((req, res) => {
  const v = shield.evaluate({ method: req.method, url: req.url, headers: req.headers, ip: req.socket.remoteAddress });
  for (const [k, val] of Object.entries(v.headers)) res.setHeader(k, val);
  if (v.action !== "allow") { res.writeHead(v.status, { "content-type": "application/json" }); return res.end(JSON.stringify({ error: "Blocked by Karyon Shield" })); }
  res.writeHead(200, { "content-type": "text/html" });
  res.end("<h1>Demo app</h1><p>Shield is watching. Try /.env</p>");
}).listen(8787, () => console.log("Demo on http://localhost:8787"));
