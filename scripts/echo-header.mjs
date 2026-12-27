// 本地 echo：验证 send() 的 UA 覆盖是否真的上线（不碰上游）。
import http from "node:http";
import { generateJwk } from "../lib/dpop.mjs";
import { makeClient } from "../lib/client.mjs";

const srv = http.createServer((req, res) => {
  console.log("=== echo ===");
  console.log("user-agent:", req.headers["user-agent"]);
  console.log("accept:", req.headers["accept"]);
  console.log("x-freecode-version:", req.headers["x-freecode-version"]);
  console.log("x-freecode-surface:", req.headers["x-freecode-surface"]);
  res.writeHead(200, { "content-type": "application/json" });
  res.end("{}");
  srv.close();
});

srv.listen(0, "127.0.0.1", async () => {
  const port = srv.address().port;
  const jwk = await generateJwk();
  const auth = { access: "fake", refresh: "", expires: Date.now() + 3600000, dpopJwk: jwk };
  const api = makeClient({
    getAuth: async () => auth,
    apiOrigin: `http://127.0.0.1:${port}`,
    fetchImpl: (u, i) => fetch(u, i),
  });
  try {
    await api.send("POST", "/api/workspace/inference/v1/messages", {
      headers: {
        "content-type": "application/json",
        accept: "text/event-stream",
        "user-agent": "opencode/latest/2.5.1/cli",
      },
      body: JSON.stringify({ model: "free" }),
    });
  } catch (e) {
    console.log("echo err", e.message);
  }
});
