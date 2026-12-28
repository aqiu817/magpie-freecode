// 复刻今早成功请求的完整头集合（含 x-freecode-desktop-funded-catalog: 1）。
import { makeClient } from "../lib/client.mjs";
import fs from "node:fs";

const authDb = JSON.parse(fs.readFileSync("C:/Users/Robin/.config/magpie/plugin-auth.json", "utf8"));
const base = authDb.freecode;
const api = makeClient({ getAuth: async () => base });

const turn = crypto.randomUUID();
const conv = crypto.randomUUID();
const r = await api.send("POST", "/api/workspace/inference/v1/messages", {
  headers: {
    "content-type": "application/json",
    accept: "text/event-stream",
    "user-agent": "opencode/latest/2.5.1/cli",
    "x-freecode-surface": "desktop",
    "x-freecode-desktop-funded-catalog": "1",
    "x-freecode-conversation": conv,
    "x-freecode-conversation-created-at": String(Date.now()),
    "x-freecode-account-turn": turn,
  },
  body: JSON.stringify({ model: "free", max_tokens: 8, stream: true, messages: [{ role: "user", content: "hi" }] }),
});
console.log("full-shape probe:", r.status);
const t = await r.text();
console.log(t.slice(0, 120));
