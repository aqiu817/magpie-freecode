// 复刻 Jeffrey-done v0.1.8 的 rc.2043 resumable 协议探针。
import { makeClient } from "../lib/client.mjs";
import fs from "node:fs";

const authDb = JSON.parse(fs.readFileSync("C:/Users/Robin/.config/magpie/plugin-auth.json", "utf8"));
const base = authDb.freecode;
const api = makeClient({ getAuth: async () => base });

const hex = crypto.randomUUID().replace(/-/g, "");
const r = await api.send("POST", "/api/workspace/inference/v1/messages", {
  headers: {
    "content-type": "application/json",
    accept: "application/json",
    "user-agent": "opencode/latest/2.5.1/cli",
    "x-freecode-surface": "desktop",
    "x-freecode-conversation": "ses_freecode_chat_" + hex,
    "x-freecode-account-turn": crypto.randomUUID(),
    "x-freecode-ember-fallback-v1": "1",
    "x-freecode-ember-turn-id": "msg_" + crypto.randomUUID(),
    "x-freecode-inference-progress": "1",
    "accept-encoding": "identity",
    "x-freecode-resumable": "1",
    "x-freecode-resume-id": crypto.randomUUID(),
    "x-freecode-resume-protocol": "2",
    "x-freecode-resume-created-at": String(Date.now()),
  },
  body: JSON.stringify({ model: "free", max_tokens: 8, stream: true, messages: [{ role: "user", content: "hi" }] }),
});
console.log("resumable probe:", r.status);
const ct = r.headers.get("content-type");
console.log("content-type:", ct);
const t = await r.text();
console.log(t.slice(0, 400));
