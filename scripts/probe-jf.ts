// Jeffrey-done 式 5 键 snapshot 判别探针（他们的指纹无 runtime 键、system_shape 6 字段）。
import os from "node:os";
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { makeClient } from "../lib/client.mjs";
import fs from "node:fs";

const authDb = JSON.parse(fs.readFileSync("C:/Users/Robin/.config/magpie/plugin-auth.json", "utf8"));
const base = authDb.freecode;

const stableJson = (v) =>
  Array.isArray(v)
    ? "[" + v.map(stableJson).join(",") + "]"
    : v && typeof v === "object"
      ? "{" + Object.keys(v).sort().map((k) => JSON.stringify(k) + ":" + stableJson(v[k])).join(",") + "}"
      : JSON.stringify(v);
const sha256b64 = (s) => createHash("sha256").update(s).digest("base64url");

const guidOut = execFileSync("reg", ["query", "HKLM\\SOFTWARE\\Microsoft\\Cryptography", "/v", "MachineGuid"], { encoding: "utf8", windowsHide: true });
const machineId = guidOut.match(/MachineGuid\s+REG_SZ\s+(\S+)/)?.[1] || "";
const cpus = os.cpus();
const macs = Object.values(os.networkInterfaces())
  .flat()
  .filter((e) => e && !e.internal && e.mac && e.mac !== "00:00:00:00:00:00")
  .map((e) => e.mac.toLowerCase())
  .sort();

// Jeffrey-done snapshot：5 顶层键，无 runtime；system 形状他们的 platformHardware 给
// manufacturer/model/serial/uuid；distro 空串 OK。
const snapshot = {
  machineId,
  system: { manufacturer: "", model: "", serial: "", uuid: "" },
  cpu: { brand: cpus[0]?.model || "", cores: cpus.length },
  os: { platform: process.platform, distro: "", arch: process.arch, hostname: os.hostname() },
  network: { macAddresses: macs },
};

const put = {};
put.os_machine = sha256b64(`freecode:machine-component:v1:os_machine\0${machineId}`);
put.hostname = sha256b64(`freecode:machine-component:v1:hostname\0${os.hostname()}`);
if (macs.length) put.mac = macs.slice(0, 8).map((m) => sha256b64(`freecode:machine-component:v1:mac\0${m}`));

const mi = Buffer.from(
  JSON.stringify({ v: 1, f: sha256b64(`freecode:machine-fingerprint:v1\0${stableJson(snapshot)}`), q: "strong", c: put }),
).toString("base64url");

const auth = { ...base, machineIdentity: mi };
const { ProxyAgent } = await import("undici").catch(() => ({ ProxyAgent: null }));
const agent = ProxyAgent ? new ProxyAgent("http://127.0.0.1:7897") : null;
const fetchImpl = (url, init = {}) => fetch(url, agent ? { ...init, dispatcher: agent } : init);
const api = makeClient({ getAuth: async () => auth, fetchImpl });

const r = await api.send("POST", "/api/workspace/inference/v1/messages", {
  headers: {
    "content-type": "application/json",
    accept: "text/event-stream",
    "user-agent": "opencode/latest/2.5.1/cli",
    "x-freecode-machine-identity": mi,
    "x-freecode-installation": base.installId,
  },
  body: JSON.stringify({ model: "free", max_tokens: 8, stream: true, messages: [{ role: "user", content: "hi" }] }),
});
console.log("jf-5key-snapshot+engineUA:", r.status);
const t = await r.text();
console.log(t.slice(0, 160));
