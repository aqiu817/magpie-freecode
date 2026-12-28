// Bun TLS 指纹判别探针：同一请求形态（虚构设备 + engine UA），走 Bun fetch。
// Bun 用 BoringSSL——若 403 是 TLS 指纹引起，这里可能不同结果。
import { makeClient } from "../lib/client.mjs";
import { generateJwk } from "../lib/dpop.mjs";
import { createHash, randomBytes } from "node:crypto";

const authDb = JSON.parse(await Bun.file("C:/Users/Robin/.config/magpie/plugin-auth.json").text());
const base = authDb.freecode;

const salt = randomBytes(16).toString("hex");
const uuidFromSha = (seed) => {
  const b = createHash("sha256").update(seed).digest().subarray(0, 16);
  b[6] = (b[6] & 0x0f) | 0x40;
  b[8] = (b[8] & 0x3f) | 0x80;
  const h = b.toString("hex");
  return h.slice(0, 8) + "-" + h.slice(8, 12) + "-" + h.slice(12, 16) + "-" + h.slice(16, 20) + "-" + h.slice(20, 32);
};
const machineId = uuidFromSha("freecode:device-salt:v1:machine\0" + salt);
const hwUuid = uuidFromSha("freecode:device-salt:v1:uuid\0" + salt);
const hostname = "freecode-" + randomBytes(3).toString("hex");
const macBytes = randomBytes(6);
macBytes[0] = (macBytes[0] & 0xfe) | 0x02;
const mac = [...macBytes].map((b) => b.toString(16).padStart(2, "0")).join(":");
const serial = "FC" + randomBytes(6).toString("hex").toUpperCase();
const snapshot = {
  cpu: { brand: "Intel(R) Core(TM) i7-12700", cores: 8, manufacturer: "Intel", physicalCores: 4 },
  machineId,
  network: { interfaceCount: 1, macAddresses: [mac] },
  os: { arch: "x64", distro: "Windows 10.0.26100", hostname, platform: "win32" },
  runtime: { arch: "x64", cpuCount: 8, memoryBucketGiB: 16, nodeVersion: "v22.20.0", platform: "win32", shell: "cmd.exe" },
  system: { manufacturer: "Dell Inc.", model: "XPS 15 9520", serial, uuid: hwUuid },
};
const canonical = JSON.stringify(snapshot);
const sha256b64 = (s) => createHash("sha256").update(s).digest("base64url");
const fingerprint = sha256b64("freecode:machine-fingerprint:v1\0" + canonical);
const comp = (kind, v) => sha256b64("freecode:machine-component:v1:" + kind + "\0" + v);
const shape = JSON.stringify({ arch: "x64", cpu: snapshot.cpu, distro: "Windows 10.0.26100", manufacturer: "Dell Inc.", memoryBucketGiB: 16, model: "XPS 15 9520", platform: "win32" });
const components = { os_machine: comp("os_machine", machineId), hardware_uuid: comp("hardware_uuid", hwUuid), hardware_serial: comp("hardware_serial", serial), hostname: comp("hostname", hostname), system_shape: comp("system_shape", shape), mac: [comp("mac", mac)] };
const mi = Buffer.from(JSON.stringify({ v: 1, f: fingerprint, q: "strong", c: components })).toString("base64url");
const installId = "h1_" + createHash("sha256").update("freecode:install-id:v1\0" + salt).digest("hex");

const auth = { ...base, deviceSalt: salt, installId, timezone: "Asia/Shanghai", platform: "win32", arch: "x64", deviceLabel: "Free Code on Windows", fingerprint, quality: "strong", machineIdentity: mi };

const api = makeClient({ getAuth: async () => auth });
const r = await api.send("POST", "/api/workspace/inference/v1/messages", {
  headers: {
    "content-type": "application/json",
    accept: "text/event-stream",
    "user-agent": "opencode/latest/2.5.1/cli",
    "x-freecode-machine-identity": mi,
    "x-freecode-installation": installId,
  },
  body: JSON.stringify({ model: "free", max_tokens: 8, stream: true, messages: [{ role: "user", content: "hi" }] }),
});
console.log("bun-fetch probe:", r.status);
const t = await r.text();
console.log(t.slice(0, 160));
