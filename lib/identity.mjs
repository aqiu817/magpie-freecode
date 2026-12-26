// 机器指纹（x-freecode-machine-identity）与安装号（x-freecode-installation）。
//
// 逐字节复刻桌面端 local/runtime.mjs 的 calculateMachineIdentity：
//   fingerprint = base64url(sha256("freecode:machine-fingerprint:v1\0" + stableJson(snapshot)))
//   quality     = strong（machineId 或 hardware uuid 非空）/ medium（只有 MAC）/ weak
// 与 Go 版网关（internal/freecode/identity.go）同算法；test/identity.test.mjs 用同一份
// 快照比对指纹常量，保证两边一致。
//
// 每个账号用「设备盐」派生出自己的设备快照（machineId/uuid 换成本地派生的合法 UUID，
// hostname 加盐后缀）—— 上游按设备限流，多账号共用一份主机指纹会被同一个桶限死。

import { createHash, randomBytes } from "node:crypto";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";

const IDENTITY_VERSION = 1;
const MAX_MAC_ADDRESSES = 8;
const DEFAULT_NODE_VERSION = "v22.20.0";

const GENERIC_HARDWARE_UUIDS = new Set([
  "03000200040005000006000700080009",
  "00020003000400050006000700080009",
  "123456781234567890abcddeefaabbcc",
]);

const CLEAN_SIGNAL_EMPTY = new Set([
  "unknown", "none", "null", "default string", "to be filled by o.e.m.",
  "to be filled by o.e.m", "not specified", "not applicable", "n/a",
  "system serial number", "system product name",
]);

export function sha256Base64Url(text) {
  return createHash("sha256").update(text).digest("base64url");
}

export function cleanSignal(v) {
  const r = String(v ?? "").trim().replace(/\s+/g, " ");
  if (r === "") return "";
  if (CLEAN_SIGNAL_EMPTY.has(r.toLowerCase())) return "";
  if (r.replace(/^0+|0+$/g, "") === "") return "";
  return r;
}

export function hardwareUUID(v) {
  const hexed = String(v).replace(/-/g, "").toLowerCase();
  if (hexed.length === 32) {
    let same = true;
    for (let i = 2; i < 32; i += 2) {
      if (hexed.slice(i, i + 2) !== hexed.slice(0, 2)) {
        same = false;
        break;
      }
    }
    if (same) return "";
  }
  if (GENERIC_HARDWARE_UUIDS.has(hexed)) return "";
  return String(v);
}

export function validMAC(v) {
  if (typeof v !== "string" || v.length !== 17) return false;
  if (v === "00:00:00:00:00:00") return false;
  for (let i = 0; i < v.length; i++) {
    const c = v[i];
    if (i % 3 === 2) {
      if (c !== ":") return false;
      continue;
    }
    if (!/[0-9a-fA-F]/.test(c)) return false;
  }
  return true;
}

export function memoryBucketGiB(totalBytes) {
  let gib = Number(totalBytes) / (1 << 30);
  if (!(gib >= 1)) gib = 1;
  const exp = Math.max(0, Math.round(Math.log2(gib)));
  return 2 ** exp;
}

export function cpuManufacturer(model) {
  const low = String(model).toLowerCase();
  if (low.includes("apple")) return "Apple Inc.";
  if (low.includes("intel")) return "Intel";
  if (low.includes("amd")) return "AMD";
  return "";
}

export function nodeArch() {
  if (process.arch === "x64") return "x64";
  if (process.arch === "ia32") return "ia32";
  if (process.arch === "arm64") return "arm64";
  return process.arch;
}

export function nodePlatform() {
  if (process.platform === "win32") return "win32";
  if (process.platform === "darwin") return "darwin";
  return process.platform;
}

export function deviceLabel(platform = nodePlatform()) {
  switch (platform) {
    case "win32": return "Free Code on Windows";
    case "darwin": return "Free Code on macOS";
    case "linux": return "Free Code on Linux";
    default: return "Free Code";
  }
}

// shell 固定：$SHELL 随启动方式变化会让同一台机器每次重启都变成一台新设备。
export function shellName() {
  if (process.platform !== "windows" && process.platform !== "win32") return "bash";
  const sh = process.env.ComSpec || process.env.COMSPEC || process.env.SHELL || "";
  if (!sh) return "";
  return sh.split(/[\\/]/).pop();
}

// normalizeSnapshot 与桌面端/Go 版一致：清洗字段、MAC 去重排序、uuid 校验。
export function normalizeSnapshot(inp) {
  const t = cleanSignal;
  const seen = new Set();
  const macs = [];
  for (const m of inp?.network?.macAddresses || []) {
    const c = t(m);
    if (c && !seen.has(c)) {
      seen.add(c);
      macs.push(c);
    }
  }
  macs.sort();
  const max0 = (v) => (Number.isFinite(Number(v)) && Number(v) > 0 ? Math.trunc(Number(v)) : 0);
  return {
    cpu: {
      brand: t(inp?.cpu?.brand),
      cores: max0(inp?.cpu?.cores),
      manufacturer: t(inp?.cpu?.manufacturer),
      physicalCores: max0(inp?.cpu?.physicalCores),
    },
    machineId: t(inp?.machineId),
    network: { interfaceCount: max0(inp?.network?.interfaceCount), macAddresses: macs },
    os: {
      arch: t(inp?.os?.arch),
      distro: t(inp?.os?.distro),
      hostname: t(inp?.os?.hostname),
      platform: t(inp?.os?.platform),
    },
    runtime: {
      arch: t(inp?.runtime?.arch),
      cpuCount: max0(inp?.runtime?.cpuCount),
      memoryBucketGiB: max0(inp?.runtime?.memoryBucketGiB),
      nodeVersion: t(inp?.runtime?.nodeVersion),
      platform: t(inp?.runtime?.platform),
      shell: t(inp?.runtime?.shell),
    },
    system: {
      manufacturer: t(inp?.system?.manufacturer),
      model: t(inp?.system?.model),
      serial: t(inp?.system?.serial),
      uuid: hardwareUUID(t(inp?.system?.uuid)),
    },
  };
}

export function componentHash(kind, value) {
  if (!value || value === "{}") return "";
  return sha256Base64Url(`freecode:machine-component:v${IDENTITY_VERSION}:${kind}\0${value}`);
}

// computeIdentity 由 snapshot 计算指纹、质量等级与各组件哈希。
export function computeIdentity(s) {
  let strong = 0;
  if (s.machineId) strong++;
  if (s.system.uuid) strong++;
  let quality = "weak";
  if (strong > 0) quality = "strong";
  else if (s.network.macAddresses.length > 0) quality = "medium";

  const components = {};
  const add = (kind, value) => {
    const h = componentHash(kind, value);
    if (h) components[kind] = h;
  };
  add("os_machine", s.machineId);
  add("hardware_uuid", s.system.uuid);
  add("hardware_serial", s.system.serial);
  add("hostname", s.os.hostname);
  const shape = componentHash("system_shape", JSON.stringify({
    arch: s.os.arch,
    cpu: s.cpu,
    distro: s.os.distro,
    manufacturer: s.system.manufacturer,
    memoryBucketGiB: s.runtime.memoryBucketGiB,
    model: s.system.model,
    platform: s.os.platform,
  }));
  if (shape) components.system_shape = shape;
  const macs = [];
  for (const mac of s.network.macAddresses.slice(0, MAX_MAC_ADDRESSES)) {
    const h = componentHash("mac", mac);
    if (h) macs.push(h);
  }
  if (macs.length) components.mac = macs;

  const fingerprint = sha256Base64Url(`freecode:machine-fingerprint:v${IDENTITY_VERSION}\0${JSON.stringify(s)}`);
  return { version: IDENTITY_VERSION, fingerprint, quality, components };
}

// encodeIdentity 是 x-freecode-machine-identity 头的值（base64url JSON）。
export function encodeIdentity(id) {
  return Buffer.from(JSON.stringify({ v: id.version, f: id.fingerprint, q: id.quality, c: id.components }))
    .toString("base64url");
}

// --- 按账号派生（一台"设备"一份盐） ---

export function deriveUUID(salt, kind, base) {
  const sum = createHash("sha256")
    .update(`freecode:device-salt:v1\0${kind}\0${salt}\0${base}`)
    .digest();
  const b = Buffer.from(sum.subarray(0, 16));
  b[6] = (b[6] & 0x0f) | 0x40;
  b[8] = (b[8] & 0x3f) | 0x80;
  const hex = b.toString("hex");
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20, 32)}`;
}

export function saltSuffix(salt) {
  const sum = createHash("sha256").update(`freecode:device-salt-host:v1\0${salt}`).digest();
  return sum.subarray(0, 3).toString("hex");
}

// deriveSnapshot 用账号盐把本机快照派生成该账号的设备快照。
export function deriveSnapshot(base, salt) {
  const s = { ...base, os: { ...base.os }, system: { ...base.system } };
  if (s.machineId) s.machineId = deriveUUID(salt, "machine", s.machineId);
  if (s.system.uuid) s.system.uuid = deriveUUID(salt, "uuid", s.system.uuid);
  if (s.os.hostname) s.os.hostname = `${s.os.hostname}-${saltSuffix(salt)}`;
  return s;
}

// installIdForSalt 按盐派生安装号（h1_<64 hex>，与桌面端的取值形状一致）。
export function installIdForSalt(salt) {
  const sum = createHash("sha256").update(`freecode:install-id:v1\0${salt}`).digest("hex");
  return `h1_${sum}`;
}

export function newSalt() {
  return randomBytes(16).toString("hex");
}

// --- 平台探测 ---

function run(cmd, args, timeout = 15000) {
  try {
    return execFileSync(cmd, args, { encoding: "utf8", timeout, windowsHide: true, stdio: ["ignore", "pipe", "ignore"] });
  } catch {
    return "";
  }
}

function readFileText(path) {
  try {
    return fs.readFileSync(path, "utf8").trim();
  } catch {
    return "";
  }
}

function windowsMachineGuid() {
  const out = run("reg", ["query", "HKLM\\SOFTWARE\\Microsoft\\Cryptography", "/v", "MachineGuid"]);
  for (const line of out.split(/\r?\n/)) {
    const f = line.trim().split(/\s+/);
    if (f.length < 3 || f[0].toLowerCase() !== "machineguid") continue;
    const guid = f[f.length - 1].trim();
    const trimmed = guid.replace(/^\{|\}$/g, "");
    if (trimmed.length !== 36 || (trimmed.match(/-/g) || []).length !== 4) continue;
    if (hardwareUUID(trimmed) === "") continue;
    return guid;
  }
  return "";
}

function windowsRelease() {
  const out = run("reg", ["query", "HKLM\\SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion"]);
  const vals = {};
  for (const line of out.split(/\r?\n/)) {
    const f = line.trim().split(/\s+/);
    if (f.length >= 3 && f[1].startsWith("REG_")) vals[f[0]] = f.slice(2).join(" ");
  }
  const { CurrentMajorVersionNumber: major, CurrentMinorVersionNumber: minor, CurrentBuildNumber: build } = vals;
  if (!major || !minor || !build) return `Windows ${os.release()}`;
  return `Windows ${major}.${minor}.${build}`;
}

function windowsHardware() {
  const raw = { machineID: windowsMachineGuid(), distro: windowsRelease() };
  const ps = "$p=Get-CimInstance Win32_ComputerSystemProduct -ErrorAction SilentlyContinue;" +
    "$c=Get-CimInstance Win32_ComputerSystem -ErrorAction SilentlyContinue;" +
    "$b=Get-CimInstance Win32_BIOS -ErrorAction SilentlyContinue;" +
    "$x=Get-CimInstance Win32_Processor -ErrorAction SilentlyContinue|Select-Object -First 1;" +
    "[pscustomobject]@{Manufacturer=$c.Manufacturer;Model=$c.Model;Serial=$b.SerialNumber;Uuid=$p.UUID;" +
    "CpuManufacturer=$x.Manufacturer;CpuBrand=$x.Name;Cores=$x.NumberOfLogicalProcessors;PhysicalCores=$x.NumberOfCores}|ConvertTo-Json -Compress";
  const out = run("powershell.exe", ["-NoLogo", "-NoProfile", "-NonInteractive", "-Command", ps]);
  if (out) {
    try {
      const s = JSON.parse(out);
      raw.manufacturer = s.Manufacturer;
      raw.model = s.Model;
      raw.serial = s.Serial;
      raw.uuid = s.Uuid;
      raw.cpuVendor = s.CpuManufacturer;
      raw.cpuBrand = s.CpuBrand;
      raw.cores = Number(s.Cores) || 0;
      raw.physical = Number(s.PhysicalCores) || 0;
    } catch { /* 忽略：拿不到系统信息仍有 machineId */ }
  }
  return raw;
}

function linuxHardware() {
  const first = (...paths) => {
    for (const p of paths) {
      const v = readFileText(p);
      if (v) return v;
    }
    return "";
  };
  const raw = {
    machineID: first("/etc/machine-id", "/var/lib/dbus/machine-id"),
    manufacturer: first("/sys/class/dmi/id/sys_vendor"),
    model: first("/sys/class/dmi/id/product_name"),
    serial: first("/sys/class/dmi/id/product_serial"),
    uuid: first("/sys/class/dmi/id/product_uuid"),
  };
  const rel = first("/etc/os-release");
  if (rel) {
    for (const line of rel.split("\n")) {
      if (line.startsWith("PRETTY_NAME=")) {
        raw.distro = line.slice("PRETTY_NAME=".length).replace(/^["']|["']$/g, "");
      }
    }
  }
  return raw;
}

function darwinHardware() {
  const out = run("/usr/sbin/ioreg", ["-rd1", "-c", "IOPlatformExpertDevice"]);
  const pick = (key) => {
    const idx = out.indexOf(`"${key}"`);
    if (idx < 0) return "";
    let rest = out.slice(idx + key.length + 2);
    const eq = rest.indexOf("=");
    if (eq < 0) return "";
    rest = rest.slice(eq + 1).trim().replace(/^</, "").replace(/^"/, "");
    const end = rest.search(/[">]/);
    return end >= 0 ? rest.slice(0, end) : "";
  };
  const raw = {
    uuid: pick("IOPlatformUUID"),
    serial: pick("IOPlatformSerialNumber"),
    model: pick("model"),
    manufacturer: pick("manufacturer") || "Apple Inc.",
    distro: `macOS ${os.release()}`,
  };
  raw.machineID = raw.uuid;
  const sys = run("/usr/sbin/sysctl", ["-n", "machdep.cpu.brand_string", "hw.physicalcpu", "hw.logicalcpu"])
    .split("\n").map((s) => s.trim());
  if (sys[0]) raw.cpuBrand = sys[0];
  if (sys[1]) raw.physical = Number(sys[1]) || 0;
  if (sys[2]) raw.cores = Number(sys[2]) || 0;
  return raw;
}

function platformHardware() {
  if (process.platform === "win32") return windowsHardware();
  if (process.platform === "darwin") return darwinHardware();
  return linuxHardware();
}

// hardwareSnapshot 采集本机硬件快照（进程内只采一次，探测带外部命令所以慢）。
let cachedHostSnapshot = null;

export function hostSnapshot() {
  if (cachedHostSnapshot) return cachedHostSnapshot;
  const raw = platformHardware();
  const nets = os.networkInterfaces();
  const macs = [];
  let ifaceCount = 0;
  for (const [name, addrs] of Object.entries(nets)) {
    if (name === "lo" || name === "lo0" || name.startsWith("Loopback")) continue;
    const list = (addrs || []).filter((a) => !a.internal);
    if (!list.length) continue;
    ifaceCount++;
    for (const a of list) {
      if (a.mac && validMAC(a.mac)) macs.push(a.mac.toLowerCase());
    }
  }
  macs.sort();
  const dedup = macs.filter((m, i) => i === 0 || m !== macs[i - 1]);
  const cpus = os.cpus();
  const cpuCount = cpus.length || 1;
  const cores = raw.cores || cpuCount;
  const physical = raw.physical || cpuCount;
  const maker = raw.cpuVendor || cpuManufacturer(raw.cpuBrand || cpus[0]?.model || "");
  cachedHostSnapshot = normalizeSnapshot({
    cpu: {
      brand: raw.cpuBrand || cpus[0]?.model || "",
      cores,
      manufacturer: maker,
      physicalCores: physical,
    },
    machineId: raw.machineID || "",
    network: { interfaceCount: ifaceCount, macAddresses: dedup },
    os: {
      arch: nodeArch(),
      distro: raw.distro || `${os.type()} ${os.release()}`,
      hostname: os.hostname(),
      platform: nodePlatform(),
    },
    runtime: {
      arch: nodeArch(),
      cpuCount,
      memoryBucketGiB: memoryBucketGiB(os.totalmem()),
      nodeVersion: DEFAULT_NODE_VERSION,
      platform: nodePlatform(),
      shell: shellName(),
    },
    system: {
      manufacturer: raw.manufacturer || "",
      model: raw.model || "",
      serial: raw.serial || "",
      uuid: raw.uuid || "",
    },
  });
  return cachedHostSnapshot;
}

// detectIdentity 返回本机指纹；给了盐就返回该账号派生的设备指纹。
export function detectIdentity(salt = "") {
  const base = hostSnapshot();
  return computeIdentity(salt ? deriveSnapshot(base, salt) : base);
}

// identityHeaders 是该账号的设备身份头（指纹 + 安装号 + 时区 + 标签）。
export function identityHeaders({ salt = "", timezone = "", deviceLabelOverride = "" } = {}) {
  const id = detectIdentity(salt);
  const platform = nodePlatform();
  return {
    userAgent: `FreeCode/${CLIENT_VERSION_REF()}`,
    platform,
    arch: nodeArch(),
    deviceLabel: deviceLabelOverride || deviceLabel(platform),
    timezone: timezone || hostTimezone(),
    installId: salt ? installIdForSalt(salt) : "",
    machineIdentity: encodeIdentity(id),
    quality: id.quality,
    fingerprint: id.fingerprint,
  };
}

export function hostTimezone() {
  try {
    const tz = Intl.DateTimeFormat().resolvedOptions().timeZone;
    if (tz) return tz;
  } catch { /* 忽略 */ }
  return process.env.TZ || "UTC";
}

// 避免与 constants.mjs 循环依赖：版本号在调用处注入（见 client.mjs）。
let _versionRef = "0.1.0-rc.2037";
export function setClientVersionRef(v) { _versionRef = v; }
function CLIENT_VERSION_REF() { return _versionRef; }
