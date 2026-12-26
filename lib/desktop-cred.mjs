// 桌面端凭据导入（第二种登录路线）：解析 freecode 桌面端 session.json 的明文记录。
//
// 桌面端凭据文件（%LOCALAPPDATA%\freecode\session.json 等）的记录形态：
//   - 加密记录：{"version":1,"protectedSessionToken":"..."} —— Windows 上 DPAPI /
//     safeStorage 加密，插件解不开，直接拒绝并指引走设备登录；
//   - 明文记录：整段以 `fcv3:` 前缀开头 + JSON，字段 refreshToken + dpopPrivateJwk
//     （与 Go 版网关 internal/server/admin.go readDesktopCredential 同规则）。
//
// 粘贴路线支持的输入（多形状容错，freemilk parsePasted 同思路）：
//   1. 完整 session.json 内容（裸 fcv3: 记录或 {"records":[fcv3:…]} 包装）
//   2. 单独一段 fcv3:{...}
//   3. 已解析的 JSON {"refreshToken":…,"dpopPrivateJwk":{…}}（含外层包装）

import { validJwk } from "./dpop.mjs";

// unwrapRecord 从任意粘贴文本里抠出 fcv3: 记录或已解析的凭据 JSON。
// 返回 { refreshToken, dpopPrivateJwk, encrypted } 之一；找不到给 null。
export function parseDesktopCredential(text) {
  const raw = String(text ?? "").trim();
  if (!raw) return null;

  // 情形 A：直接是 fcv3: 记录（可能整文件只有这一行）。
  const fcv3 = raw.includes("fcv3:") ? extractFcv3(raw) : null;
  if (fcv3) return fromRecord(fcv3);

  // 情形 B：JSON 包装（session.json wrapper / 已解析对象 / 手工整理的片段）。
  let obj = null;
  try {
    obj = JSON.parse(raw);
  } catch {
    // 情形 C：文本里夹着 JSON 片段（用户只复制了花括号以内）。取第一个 { 到最后一个 }。
    const s = raw.indexOf("{");
    const e = raw.lastIndexOf("}");
    if (s >= 0 && e > s) {
      try {
        obj = JSON.parse(raw.slice(s, e + 1));
      } catch {
        return null;
      }
    } else {
      return null;
    }
  }
  return fromWrapper(obj);
}

// extractFcv3 从文本里取 fcv3: 起头的 JSON 记录（fcv3: 后面必须是 { 才认）。
function extractFcv3(text) {
  const idx = text.indexOf("fcv3:");
  if (idx < 0) return null;
  const brace = text.indexOf("{", idx);
  if (brace < 0) return null;
  const end = text.lastIndexOf("}");
  if (end <= brace) return null;
  try {
    return JSON.parse(text.slice(brace, end + 1));
  } catch {
    return null;
  }
}

// fromRecord 处理 fcv3: 记录本体。
function fromRecord(rec) {
  if (!rec || typeof rec !== "object") return null;
  // 加密记录：protectedSessionToken 非空即 DPAPI/safeStorage 加密，插件解不开。
  if (rec.protectedSessionToken) {
    return { encrypted: true };
  }
  const refreshToken = typeof rec.refreshToken === "string" ? rec.refreshToken : "";
  const jwk = rec.dpopPrivateJwk && typeof rec.dpopPrivateJwk === "object" ? rec.dpopPrivateJwk : null;
  if (!refreshToken || !jwk) return null;
  return { refreshToken, dpopPrivateJwk: jwk };
}

// fromWrapper 处理 JSON 包装：wrapper 里直接带字段，或 records 数组里挑第一条可用记录。
function fromWrapper(obj) {
  if (!obj || typeof obj !== "object") return null;

  // wrapper 自身就是凭据（或带 records 包装）。
  const direct = fromRecord(obj);
  if (direct) return direct;
  if (obj.protectedSessionToken) return { encrypted: true };

  for (const key of ["records", "accounts", "sessions", "data"]) {
    const list = obj[key];
    if (!Array.isArray(list)) continue;
    for (const item of list) {
      // 数组元素可能是 fcv3: 字符串，也可能是对象。
      const rec = typeof item === "string" && item.includes("fcv3:") ? extractFcv3(item) : item;
      const parsed = fromRecord(rec);
      if (parsed) return parsed;
      if (rec?.protectedSessionToken) return { encrypted: true };
    }
  }

  // 个别字段被包了一层（如 {credential:{...}} / {session:{...}}）。
  for (const key of ["credential", "session", "record"]) {
    if (obj[key] && typeof obj[key] === "object") {
      const parsed = fromWrapper(obj[key]);
      if (parsed) return parsed;
    }
  }
  return null;
}

// normalizeJwk 把 JWK 清理成 base64url 无填充的存储形态（桌面端偶见带 = 结尾）。
// 返回 null 表示不是可用的私钥。
export function normalizeJwk(jwk) {
  if (!jwk || typeof jwk !== "object") return null;
  const strip = (v) =>
    typeof v === "string" ? v.replace(/=+$/, "").replace(/\+/g, "-").replace(/\//g, "_") : v;
  const out = {
    kty: jwk.kty,
    crv: jwk.crv,
    x: strip(jwk.x),
    y: strip(jwk.y),
    d: strip(jwk.d),
  };
  return validJwk(out) ? out : null;
}

// describeCredential 给账号显示名用的指纹（不回显明文）。
export function describeCredential(cred) {
  const rt = String(cred?.refreshToken || "");
  return `desktop-${rt.length}ch-${rt.slice(0, 3)}…${rt.slice(-3)}`;
}
