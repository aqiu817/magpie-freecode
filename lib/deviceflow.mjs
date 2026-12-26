// 设备授权（OAuth device flow）+ token 兑换 / 刷新。
//
// 与桌面端/Go 版一致：设备码请求不带 DPoP；兑换与刷新带 DPoP proof（还没有 access token，
// 所以不带 ath）。refresh token 每次刷新都会轮换，调用方必须回写。

import {
  AUTH_ORIGIN, API_ORIGIN, CLIENT_ID, GRANT_DEVICE_CODE, GRANT_REFRESH,
  OAUTH_SCOPE, PATH_DEVICE_CODE, PATH_TOKEN,
} from "./constants.mjs";
import { dpopProof } from "./dpop.mjs";

export class UpstreamError extends Error {
  constructor(op, status, code, message, body) {
    super(`${op}: HTTP ${status}${code ? ` (${code})` : ""}`);
    this.op = op;
    this.status = status;
    this.code = code || "";
    this.upstreamMessage = message || "";
    this.body = body;
  }
}

export async function parseError(op, res) {
  const text = await res.text().catch(() => "");
  let code = "";
  let message = "";
  try {
    const j = JSON.parse(text);
    code = j?.code || j?.error?.code || j?.error?.type || (typeof j?.error === "string" ? j.error : "") || "";
    message = j?.message || j?.error?.message || "";
  } catch { /* 非 JSON 错误体 */ }
  return new UpstreamError(op, res.status, code, message, text);
}

// startDeviceFlow 申请设备码（用户在浏览器里输码确认）。
export async function startDeviceFlow({ fetchImpl = fetch, authOrigin = AUTH_ORIGIN, apiOrigin = API_ORIGIN, headers = {} } = {}) {
  const url = authOrigin + PATH_DEVICE_CODE;
  const res = await fetchImpl(url, {
    method: "POST",
    headers: { "content-type": "application/json", ...headers },
    body: JSON.stringify({ client_id: CLIENT_ID, scope: OAUTH_SCOPE, resource: apiOrigin }),
  });
  if (!res.ok) throw await parseError("设备码", res);
  const out = await res.json();
  if (!out.device_code || !out.user_code) throw new Error("设备码响应不完整");
  return {
    deviceCode: out.device_code,
    userCode: out.user_code,
    verificationUri: out.verification_uri || "",
    verificationUriComplete: out.verification_uri_complete || out.verification_uri || "",
    expiresIn: out.expires_in > 0 ? out.expires_in : 900,
    interval: out.interval > 0 ? out.interval : 5,
  };
}

function formBody(fields) {
  const p = new URLSearchParams();
  for (const [k, v] of Object.entries(fields)) p.set(k, v);
  return p.toString();
}

async function tokenRequest(op, form, jwk, { fetchImpl = fetch, authOrigin = AUTH_ORIGIN, headers = {} } = {}) {
  const url = authOrigin + PATH_TOKEN;
  const proof = await dpopProof(jwk, "POST", url, "");
  const res = await fetchImpl(url, {
    method: "POST",
    headers: {
      ...headers,
      "content-type": "application/x-www-form-urlencoded",
      dpop: proof,
      accept: "application/json",
    },
    body: formBody(form),
  });
  if (!res.ok) throw await parseError(op, res);
  const out = await res.json();
  return {
    accessToken: out.access_token || "",
    refreshToken: out.refresh_token || "",
    expiresIn: out.expires_in > 0 ? out.expires_in : 1800,
  };
}

// pollDeviceToken 兑换一次设备码；用户还没确认时返回 null（继续轮询）。
export async function pollDeviceToken(deviceCode, jwk, opts = {}) {
  try {
    const tok = await tokenRequest("设备码兑换", {
      grant_type: GRANT_DEVICE_CODE,
      device_code: deviceCode,
      client_id: CLIENT_ID,
    }, jwk, opts);
    if (!tok.accessToken) throw new Error("上游未返回 access token");
    return { ...tok, expiresAt: Date.now() + tok.expiresIn * 1000 };
  } catch (err) {
    if (err?.code === "authorization_pending" || err?.code === "slow_down") return null;
    throw err;
  }
}

// refreshAccessToken 用 refresh token 换新的一对 token（refresh token 会轮换）。
export async function refreshAccessToken(refreshToken, jwk, opts = {}) {
  const tok = await tokenRequest("token 刷新", {
    grant_type: GRANT_REFRESH,
    refresh_token: refreshToken,
    client_id: CLIENT_ID,
  }, jwk, opts);
  if (!tok.accessToken) throw new Error("上游未返回 access token");
  return {
    accessToken: tok.accessToken,
    refreshToken: tok.refreshToken || refreshToken,
    expiresIn: tok.expiresIn,
    expiresAt: Date.now() + tok.expiresIn * 1000,
  };
}
