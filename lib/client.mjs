// 上游请求层：客户端标识头 + 按账号设备身份 + DPoP 自证 + 401/403 自愈。
//
// 与 Go 版网关 internal/freecode/client.go 同语义：
//   - 每个账号用自己派生的设备指纹 / 安装号（账号 × 设备强绑定）
//   - 401：刷新 token 重试一次（magpie 的 auth.refresh 也会远端刷新，这里只是兜底）
//   - 403 device_verification_required：先 get-session 登记设备再重试一次

import {
  API_ORIGIN, AUTH_ORIGIN, PATH_CATALOG, PATH_SESSION, PATH_USAGE,
  PATH_VOUCHER_CLAIM, currentClientVersion,
} from "./constants.mjs";
import { dpopProof, validJwk } from "./dpop.mjs";
import { encodeIdentity, detectIdentity, hostTimezone, installIdForSalt, newSalt, nodeArch, nodePlatform, deviceLabel } from "./identity.mjs";
import { refreshAccessToken, parseError } from "./deviceflow.mjs";

const DEVICE_VERIFICATION = "device_verification_required";

export function isFresh(auth, leadMs = 30 * 1000) {
  return Boolean(auth?.access) && Number(auth.expires || 0) - Date.now() > leadMs;
}

// clientHeaders 组装一个账号的上游请求头（身份 + 版本 + 平台）。
export function clientHeaders(auth, { conversationId = "", conversationCreatedAt = 0, surface = "desktop" } = {}) {
  const salt = auth?.deviceSalt || "";
  const id = detectIdentity(salt);
  const platform = auth?.platform || nodePlatform();
  const h = {
    "user-agent": `FreeCode/${currentClientVersion()}`,
    "x-freecode-version": currentClientVersion(),
    "x-freecode-platform": platform,
    "x-freecode-architecture": auth?.arch || nodeArch(),
    "x-freecode-device-label": auth?.deviceLabel || deviceLabel(platform),
    "x-freecode-timezone": auth?.timezone || hostTimezone(),
    "x-freecode-installation": auth?.installId || (salt ? installIdForSalt(salt) : ""),
    "x-freecode-machine-identity": encodeIdentity(id),
    accept: "application/json",
  };
  if (surface) h["x-freecode-surface"] = surface;
  if (conversationId) {
    h["x-freecode-conversation"] = conversationId;
    h["x-freecode-conversation-created-at"] = String(conversationCreatedAt || Date.now());
  }
  for (const k of Object.keys(h)) if (!h[k]) delete h[k];
  return h;
}

// makeClient 把「当前账号的 auth 对象」包装成上游客户端。
//
// getAuth：拿当前账号（loader / fetch 里由 magpie 给的作用域回调）。
// saveAuth：写回账号（magpie 的 client.auth.set 或 auth.refresh 的返回值）。
export function makeClient({
  getAuth,
  saveAuth = async () => {},
  lock = async (_key, fn) => fn(),
  fetchImpl = fetch,
  authOrigin = AUTH_ORIGIN,
  apiOrigin = API_ORIGIN,
} = {}) {
  async function freshAuth() {
    const auth = await getAuth();
    if (!auth) throw new Error("freecode: 未登录");
    if (isFresh(auth)) return auth;
    if (!auth.refresh || !validJwk(auth.dpopJwk)) return auth;
    return refresh(auth);
  }

  async function refresh(auth) {
    return lock(`freecode-refresh:${auth.refresh}`, async () => {
      const latest = await getAuth();
      if (isFresh(latest)) return latest; // 拿到锁时可能已经刷好了
      const tok = await refreshAccessToken(latest.refresh, latest.dpopJwk, { fetchImpl, authOrigin });
      const next = {
        ...latest,
        access: tok.accessToken,
        refresh: tok.refreshToken,
        expires: tok.expiresAt,
      };
      await saveAuth(next);
      return next;
    });
  }

  async function rawSend(method, url, { auth, body = null, headers = {}, surface = "desktop", conversationId = "", conversationCreatedAt = 0 } = {}) {
    const proof = await dpopProof(auth.dpopJwk, method, url, auth.access);
    const merged = {
      ...clientHeaders(auth, { conversationId, conversationCreatedAt, surface }),
      ...headers,
      authorization: `DPoP ${auth.access}`,
      dpop: proof,
    };
    if (body !== null) merged["content-type"] = merged["content-type"] || "application/json";
    return fetchImpl(url, { method, headers: merged, body: body === null ? undefined : body });
  }

  // send 发一次带上游自证的请求，带 401 / 403 设备登记 自愈。
  async function send(method, path, { url: fullUrl = "", body = null, headers = {}, surface = "desktop", conversationId = "", conversationCreatedAt = 0 } = {}) {
    let auth = await freshAuth();
    const url = fullUrl || apiOrigin + path;
    let res = await rawSend(method, url, { auth, body, headers, surface, conversationId, conversationCreatedAt });

    if (res.status === 401 && auth.refresh && validJwk(auth.dpopJwk)) {
      auth = await refresh(auth);
      res = await rawSend(method, url, { auth, body, headers, surface, conversationId, conversationCreatedAt });
    }
    if (res.status === 403) {
      const err = await parseError("上游请求", res.clone());
      if (err.code === DEVICE_VERIFICATION) {
        // 设备没登记：用同一份身份调一次 get-session 登记后再试。
        const reg = await rawSend("GET", apiOrigin + PATH_SESSION, { auth, surface: "desktop" });
        await reg.text().catch(() => {});
        if (reg.ok) {
          res = await rawSend(method, url, { auth, body, headers, surface, conversationId, conversationCreatedAt });
        }
      }
    }
    return res;
  }

  async function jsonOrThrow(op, res) {
    if (!res.ok) throw await parseError(op, res);
    return res.json();
  }

  return {
    freshAuth,
    refresh,
    send,

    // session 调 /api/auth/get-session：校验 token，同时向服务端登记本机设备指纹。
    async session(auth) {
      const a = auth || (await freshAuth());
      const res = await rawSend("GET", apiOrigin + PATH_SESSION, { auth: a });
      const data = await jsonOrThrow("会话", res);
      const user = data?.user || {};
      if (!user.id) throw new Error("会话无效：上游未返回用户");
      return { userId: user.id, name: user.name || "", email: user.email || "" };
    },

    // fundedModels 拉账号可用的模型目录。
    async fundedModels() {
      const res = await send("GET", PATH_CATALOG, { headers: { "x-freecode-desktop-funded-catalog": "1" } });
      const data = await jsonOrThrow("模型目录", res);
      const models = Array.isArray(data?.models) ? data.models : [];
      if (!models.length) throw new Error("上游模型目录为空");
      return { models, defaultModel: data.defaultModel || models[0].id, ergoVoucher: data.ergoVoucher || null };
    },

    // usage 账号今日用量。
    async usage() {
      const res = await send("GET", PATH_USAGE);
      const data = await jsonOrThrow("用量", res);
      return data?.usage || data || {};
    },

    // claimVoucher 领当日模型凭证（checkin 用）。
    async claimVoucher(voucherId) {
      const res = await send("POST", PATH_VOUCHER_CLAIM, { body: JSON.stringify({ voucherId }) });
      if (res.status === 400 || res.status === 409) return { ok: false, status: res.status };
      const data = await jsonOrThrow("领取凭证", res);
      return { ok: true, ...data };
    },

    // inference 是 loader.fetch 用的入口：把 agent 的请求转发到上游推理端点。
    async inference(input, init = {}) {
      const url = typeof input === "string" ? input : input?.url || String(input);
      const method = (init.method || "GET").toUpperCase();
      const headers = {};
      const raw = init.headers || new Headers();
      if (raw instanceof Headers) raw.forEach((v, k) => { headers[k] = v; });
      else if (Array.isArray(raw)) for (const [k, v] of raw) headers[k] = v;
      else Object.assign(headers, raw);
      // magpie 的回调头不要带给上游。
      for (const k of Object.keys(headers)) if (k.toLowerCase().startsWith("x-magpie-")) delete headers[k];
      const convId = headers["x-freecode-conversation"] || "";
      const convCreatedAt = Number(headers["x-freecode-conversation-created-at"] || 0);
      delete headers["x-freecode-conversation"];
      delete headers["x-freecode-conversation-created-at"];
      return send(method, "", {
        url,
        body: init.body ?? null,
        headers,
        conversationId: convId,
        conversationCreatedAt: convCreatedAt,
      });
    },
  };
}

// profileDefaults 生成新账号的默认身份字段（登录时写进 auth，随账号持久化）。
export async function newAccountIdentity(extra = {}) {
  const salt = newSalt();
  const id = detectIdentity(salt);
  return {
    deviceSalt: salt,
    installId: installIdForSalt(salt),
    timezone: hostTimezone(),
    platform: nodePlatform(),
    arch: nodeArch(),
    deviceLabel: deviceLabel(nodePlatform()),
    fingerprint: id.fingerprint,
    quality: id.quality,
    ...extra,
  };
}
