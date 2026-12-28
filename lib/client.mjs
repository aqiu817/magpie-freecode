// 上游请求层：客户端标识头 + 按账号设备身份 + DPoP 自证 + 401/403 自愈。
//
// 与 Go 版网关 internal/freecode/client.go 同语义：
//   - 每个账号用自己派生的设备指纹 / 安装号（账号 × 设备强绑定）
//   - 401：刷新 token 重试一次（magpie 的 auth.refresh 也会远端刷新，这里只是兜底）
//   - 403 device_verification_required：先 get-session 登记设备再重试一次
//
// 2026-12-27 服务端新门 desktop_client_required（推理端点专属）：要求请求带
// 桌面端引擎 UA（opencode/latest/<engineVersion>/cli）+ x-freecode-account-turn
// （桌面端每次推理的 turn 生命周期头）。turn 由调用方给（plugin.mjs 按 magpie
// 会话生成），renew/release 走 /api/workspace/account-slots/turn。

import {
  API_ORIGIN, AUTH_ORIGIN, PATH_CATALOG, PATH_SESSION, PATH_USAGE,
  PATH_VOUCHER_CLAIM, PATH_TURN, currentClientVersion, currentEngineVersion,
} from "./constants.mjs";
import { dpopProof, validJwk } from "./dpop.mjs";
import { encodeIdentity, detectIdentity, hostTimezone, installIdForSalt, newSalt, nodeArch, nodePlatform, deviceLabel } from "./identity.mjs";
import { refreshAccessToken, parseError } from "./deviceflow.mjs";

const DEVICE_VERIFICATION = "device_verification_required";

// withReleaseTrailers：把 releaseTurn 挂到响应流的终点（读完/取消都会触发）。
function withReleaseTrailers(res, releaseTurn) {
  const headers = new Headers(res.headers);
  const stream = res.body.pipeThrough(
    new TransformStream({
      transform(chunk, controller) {
        controller.enqueue(chunk);
      },
      flush() {
        releaseTurn();
      },
      cancel() {
        releaseTurn();
      },
    }),
  );
  return { stream, headers };
}

// unwrapEnvelope：rc.2043 起推理响应是信封行格式（content-type
// application/vnd.freecode.inference-progress）——先若干行 {"queued":bool}，
// 一行 {"status":N,"headers":[[k,v],...]}，之后才是真正的 SSE / 错误 JSON 正文。
// 拆掉信封，把内层 status/headers/body 暴露给调用方。
async function unwrapEnvelope(res) {
  const ct = res.headers.get("content-type") || "";
  if (!ct.includes("inference-progress") || !res.body) return res;
  const reader = res.body.getReader();
  const dec = new TextDecoder();
  let buffer = "";
  let inner = null;
  while (!inner) {
    const { done, value } = await reader.read();
    if (done) break;
    buffer += dec.decode(value, { stream: true });
    let idx;
    while ((idx = buffer.indexOf("\n")) >= 0) {
      const line = buffer.slice(0, idx).trim();
      buffer = buffer.slice(idx + 1);
      if (!line) continue;
      let j;
      try {
        j = JSON.parse(line);
      } catch {
        continue;
      }
      if (typeof j.status === "number") {
        inner = j;
        break;
      }
      // queued 行忽略
    }
  }
  if (!inner) return new Response(buffer, { status: 502 });
  const headers = new Headers(inner.headers || []);
  const rest = new ReadableStream({
    start(controller) {
      if (buffer) controller.enqueue(new TextEncoder().encode(buffer));
    },
    async pull(controller) {
      const { done, value } = await reader.read();
      if (done) controller.close();
      else controller.enqueue(value);
    },
    cancel(reason) {
      return reader.cancel(reason);
    },
  });
  return new Response(rest, { status: inner.status, headers });
}

export function isFresh(auth, leadMs = 30 * 1000) {
  return Boolean(auth?.access) && Number(auth.expires || 0) - Date.now() > leadMs;
}

// clientHeaders 组装一个账号的上游请求头（身份 + 版本 + 平台）。
export function clientHeaders(auth, { conversationId = "", conversationCreatedAt = 0, surface = "desktop", turnId = "", engineSurface = false } = {}) {
  const salt = auth?.deviceSalt || "";
  const id = detectIdentity(salt);
  const platform = auth?.platform || nodePlatform();
  const h = engineSurface
    ? {
        // 推理请求：UA 用桌面端引擎标识（desktop_client_required 门），引擎版本
        // 独立于客户端版本（engine 2.5.1 vs client rc.2043）。
        "user-agent": `opencode/latest/${currentEngineVersion()}/cli`,
        "x-freecode-version": currentClientVersion(),
        "x-freecode-platform": platform,
        "x-freecode-architecture": auth?.arch || nodeArch(),
        "x-freecode-device-label": auth?.deviceLabel || deviceLabel(platform),
        "x-freecode-timezone": auth?.timezone || hostTimezone(),
        "x-freecode-installation": auth?.installId || (salt ? installIdForSalt(salt) : ""),
        "x-freecode-machine-identity": encodeIdentity(id),
      }
    : {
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
  if (turnId) h["x-freecode-account-turn"] = turnId;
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

  async function rawSend(method, url, { auth, body = null, headers = {}, surface = "desktop", conversationId = "", conversationCreatedAt = 0, turnId = "", engineSurface = false } = {}) {
    const proof = await dpopProof(auth.dpopJwk, method, url, auth.access);
    const merged = {
      ...clientHeaders(auth, { conversationId, conversationCreatedAt, surface, turnId, engineSurface }),
      ...headers,
      authorization: `DPoP ${auth.access}`,
      dpop: proof,
    };
    if (body !== null) merged["content-type"] = merged["content-type"] || "application/json";
    return fetchImpl(url, { method, headers: merged, body: body === null ? undefined : body });
  }

  // send 发一次带上游自证的请求，带 401 / 403 设备登记 自愈。
  async function send(method, path, { url: fullUrl = "", body = null, headers = {}, surface = "desktop", conversationId = "", conversationCreatedAt = 0, turnId = "", engineSurface = false } = {}) {
    let auth = await freshAuth();
    const url = fullUrl || apiOrigin + path;
    let res = await rawSend(method, url, { auth, body, headers, surface, conversationId, conversationCreatedAt, turnId, engineSurface });

    if (res.status === 401 && auth.refresh && validJwk(auth.dpopJwk)) {
      auth = await refresh(auth);
      res = await rawSend(method, url, { auth, body, headers, surface, conversationId, conversationCreatedAt, turnId, engineSurface });
    }
    if (res.status === 403) {
      const err = await parseError("上游请求", res.clone());
      if (err.code === DEVICE_VERIFICATION) {
        // 设备没登记：用同一份身份调一次 get-session 登记后再试。
        const reg = await rawSend("GET", apiOrigin + PATH_SESSION, { auth, surface: "desktop" });
        await reg.text().catch(() => {});
        if (reg.ok) {
          res = await rawSend(method, url, { auth, body, headers, surface, conversationId, conversationCreatedAt, turnId, engineSurface });
        }
      }
    }
    return res;
  }

  // turn 生命周期（与桌面端一致）：推理请求自带 turn 头即视为登记；结束后
  // release，长流式按 45s renew——避免上游把已结束的请求长期算作在途并发
  // （429 All runs are busy）。尽力而为：通知失败不拦推理。
  async function notifyTurn(auth, turn, action) {
    try {
      const proof = await dpopProof(auth.dpopJwk, "POST", apiOrigin + PATH_TURN, auth.access);
      const res = await fetchImpl(apiOrigin + PATH_TURN, {
        method: "POST",
        headers: {
          ...clientHeaders(auth, { surface: "desktop" }),
          authorization: `DPoP ${auth.access}`,
          dpop: proof,
        },
        body: JSON.stringify({ turn, action }),
        signal: AbortSignal.timeout(5000),
      });
      await res.body?.cancel().catch(() => {});
    } catch { /* 尽力而为 */ }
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
      // rc.2043 起上游要求 conversation 为 ses_freecode_chat_<32hex> 格式（普通
      // UUID 被拒）；magpie 侧的会话亲和靠 conversation-per-request 派生稳定性
      // 不足，这里按上游格式生成。前缀缓存语义由上游按 ses_ id 维护。
      const sesId = "ses_freecode_chat_" + crypto.randomUUID().replace(/-/g, "");
      const turn = crypto.randomUUID();
      let released = false;
      // release/renew 里的账号用 getAuth() 现取——不在这里 freshAuth（send 内部
      // 已做续期，外面再刷会跟轮换竞态撞车，烧掉一次性 refresh token）。
      const turnAuth = async () => {
        try {
          const a = await getAuth();
          if (a?.access && validJwk(a.dpopJwk)) return a;
        } catch { /* 尽力而为 */ }
        return null;
      };
      const releaseTurn = () => {
        if (released) return;
        released = true;
        if (turnTimer) clearInterval(turnTimer);
        void turnAuth().then((a) => a && notifyTurn(a, turn, "release"));
      };
      let turnTimer = null;
      try {
        const res = await send(method, "", {
          url,
          body: init.body ?? null,
          headers: {
            ...headers,
            // rc.2043 桌面端 resumable + inference-progress 协议（缺了 403）。
            accept: "application/json",
            "x-freecode-desktop-funded-catalog": "1",
            "x-freecode-conversation": sesId,
            "x-freecode-conversation-created-at": String(Date.now()),
            "x-freecode-ember-fallback-v1": "1",
            "x-freecode-ember-turn-id": "msg_" + crypto.randomUUID(),
            "x-freecode-inference-progress": "1",
            "accept-encoding": "identity",
            "x-freecode-resumable": "1",
            "x-freecode-resume-id": crypto.randomUUID(),
            "x-freecode-resume-protocol": "2",
            "x-freecode-resume-created-at": String(Date.now()),
          },
          conversationId: sesId,
          conversationCreatedAt: Date.now(),
          turnId: turn,
          engineSurface: true,
        });
        // 信封拆包：content-type 为 inference-progress 时剥 queued/status 行。
        const inner = await unwrapEnvelope(res);
        if (!inner.ok) { releaseTurn(); return inner; }
        // 200：流式期间 renew（45s 间隔，与桌面端一致）；结束/取消时 release。
        turnTimer = setInterval(() => void turnAuth().then((a) => a && notifyTurn(a, turn, "renew")), 45_000);
        turnTimer.unref?.();
        const wrapped = withReleaseTrailers(inner, releaseTurn);
        return new Response(wrapped.stream, {
          status: wrapped.stream ? inner.status : inner.status,
          statusText: inner.statusText,
          headers: wrapped.headers,
        });
      } catch (err) {
        releaseTurn();
        throw err;
      }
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
