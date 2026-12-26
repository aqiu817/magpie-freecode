// magpie / OpenCode 提供方插件：freecode.sh（设备流登录 + DPoP + 按账号设备身份）。
//
// 插件只管三件事：登录一个账号、列出它的模型、把每次请求发给上游。
// 多账号、故障切换、用量卡片、路由策略、协议翻译（Claude Code / Codex / Gemini CLI /
// OpenCode 都可以用）都由 magpie 自己处理。

import {
  API_ORIGIN, AUTH_ORIGIN, DEFAULT_MODEL, KNOWN_MODELS,
  PATH_SESSION, PROVIDER_ID, ANTHROPIC_NPM, currentClientVersion, setClientVersion,
} from "./constants.mjs";
import { generateJwk, validJwk } from "./dpop.mjs";
import { parseError, pollDeviceToken, refreshAccessToken, startDeviceFlow, UpstreamError } from "./deviceflow.mjs";
import { clientHeaders, makeClient, newAccountIdentity } from "./client.mjs";
import { detectIdentity, hostTimezone, installIdForSalt, nodeArch, nodePlatform, deviceLabel, newSalt } from "./identity.mjs";

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// conversationCreatedAt 记住每个会话首次出现的时间（上游用它算前缀缓存），
// 同一个 magpie 宿主进程里按 sessionID 稳定即可。
const conversationCreatedAt = new Map();
function createdAtFor(sessionId) {
  if (!sessionId) return Date.now();
  let ts = conversationCreatedAt.get(sessionId);
  if (!ts) {
    ts = Date.now();
    if (conversationCreatedAt.size > 4096) conversationCreatedAt.clear();
    conversationCreatedAt.set(sessionId, ts);
  }
  return ts;
}

// pluginConfig 是 config 钩子里声明的提供方（npm 决定上游协议：Anthropic Messages）。
export function providerConfig(apiOrigin = API_ORIGIN) {
  const models = {};
  for (const [id, m] of Object.entries(KNOWN_MODELS)) {
    models[id] = {
      name: m.name,
      limit: m.limit,
      tool_call: m.tool_call !== false,
      free: m.free !== false,
      // 上游是 Anthropic Messages：magpie 会把任何 agent 的请求翻译成它。
      provider: { npm: ANTHROPIC_NPM },
    };
  }
  return {
    name: "FreeCode",
    npm: ANTHROPIC_NPM,
    api: `${apiOrigin}/api/workspace/inference/v1`,
    // 已经是 Anthropic 协议的 agent（Claude Code）要求体/头原样送到上游。
    passthrough: true,
    models,
  };
}

function errorText(err) {
  if (!err) return "unknown error";
  if (err instanceof UpstreamError) return `${err.message}${err.upstreamMessage ? `: ${err.upstreamMessage}` : ""}`;
  return err.message || String(err);
}

// FreecodeAuthPlugin 是插件本体（OpenCode v1 形状：返回 hooks）。
export const FreecodeAuthPlugin = async (input = {}) => {
  const client = input?.client;
  // 默认走全局 fetch 与真实上游；测试可注入 fetch / apiOrigin / authOrigin。
  const fetchImpl = input?.fetch || ((...args) => fetch(...args));
  const apiOrigin = input?.apiOrigin || API_ORIGIN;
  const authOrigin = input?.authOrigin || AUTH_ORIGIN;
  // 上游对过旧版本直接 409（free-pi 同款强更门）：插件 options.clientVersion 可
  // 免改码覆盖；setClientVersion 是全局副作用，工厂每次调用重设一次即可。
  setClientVersion(input?.magpie?.options?.clientVersion || input?.clientVersion);

  // saveAuth 在 fetch 里自愈刷新后把新凭据写回账号（magpie 的 client.auth.set）。
  const saveAuth = async (next) => {
    try {
      await client?.auth?.set?.({ path: { id: PROVIDER_ID }, body: next });
    } catch { /* 写不回也不致命：下次请求会用 auth.refresh 再刷 */ }
  };
  const withLock = async (key, fn) => {
    const lockFn = client?.auth?.lock;
    if (typeof lockFn === "function") {
      try {
        return await lockFn.call(client.auth, key, fn);
      } catch { /* 回落到无锁 */ }
    }
    return fn();
  };

  const clientFor = (getAuth) => makeClient({
    getAuth,
    saveAuth,
    lock: withLock,
    fetchImpl,
    authOrigin, apiOrigin,
  });

  return {
    // --- 提供方与模型 ---
    config: async (cfg) => {
      cfg.provider ??= {};
      cfg.provider[PROVIDER_ID] ??= providerConfig(apiOrigin);
    },

    // --- 登录 / 凭据 / 请求 ---
    auth: {
      provider: PROVIDER_ID,
      // 提前 5 分钟续期（上游 access token 1 小时，且 refresh token 每次轮换一次）。
      refreshLead: 5 * 60 * 1000,

      methods: [
        {
          type: "oauth",
          label: "Sign in with freecode.sh",
          async authorize(_inputs, { signal } = {}) {
            const jwk = await generateJwk();
            const baseHeaders = clientHeaders({
              deviceSalt: "",
              timezone: hostTimezone(),
              platform: nodePlatform(),
              arch: nodeArch(),
              deviceLabel: deviceLabel(nodePlatform()),
            });
            delete baseHeaders.authorization;
            delete baseHeaders.dpop;
            delete baseHeaders["x-freecode-machine-identity"];
            let flow;
            try {
              flow = await startDeviceFlow({
                fetchImpl,
                authOrigin, apiOrigin: apiOrigin,
                headers: baseHeaders,
              });
            } catch (err) {
              return { type: "failed", error: `拿不到设备码：${errorText(err)}` };
            }
            return {
              url: flow.verificationUriComplete || flow.verificationUri,
              instructions: `在打开的页面里确认设备码 ${flow.userCode}（浏览器里登录 freecode.sh 后点确认即可）。`,
              method: "auto",
              async callback() {
                const deadline = Date.now() + flow.expiresIn * 1000;
                while (Date.now() < deadline) {
                  if (signal?.aborted) return { type: "failed", error: "登录已取消" };
                  let tok = null;
                  try {
                    tok = await pollDeviceToken(flow.deviceCode, jwk, {
                      fetchImpl,
                      authOrigin,
                      headers: baseHeaders,
                    });
                  } catch (err) {
                    return { type: "failed", error: `兑换失败：${errorText(err)}` };
                  }
                  if (tok) {
                    // 新账号 = 新设备：独立设备盐 / 派生指纹 / 派生安装号。
                    const ident = await newAccountIdentity();
                    const auth = {
                      access: tok.accessToken,
                      refresh: tok.refreshToken,
                      expires: tok.expiresAt,
                      dpopJwk: jwk,
                      ...ident,
                    };
                    let session = null;
                    try {
                      session = await clientFor(async () => auth).session(auth);
                    } catch { /* 拿不到用户信息也能用，只是账号名退化成 userId */ }
                    return {
                      type: "success",
                      refresh: auth.refresh,
                      access: auth.access,
                      expires: auth.expires,
                      dpopJwk: auth.dpopJwk,
                      deviceSalt: auth.deviceSalt,
                      installId: auth.installId,
                      timezone: auth.timezone,
                      platform: auth.platform,
                      arch: auth.arch,
                      deviceLabel: auth.deviceLabel,
                      fingerprint: auth.fingerprint,
                      quality: auth.quality,
                      accountId: session?.userId || session?.email || undefined,
                      email: session?.email || undefined,
                      name: session?.name || undefined,
                    };
                  }
                  await sleep(Math.max(2, flow.interval) * 1000);
                }
                return { type: "failed", error: "设备码过期了，请重新登录一次" };
              },
            };
          },
        },
      ],

      // refresh：magpie 保证同一账号一次只续期一个，结果会合并进账号记录。
      async refresh(auth) {
        if (!auth?.refresh || !validJwk(auth.dpopJwk)) return undefined;
        try {
          const tok = await refreshAccessToken(auth.refresh, auth.dpopJwk, {
            fetchImpl,
            authOrigin,
          });
          return { access: tok.accessToken, refresh: tok.refreshToken, expires: tok.expiresAt };
        } catch (err) {
          const code = err?.code || "";
          if (code === "invalid_grant" || err?.status === 401) {
            throw Object.assign(new Error("freecode.sh 拒绝了这次登录（refresh token 失效）"), { signIn: "expired" });
          }
          throw err;
        }
      },

      // loader：每次请求前由 magpie 调；返回 baseURL + fetch。
      async loader(getAuth) {
        const api = clientFor(getAuth);
        return {
          baseURL: `${apiOrigin}/api/workspace/inference/v1`,
          fetch: (url, init) => api.inference(url, init),
        };
      },

      // usage：账号当日用量（上游 /api/workspace/usage）。
      async usage(getAuth) {
        try {
          const api = clientFor(getAuth);
          const u = await api.usage();
          const today = u.today || {};
          const totals = u.totals || {};
          const windows = [];
          if (typeof today.usedRatio === "number" && Number.isFinite(today.usedRatio)) {
            windows.push({
              name: "今日额度",
              used: Math.round(today.usedRatio * 100),
              resetsAt: today.resetsAt || undefined,
              span: 24 * 3600,
            });
          }
          const display = totals.tokens != null
            ? `${totals.tokens} tokens · ${totals.messages ?? 0} 条消息`
            : undefined;
          return {
            plan: "FreeCode",
            user: u.memberSince ? undefined : undefined,
            display,
            windows,
          };
        } catch (err) {
          return { error: `读取用量失败：${errorText(err)}`, windows: [] };
        }
      },

      // checkin：领当日模型凭证（上游 /api/workspace/model-vouchers/claim）。
      async checkin(getAuth) {
        try {
          const api = clientFor(getAuth);
          const catalog = await api.fundedModels();
          const voucher = catalog.ergoVoucher || {};
          if (voucher.activeVoucher) return { outcome: "done" };
          const voucherId = voucher.nextClaimableVoucherId;
          if (!voucherId) return { outcome: "inactive", message: "当前没有可领的模型凭证" };
          const res = await api.claimVoucher(voucherId);
          if (!res.ok) return { outcome: res.status === 409 ? "done" : "inactive" };
          const v = res.voucher || {};
          if (v.status && v.status !== "active") return { outcome: "done" };
          return {
            outcome: "claimed",
            message: v.expiresAt ? `有效期至 ${v.expiresAt}` : undefined,
          };
        } catch (err) {
          return { outcome: "inactive", message: errorText(err) };
        }
      },
    },

    // --- 每个账号的模型列表（目录随账号变） ---
    provider: {
      id: PROVIDER_ID,
      async models(provider, { auth } = {}) {
        if (!auth?.refresh || !validJwk(auth.dpopJwk)) return provider.models;
        try {
          const api = clientFor(async () => auth);
          const catalog = await api.fundedModels();
          const base = provider.models[DEFAULT_MODEL] || provider.models[Object.keys(provider.models)[0]] || {};
          const out = {};
          for (const m of catalog.models) {
            if (!m?.id) continue;
            out[m.id] = { ...base, id: m.id, name: m.label || m.id };
          }
          return Object.keys(out).length ? out : provider.models;
        } catch {
          return provider.models; // 拉不到就保留上次的列表（magpie 也认这个信号）
        }
      },
    },

    // --- 会话亲和：同一 magpie 会话固定上游 conversation id + created-at ---
    "chat.headers": async (input, output) => {
      if (input?.model?.providerID !== PROVIDER_ID) return;
      const sessionId = input.sessionID;
      if (!sessionId) return;
      output.headers["x-freecode-conversation"] = sessionId;
      output.headers["x-freecode-conversation-created-at"] = String(createdAtFor(sessionId));
    },
  };
};

// 插件内部件（测试用；不要从入口再导出函数）。
export const _internal = {
  providerConfig,
  createdAtFor,
  clientHeaders,
  detectIdentity,
  installIdForSalt,
  newSalt,
  refreshAccessToken,
  parseError,
  currentClientVersion,
  setClientVersion,
  PATH_SESSION,
};
