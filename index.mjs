// magpie-freecode —— freecode.sh 接入 magpie 的供应商插件。
//
// 上游 freecode.sh 桌面端（https://freecode.sh）把免费模型以 Anthropic Messages 协议
// 下发给登录用户；认证 = OAuth device flow + DPoP 自证（ES256，RFC 9449）+ 机器指纹
// （x-freecode-machine-identity，只认 strong）。本插件在进程内完成整条链路，
// 不需要本地网关或任何子进程常驻。
//
// 协议层（lib/dpop / identity / deviceflow / client / constants）vendored 自
// 2951461586/FreeCode2API 的 magpie-plugin 参考实现（MIT，见 NOTICE），与上游 Go
// 网关同语义、指纹逐字节对齐（vendored 测试锁住常量）；在此基础上加了
// desktop-cred（桌面端明文凭据导入）与 clientVersion 运行时覆盖。
//
// 登录路线（两种并存，magpie 登录列表里各一个按钮）：
//   1. 设备码登录（主路线）：浏览器确认一次，凭据归插件自管；
//   2. 粘贴桌面端凭据（兜底）：session.json 的明文 fcv3: 记录
//      （Windows 桌面端已 DPAPI 加密，解不开，只能走路线 1）。
//
// magpie 契约：入口文件的每个导出函数都会被当成插件调用，辅助函数全部放 lib/
// （见插件开发文档「模块导出什么」）：
//   FreecodePlugin() → 供应商 `freecode`

import { PROVIDER_ID, setClientVersion, setEngineVersion } from "./lib/constants.mjs";
import { validJwk } from "./lib/dpop.mjs";
import { makeClient, newAccountIdentity } from "./lib/client.mjs";
import { FreecodeAuthPlugin } from "./lib/plugin.mjs";
import { parseDesktopCredential, normalizeJwk, describeCredential } from "./lib/desktop-cred.mjs";

const PASTE_GUIDE =
  "把 freecode 桌面端的会话凭据粘贴到这里（整段 fcv3: 记录、session.json 内容或裸 JSON 均可）。\n" +
  "桌面端凭据文件在 %LOCALAPPDATA%\\freecode\\session.json（明文记录以 fcv3: 开头，含 refreshToken 与 dpopPrivateJwk）。\n" +
  "注意：Windows 桌面端的新版凭据已加密（protectedSessionToken 非空）时插件解不开，请改用「设备码登录」。"

// 粘贴路线的凭据验活 + 组装：refresh token 单独换不出会话（DPoP 把 access token
// 绑定到私钥），所以直接用贴进来的 jwk 调一次 get-session，通了才算登录成功。
async function pasteAuthorize(code, { fetchImpl = fetch } = {}) {
  const parsed = parseDesktopCredential(code);
  if (!parsed) {
    return { type: "failed", error: "没有认出凭据：需要 fcv3: 记录或含 refreshToken + dpopPrivateJwk 的 JSON" }
  }
  if (parsed.encrypted) {
    return {
      type: "failed",
      error: "这份桌面端凭据是加密的（protectedSessionToken 非空），插件解不开——请用「设备码登录」",
    }
  }
  const jwk = normalizeJwk(parsed.dpopPrivateJwk);
  if (!jwk) {
    return { type: "failed", error: "dpopPrivateJwk 不是可用的 P-256 私钥（字段 kty/crv/x/y/d 校验失败）" }
  }
  const auth = {
    access: "",
    refresh: parsed.refreshToken,
    // 没 access token：expires 0 让 makeClient.freshAuth 立即走 refresh 现换一个。
    expires: 0,
    dpopJwk: jwk,
  };
  const api = makeClient({ getAuth: async () => auth, fetchImpl });
  let session = null;
  try {
    session = await api.session(auth);
  } catch (err) {
    return { type: "failed", error: `凭据验活失败（get-session）：${err.message || err}` }
  }
  const ident = await newAccountIdentity();
  // 落盘双槽位（magpie 只在 oauth 结果带 refresh 字段时才持久化）；材料统一成
  // 标准形态存，loader 侧 freshAuth 会先用它换真 access token。
  const material = JSON.stringify({ refreshToken: parsed.refreshToken, dpopPrivateJwk: jwk });
  return {
    type: "success",
    refresh: material,
    access: material,
    expires: 0,
    dpopJwk: jwk,
    refreshMaterial: material,
    ...ident,
    accountId: session.userId,
    email: session.email || undefined,
    name: session.name || undefined,
  }
}

async function makeFreecode() {
  // vendored 插件实例（纯工厂，无模块级可变状态；conversationCreatedAt 的会话
  // 时间表在模块级，同一宿主进程内共享正是想要的语义）。
  const inner = await FreecodeAuthPlugin({})
  return {
    config: async (cfg) => {
      cfg.provider ??= {}
      // 提供方声明交给 vendored 实现（Anthropic Messages + 兜底模型表）。
      await inner.config(cfg)
    },

    auth: {
      provider: PROVIDER_ID,
      // 上游 access token 1 小时、refresh token 每次轮换：提前 5 分钟续期。
      refreshLead: 5 * 60 * 1000,

      methods: [
        // 设备流全在 vendored plugin.mjs：申请设备码 → 浏览器确认 → 轮询兑换，
        // 成功后 newAccountIdentity 派生独立设备（盐随账号落盘）。
        { ...inner.auth.methods[0], label: "设备码登录（浏览器确认）" },
        {
          type: "oauth",
          label: "粘贴桌面端凭据（fcv3 记录）",
          async authorize(_inputs, _ctx = {}) {
            // paste 形态：url=null + instructions，让 magpie 弹输入框。
            return { instructions: PASTE_GUIDE, method: "manual" }
          },
          async callback(code, _ctx = {}) {
            return pasteAuthorize(code)
          },
        },
      ],

      // refresh：上游 refresh token 一次性轮换；vendored 实现带 invalid_grant →
      // signIn:"expired" 的判别（非凭据类失败不会误标账号）。
      refresh: inner.auth.refresh,

      loader: inner.auth.loader,

      // usage：上游 /api/workspace/usage 的今日窗口（vendored 实现拼显示）。
      usage: inner.auth.usage,

      // checkin：领当日模型凭证（ergo 等需要日凭证的模型）。
      checkin: inner.auth.checkin,
    },

    provider: {
      id: PROVIDER_ID,
      models: inner.provider.models,
    },

    // 会话亲和：同一 magpie 会话固定上游 conversation id + created-at
    // （上游按会话做前缀缓存，每条新会话多计 ~700 token 固定前置，粘住能省）。
    "chat.headers": inner["chat.headers"],
  }
}

export const FreecodePlugin = async function freecodePlugin(input = {}) {
  // 上游对过旧 x-freecode-version 直接 409 client_update_required、对推理请求的
  // 非 Desktop 引擎 UA 回 403 desktop_client_required（2026-12-27 起）：
  // options.clientVersion / options.engineVersion 都可免改码覆盖。
  const v = input?.magpie?.options?.clientVersion
  if (typeof v === "string" && v.trim()) setClientVersion(v)
  const ev = input?.magpie?.options?.engineVersion
  if (typeof ev === "string" && ev.trim()) setEngineVersion(ev)
  return makeFreecode()
}

// 仅供单测对齐的内部件；导出纪律：辅助成员收进 _internal，避免被当插件入口误调。
export const _internal = {
  parseDesktopCredential,
  normalizeJwk,
  describeCredential,
  pasteAuthorize,
  makeFreecode,
  PASTE_GUIDE,
}
