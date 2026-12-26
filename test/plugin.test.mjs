// 插件层测试：入口导出纪律、双登录路线、桌面端凭据解析、端到端 loader。
// 协议层（DPoP/指纹/假上游全链路）由 vendored 测试覆盖，这里只测我们自己写的部分。

import { test } from "node:test";
import assert from "node:assert/strict";
import * as pluginModule from "../index.mjs";
import { validJwk, generateJwk } from "../lib/dpop.mjs";

const { FreecodePlugin, _internal } = pluginModule;

// 真实 P-256 密钥（WebCrypto 会做曲线点校验，随手编的坐标过不了 importKey）。
const GOOD_JWK = await generateJwk();

test("入口导出纪律：只有插件函数和 _internal", () => {
  const fns = Object.keys(pluginModule).filter((k) => k !== "_internal");
  assert.deepEqual(fns.sort(), ["FreecodePlugin"]);
});

test("插件形状：hooks 齐全、双 method、refreshLead 5 分钟", async () => {
  const hooks = await FreecodePlugin({ magpie: { options: {} } });
  assert.deepEqual(Object.keys(hooks).sort(), ["auth", "chat.headers", "config", "provider"]);
  assert.equal(hooks.auth.provider, "freecode");
  assert.equal(hooks.auth.refreshLead, 5 * 60 * 1000);
  assert.equal(hooks.auth.methods.length, 2);
  assert.equal(hooks.auth.methods[0].type, "oauth");
  assert.equal(hooks.auth.methods[1].type, "oauth");
  assert.match(hooks.auth.methods[1].label, /粘贴/);
  // 导出的每个函数都会被当插件调用：auth 上不能有多余的可调用导出。
  assert.equal(typeof hooks.auth.refresh, "function");
  assert.equal(typeof hooks.auth.loader, "function");
  assert.equal(typeof hooks.auth.usage, "function");
  assert.equal(typeof hooks.auth.checkin, "function");
});

test("config 声明：Anthropic Messages 上游 + 兜底模型表", async () => {
  const hooks = await FreecodePlugin({});
  const cfg = {};
  await hooks.config(cfg);
  const p = cfg.provider.freecode;
  assert.equal(p.npm, "@ai-sdk/anthropic");
  assert.equal(p.api, "https://api.freecode.sh/api/workspace/inference/v1");
  assert.equal(p.passthrough, true);
  for (const id of ["free", "gemini-neon", "muse-ember", "gpt-astra", "ergo"]) {
    assert.ok(p.models[id], `缺模型 ${id}`);
    assert.ok(p.models[id].limit?.context > 0);
  }
});

test("粘贴凭据：fcv3 记录解析 + 加密记录报错指引 + 垃圾输入", () => {
  const { parseDesktopCredential } = _internal;
  // 明文 fcv3: 记录
  const ok = parseDesktopCredential(`fcv3:${JSON.stringify({ refreshToken: "fc_rt_abc", dpopPrivateJwk: GOOD_JWK })}`);
  assert.equal(ok.refreshToken, "fc_rt_abc");
  assert.ok(validJwk(_internal.normalizeJwk(ok.dpopPrivateJwk)));
  // 加密记录
  const enc = parseDesktopCredential(JSON.stringify({ version: 1, protectedSessionToken: "DPAPI..." }));
  assert.equal(enc.encrypted, true);
  // 垃圾
  assert.equal(parseDesktopCredential("hello world"), null);
  assert.equal(parseDesktopCredential(""), null);
  assert.equal(parseDesktopCredential(undefined), null);
  // 缺 jwk
  assert.equal(parseDesktopCredential(`fcv3:${JSON.stringify({ refreshToken: "x" })}`), null);
});

test("粘贴登录：加密凭据给出明确指引，不发起网络请求", async () => {
  const calls = [];
  const res = await _internal.pasteAuthorize(
    JSON.stringify({ protectedSessionToken: "DPAPI" }),
    { fetchImpl: async (...args) => { calls.push(args); throw new Error("should not fetch") } },
  );
  assert.equal(res.type, "failed");
  assert.match(res.error, /加密|设备码登录/);
  assert.equal(calls.length, 0);
});

test("粘贴登录：垃圾输入直接拒绝，不发起网络请求", async () => {
  const res = await _internal.pasteAuthorize("not a credential", { fetchImpl: async () => { throw new Error("should not fetch") } });
  assert.equal(res.type, "failed");
  assert.match(res.error, /没有认出凭据/);
});

test("粘贴登录：合法凭据走 get-session 验活（mock），成功返回完整 auth", async () => {
  let sessionCalls = 0;
  const fetchImpl = async (url, init = {}) => {
    const u = String(url);
    if (u.includes("/api/auth/oauth2/token")) {
      // refresh 换 access：freshAuth 在 session 前先走这里。
      return new Response(JSON.stringify({
        access_token: "acc_real", refresh_token: "fc_rt_rotated", expires_in: 3600,
      }), { status: 200, headers: { "content-type": "application/json" } });
    }
    if (u.includes("/api/auth/get-session")) {
      sessionCalls++;
      return new Response(JSON.stringify({
        session: { clientType: "cli" },
        user: { id: "user-1", name: "灰宝", email: "grey@example.com" },
      }), { status: 200, headers: { "content-type": "application/json" } });
    }
    throw new Error(`unexpected fetch: ${u}`);
  };
  const res = await _internal.pasteAuthorize(
    `fcv3:${JSON.stringify({ refreshToken: "fc_rt_abc", dpopPrivateJwk: GOOD_JWK })}`,
    { fetchImpl },
  );
  assert.equal(res.type, "success");
  assert.equal(res.accountId, "user-1");
  assert.equal(res.email, "grey@example.com");
  // 双槽位落盘材料 + 独立设备身份
  assert.equal(res.refresh, res.access);
  assert.ok(validJwk(res.dpopJwk));
  assert.match(res.deviceSalt, /^[0-9a-f]{32}$/);
  assert.match(res.installId, /^h1_[0-9a-f]{64}$/);
  assert.equal(res.quality, "strong"); // 本机 Windows MachineGuid 可读 → strong
  assert.equal(sessionCalls, 1);
});

test("粘贴登录：get-session 失败 → 验活报错透出", async () => {
  const fetchImpl = async (url) => {
    if (String(url).includes("/api/auth/oauth2/token")) {
      return new Response(JSON.stringify({ error: "invalid_grant" }), { status: 400 });
    }
    return new Response("denied", { status: 401 });
  };
  const res = await _internal.pasteAuthorize(
    `fcv3:${JSON.stringify({ refreshToken: "fc_rt_abc", dpopPrivateJwk: GOOD_JWK })}`,
    { fetchImpl },
  );
  assert.equal(res.type, "failed");
  assert.match(res.error, /验活失败/);
});

test("models 钩子：无凭据时保留 provider.models（magpie 约定）", async () => {
  const hooks = await FreecodePlugin({});
  const cfg = {};
  await hooks.config(cfg);
  const out = await hooks.provider.models(cfg.provider.freecode, { auth: null });
  assert.ok(out.free, "应保留声明表");
});

test("clientVersion 覆盖：options.clientVersion 生效", async () => {
  const { currentClientVersion } = await import("../lib/constants.mjs");
  await FreecodePlugin({ magpie: { options: { clientVersion: "0.1.0-rc.9999" } } });
  assert.equal(currentClientVersion(), "0.1.0-rc.9999");
  await FreecodePlugin({ magpie: { options: {} } }); // 不带覆盖时不重置（进程级 pin）
});

test("chat.headers：只对本 provider 的会话注入 conversation 头", async () => {
  const hooks = await FreecodePlugin({});
  const out = { headers: {} };
  await hooks["chat.headers"]({ model: { providerID: "freecode" }, sessionID: "sess-1" }, out);
  assert.equal(out.headers["x-freecode-conversation"], "sess-1");
  assert.ok(out.headers["x-freecode-conversation-created-at"]);
  // 其他 provider 不注入
  const out2 = { headers: {} };
  await hooks["chat.headers"]({ model: { providerID: "other" }, sessionID: "sess-2" }, out2);
  assert.deepEqual(out2.headers, {});
  // 同一会话时间戳稳定（前缀缓存语义）
  const out3 = { headers: {} };
  await hooks["chat.headers"]({ model: { providerID: "freecode" }, sessionID: "sess-1" }, out3);
  assert.equal(out3.headers["x-freecode-conversation-created-at"], out.headers["x-freecode-conversation-created-at"]);
});
