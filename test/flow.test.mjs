// 端到端（对着本地假上游）：设备登录 → 模型列表 → 带身份请求 → 403 登记自愈 → 刷新 → 用量/凭证。
import { test } from "node:test";
import assert from "node:assert/strict";
import http from "node:http";
import { verifyProof, validJwk } from "../lib/dpop.mjs";
import { FreecodeAuthPlugin } from "../lib/plugin.mjs";
import { detectIdentity, installIdForSalt } from "../lib/identity.mjs";
import { currentClientVersion as CLIENT_VERSION, currentEngineVersion as ENGINE_VERSION } from "../lib/constants.mjs";

// fakeUpstream 模拟 freecode 上游（device/token/session/catalog/messages/usage/voucher）。
function fakeUpstream() {
  const state = {
    deviceCode: "dc-1",
    userCode: "ABCD1234",
    access: "at-1",
    refresh: "rt-1",
    sessionCalls: 0,
    tokenCalls: 0,
    catalogCalls: 0,
    messagesCalls: 0,
    registered: true,
    rejectRefresh: false,
    claimed: false,
    lastInferenceHeaders: null,
    lastBody: null,
    lastDPoP: null,
  };
  const server = http.createServer(async (req, res) => {
    const url = `http://${req.headers.host}${req.url}`;
    const chunks = [];
    for await (const c of req) chunks.push(c);
    const raw = Buffer.concat(chunks).toString("utf8");
    const send = (status, body) => {
      res.writeHead(status, { "content-type": "application/json" });
      res.end(JSON.stringify(body));
    };
    const path = req.url.split("?")[0];

    const verifyDPoP = async (expectAth) => {
      const proof = req.headers.dpop;
      if (!proof) return false;
      try {
        const payload = await verifyProof(proof, req.method, url);
        if (expectAth !== undefined) {
          if (expectAth === null) { if (payload.ath) return false; }
          else if (!payload.ath) return false;
        }
        return true;
      } catch {
        return false;
      }
    };

    if (path === "/api/auth/device/code" && req.method === "POST") {
      const body = JSON.parse(raw);
      if (body.client_id !== "freecode-cli") return send(400, { code: "invalid_client" });
      return send(200, {
        device_code: state.deviceCode,
        user_code: state.userCode,
        verification_uri: "https://freecode.sh/activate",
        verification_uri_complete: "https://freecode.sh/activate?user_code=ABCD1234",
        expires_in: 900,
        interval: 1,
      });
    }

    if (path === "/api/auth/oauth2/token" && req.method === "POST") {
      state.tokenCalls++;
      const form = new URLSearchParams(raw);
      const grant = form.get("grant_type") || "";
      if (!(await verifyDPoP(null))) return send(400, { code: "invalid_dpop_proof" });
      if (grant.startsWith("urn:ietf:params:oauth:grant-type:device_code")) {
        if (form.get("device_code") !== state.deviceCode) return send(400, { code: "invalid_grant" });
        return send(200, { access_token: state.access, refresh_token: state.refresh, expires_in: 3600, token_type: "DPoP" });
      }
      if (grant === "refresh_token") {
        if (state.rejectRefresh) return send(400, { code: "invalid_grant" });
        if (form.get("refresh_token") !== state.refresh) return send(400, { code: "invalid_grant" });
        // refresh token 每次轮换
        state.access = state.access.replace(/\d+$/, (n) => String(Number(n) + 1));
        state.refresh = state.refresh.replace(/\d+$/, (n) => String(Number(n) + 1));
        return send(200, { access_token: state.access, refresh_token: state.refresh, expires_in: 3600 });
      }
      return send(400, { code: "unsupported_grant_type" });
    }

    const checkAuth = async () => {
      const auth = req.headers.authorization || "";
      if (!auth.startsWith("DPoP ")) return false;
      const token = auth.slice(5);
      if (token !== state.access) return false;
      return verifyDPoP("ath");
    };

    if (path === "/api/auth/get-session" && req.method === "GET") {
      if (!(await checkAuth())) return send(401, { code: "unauthorized" });
      state.sessionCalls++;
      state.registered = true;
      return send(200, { user: { id: "u-1", name: "Lizi", email: "lizi@example.com" } });
    }

    if (path === "/api/workspace/funded-models" && req.method === "GET") {
      if (!(await checkAuth())) return send(401, { code: "unauthorized" });
      if (req.headers["x-freecode-desktop-funded-catalog"] !== "1") return send(400, { code: "bad_request" });
      state.catalogCalls++;
      return send(200, {
        models: [
          { id: "free", label: "DeepSeek 4.1 Flash 12-14" },
          { id: "gemini-neon", label: "Gemini Helium" },
        ],
        defaultModel: "free",
        ergoVoucher: state.claimed
          ? { activeVoucher: { id: "v-1", expiresAt: "2026-12-27T00:00:00Z" } }
          : { nextClaimableVoucherId: "v-1" },
      });
    }

    if (path === "/api/workspace/usage" && req.method === "GET") {
      if (!(await checkAuth())) return send(401, { code: "unauthorized" });
      return send(200, {
        usage: {
          today: { usedRatio: 0.4, resetsAt: "2026-12-26T16:00:00Z" },
          totals: { messages: 10, tokens: 1234 },
          memberSince: "2026-12-01T00:00:00Z",
        },
      });
    }

    if (path === "/api/workspace/model-vouchers/claim" && req.method === "POST") {
      if (!(await checkAuth())) return send(401, { code: "unauthorized" });
      const body = JSON.parse(raw);
      if (body.voucherId !== "v-1") return send(400, { code: "bad_voucher" });
      state.claimed = true;
      return send(200, { modelAvailable: true, voucher: { status: "active", expiresAt: "2026-12-27T00:00:00Z" } });
    }

    if (path === "/api/workspace/inference/v1/messages" && req.method === "POST") {
      if (!(await checkAuth())) return send(401, { code: "unauthorized" });
      if (!state.registered) return send(403, { code: "device_verification_required" });
      state.messagesCalls++;
      state.lastInferenceHeaders = req.headers;
      state.lastDPoP = req.headers.dpop;
      state.lastBody = raw;
      return send(200, { id: "msg_1", type: "message", role: "assistant", content: [{ type: "text", text: "ok" }] });
    }

    send(404, { code: "not_found" });
  });
  return { server, state };
}

async function start() {
  const { server, state } = fakeUpstream();
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  const origin = `http://127.0.0.1:${server.address().port}`;
  return { server, state, origin };
}

test("设备登录 → 模型 → 推理头 → 403 登记自愈 → 刷新 → 用量/凭证", async () => {
  const { server, state, origin } = await start();
  try {
    const saved = [];
    const client = {
      auth: {
        set: async ({ body }) => { saved.push(body); },
        lock: async (_key, fn) => fn(),
      },
    };
    const hooks = await FreecodeAuthPlugin({
      client,
      apiOrigin: origin,
      authOrigin: origin,
    });

    // config：提供方用 Anthropic Messages，模型带 free 标记。
    const cfg = {};
    await hooks.config(cfg);
    const p = cfg.provider.freecode;
    assert.equal(p.npm, "@ai-sdk/anthropic");
    assert.equal(p.passthrough, true);
    assert.equal(p.api, `${origin}/api/workspace/inference/v1`);
    assert.ok(p.models.free && p.models["gemini-neon"]);

    // 登录：authorize → callback 轮询兑换。
    const method = hooks.auth.methods[0];
    assert.equal(method.type, "oauth");
    const flow = await method.authorize();
    assert.match(flow.url, /freecode\.sh\/activate/);
    assert.match(flow.instructions, /ABCD1234/);
    const result = await flow.callback();
    assert.equal(result.type, "success");
    assert.equal(result.access, "at-1");
    assert.equal(result.refresh, "rt-1");
    assert.ok(validJwk(result.dpopJwk), "回调必须持久化 DPoP 私钥");
    assert.match(result.deviceSalt, /^[0-9a-f]{32}$/);
    assert.equal(result.installId, installIdForSalt(result.deviceSalt));
    assert.equal(result.email, "lizi@example.com");
    assert.equal(result.accountId, "u-1");
    assert.equal(result.quality, "strong");
    assert.equal(state.sessionCalls, 1, "登录时应调 get-session 登记设备");

    // magpie 保存的账号对象（含插件自己的字段）。
    let auth = {
      type: "oauth",
      access: result.access,
      refresh: result.refresh,
      expires: result.expires,
      ...result,
    };
    const getAuth = async () => auth;

    // provider.models：按账号拉目录，label 当名字。
    const models = await hooks.provider.models({ models: { free: { name: "base" } } }, { auth });
    assert.deepEqual(Object.keys(models).sort(), ["free", "gemini-neon"]);
    assert.equal(models["gemini-neon"].name, "Gemini Helium");

    // chat.headers：会话亲和（同会话 created-at 稳定）。
    const out1 = { headers: {} };
    await hooks["chat.headers"]({ model: { providerID: "freecode" }, sessionID: "sess-1" }, out1);
    assert.equal(out1.headers["x-freecode-conversation"], "sess-1");
    const createdAt = out1.headers["x-freecode-conversation-created-at"];
    assert.ok(Number(createdAt) > 0);
    const out2 = { headers: {} };
    await hooks["chat.headers"]({ model: { providerID: "freecode" }, sessionID: "sess-1" }, out2);
    assert.equal(out2.headers["x-freecode-conversation-created-at"], createdAt, "同会话 created-at 应复用");

    // loader.fetch：把请求发给上游，带着按账号派生的设备身份。
    const loader = await hooks.auth.loader(getAuth);
    assert.equal(loader.baseURL, `${origin}/api/workspace/inference/v1`);
    const reqHeaders = {
      "content-type": "application/json",
      ...out1.headers,
      "x-magpie-caller-agent": "claude",
    };
    const res = await loader.fetch(`${loader.baseURL}/messages`, {
      method: "POST",
      headers: reqHeaders,
      body: JSON.stringify({ model: "free", max_tokens: 8, messages: [{ role: "user", content: "hi" }] }),
    });
    assert.equal(res.status, 200);
    const h = state.lastInferenceHeaders;
    assert.equal(h["x-freecode-version"], CLIENT_VERSION());
    // 推理请求的 UA 是桌面端引擎标识（desktop_client_required 门，2026-12-27 起）。
    assert.equal(h["user-agent"], `opencode/latest/${ENGINE_VERSION()}/cli`);
    assert.ok(h["x-freecode-account-turn"], "推理请求必须带 turn 头");
    // rc.2043 resumable 协议：conversation 必须是 ses_freecode_chat_<32hex>。
    assert.match(h["x-freecode-conversation"], /^ses_freecode_chat_[0-9a-f]{32}$/);
    assert.equal(h["x-freecode-resumable"], "1");
    assert.equal(h["x-freecode-inference-progress"], "1");
    assert.equal(h["x-freecode-surface"], "desktop");
    // rc.2043：conversation 由插件按上游格式生成（不再透传 magpie sessionID 原文）。
    assert.match(h["x-freecode-conversation"], /^ses_freecode_chat_[0-9a-f]{32}$/);
    assert.ok(h["x-freecode-conversation-created-at"]);
    assert.equal(h["x-freecode-installation"], auth.installId);
    assert.equal(h["x-magpie-caller-agent"], undefined, "magpie 的回调头不应带给上游");
    // 指纹必须是按该账号盐派生的（不是主机指纹）。
    const sent = JSON.parse(Buffer.from(h["x-freecode-machine-identity"], "base64url").toString("utf8"));
    const want = detectIdentity(auth.deviceSalt);
    assert.equal(sent.f, want.fingerprint);
    assert.equal(sent.q, "strong");
    assert.notEqual(sent.f, detectIdentity("").fingerprint, "不应是主机指纹");

    // 403 device_verification_required：自动 get-session 登记后重试成功。
    state.registered = false;
    const before = state.sessionCalls;
    const res2 = await loader.fetch(`${loader.baseURL}/messages`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ model: "free", max_tokens: 8, messages: [{ role: "user", content: "again" }] }),
    });
    assert.equal(res2.status, 200, "登记设备后应重试成功");
    assert.equal(state.sessionCalls, before + 1, "应调一次 get-session 登记");

    // auth.refresh：轮换 refresh token。
    const refreshed = await hooks.auth.refresh(auth);
    assert.equal(refreshed.refresh, "rt-2");
    assert.equal(refreshed.access, "at-2");
    assert.ok(refreshed.expires > Date.now());
    auth = { ...auth, ...refreshed };

    // token 过期时 fetch 自愈：先刷新再重试（写回账号）。
    auth = { ...auth, expires: Date.now() - 1000 };
    state.access = "at-2";
    state.refresh = "rt-2";
    const res3 = await loader.fetch(`${loader.baseURL}/messages`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ model: "free", max_tokens: 8, messages: [{ role: "user", content: "third" }] }),
    });
    assert.equal(res3.status, 200);
    assert.ok(saved.length >= 1, "自愈刷新后应写回账号");
    assert.equal(saved[saved.length - 1].access, "at-3");
    assert.equal(saved[saved.length - 1].refresh, "rt-3");
    auth = { ...auth, ...saved[saved.length - 1] };

    // refresh 失效 → signIn: "expired"（magpie 据此把账号标为需要重新登录）。
    state.rejectRefresh = true;
    await assert.rejects(
      () => hooks.auth.refresh({ ...auth, refresh: "rt-dead" }),
      (e) => e && e.signIn === "expired",
    );
    state.rejectRefresh = false;

    // usage：usedRatio → windows。
    const usage = await hooks.auth.usage(getAuth);
    assert.equal(usage.windows[0].name, "今日额度");
    assert.equal(usage.windows[0].used, 40);
    assert.match(usage.display, /1234 tokens/);

    // checkin：第一次领到，第二次 done。
    const c1 = await hooks.auth.checkin(getAuth);
    assert.equal(c1.outcome, "claimed");
    const c2 = await hooks.auth.checkin(getAuth);
    assert.equal(c2.outcome, "done");

    // 上游错误原样给 magpie（由它做故障切换/标账号）。
    state.registered = true;
    state.access = "at-wrong";
    auth = { ...auth, refresh: "", expires: Date.now() + 3600_000 };
    state.refresh = "rt-9";
    const errRes = await loader.fetch(`${loader.baseURL}/messages`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ model: "free", max_tokens: 8, messages: [] }),
    });
    assert.equal(errRes.status, 401);
    await errRes.text();
  } finally {
    await new Promise((r) => server.close(r));
  }
});
