// 上游常量（与桌面端 resources/app/local/runtime.mjs 对齐）。
export const AUTH_ORIGIN = "https://auth.freecode.sh";
export const API_ORIGIN = "https://api.freecode.sh";

export const CLIENT_ID = "freecode-cli";
export const OAUTH_SCOPE = "openid profile email offline_access freecode:inference";

export const PATH_DEVICE_CODE = "/api/auth/device/code";
export const PATH_TOKEN = "/api/auth/oauth2/token";
export const PATH_SESSION = "/api/auth/get-session";
export const PATH_CATALOG = "/api/workspace/funded-models";
export const PATH_MESSAGES = "/api/workspace/inference/v1/messages";
export const PATH_USAGE = "/api/workspace/usage";
export const PATH_VOUCHER_CLAIM = "/api/workspace/model-vouchers/claim";
export const PATH_TURN = "/api/workspace/account-slots/turn";

export const GRANT_DEVICE_CODE = "urn:ietf:params:oauth:grant-type:device_code";
export const GRANT_REFRESH = "refresh_token";

// 上游按 x-freecode-version 拒旧客户端（409 client_update_required）。
// 桌面端发新版后改这里（来源 releases.freecode.sh/native/desktop/channels/rc.json）。
// 运行时可用 setClientVersion() 覆盖（插件 options.clientVersion）。
export const CLIENT_VERSION = "0.1.0-rc.2043";

// 桌面端引擎版本（opencode.exe，随 Desktop manifest 的 engineVersion；与客户端版本
// 独立演化）。推理请求的 UA 必须是 opencode/latest/<engineVersion>/cli，否则被
// desktop_client_required 门拒绝（2026-12-27 起）。
export const ENGINE_VERSION = "2.5.1";

export const PROVIDER_ID = "freecode";
export const ANTHROPIC_NPM = "@ai-sdk/anthropic";

// 上游模型目录里常见的模型（目录拉不到时作为兜底；真实列表以 /funded-models 为准）。
export const KNOWN_MODELS = {
  free: { name: "DeepSeek 4.1 Flash 12-14", limit: { context: 200000, output: 32000 }, tool_call: true, free: true },
  "gemini-neon": { name: "Gemini Helium", limit: { context: 1000000, output: 32000 }, tool_call: true, free: true },
  "muse-ember": { name: "Muse Ember 1.1", limit: { context: 200000, output: 32000 }, tool_call: true, free: true },
  "gpt-astra": { name: "GPT-6.3 Astra", limit: { context: 200000, output: 32000 }, tool_call: true, free: true },
  ergo: { name: "Ergo", limit: { context: 200000, output: 32000 }, tool_call: true, free: true },
};

export const DEFAULT_MODEL = "free";

// CLIENT_VERSION 的运行时可覆盖值（409 client_update_required 时不用改代码重装）。
let clientVersion = CLIENT_VERSION;
let engineVersion = ENGINE_VERSION;
export function currentClientVersion() {
  return clientVersion;
}
export function currentEngineVersion() {
  return engineVersion;
}
export function setClientVersion(v) {
  if (typeof v === "string" && v.trim()) clientVersion = v.trim();
  return clientVersion;
}
export function setEngineVersion(v) {
  if (typeof v === "string" && v.trim()) engineVersion = v.trim();
  return engineVersion;
}
