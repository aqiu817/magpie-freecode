# Changelog

## 0.2.0 (2026-12-28)

- **修复推理端点 403 `desktop_client_required`**（上游 12-27/12-28 两道新门）：
  - 推理请求 UA 改用桌面端引擎标识 `opencode/latest/<engineVersion>/cli`（engine 2.5.1）；
  - 推理请求带 `x-freecode-account-turn`（桌面端 turn 生命周期头）：流式期间 45s renew、
    结束/取消时 release（`/api/workspace/account-slots/turn`），避免上游把已结束请求
    算作在途并发（429 All runs are busy）；
  - **rc.2043 resumable 协议**：`x-freecode-conversation` 改为 `ses_freecode_chat_<32hex>`
    格式（普通 UUID 被拒）；带 `x-freecode-resumable/resume-id/resume-protocol/resume-created-at/
    inference-progress/ember-fallback-v1/ember-turn-id` 头；`accept-encoding: identity`；
  - **信封拆包**：推理响应改为 `application/vnd.freecode.inference-progress` 信封行格式
    （若干 `{"queued":…}` 行 + 一行 `{"status":N,"headers":[…]}`，之后才是真正 SSE），
    插件拆包后向 magpie 暴露内层 status/headers/body；
  - CLIENT_VERSION 升 `0.1.0-rc.2043`；新增 `options.engineVersion` 覆盖。
- 真机验证：provider test 200（1.8s）+ quota 卡正常。

## 0.1.0 (2026-12-26)

- 首版：freecode.sh 接入 magpie。
- 登录双路线：设备码（OAuth device flow）+ 粘贴桌面端明文凭据（fcv3: 记录）。
- DPoP 自证（ES256/P-256，WebCrypto）+ 每账号独立设备身份（盐派生指纹/安装号）。
- 401 刷新重试（refresh 一次性轮换、按账号锁）+ 403 设备登记自愈。
- 实时模型目录 + 兜底表；usage 卡片 + 每日凭证签到；会话亲和（conversation id）。
- 协议层 vendored 自 FreeCode2API magpie-plugin 参考实现（MIT）。
- options.clientVersion 运行时覆盖上游强更门。
