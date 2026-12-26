# Changelog

## 0.1.0 (2026-12-26)

- 首版：freecode.sh 接入 magpie。
- 登录双路线：设备码（OAuth device flow）+ 粘贴桌面端明文凭据（fcv3: 记录）。
- DPoP 自证（ES256/P-256，WebCrypto）+ 每账号独立设备身份（盐派生指纹/安装号）。
- 401 刷新重试（refresh 一次性轮换、按账号锁）+ 403 设备登记自愈。
- 实时模型目录 + 兜底表；usage 卡片 + 每日凭证签到；会话亲和（conversation id）。
- 协议层 vendored 自 FreeCode2API magpie-plugin 参考实现（MIT）。
- options.clientVersion 运行时覆盖上游强更门。
