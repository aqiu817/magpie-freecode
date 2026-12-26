// 机器指纹与 Go 版网关（internal/freecode/identity.go）逐字节对齐。
import { test } from "node:test";
import assert from "node:assert/strict";
import {
  normalizeSnapshot, computeIdentity, encodeIdentity, deriveSnapshot, installIdForSalt, newSalt,
} from "../lib/identity.mjs";

// 与 Go 测试 internal/freecode/identity_test.go 的 sampleSnapshot 同一份快照。
function sampleSnapshot() {
  return normalizeSnapshot({
    cpu: { brand: "11th Gen Intel(R) Core(TM) i5-11400H @ 2.70GHz", cores: 12, manufacturer: "GenuineIntel", physicalCores: 6 },
    machineId: "f5d69801-81a8-42f3-86f6-f0a8b9d67239",
    network: { interfaceCount: 4, macAddresses: ["54:6c:eb:1a:7a:c5", "54:6c:eb:1a:7a:c5"] },
    os: { arch: "x64", distro: "Windows 10.0.26300", hostname: "Lizi", platform: "win32" },
    runtime: { arch: "x64", cpuCount: 12, memoryBucketGiB: 16, nodeVersion: "v22.20.0", platform: "win32", shell: "cmd.exe" },
    system: { manufacturer: "LENOVO", model: "82JK", serial: "PF3W2FJF", uuid: "F28DBB7C-E3A9-11EC-80F2-6C24089F4971" },
  });
}

test("snapshot 形状与桌面端/Go 版一致", () => {
  const want = '{"cpu":{"brand":"11th Gen Intel(R) Core(TM) i5-11400H @ 2.70GHz","cores":12,"manufacturer":"GenuineIntel","physicalCores":6},"machineId":"f5d69801-81a8-42f3-86f6-f0a8b9d67239","network":{"interfaceCount":4,"macAddresses":["54:6c:eb:1a:7a:c5"]},"os":{"arch":"x64","distro":"Windows 10.0.26300","hostname":"Lizi","platform":"win32"},"runtime":{"arch":"x64","cpuCount":12,"memoryBucketGiB":16,"nodeVersion":"v22.20.0","platform":"win32","shell":"cmd.exe"},"system":{"manufacturer":"LENOVO","model":"82JK","serial":"PF3W2FJF","uuid":"F28DBB7C-E3A9-11EC-80F2-6C24089F4971"}}';
  assert.equal(JSON.stringify(sampleSnapshot()), want);
});

test("指纹与 Go 版/桌面端原型一致（同一常量）", () => {
  const id = computeIdentity(sampleSnapshot());
  assert.equal(id.quality, "strong");
  assert.equal(id.fingerprint, "s8YmnQWmcjQUYaBJFI2mPHtghOdc9ZF2w3WR_YQJNLs");
  const decoded = JSON.parse(Buffer.from(encodeIdentity(id), "base64url").toString("utf8"));
  assert.equal(decoded.v, 1);
  assert.equal(decoded.f, "s8YmnQWmcjQUYaBJFI2mPHtghOdc9ZF2w3WR_YQJNLs");
  assert.equal(decoded.q, "strong");
  for (const k of ["os_machine", "hardware_uuid", "hardware_serial", "hostname", "system_shape", "mac"]) {
    assert.ok(k in decoded.c, `components 缺 ${k}`);
  }
});

test("quality: 只有 MAC 是 medium，空是 weak", () => {
  const medium = computeIdentity(normalizeSnapshot({ network: { macAddresses: ["54:6c:eb:1a:7a:c5"] } }));
  assert.equal(medium.quality, "medium");
  const weak = computeIdentity(normalizeSnapshot({}));
  assert.equal(weak.quality, "weak");
  assert.ok(!("mac" in weak.components));
});

test("按账号派生：同盐稳定、异盐不同、不丢 strong", () => {
  const base = sampleSnapshot();
  const saltA = "aaaa1111111111111111111111111111";
  const saltB = "bbbb2222222222222222222222222222";
  const a1 = computeIdentity(deriveSnapshot(base, saltA));
  const a2 = computeIdentity(deriveSnapshot(base, saltA));
  const b = computeIdentity(deriveSnapshot(base, saltB));
  const host = computeIdentity(base);
  assert.equal(a1.fingerprint, a2.fingerprint, "同盐必须稳定");
  assert.notEqual(a1.fingerprint, b.fingerprint, "不同盐必须不同");
  assert.notEqual(a1.fingerprint, host.fingerprint, "派生指纹不等于主机指纹");
  assert.equal(a1.quality, "strong");
  assert.ok(a1.components.os_machine, "派生后丢了 os_machine");
  // 派生出的 machineId 形状必须是合法 UUID
  const derived = deriveSnapshot(base, saltA);
  assert.match(derived.machineId, /^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/);
  assert.ok(derived.os.hostname.startsWith("Lizi-"));
});

test("安装号按盐派生且形状正确", () => {
  const salt = newSalt();
  const id = installIdForSalt(salt);
  assert.match(id, /^h1_[0-9a-f]{64}$/);
  assert.equal(id, installIdForSalt(salt));
  assert.notEqual(id, installIdForSalt(newSalt()));
});
