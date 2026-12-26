// DPoP（RFC 9449）：ES256 私钥与 proof 的生成/校验。
import { test } from "node:test";
import assert from "node:assert/strict";
import { generateJwk, validJwk, dpopProof, verifyProof } from "../lib/dpop.mjs";

test("JWK 生成且形态合法", async () => {
  const jwk = await generateJwk();
  assert.ok(validJwk(jwk));
  assert.equal(jwk.kty, "EC");
  assert.equal(jwk.crv, "P-256");
  assert.ok(jwk.x.length >= 40 && jwk.d.length >= 40);
  assert.ok(!validJwk({ kty: "EC", crv: "P-256", x: "short", y: "short", d: "short" }));
});

test("proof 可验证，绑定方法/URL，带 access token 时附 ath", async () => {
  const jwk = await generateJwk();
  const url = "https://api.freecode.sh/api/workspace/inference/v1/messages";
  const proof = await dpopProof(jwk, "post", url, "at-1");
  const payload = await verifyProof(proof, "POST", url);
  assert.equal(payload.htm, "POST");
  assert.equal(payload.htu, url);
  assert.ok(payload.iat > 0 && payload.jti);
  const ath = JSON.parse(Buffer.from(proof.split(".")[1], "base64url").toString("utf8")).ath;
  const expect = (await import("node:crypto")).createHash("sha256").update("at-1").digest("base64url");
  assert.equal(ath, expect);

  const noAth = await dpopProof(jwk, "POST", url, "");
  assert.equal(JSON.parse(Buffer.from(noAth.split(".")[1], "base64url").toString("utf8")).ath, undefined);

  await assert.rejects(() => verifyProof(proof, "GET", url), /proof bound to another request/);
  await assert.rejects(async () => verifyProof(proof, "POST", url + "?x=1"), /proof bound to another request/);
  const tampered = proof.split(".");
  tampered[2] = "A".repeat(tampered[2].length);
  await assert.rejects(() => verifyProof(tampered.join("."), "POST", url));
});
