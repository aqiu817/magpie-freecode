// DPoP（RFC 9449）自证：P-256 私钥（JWK）与一次性 proof。
//
// 与 Go 版网关 / 桌面端 dpopPrivateJwk 的字段一致（kty/crv/x/y/d）。
// WebCrypto 的 ECDSA 签名输出就是原始 r||s（64 字节），正好是 JWT ES256 要的格式。

import { createHash, randomUUID } from "node:crypto";

const subtle = globalThis.crypto.subtle;

function b64url(bytes) {
  return Buffer.from(bytes).toString("base64url");
}

// validJwk 校验私钥形态（与桌面端 normalizePrivateJwk / Go 版同规则）。
export function validJwk(jwk) {
  if (!jwk || jwk.kty !== "EC" || jwk.crv !== "P-256") return false;
  for (const f of [jwk.x, jwk.y, jwk.d]) {
    if (typeof f !== "string" || f.length < 40 || f.length > 90) return false;
    if (/[+/=\n ]/.test(f)) return false;
  }
  return true;
}

// generateJwk 生成新的 P-256 DPoP 私钥。
export async function generateJwk() {
  const kp = await subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
  const jwk = await subtle.exportKey("jwk", kp.privateKey);
  return { kty: "EC", crv: "P-256", x: jwk.x, y: jwk.y, d: jwk.d };
}

// dpopProof 生成一次性的 DPoP 自证头。accessToken 非空时附 ath。
export async function dpopProof(jwk, method, url, accessToken = "", nowSec = Math.floor(Date.now() / 1000)) {
  if (!validJwk(jwk)) throw new Error("invalid dpop private key");
  const header = {
    typ: "dpop+jwt",
    alg: "ES256",
    jwk: { kty: jwk.kty, crv: jwk.crv, x: jwk.x, y: jwk.y },
  };
  const payload = {
    htm: String(method).toUpperCase(),
    htu: url,
    iat: nowSec,
    jti: randomUUID(),
  };
  if (accessToken) {
    payload.ath = createHash("sha256").update(accessToken).digest("base64url");
  }
  const input = `${b64url(JSON.stringify(header))}.${b64url(JSON.stringify(payload))}`;
  const key = await subtle.importKey(
    "jwk",
    { kty: "EC", crv: "P-256", x: jwk.x, y: jwk.y, d: jwk.d, ext: true },
    { name: "ECDSA", namedCurve: "P-256" },
    false,
    ["sign"],
  );
  const sig = await subtle.sign({ name: "ECDSA", hash: "SHA-256" }, key, Buffer.from(input));
  return `${input}.${b64url(new Uint8Array(sig))}`;
}

// verifyProof 校验 proof 的签名与绑定字段（测试与离线排查用）。
export async function verifyProof(proof, method, url) {
  const parts = String(proof).split(".");
  if (parts.length !== 3) throw new Error("malformed proof");
  const header = JSON.parse(Buffer.from(parts[0], "base64url").toString("utf8"));
  if (header.typ !== "dpop+jwt" || header.alg !== "ES256" || !header.jwk) {
    throw new Error("unexpected proof header");
  }
  const payload = JSON.parse(Buffer.from(parts[1], "base64url").toString("utf8"));
  if (payload.htm !== String(method).toUpperCase() || payload.htu !== url) {
    throw new Error("proof bound to another request");
  }
  const key = await subtle.importKey(
    "jwk",
    { kty: header.jwk.kty, crv: header.jwk.crv, x: header.jwk.x, y: header.jwk.y, ext: true },
    { name: "ECDSA", namedCurve: "P-256" },
    false,
    ["verify"],
  );
  const ok = await subtle.verify(
    { name: "ECDSA", hash: "SHA-256" },
    key,
    Buffer.from(parts[2], "base64url"),
    Buffer.from(`${parts[0]}.${parts[1]}`),
  );
  if (!ok) throw new Error("proof signature invalid");
  return payload;
}
