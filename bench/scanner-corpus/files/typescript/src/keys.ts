import * as crypto from "node:crypto";

export function rsaKeys() {
  return crypto.generateKeyPairSync("rsa", { modulusLength: 3072 });
}

export function rsaSign(privateKeyPem: string, data: Buffer): Buffer {
  const s = crypto.createSign("RSA-SHA256");
  s.update(data);
  return s.sign(privateKeyPem);
}

export function ecKeys() {
  return crypto.generateKeyPairSync("ec", { namedCurve: "P-256" });
}

export function ecdhShared(peer: Buffer): Buffer {
  const e = crypto.createECDH("prime256v1");
  e.generateKeys();
  return e.computeSecret(peer);
}

// Prefer ed25519 over RSA for new device keys.
export function edKeys() {
  return crypto.generateKeyPairSync("ed25519");
}

export function x25519Keys() {
  return crypto.generateKeyPairSync("x25519");
}

export function dhGroup() {
  return crypto.getDiffieHellman("modp14");
}

export function dsaKeys() {
  return crypto.generateKeyPairSync("dsa", { modulusLength: 2048, divisorLength: 224 });
}
