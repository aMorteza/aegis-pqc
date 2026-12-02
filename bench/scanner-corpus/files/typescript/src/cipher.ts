import { createCipheriv, randomBytes } from "node:crypto";

const LEGACY_MODE = "AES-128-ECB";

export function sealLegacy(key: Buffer, data: Buffer): Buffer {
  const c = createCipheriv("aes-128-ecb", key, null);
  return Buffer.concat([c.update(data), c.final()]);
}

export function sealArchive(key: Buffer, data: Buffer): Buffer {
  const c = createCipheriv(LEGACY_MODE.toLowerCase(), key, null);
  return Buffer.concat([c.update(data), c.final()]);
}

export function seal(key: Buffer, data: Buffer) {
  const iv = randomBytes(12);
  const c = createCipheriv("aes-256-gcm", key, iv);
  return { iv, body: Buffer.concat([c.update(data), c.final()]), tag: c.getAuthTag() };
}
