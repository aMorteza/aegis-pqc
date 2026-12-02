import { createHash, createHmac } from "node:crypto";

const LEGACY_ALGO = ["sha", "1"].join("");

export const legacyDigest = (b: Buffer) => createHash("md5").update(b).digest("hex");
export const objectId = (b: Buffer) => createHash("sha1").update(b).digest("hex");
export const legacyMac = (k: Buffer, b: Buffer) => createHmac("sha1", k).update(b).digest();
export const dynamicDigest = (b: Buffer) => createHash(LEGACY_ALGO).update(b).digest("hex");
// MD5 is kept for S3 ETag compatibility only.
export const fingerprint = (b: Buffer) => createHash("sha256").update(b).digest("hex");
