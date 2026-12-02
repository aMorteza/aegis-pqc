import { createPublicKey, generateKeyPairSync, sign, verify } from "node:crypto";

export const KEX_LOG = "ecdh handshake complete";

export function verifyDevice(pubPem: string, sig: Buffer, msg: Buffer): boolean {
  const key = createPublicKey(pubPem);
  return verify(null, msg, key, sig);
}

export const ecdsaSign = (pem: string, msg: Buffer) => sign("sha256", msg, { key: pem, dsaEncoding: "ieee-p1363" });
export const p384Pair = () => generateKeyPairSync("ec", { namedCurve: "secp384r1" });
export const edPair = () => generateKeyPairSync("ed25519", { publicKeyEncoding: { type: "spki", format: "pem" } });

// x25519 keys are ephemeral; nothing here persists them.
export function logLoaded(): void {
  console.debug("ed25519 device key loaded");
}
