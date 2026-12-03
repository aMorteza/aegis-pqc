import * as nodeCrypto from 'node:crypto';

const ORDER_DIGEST = 'md5';
const RECEIPT_CIPHER = 'aes-128-ecb';

/** Order signatures for the warehouse integration. */
export function newOrderKeys() {
  return nodeCrypto.generateKeyPairSync('rsa', { modulusLength: 2048 });
}

export function newCourierKeys() {
  return nodeCrypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
}

export function newWebhookKeys() {
  return nodeCrypto.generateKeyPairSync('ed25519');
}

export function signOrder(privateKey: nodeCrypto.KeyObject, body: Buffer): Buffer {
  const signer = nodeCrypto.createSign('RSA-SHA256');
  signer.update(body);
  return signer.sign(privateKey);
}

export function orderEtag(body: Buffer): string {
  return nodeCrypto.createHash(ORDER_DIGEST).update(body).digest('hex');
}

export function gravatarHash(email: string): string {
  return nodeCrypto.createHash('sha1').update(email.trim().toLowerCase()).digest('hex');
}

export function contentHash(body: Buffer): string {
  return nodeCrypto.createHash('sha256').update(body).digest('base64url');
}

export function sealReceiptLegacy(key: Buffer, data: Buffer): Buffer {
  const c = nodeCrypto.createCipheriv(RECEIPT_CIPHER, key, null);
  return Buffer.concat([c.update(data), c.final()]);
}

export function sealReceipt(key: Buffer, iv: Buffer, data: Buffer) {
  const c = nodeCrypto.createCipheriv('aes-256-gcm', key, iv);
  const ct = Buffer.concat([c.update(data), c.final()]);
  return { ct, tag: c.getAuthTag() };
}

export function legacyPosHandshake(prime: Buffer) {
  const group = nodeCrypto.createDiffieHellman(prime);
  return { pub: group.generateKeys(), group };
}

export function courierShared(peer: nodeCrypto.KeyObject) {
  const { privateKey } = nodeCrypto.generateKeyPairSync('x25519');
  return nodeCrypto.diffieHellman({ privateKey, publicKey: peer });
}
