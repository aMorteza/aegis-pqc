// Runs in the checkout iframe; WebCrypto only.
const subtle = globalThis.crypto.subtle;

export async function deviceKey(): Promise<CryptoKeyPair> {
  return subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, false, ['sign', 'verify']);
}

export async function legacyCardVaultKey(): Promise<CryptoKeyPair> {
  const params: RsaHashedKeyGenParams = {
    name: 'RSA-OAEP', modulusLength: 2048, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256',
  };
  return subtle.generateKey(params, false, ['encrypt', 'decrypt']);
}

export async function fingerprintDevice(bytes: Uint8Array): Promise<ArrayBuffer> {
  return subtle.digest('SHA-1', bytes);
}

export async function sharedWithPsp(ours: CryptoKey, theirs: CryptoKey): Promise<ArrayBuffer> {
  return subtle.deriveBits({ name: 'X25519', public: theirs }, ours, 256);
}

export async function signCart(key: CryptoKey, cart: Uint8Array): Promise<ArrayBuffer> {
  return subtle.sign({ name: 'Ed25519' }, key, cart);
}

export async function encryptCart(key: CryptoKey, iv: Uint8Array, cart: Uint8Array): Promise<ArrayBuffer> {
  return subtle.encrypt({ name: 'AES-GCM', iv }, key, cart);
}
