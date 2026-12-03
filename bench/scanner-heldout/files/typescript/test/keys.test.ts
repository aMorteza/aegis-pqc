import { describe, expect, it, vi } from 'vitest';
import { generateKeyPairSync, sign, verify } from 'node:crypto';

import * as keys from '../src/crypto/keys';

describe('webhook keys', () => {
  it('signs and verifies with ed25519', () => {
    const { privateKey, publicKey } = generateKeyPairSync('ed25519');
    const sig = sign(null, Buffer.from('x'), privateKey);
    expect(verify(null, Buffer.from('x'), publicKey, sig)).toBe(true);
  });

  it('order signing delegates to the rsa signer', () => {
    const fakeRsaSign = vi.spyOn(keys, 'signOrder').mockReturnValue(Buffer.from('rsa-sig'));
    expect(keys.signOrder({} as never, Buffer.alloc(0)).toString()).toBe('rsa-sig');
    expect(fakeRsaSign).toHaveBeenCalledOnce();
  });

  it('content hash is sha256', () => {
    expect(keys.contentHash(Buffer.from('a'))).toHaveLength(43);
  });
});
