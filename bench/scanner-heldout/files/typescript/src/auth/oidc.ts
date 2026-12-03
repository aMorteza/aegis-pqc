import * as jose from 'jose';

const ISSUER = 'https://login.storefront.example';
const JWKS = jose.createRemoteJWKSet(new URL(`${ISSUER}/.well-known/jwks.json`));

export async function verifyIdToken(idToken: string) {
  const { payload } = await jose.jwtVerify(idToken, JWKS, { issuer: ISSUER, audience: 'storefront' });
  return payload;
}

export async function signServiceToken(pkcs8: string, svc: string): Promise<string> {
  const key = await jose.importPKCS8(pkcs8, 'ES384');
  return new jose.SignJWT({ svc })
    .setProtectedHeader({ alg: 'ES384' })
    .setIssuedAt()
    .setExpirationTime('5m')
    .sign(key);
}
