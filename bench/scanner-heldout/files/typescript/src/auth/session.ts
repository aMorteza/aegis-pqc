import jwt, { type JwtPayload } from 'jsonwebtoken';

const SESSION_TTL = '20m';

export function issueSession(userId: string, privateKeyPem: string): string {
  return jwt.sign({ sub: userId }, privateKeyPem, { algorithm: 'RS256', expiresIn: SESSION_TTL });
}

export function readSession(token: string, publicKeyPem: string): JwtPayload {
  return jwt.verify(token, publicKeyPem, { algorithms: ['RS256', 'ES256'] }) as JwtPayload;
}

// Session cookies are opaque to the browser; never decode them client side.
export function sessionCookieName(): string {
  return 'sf_sess';
}
