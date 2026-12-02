import jwt from "jsonwebtoken";
import { SignJWT, importPKCS8 } from "jose";

export function issue(claims: object, privateKeyPem: string): string {
  return jwt.sign(claims, privateKeyPem, { algorithm: "RS256", expiresIn: "1h" });
}

export async function issueJose(claims: Record<string, unknown>, pkcs8: string): Promise<string> {
  const key = await importPKCS8(pkcs8, "ES256");
  return new SignJWT(claims).setProtectedHeader({ alg: "ES256" }).sign(key);
}

export function check(token: string, pub: string) {
  return jwt.verify(token, pub, { algorithms: ["RS256"] });
}
