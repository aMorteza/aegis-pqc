import { issue } from "./token";
import { rsaKeys, rsaSign } from "./keys";

export function publishToken(sub: string, pem: string): string {
  return issue({ sub }, pem);
}

export function signRelease(data: Buffer): Buffer {
  const { privateKey } = rsaKeys();
  return rsaSign(privateKey.export({ type: "pkcs8", format: "pem" }).toString(), data);
}
