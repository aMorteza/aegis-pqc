import * as https from "node:https";
import * as tls from "node:tls";
import { readFileSync } from "node:fs";
import { X509Certificate } from "node:crypto";

export function server(handler: (req: unknown, res: unknown) => void) {
  return https.createServer(
    { key: readFileSync("server.key"), cert: readFileSync("server.crt"), minVersion: "TLSv1.2" },
    handler,
  );
}

export function connect(host: string) {
  return tls.connect({ host, port: 443, servername: host });
}

export function leafSubject(pem: string): string {
  const c = new X509Certificate(pem);
  return c.subject;
}
