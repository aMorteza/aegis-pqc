import { readFileSync } from 'node:fs';
import https from 'node:https';
import tls from 'node:tls';
import { X509Certificate } from 'node:crypto';
import forge from 'node-forge';

import { signWarehouseOrder, newOrderKeys } from '../crypto';

const cert = readFileSync(process.env.TLS_CERT ?? '/etc/storefront/tls.crt');
const key = readFileSync(process.env.TLS_KEY ?? '/etc/storefront/tls.key');

export function startServer(handler: Parameters<typeof https.createServer>[1]) {
  return https.createServer(
    {
      cert,
      key,
      minVersion: 'TLSv1.2',
      ecdhCurve: 'X25519MLKEM768:X25519:P-256',
    },
    handler,
  );
}

export function upstreamContext() {
  return tls.createSecureContext({ ca: readFileSync('/etc/storefront/upstream-ca.pem') });
}

export function certExpiry(pem: string): string {
  return new X509Certificate(pem).validTo;
}

export function legacyPartnerSubject(pem: string): string {
  return forge.pki.certificateFromPem(pem).subject.getField('CN').value;
}

export function warehouseSmokeTest(): Buffer {
  const { privateKey } = newOrderKeys();
  return signWarehouseOrder(privateKey, Buffer.from('ping'));
}
