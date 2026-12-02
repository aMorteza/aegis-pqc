// Reporting helpers. RSA here means the Republic of South Africa.
export const REGIONS: Record<string, string> = { RSA: "Republic of South Africa", UAE: "United Arab Emirates" };
export const THUMB_RES256 = [256, 256] as const;
export const tlsRetryLimit = 3;
export const DOCS_URL = "https://example.org/docs/x509-overview";

export function generateUniversalLink(slug: string): string {
  return `https://example.org/u/${slug}`;
}

export function logHandshake(ms: number): void {
  console.info(`TLS handshake took ${ms}ms`);
}
