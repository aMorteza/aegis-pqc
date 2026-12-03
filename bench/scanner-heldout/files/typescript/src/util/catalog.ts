// Catalog import helpers. Nothing cryptographic lives here.
import pino from 'pino';
import md5 from 'md5';

const log = pino({ name: 'catalog' });

export interface FeedSource {
  rsaFeedId: string; // retail syndication feed id
  ecbuildChannel: 'stable' | 'nightly';
}

export const shaPrefixLength = 7; // git short sha shown in the footer

export function importFeed(src: FeedSource): void {
  log.info({ feed: src.rsaFeedId }, 'importing rsaFeed snapshot; md5sum of the archive is checked by the CDN');
  if (src.ecbuildChannel === 'nightly') {
    log.warn('ecbuild nightly feed enabled');
  }
}

export function imageCacheKey(url: string): string {
  return md5(url);
}

export const HELP = `
Usage: catalog-import [--feed rsaFeed] [--verify-md5sum]
  --verify-md5sum   compare against the supplier's MD5SUMS file
`;
