import dns from 'node:dns/promises';
import net from 'node:net';
import { isAllowedRedirectUri } from './auth-store.js';

export interface CimdClientMetadata {
  clientId: string;
  clientName: string;
  redirectUris: string[];
}

interface CacheEntry {
  value: CimdClientMetadata;
  expiresAt: number;
}

const cimdCache = new Map<string, CacheEntry>();

function isPrivateOrBlockedIp(ip: string): boolean {
  if (net.isIPv4(ip)) {
    const parts = ip.split('.').map((n) => Number.parseInt(n, 10));
    if (parts.length !== 4 || parts.some((n) => Number.isNaN(n))) return true;
    const [a, b] = parts;
    if (a === 0 || a === 10 || a === 127) return true;
    if (a === 169 && b === 254) return true; // link-local
    if (a === 172 && b >= 16 && b <= 31) return true; // RFC 1918
    if (a === 192 && b === 168) return true; // RFC 1918
    if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT
    if (a >= 224) return true; // multicast/reserved
    return false;
  }

  if (net.isIPv6(ip)) {
    const normalized = ip.toLowerCase();
    if (normalized === '::1' || normalized === '::') return true;
    if (normalized.startsWith('fc') || normalized.startsWith('fd')) return true; // ULA fc00::/7
    if (normalized.startsWith('fe8') || normalized.startsWith('fe9') || normalized.startsWith('fea') || normalized.startsWith('feb')) {
      return true; // link-local fe80::/10
    }
    if (normalized.startsWith('::ffff:')) {
      const mappedV4 = normalized.slice('::ffff:'.length);
      if (net.isIPv4(mappedV4)) {
        return isPrivateOrBlockedIp(mappedV4);
      }
    }
    return false;
  }

  return true;
}

export function isCimdClientId(clientId: string): boolean {
  try {
    const parsed = new URL(clientId);
    return parsed.protocol === 'https:' && parsed.pathname.length > 1;
  } catch {
    return false;
  }
}

export async function fetchCimdClientMetadata(clientIdUrl: string): Promise<CimdClientMetadata> {
  const cached = cimdCache.get(clientIdUrl);
  if (cached && cached.expiresAt > Date.now()) {
    return cached.value;
  }

  const parsed = new URL(clientIdUrl);
  if (parsed.protocol !== 'https:' || parsed.pathname.length <= 1) {
    throw new Error('CIMD client_id must be a valid https:// URL with a non-root path.');
  }

  const hostname = parsed.hostname;
  if (hostname === 'localhost' || hostname.endsWith('.local') || hostname.endsWith('.internal')) {
    throw new Error('CIMD hostname is not allowed.');
  }

  const resolved = await dns.lookup(hostname, { all: true });
  if (!resolved.length) {
    throw new Error('Unable to resolve CIMD hostname.');
  }
  for (const addr of resolved) {
    if (isPrivateOrBlockedIp(addr.address)) {
      throw new Error(`CIMD hostname resolved to blocked private/loopback IP (${addr.address}).`);
    }
  }

  const response = await fetch(clientIdUrl, {
    method: 'GET',
    redirect: 'error',
    headers: { Accept: 'application/json' },
    signal: AbortSignal.timeout(5000),
  });

  if (!response.ok) {
    throw new Error(`CIMD metadata fetch failed with HTTP ${response.status}.`);
  }

  const reader = response.body?.getReader();
  const chunks: Uint8Array[] = [];
  let totalBytes = 0;
  const maxBytes = 64 * 1024;

  if (reader) {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (value) {
        totalBytes += value.byteLength;
        if (totalBytes > maxBytes) {
          throw new Error('CIMD metadata document exceeds 64 KB limit.');
        }
        chunks.push(value);
      }
    }
  }

  const bodyText = Buffer.concat(chunks.map((c) => Buffer.from(c))).toString('utf8');
  const doc = JSON.parse(bodyText) as Record<string, unknown>;

  if (doc.client_id !== clientIdUrl) {
    throw new Error('CIMD metadata client_id does not match the requested URL.');
  }
  if (!Array.isArray(doc.redirect_uris) || doc.redirect_uris.length === 0) {
    throw new Error('CIMD metadata missing redirect_uris.');
  }
  const redirectUris = doc.redirect_uris.filter(
    (u): u is string => typeof u === 'string' && isAllowedRedirectUri(u),
  );
  if (redirectUris.length === 0) {
    throw new Error('CIMD metadata contains no valid redirect_uris.');
  }

  const value: CimdClientMetadata = {
    clientId: clientIdUrl,
    clientName: typeof doc.client_name === 'string' ? doc.client_name.slice(0, 120) : parsed.hostname,
    redirectUris,
  };

  cimdCache.set(clientIdUrl, { value, expiresAt: Date.now() + 10 * 60_000 });
  return value;
}
