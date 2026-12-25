import {ipv4Of} from './address';
import {Config, federationAllows} from './config';

/** SPEC.md §10.3. */
export const OUTBOUND_TIMEOUT_MS = 15_000;

/** SPEC.md §10.5. */
export const MAX_ANSWER = 1048576;

function toInt(o: number[]): number {
  return ((o[0] << 24) | (o[1] << 16) | (o[2] << 8) | o[3]) >>> 0;
}

function parseCidr(cidr: string): {prefix: number; hostBits: number} {
  const [net, length] = cidr.split('/');
  const hostBits = 32 - Number(length);
  return {prefix: toInt(net.split('.').map(Number)) >>> hostBits, hostBits};
}

/** SPEC.md §10.5. */
const RESERVED_V4 = [
  '0.0.0.0/8',
  '10.0.0.0/8',
  '100.64.0.0/10',
  '127.0.0.0/8',
  '169.254.0.0/16',
  '172.16.0.0/12',
  '192.0.0.0/24',
  '192.0.2.0/24',
  '192.88.99.0/24',
  '192.168.0.0/16',
  '198.18.0.0/15',
  '198.51.100.0/24',
  '203.0.113.0/24',
  '224.0.0.0/4',
  '240.0.0.0/4',
].map(parseCidr);

/** SPEC.md §10.5. */
export function reservedIPv4(octets: number[]): boolean {
  const a = toInt(octets);
  return RESERVED_V4.some(r => a >>> r.hostBits === r.prefix);
}

/** SPEC.md §10.5 (D36), RFC 6761. */
export function outboundAllowed(cfg: Config, host: string): boolean {
  if (cfg.devAllowHosts.has(host)) return true;
  const name = host.replace(/:[0-9]+$/, '');
  if (name === 'localhost' || name.endsWith('.localhost')) return false;
  const v4 = ipv4Of(name);
  return v4 === null || !reservedIPv4(v4);
}

/** SPEC.md §10.5. */
export function mayContact(cfg: Config, host: string): boolean {
  return federationAllows(cfg, host) && outboundAllowed(cfg, host);
}

export type Answer = {status: number; body: Uint8Array} | null;

export async function contact(
  cfg: Config,
  host: string,
  path: string,
  init: {method: string; body?: string},
): Promise<Answer> {
  const scheme = cfg.devAllowHosts.has(host) ? 'http' : 'https';
  try {
    const signal = AbortSignal.timeout(OUTBOUND_TIMEOUT_MS);
    const res = await fetch(`${scheme}://${host}/_shyake/v1/${path}`, {
      method: init.method,
      body: init.body,
      headers: init.body ? {'content-type': 'application/json'} : {},
      redirect: 'manual',
      signal,
    });
    const body = await readLimited(res, MAX_ANSWER);
    if (body === null || (res.status >= 300 && res.status < 400)) return null;
    return {status: res.status, body};
  } catch {
    return null;
  }
}

export async function readLimited(
  r: Request | Response,
  limit: number,
): Promise<Uint8Array | null> {
  if (r.body === null) return new Uint8Array(0);
  const reader = r.body.getReader();
  const parts: Uint8Array[] = [];
  let n = 0;
  for (;;) {
    const {value, done} = await reader.read();
    if (done) break;
    n += value.length;
    if (n > limit) {
      await reader.cancel();
      return null;
    }
    parts.push(value);
  }
  const out = new Uint8Array(n);
  let o = 0;
  for (const p of parts) {
    out.set(p, o);
    o += p.length;
  }
  return out;
}
