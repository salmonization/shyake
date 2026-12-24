import {ipv4Of} from './address';
import {Config, federationAllows} from './config';

/** How long an instance waits for another instance (SPEC.md §10.3). */
export const OUTBOUND_TIMEOUT_MS = 15_000;

/** The longest answer an instance reads from another (SPEC.md §10.5). */
export const MAX_ANSWER = 1048576;

/** The blocks of the table of SPEC.md §10.5, as [first octets, prefix]. */
const RESERVED_V4: [number[], number][] = [
  [[0], 8],
  [[10], 8],
  [[100, 64], 10],
  [[127], 8],
  [[169, 254], 16],
  [[172, 16], 12],
  [[192, 0, 0], 24],
  [[192, 0, 2], 24],
  [[192, 88, 99], 24],
  [[192, 168], 16],
  [[198, 18], 15],
  [[198, 51, 100], 24],
  [[203, 0, 113], 24],
  [[224], 4],
  [[240], 4],
];

function toInt(o: number[]): number {
  return (
    ((o[0] << 24) | ((o[1] ?? 0) << 16) | ((o[2] ?? 0) << 8) | (o[3] ?? 0)) >>>
    0
  );
}

/** Whether an IPv4 address is reserved by SPEC.md §10.5. */
export function reservedIPv4(octets: number[]): boolean {
  const a = toInt(octets);
  return RESERVED_V4.some(([net, bits]) => {
    const mask = bits === 0 ? 0 : (~0 << (32 - bits)) >>> 0;
    return (a & mask) >>> 0 === toInt(net);
  });
}

/**
 * Whether SPEC.md §10.5 lets the instance connect to host. On Cloudflare the
 * platform resolves names and keeps Workers off private networks (D36). The
 * code refuses what it can see: an IPv4 host in a reserved block, and the
 * names that RFC 6761 keeps on loopback. `dev_allow_hosts` opens only the
 * hosts it names.
 */
export function outboundAllowed(cfg: Config, host: string): boolean {
  if (cfg.devAllowHosts.has(host)) return true;
  const name = host.replace(/:[0-9]+$/, '');
  if (name === 'localhost' || name.endsWith('.localhost')) return false;
  const v4 = ipv4Of(name);
  return v4 === null || !reservedIPv4(v4);
}

/** Whether both the federation policy and SPEC.md §10.5 allow host. */
export function mayContact(cfg: Config, host: string): boolean {
  return federationAllows(cfg, host) && outboundAllowed(cfg, host);
}

export type Answer = {status: number; body: Uint8Array} | null;

/**
 * Sends one request to another instance: HTTPS on the port of the host, no
 * redirects, 15 seconds in all. Answers null when no usable answer came.
 */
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

/** Reads a body of at most limit bytes, or answers null. */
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
