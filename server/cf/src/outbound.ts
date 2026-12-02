// SPEC.md §10.3, §10.4, §10.5, §11.1, §11.2, DECISIONS.md D36, D37.

import {InstanceConfig, isFederationAllowed} from './config';
import {ShyakeError} from './errors';
import {parseCanonicalHost} from './object/address';
import {checkReservedIpAddress} from './object/reserved';

/** Outbound request timeout in milliseconds (SPEC.md §10.3 step 2, §11.1 step 6). */
export const OUTBOUND_TIMEOUT_MS = 15000;

const MAX_OUTBOUND_RESPONSE_BYTES = 1024 * 1024;

/** Result of an outbound HTTP fetch attempt. */
export type OutboundFetchResult =
  | {readonly ok: true; readonly status: number; readonly body: Uint8Array}
  | {
      readonly ok: false;
      readonly reason: 'redirect' | 'network' | 'timeout' | 'too_large';
    };

/**
 * Validates whether an outbound request to host is permitted by federation
 * policy and SPEC.md §10.5 (including D36/D37 IPv4 and dev_allow_hosts rules).
 * Returns the target origin URL ("https://..." or "http://..." for dev_allow_hosts).
 */
export function resolveOutboundOrigin(
  hostStr: string,
  config: InstanceConfig,
  options?: {checkFederationPolicy?: boolean},
): string {
  let parsed;
  try {
    parsed = parseCanonicalHost(hostStr);
  } catch {
    throw new ShyakeError('federation_refused', 'Invalid remote host.');
  }

  if (options?.checkFederationPolicy !== false) {
    if (!isFederationAllowed(parsed.canonical, config)) {
      throw new ShyakeError(
        'federation_refused',
        'Federation policy refuses this host.',
      );
    }
  }

  // SPEC.md §10.5: dev_allow_hosts applies only to explicitly named hosts.
  if (config.devAllowHosts.has(parsed.canonical)) {
    return `http://${parsed.canonical}`;
  }

  // SPEC.md §10.5, D36, D37: check IPv4 hosts against the reserved table in code.
  if (parsed.isIpv4) {
    const check = checkReservedIpAddress(parsed.name);
    if (check === null || check.reserved) {
      throw new ShyakeError(
        'federation_refused',
        'Outbound connection to reserved address refused.',
      );
    }
  }

  // Defense-in-depth for local wrangler dev where localhost resolves to loopback.
  if (parsed.name === 'localhost' || parsed.name.endsWith('.localhost')) {
    throw new ShyakeError(
      'federation_refused',
      'Outbound connection to reserved address refused.',
    );
  }

  return `https://${parsed.canonical}`;
}

/**
 * Executes an outbound HTTP request with redirect: "manual", a 15-second
 * timeout, and a bounded response body read (SPEC.md §10.3, §10.5, §11.1).
 */
export async function outboundFetch(
  url: string,
  init: {
    method: 'GET' | 'POST';
    body?: string;
    headers?: Record<string, string>;
  },
  timeoutMs = OUTBOUND_TIMEOUT_MS,
): Promise<OutboundFetchResult> {
  const ac = new AbortController();
  const timer = setTimeout(() => ac.abort(), timeoutMs);
  try {
    const resp = await fetch(url, {
      method: init.method,
      headers: init.headers,
      body: init.body,
      redirect: 'manual',
      signal: ac.signal,
    });
    if (resp.status >= 300 && resp.status < 400) {
      try {
        await resp.body?.cancel();
      } catch {
        return {ok: false, reason: 'redirect'};
      }
      return {ok: false, reason: 'redirect'};
    }
    const body = await readBoundedBody(resp, MAX_OUTBOUND_RESPONSE_BYTES);
    if (body === null) {
      return {ok: false, reason: 'too_large'};
    }
    return {ok: true, status: resp.status, body};
  } catch (e) {
    if (ac.signal.aborted) {
      return {ok: false, reason: 'timeout'};
    }
    void e;
    return {ok: false, reason: 'network'};
  } finally {
    clearTimeout(timer);
  }
}

async function readBoundedBody(
  resp: Response,
  maxBytes: number,
): Promise<Uint8Array | null> {
  if (!resp.body) {
    return new Uint8Array(0);
  }
  const reader = resp.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    for (;;) {
      const {done, value} = await reader.read();
      if (done) {
        break;
      }
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel();
        return null;
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }
  const out = new Uint8Array(total);
  let offset = 0;
  for (const c of chunks) {
    out.set(c, offset);
    offset += c.byteLength;
  }
  return out;
}
