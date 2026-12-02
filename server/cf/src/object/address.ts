// SPEC.md §4.1.1, §4.2, DECISIONS.md D37.

import {DecodeError} from './bytes';

/** Parsed canonical host (SPEC.md §4.1.1). */
export interface ParsedHost {
  readonly canonical: string;
  readonly name: string;
  readonly port: number | null;
  readonly isIpv4: boolean;
}

/** Parsed canonical address (SPEC.md §4.1.1). */
export interface ParsedAddress {
  readonly canonical: string;
  readonly local: string;
  readonly host: string;
  readonly parsedHost: ParsedHost;
}

function asciiLower(s: string): string {
  let out = '';
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    if (c >= 0x41 && c <= 0x5a) {
      out += String.fromCharCode(c + 0x20);
    } else {
      out += s[i]!;
    }
  }
  return out;
}

function isDigit(c: number): boolean {
  return c >= 0x30 && c <= 0x39;
}

function isLowerAlpha(c: number): boolean {
  return c >= 0x61 && c <= 0x7a;
}

function isAllDigits(s: string): boolean {
  if (s.length === 0) {
    return false;
  }
  for (let i = 0; i < s.length; i++) {
    if (!isDigit(s.charCodeAt(i))) {
      return false;
    }
  }
  return true;
}

function parseIpv4Octet(label: string): number | null {
  if (label.length === 0 || label.length > 3) {
    return null;
  }
  if (label.length > 1 && label.charCodeAt(0) === 0x30) {
    return null;
  }
  let v = 0;
  for (let i = 0; i < label.length; i++) {
    const c = label.charCodeAt(i);
    if (!isDigit(c)) {
      return null;
    }
    v = v * 10 + (c - 0x30);
  }
  return v <= 255 ? v : null;
}

function isAllowedTestIpv4(a: number, b: number): boolean {
  return (
    a === 10 ||
    a === 127 ||
    (a === 172 && b >= 16 && b <= 31) ||
    (a === 192 && b === 168)
  );
}

/**
 * Validates and parses a canonical host (SPEC.md §4.1.1, DECISIONS.md D37).
 * Rejects uppercase characters, port 443, and invalid or non-private IPv4.
 */
export function parseCanonicalHost(host: string): ParsedHost {
  if (host.length === 0 || host.length > 255) {
    throw new DecodeError('noncanonical_address');
  }
  let name = host;
  let port: number | null = null;
  const colonIdx = host.indexOf(':');
  if (colonIdx !== -1) {
    if (host.indexOf(':', colonIdx + 1) !== -1) {
      throw new DecodeError('noncanonical_address');
    }
    name = host.slice(0, colonIdx);
    const portStr = host.slice(colonIdx + 1);
    if (portStr.length === 0 || portStr.length > 5) {
      throw new DecodeError('noncanonical_address');
    }
    if (portStr.charCodeAt(0) < 0x31 || portStr.charCodeAt(0) > 0x39) {
      throw new DecodeError('noncanonical_address');
    }
    let p = 0;
    for (let i = 0; i < portStr.length; i++) {
      const c = portStr.charCodeAt(i);
      if (!isDigit(c)) {
        throw new DecodeError('noncanonical_address');
      }
      p = p * 10 + (c - 0x30);
    }
    if (p < 1 || p > 65535 || p === 443) {
      throw new DecodeError('noncanonical_address');
    }
    port = p;
  }

  if (name.length === 0) {
    throw new DecodeError('noncanonical_address');
  }
  const labels = name.split('.');
  for (const label of labels) {
    if (label.length === 0 || label.length > 63) {
      throw new DecodeError('noncanonical_address');
    }
    const first = label.charCodeAt(0);
    const last = label.charCodeAt(label.length - 1);
    if (first === 0x2d || last === 0x2d) {
      throw new DecodeError('noncanonical_address');
    }
    for (let i = 0; i < label.length; i++) {
      const c = label.charCodeAt(i);
      if (!isLowerAlpha(c) && !isDigit(c) && c !== 0x2d) {
        throw new DecodeError('noncanonical_address');
      }
    }
  }

  const lastLabel = labels[labels.length - 1]!;
  let isIpv4 = false;
  if (isAllDigits(lastLabel)) {
    if (labels.length !== 4) {
      throw new DecodeError('noncanonical_address');
    }
    const o0 = parseIpv4Octet(labels[0]!);
    const o1 = parseIpv4Octet(labels[1]!);
    const o2 = parseIpv4Octet(labels[2]!);
    const o3 = parseIpv4Octet(labels[3]!);
    if (o0 === null || o1 === null || o2 === null || o3 === null) {
      throw new DecodeError('noncanonical_address');
    }
    if (!isAllowedTestIpv4(o0, o1)) {
      throw new DecodeError('noncanonical_address');
    }
    isIpv4 = true;
  }

  return {canonical: host, name, port, isIpv4};
}

/**
 * Canonicalizes a host by ASCII-lowercasing and dropping default port 443,
 * then validates it strictly (SPEC.md §4.1.1, §4.2).
 */
export function canonicalizeHost(raw: string): ParsedHost {
  let s = asciiLower(raw);
  if (s.endsWith(':443')) {
    s = s.slice(0, -4);
  }
  return parseCanonicalHost(s);
}

/**
 * Validates and parses a canonical address (SPEC.md §4.1.1).
 * Rejects non-canonical forms such as uppercase or port 443.
 */
export function parseCanonicalAddress(addr: string): ParsedAddress {
  if (addr.length === 0 || addr.length > 255) {
    throw new DecodeError('noncanonical_address');
  }
  const atIdx = addr.indexOf('@');
  if (atIdx === -1 || addr.indexOf('@', atIdx + 1) !== -1) {
    throw new DecodeError('noncanonical_address');
  }
  const local = addr.slice(0, atIdx);
  const host = addr.slice(atIdx + 1);
  if (local.length < 4 || local.length > 32) {
    throw new DecodeError('noncanonical_address');
  }
  let hasLetter = false;
  for (let i = 0; i < local.length; i++) {
    const c = local.charCodeAt(i);
    if (isLowerAlpha(c)) {
      hasLetter = true;
    } else if (!isDigit(c) && c !== 0x5f) {
      throw new DecodeError('noncanonical_address');
    }
  }
  if (!hasLetter) {
    throw new DecodeError('noncanonical_address');
  }
  const parsedHost = parseCanonicalHost(host);
  return {canonical: addr, local, host, parsedHost};
}

/**
 * Canonicalizes an address by ASCII-lowercasing and dropping port 443,
 * then validates it strictly (SPEC.md §4.1.1, §4.2).
 */
export function canonicalizeAddress(raw: string): ParsedAddress {
  const lower = asciiLower(raw);
  const atIdx = lower.indexOf('@');
  if (atIdx === -1) {
    throw new DecodeError('noncanonical_address');
  }
  const local = lower.slice(0, atIdx);
  let host = lower.slice(atIdx + 1);
  if (host.endsWith(':443')) {
    host = host.slice(0, -4);
  }
  return parseCanonicalAddress(`${local}@${host}`);
}

/** Validates a canonical local part (SPEC.md §4.1.1). */
export function isCanonicalLocal(local: string): boolean {
  if (local.length < 4 || local.length > 32) {
    return false;
  }
  let hasLetter = false;
  for (let i = 0; i < local.length; i++) {
    const c = local.charCodeAt(i);
    if (isLowerAlpha(c)) {
      hasLetter = true;
    } else if (!isDigit(c) && c !== 0x5f) {
      return false;
    }
  }
  return hasLetter;
}

/** Validates a canonical block target: an address or a host (SPEC.md §9.5.10). */
export function parseBlockTarget(target: string): {
  kind: 'address' | 'host';
  canonical: string;
} {
  if (target.includes('@')) {
    const addr = parseCanonicalAddress(target);
    return {kind: 'address', canonical: addr.canonical};
  }
  const host = parseCanonicalHost(target);
  return {kind: 'host', canonical: host.canonical};
}
