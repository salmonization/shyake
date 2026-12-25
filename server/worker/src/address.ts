const labelRe = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const localRe = /^[a-z0-9_]{4,32}$/;
const portRe = /^[1-9][0-9]{0,4}$/;
const decimalRe = /^(?:0|[1-9][0-9]{0,2})$/;

/** SPEC.md §4.1.1 (D37). */
function allowedIPv4(o: number[]): boolean {
  return (
    o[0] === 10 ||
    o[0] === 127 ||
    (o[0] === 172 && o[1] >= 16 && o[1] <= 31) ||
    (o[0] === 192 && o[1] === 168)
  );
}

export function ipv4Of(name: string): number[] | null {
  const labels = name.split('.');
  if (!/^[0-9]+$/.test(labels[labels.length - 1])) return null;
  return labels.map(Number);
}

function isName(name: string): boolean {
  const labels = name.split('.');
  if (!labels.every(l => labelRe.test(l))) return false;
  const v4 = ipv4Of(name);
  if (v4 === null) return true;
  return (
    labels.length === 4 &&
    labels.every(l => decimalRe.test(l)) &&
    v4.every(o => o <= 255) &&
    allowedIPv4(v4)
  );
}

/** SPEC.md §4.1.1. */
export function isHost(s: string): boolean {
  if (s.length > 250) return false;
  const i = s.indexOf(':');
  if (i < 0) return isName(s);
  const port = s.slice(i + 1);
  if (!portRe.test(port)) return false;
  const p = Number(port);
  return p <= 65535 && p !== 443 && isName(s.slice(0, i));
}

/** SPEC.md §4.1.1. */
export function isAddress(s: string): boolean {
  if (s.length > 255) return false;
  const i = s.indexOf('@');
  if (i < 0) return false;
  const local = s.slice(0, i);
  return localRe.test(local) && /[a-z]/.test(local) && isHost(s.slice(i + 1));
}

export function canonicalHost(s: string): string | null {
  let h = asciiLower(s);
  if (h.endsWith(':443')) h = h.slice(0, -4);
  return isHost(h) ? h : null;
}

export function canonicalAddress(s: string): string | null {
  const i = s.indexOf('@');
  if (i < 0) return null;
  const host = canonicalHost(s.slice(i + 1));
  if (host === null) return null;
  const a = asciiLower(s.slice(0, i)) + '@' + host;
  return isAddress(a) ? a : null;
}

export function asciiLower(s: string): string {
  return s.replace(/[A-Z]+/g, c => c.toLowerCase());
}

export function hostOf(address: string): string {
  return address.slice(address.indexOf('@') + 1);
}
