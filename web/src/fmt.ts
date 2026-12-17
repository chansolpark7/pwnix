// Formatting helpers: BigInt-safe hex, little-endian byte strings, region kinds.

export type Int = number | bigint;

export interface Missing { missing: string; reason: string }

export function isMissing(x: unknown): x is Missing {
  return typeof x === 'object' && x !== null && 'missing' in x && 'reason' in x;
}

export function big(v: Int): bigint {
  return typeof v === 'bigint' ? v : BigInt(Math.trunc(v));
}

/** 0x-prefixed lowercase hex; negative numbers as -0x.. */
export function hex(v: Int | null | undefined, pad = 0): string {
  if (v === null || v === undefined) return '';
  const b = big(v);
  const neg = b < 0n;
  let s = (neg ? -b : b).toString(16);
  if (pad && s.length < pad) s = s.padStart(pad, '0');
  return (neg ? '-0x' : '0x') + s;
}

/** Parse "0x..", decimal, or plain hex with a-f. Returns null if not a number. */
export function parseNum(s: string): bigint | null {
  const t = s.trim().replace(/_/g, '');
  if (!t) return null;
  try {
    if (/^-?0x[0-9a-f]+$/i.test(t)) return t.startsWith('-') ? -BigInt(t.slice(1)) : BigInt(t);
    if (/^-?\d+$/.test(t)) return BigInt(t);
    if (/^[0-9a-f]+$/i.test(t)) return BigInt('0x' + t);
  } catch { /* fallthrough */ }
  return null;
}

/** Little-endian hex byte string ("9510400000000000") → unsigned integer. */
export function leHex(h: string): bigint {
  let s = '';
  for (let i = h.length - 2; i >= 0; i -= 2) s += h.slice(i, i + 2);
  return s ? BigInt('0x' + s) : 0n;
}

export function hexToBytes(h: string): Uint8Array {
  const out = new Uint8Array(h.length >> 1);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(h.substr(i * 2, 2), 16);
  return out;
}

export function asciiOf(b: number): string {
  return b >= 0x20 && b < 0x7f ? String.fromCharCode(b) : '.';
}

export type CopyFmt = 'hex' | 'spaced' | 'text' | 'py';

/** Bytes as copied from a hex view: 414243 / 41 42 43 / the text column / b'\x41..'; unknown bytes ?? / ?. */
export function formatBytes(b: Uint8Array, fmt: CopyFmt, known?: Uint8Array | null): string {
  const ok = (k: number) => !known || known[k];
  const parts = Array.from(b, (x, k) => (ok(k) ? x.toString(16).padStart(2, '0') : '??'));
  return fmt === 'hex' ? parts.join('') : fmt === 'spaced' ? parts.join(' ')
    : fmt === 'text' ? Array.from(b, (x, k) => (ok(k) ? asciiOf(x) : '?')).join('')
    : "b'" + Array.from(b, (x) => '\\x' + x.toString(16).padStart(2, '0')).join('') + "'";
}

export function asciiPreview(h: string, max = 64): string {
  const b = hexToBytes(h.slice(0, max * 2));
  let s = '';
  for (const x of b) s += asciiOf(x);
  return s;
}

export function spacedHex(h: string): string {
  return h.replace(/(..)(?!$)/g, '$1 ');
}

export type Region = 'stack' | 'heap' | 'libc' | 'binary' | 'other';

export function region(kind: string | null | undefined): Region | null {
  if (!kind || kind === 'none' || kind === 'unmapped') return null;
  if (kind === 'stack' || kind === 'heap' || kind === 'libc' || kind === 'binary') return kind;
  return 'other';
}

export const REGIONS: Region[] = ['stack', 'heap', 'libc', 'binary', 'other'];

export function signedOff(v: number): string {
  return v < 0 ? '-' + hex(-v) : '+' + hex(v);
}

export function plural(n: number, w: string): string {
  return `${n} ${w}${n === 1 ? '' : 's'}`;
}
