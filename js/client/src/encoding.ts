import { AuthError } from "./errors.js";

export type Bytes = Uint8Array<ArrayBuffer>;

const ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
const LOOKUP = new Map([...ALPHABET].map((c, i) => [c, i]));

/** base64url without padding. */
export function b64(input: ArrayBuffer | ArrayBufferView): string {
  const bytes = input instanceof ArrayBuffer ? new Uint8Array(input) : new Uint8Array(input.buffer, input.byteOffset, input.byteLength);
  let out = "";
  let acc = 0;
  let bits = 0;
  for (const b of bytes) {
    acc = ((acc << 8) | b) & 0xffff;
    bits += 8;
    while (bits >= 6) {
      bits -= 6;
      out += ALPHABET[(acc >> bits) & 63];
    }
  }
  if (bits > 0) out += ALPHABET[(acc << (6 - bits)) & 63];
  return out;
}

/** Decodes base64url without padding. It refuses padding, other characters and non-zero trailing bits. */
export function unb64(text: string): Bytes {
  if (text.length % 4 === 1) throw new AuthError("malformed");
  const out = new Uint8Array((text.length * 6) >> 3);
  let acc = 0;
  let bits = 0;
  let at = 0;
  for (const c of text) {
    const v = LOOKUP.get(c);
    if (v === undefined) throw new AuthError("malformed");
    acc = ((acc << 6) | v) & 0xffff;
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      out[at++] = (acc >> bits) & 255;
    }
  }
  if (acc & ((1 << bits) - 1)) throw new AuthError("malformed");
  return out;
}

export const utf8 = (text: string): Bytes => new TextEncoder().encode(text) as Bytes;

export function concat(...parts: Uint8Array[]): Bytes {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let at = 0;
  for (const p of parts) {
    out.set(p, at);
    at += p.length;
  }
  return out;
}

/** `label || for each part: u32_be(len) || part` (spec 00, "Labels"). */
export function labelled(labels: readonly string[], parts: readonly Uint8Array[]): Bytes {
  const pieces: Uint8Array[] = labels.map(utf8);
  for (const p of parts) {
    const len = new Uint8Array(4);
    new DataView(len.buffer).setUint32(0, p.length);
    pieces.push(len, p);
  }
  return concat(...pieces);
}

export const random = (n: number): Bytes => crypto.getRandomValues(new Uint8Array(n));

export const hex = (bytes: Uint8Array): string => Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
