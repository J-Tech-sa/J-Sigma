// SPDX-License-Identifier: Apache-2.0
/**
 * Portable ES2023 String Encoding, Base64 / Base64-Offset & Windash Variant Helpers.
 */

const WINDASH_CHARS = ['-', '/', '\u2013', '\u2014', '\u2015'] as const;
const BASE64_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
const BASE64URL_ALPHABET = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';
const HEX_CHARS = '0123456789abcdef';

// Strictly module-private so dist/**/*.d.ts stays pure ES2023 without DOM/Node globals.
const UTF8_ENCODER = new TextEncoder();
const UTF8_DECODER = new TextDecoder('utf-8', { ignoreBOM: true });

function clampSliceBound(value: number | undefined, fallback: number, len: number): number {
  if (value === undefined) return fallback;
  const n = Number(value);
  if (Number.isNaN(n) || n <= 0) return 0;
  if (n >= len) return len;
  return Math.trunc(n);
}

function decodeMaskedBytes(bytes: Uint8Array, start: number, end: number, mask: number): string {
  let out = '';
  for (let i = start; i < end; i += 1) {
    out += String.fromCharCode(bytes[i]! & mask);
  }
  return out;
}

function encodeBase64Slice(
  bytes: Uint8Array,
  start: number,
  end: number,
  urlSafe: boolean,
): string {
  const alpha = urlSafe ? BASE64URL_ALPHABET : BASE64_ALPHABET;
  let out = '';
  let i = start;
  while (i + 2 < end) {
    const triplet = (bytes[i]! << 16) | (bytes[i + 1]! << 8) | bytes[i + 2]!;
    out +=
      alpha[(triplet >>> 18) & 0x3f]! +
      alpha[(triplet >>> 12) & 0x3f]! +
      alpha[(triplet >>> 6) & 0x3f]! +
      alpha[triplet & 0x3f]!;
    i += 3;
  }
  const rem = end - i;
  if (rem === 1) {
    const b0 = bytes[i]!;
    out += alpha[b0 >>> 2]! + alpha[(b0 & 0x03) << 4]!;
    if (!urlSafe) out += '==';
  } else if (rem === 2) {
    const b0 = bytes[i]!;
    const b1 = bytes[i + 1]!;
    out += alpha[b0 >>> 2]! + alpha[((b0 & 0x03) << 4) | (b1 >>> 4)]! + alpha[(b1 & 0x0f) << 2]!;
    if (!urlSafe) out += '=';
  }
  return out;
}

/**
 * Portable byte-view returned by {@link encodeStringWithEncoding} without requiring `@types/node`
 * runtime globals in downstream TypeScript declaration consumers.
 */
export interface EncodedByteView extends Uint8Array {
  /**
   * Decodes the byte view (or slice `[start, end)`) into a string using the specified character or binary encoding.
   */
  toString(
    encoding?:
      | 'ascii'
      | 'utf8'
      | 'utf-8'
      | 'utf16le'
      | 'utf-16le'
      | 'ucs2'
      | 'ucs-2'
      | 'base64'
      | 'base64url'
      | 'latin1'
      | 'binary'
      | 'hex',
    start?: number,
    end?: number,
  ): string;
}

class EncodedByteArray extends Uint8Array implements EncodedByteView {
  override toString(
    encoding?:
      | 'ascii'
      | 'utf8'
      | 'utf-8'
      | 'utf16le'
      | 'utf-16le'
      | 'ucs2'
      | 'ucs-2'
      | 'base64'
      | 'base64url'
      | 'latin1'
      | 'binary'
      | 'hex',
    start?: number,
    end?: number,
  ): string {
    const rawEnc = encoding === undefined ? 'utf8' : String(encoding);
    const normEnc = rawEnc.toLowerCase();
    const s = clampSliceBound(start, 0, this.length);
    const e = clampSliceBound(end, this.length, this.length);

    switch (normEnc) {
      case 'utf8':
      case 'utf-8': {
        if (e <= s) return '';
        const view = new Uint8Array(this.buffer, this.byteOffset + s, e - s);
        return UTF8_DECODER.decode(view);
      }
      case 'ascii':
        return e <= s ? '' : decodeMaskedBytes(this, s, e, 0x7f);
      case 'latin1':
      case 'binary':
        return e <= s ? '' : decodeMaskedBytes(this, s, e, 0xff);
      case 'utf16le':
      case 'utf-16le':
      case 'ucs2':
      case 'ucs-2': {
        let out = '';
        for (let i = s; i + 1 < e; i += 2) {
          out += String.fromCharCode(this[i]! | (this[i + 1]! << 8));
        }
        return out;
      }
      case 'hex': {
        let out = '';
        for (let i = s; i < e; i += 1) {
          const b = this[i]!;
          out += HEX_CHARS[b >>> 4]! + HEX_CHARS[b & 0x0f]!;
        }
        return out;
      }
      case 'base64':
        return e <= s ? '' : encodeBase64Slice(this, s, e, false);
      case 'base64url':
        return e <= s ? '' : encodeBase64Slice(this, s, e, true);
      default:
        throw new TypeError(`Unknown encoding: ${rawEnc}`);
    }
  }
}

/**
 * Encodes a string into `utf8`, `utf16le`, or `utf16be` bytes as an {@link EncodedByteView}
 * prior to Base64 or offset encoding.
 */
export function encodeStringWithEncoding(
  value: string,
  encoding: 'utf8' | 'utf16le' | 'utf16be',
): EncodedByteView {
  if (encoding === 'utf8') {
    const raw = UTF8_ENCODER.encode(value);
    return new EncodedByteArray(raw.buffer, raw.byteOffset, raw.byteLength);
  }
  const len = value.length;
  const out = new EncodedByteArray(len * 2);
  if (encoding === 'utf16le') {
    for (let i = 0; i < len; i += 1) {
      const code = value.charCodeAt(i);
      out[i * 2] = code & 0xff;
      out[i * 2 + 1] = (code >>> 8) & 0xff;
    }
    return out;
  }
  for (let i = 0; i < len; i += 1) {
    const code = value.charCodeAt(i);
    out[i * 2] = (code >>> 8) & 0xff;
    out[i * 2 + 1] = code & 0xff;
  }
  return out;
}

/**
 * Computes the three alignment-independent Base64 substring variants required by the Sigma `|base64offset` modifier.
 */
export function encodeBase64Offsets(
  value: string,
  encoding: 'utf8' | 'utf16le' | 'utf16be' = 'utf8',
): string[] {
  const bytes = encodeStringWithEncoding(value, encoding);
  if (bytes.length === 0) return [];

  const offsets: string[] = [];
  for (let offset = 0; offset < 3; offset += 1) {
    const padded = new EncodedByteArray(offset + bytes.length);
    padded.set(bytes, offset);
    const b64 = padded.toString('base64');

    const startDrop = offset === 0 ? 0 : offset === 1 ? 2 : 3;
    const mod = (offset + bytes.length) % 3;
    const endDrop = mod === 0 ? 0 : mod === 1 ? 3 : 2;

    const endIdx = b64.length - endDrop;
    if (endIdx > startDrop) {
      const slice = b64.slice(startDrop, endIdx);
      if (slice.length > 0 && !offsets.includes(slice)) {
        offsets.push(slice);
      }
    }
  }
  return offsets;
}

/**
 * Expands whitespace-separated CLI switch flags across Windows dash/slash variants for the Sigma `|windash` modifier.
 */
export function expandWindashVariants(value: string): string[] {
  const switchPositions: number[] = [];
  for (let i = 0; i < value.length; i += 1) {
    const ch = value[i]!;
    if ((ch === '-' || ch === '/') && (i === 0 || /\s/.test(value[i - 1]!))) {
      switchPositions.push(i);
    }
  }
  if (switchPositions.length === 0) return [value];

  if (switchPositions.length <= 2) {
    let variants: string[] = [value];
    for (const pos of switchPositions) {
      const nextVariants: string[] = [];
      for (const v of variants) {
        for (const dash of WINDASH_CHARS) {
          nextVariants.push(v.slice(0, pos) + dash + v.slice(pos + 1));
        }
      }
      variants = nextVariants;
    }
    return variants;
  }

  return WINDASH_CHARS.map((dash) => {
    const chars = value.split('');
    for (const pos of switchPositions) {
      chars[pos] = dash;
    }
    return chars.join('');
  });
}
