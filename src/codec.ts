/** Decoding helpers for base64 x402 headers carrying UTF-8 JSON. */

export class DecodeError extends Error {}

const BASE64 = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;
const BASE64URL = /^[A-Za-z0-9_-]+={0,2}$/;

export function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

/**
 * Decodes a base64 (or base64url) header value into JSON.
 * Accepts either the raw header value or a full `PAYMENT-REQUIRED: ...` line.
 */
export function decodeHeaderJson(input: string, headerName?: string): unknown {
  let value = input.trim();
  if (headerName) {
    const prefix = new RegExp('^' + headerName + '\\s*:\\s*', 'i');
    value = value.replace(prefix, '').trim();
  }
  value = value.replace(/^["']|["']$/g, '');
  if (value === '') throw new DecodeError('Header value is empty');
  let normalized = value;
  if (!BASE64.test(value)) {
    if (!BASE64URL.test(value)) throw new DecodeError('Header value is not base64');
    normalized = value.replace(/-/g, '+').replace(/_/g, '/');
    normalized += '='.repeat((4 - (normalized.length % 4)) % 4);
  }
  const bytes = Buffer.from(normalized, 'base64');
  let text: string;
  try {
    text = new TextDecoder('utf-8', { fatal: true }).decode(bytes);
  } catch {
    throw new DecodeError('Header value is not valid UTF-8');
  }
  try {
    return JSON.parse(text);
  } catch {
    throw new DecodeError('Header value is not JSON');
  }
}

export function encodeHeaderJson(value: unknown): string {
  return Buffer.from(JSON.stringify(value), 'utf8').toString('base64');
}
