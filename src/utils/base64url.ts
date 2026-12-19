const BASE64URL_REGEX = /^[A-Za-z0-9_-]*$/;

export function isValidBase64Url(input: string): boolean {
  if (!BASE64URL_REGEX.test(input)) {
    return false;
  }
  // Base64URL string length mod 4 cannot be 1
  if (input.length % 4 === 1) {
    return false;
  }
  return true;
}

export function base64UrlToBytes(input: string): Uint8Array {
  if (!isValidBase64Url(input)) {
    throw new Error('Contains invalid Base64URL characters or invalid length.');
  }
  let base64 = input.replace(/-/g, '+').replace(/_/g, '/');
  const padLen = (4 - (base64.length % 4)) % 4;
  if (padLen > 0) {
    base64 += '='.repeat(padLen);
  }

  let binary: string;
  if (typeof atob === 'function') {
    binary = atob(base64);
  } else {
    throw new Error('Base64 decoding API is not available in this environment.');
  }

  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

export function bytesToBase64Url(bytes: Uint8Array): string {
  let binary = '';
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i]);
  }
  const base64 = btoa(binary);
  return base64.replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

export function decodeUtf8Strict(bytes: Uint8Array): string {
  const decoder = new TextDecoder('utf-8', { fatal: true });
  return decoder.decode(bytes);
}

export function encodeUtf8(value: string): Uint8Array {
  const encoder = new TextEncoder();
  return encoder.encode(value);
}

export function base64UrlDecodeString(input: string): { text: string; bytes: Uint8Array } {
  const bytes = base64UrlToBytes(input);
  const text = decodeUtf8Strict(bytes);
  return { text, bytes };
}

export function base64UrlEncodeString(value: string): string {
  return bytesToBase64Url(encodeUtf8(value));
}

export function stringToArrayBuffer(value: string): ArrayBuffer {
  const bytes = encodeUtf8(value);
  return bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength) as ArrayBuffer;
}

export function bytesToArrayBuffer(bytes: Uint8Array): ArrayBuffer {
  return bytes.buffer.slice(bytes.byteOffset, bytes.byteOffset + bytes.byteLength) as ArrayBuffer;
}
