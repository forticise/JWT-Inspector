import { describe, expect, it } from 'vitest';
import { parseJwtToken } from '../services/jwt-parser';
import { base64UrlEncodeString } from '../utils/base64url';

describe('JWT Parser Engine', () => {
  it('decodes a valid three-segment JWS with UTF-8 claims', () => {
    const h = base64UrlEncodeString(JSON.stringify({ alg: 'HS256', typ: 'JWT', kid: 'k1' }));
    const p = base64UrlEncodeString(JSON.stringify({ sub: 'user-1', name: 'José 🧪', iat: 1700000000 }));
    const parsed = parseJwtToken(`${h}.${p}.abc_123-XYZ`);

    expect(parsed.kind).toBe('jws');
    expect(parsed.errors).toHaveLength(0);
    expect(parsed.header?.alg).toBe('HS256');
    expect(parsed.header?.kid).toBe('k1');
    expect(parsed.payload?.name).toBe('José 🧪');
    expect(parsed.signatureRaw).toBe('abc_123-XYZ');
  });

  it('strips Bearer prefix and surrounding quotes safely', () => {
    const h = base64UrlEncodeString(JSON.stringify({ alg: 'HS256' }));
    const p = base64UrlEncodeString(JSON.stringify({ sub: 'quoted' }));
    const parsed = parseJwtToken(`"Bearer ${h}.${p}.sig"`);
    expect(parsed.kind).toBe('jws');
    expect(parsed.payload?.sub).toBe('quoted');
  });

  it('returns empty state for blank input', () => {
    const parsed = parseJwtToken('   ');
    expect(parsed.kind).toBe('empty');
    expect(parsed.errors).toHaveLength(0);
  });

  it('rejects malformed segment count', () => {
    const parsed = parseJwtToken('only.two');
    expect(parsed.kind).toBe('invalid');
    expect(parsed.errors[0]).toMatch(/expected 3/i);
  });

  it('rejects invalid Base64URL characters', () => {
    const parsed = parseJwtToken('invalid+chars!.eyJzdWIiOiIxIn0.sig');
    expect(parsed.kind).toBe('invalid');
    expect(parsed.errors.join(' ')).toMatch(/Base64URL/i);
  });

  it('rejects invalid JSON inside header or payload', () => {
    const badHeader = base64UrlEncodeString('{not-json');
    const goodPayload = base64UrlEncodeString('{"sub":"ok"}');
    const parsed = parseJwtToken(`${badHeader}.${goodPayload}.sig`);
    expect(parsed.kind).toBe('invalid');
    expect(parsed.errors.join(' ')).toMatch(/valid JSON/i);
  });

  it('flags empty header and payload segments', () => {
    const parsed = parseJwtToken('..sig');
    expect(parsed.kind).toBe('invalid');
    expect(parsed.errors.some((e) => /Header segment is empty/i.test(e))).toBe(true);
    expect(parsed.errors.some((e) => /Payload segment is empty/i.test(e))).toBe(true);
  });

  it('detects 5-segment compact JWE tokens cleanly without treating them as malformed JWS', () => {
    const h = base64UrlEncodeString(JSON.stringify({ alg: 'RSA-OAEP-256', enc: 'A256GCM' }));
    const parsed = parseJwtToken(`${h}.key.iv.cipher.tag`);
    expect(parsed.kind).toBe('jwe');
    expect(parsed.errors).toHaveLength(0);
    expect(parsed.jwe?.protectedHeader?.enc).toBe('A256GCM');
    expect(parsed.jwe?.ciphertextRaw).toBe('cipher');
    expect(parsed.warnings[0]).toMatch(/encrypted/i);
  });
});
