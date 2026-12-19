import { describe, expect, it } from 'vitest';
import { parseJwtToken } from '../services/jwt-parser';
import { signJwtToken, verifyJwtSignature } from '../services/signature-verifier';
import { base64UrlEncodeString } from '../utils/base64url';

describe('Cryptographic Signature Verification Engine', () => {
  it('verifies a valid HS256 token and rejects a tampered payload', async () => {
    const secret = 'test-only-hmac-secret-at-least-32-bytes!';
    const token = await signJwtToken({
      header: { alg: 'HS256', typ: 'JWT' },
      payload: { sub: 'alice', role: 'user' },
      algorithm: 'HS256',
      keyFormat: 'secret',
      keyInput: secret,
    });

    const ok = await verifyJwtSignature({
      parsed: parseJwtToken(token),
      expectedAlgorithm: 'HS256',
      keyFormat: 'secret',
      keyInput: secret,
    });
    expect(ok.status).toBe('verified');

    // Tamper payload
    const [h, , s] = token.split('.');
    const tamperedPayload = base64UrlEncodeString(JSON.stringify({ sub: 'alice', role: 'admin' }));
    const bad = await verifyJwtSignature({
      parsed: parseJwtToken(`${h}.${tamperedPayload}.${s}`),
      expectedAlgorithm: 'HS256',
      keyFormat: 'secret',
      keyInput: secret,
    });
    expect(bad.status).toBe('invalid');
  });

  it('rejects alg: none unconditionally', async () => {
    const h = base64UrlEncodeString(JSON.stringify({ alg: 'none', typ: 'JWT' }));
    const p = base64UrlEncodeString(JSON.stringify({ sub: 'attacker', role: 'admin' }));
    const res = await verifyJwtSignature({
      parsed: parseJwtToken(`${h}.${p}.`),
      expectedAlgorithm: 'HS256',
      keyFormat: 'secret',
      keyInput: 'any-secret',
    });
    expect(res.status).toBe('unsupported');
  });

  it('blocks algorithm mismatch between header and allowlist', async () => {
    const secret = 'test-secret-key-mismatch-check-123456';
    const token = await signJwtToken({
      header: { alg: 'HS256' },
      payload: { sub: 'bob' },
      algorithm: 'HS256',
      keyFormat: 'secret',
      keyInput: secret,
    });

    const res = await verifyJwtSignature({
      parsed: parseJwtToken(token),
      expectedAlgorithm: 'HS384',
      keyFormat: 'secret',
      keyInput: secret,
    });
    expect(res.status).toBe('algorithm_mismatch');
  });

  it('verifies a valid RS256 token and prevents algorithm confusion', async () => {
    const pair = await crypto.subtle.generateKey(
      {
        name: 'RSASSA-PKCS1-v1_5',
        modulusLength: 2048,
        publicExponent: new Uint8Array([1, 0, 1]),
        hash: 'SHA-256',
      },
      true,
      ['sign', 'verify']
    );
    const privJwk = await crypto.subtle.exportKey('jwk', pair.privateKey);
    const pubJwk = await crypto.subtle.exportKey('jwk', pair.publicKey);

    const token = await signJwtToken({
      header: { alg: 'RS256', kid: 'rsa-test-1' },
      payload: { sub: 'rsa-user', iss: 'https://test.local' },
      algorithm: 'RS256',
      keyFormat: 'jwk',
      keyInput: JSON.stringify(privJwk),
    });

    const verified = await verifyJwtSignature({
      parsed: parseJwtToken(token),
      expectedAlgorithm: 'RS256',
      keyFormat: 'jwk',
      keyInput: JSON.stringify(pubJwk),
    });
    expect(verified.status).toBe('verified');

    // Attempt algorithm confusion: HS256 with RSA public JWK
    const forgedHmacToken = await signJwtToken({
      header: { alg: 'HS256' },
      payload: { sub: 'evil' },
      algorithm: 'HS256',
      keyFormat: 'secret',
      keyInput: 'x',
    });
    const confused = await verifyJwtSignature({
      parsed: parseJwtToken(forgedHmacToken),
      expectedAlgorithm: 'HS256',
      keyFormat: 'jwk',
      keyInput: JSON.stringify(pubJwk),
    });
    expect(confused.status).toBe('invalid_key');
  });

  it('verifies a valid ES256 token and rejects tampered signature', async () => {
    const pair = await crypto.subtle.generateKey(
      { name: 'ECDSA', namedCurve: 'P-256' },
      true,
      ['sign', 'verify']
    );
    const privJwk = await crypto.subtle.exportKey('jwk', pair.privateKey);
    const pubJwk = await crypto.subtle.exportKey('jwk', pair.publicKey);

    const token = await signJwtToken({
      header: { alg: 'ES256' },
      payload: { sub: 'ec-user' },
      algorithm: 'ES256',
      keyFormat: 'jwk',
      keyInput: JSON.stringify(privJwk),
    });

    const ok = await verifyJwtSignature({
      parsed: parseJwtToken(token),
      expectedAlgorithm: 'ES256',
      keyFormat: 'jwk',
      keyInput: JSON.stringify(pubJwk),
    });
    expect(ok.status).toBe('verified');

    // Flip actual first byte of signature (avoiding unused trailing Base64URL padding bits)
    const parts = token.split('.');
    const sigChars = parts[2].split('');
    sigChars[0] = sigChars[0] === 'A' ? 'B' : 'A';
    const tampered = `${parts[0]}.${parts[1]}.${sigChars.join('')}`;
    const bad = await verifyJwtSignature({
      parsed: parseJwtToken(tampered),
      expectedAlgorithm: 'ES256',
      keyFormat: 'jwk',
      keyInput: JSON.stringify(pubJwk),
    });
    expect(bad.status).toBe('invalid');
  });

  it('verifies a valid PS256 (RSA-PSS) token and rejects wrong key', async () => {
    const pair = await crypto.subtle.generateKey(
      {
        name: 'RSA-PSS',
        modulusLength: 2048,
        publicExponent: new Uint8Array([1, 0, 1]),
        hash: 'SHA-256',
      },
      true,
      ['sign', 'verify']
    );
    const otherPair = await crypto.subtle.generateKey(
      {
        name: 'RSA-PSS',
        modulusLength: 2048,
        publicExponent: new Uint8Array([1, 0, 1]),
        hash: 'SHA-256',
      },
      true,
      ['sign', 'verify']
    );
    const privJwk = await crypto.subtle.exportKey('jwk', pair.privateKey);
    const pubJwk = await crypto.subtle.exportKey('jwk', pair.publicKey);
    const wrongPubJwk = await crypto.subtle.exportKey('jwk', otherPair.publicKey);

    const token = await signJwtToken({
      header: { alg: 'PS256' },
      payload: { sub: 'pss-user' },
      algorithm: 'PS256',
      keyFormat: 'jwk',
      keyInput: JSON.stringify(privJwk),
    });

    const ok = await verifyJwtSignature({
      parsed: parseJwtToken(token),
      expectedAlgorithm: 'PS256',
      keyFormat: 'jwk',
      keyInput: JSON.stringify(pubJwk),
    });
    expect(ok.status).toBe('verified');

    const bad = await verifyJwtSignature({
      parsed: parseJwtToken(token),
      expectedAlgorithm: 'PS256',
      keyFormat: 'jwk',
      keyInput: JSON.stringify(wrongPubJwk),
    });
    expect(bad.status).toBe('invalid');
  });

  it('reports unsupported algorithms accurately', async () => {
    const h = base64UrlEncodeString(JSON.stringify({ alg: 'XYZ999', typ: 'JWT' }));
    const p = base64UrlEncodeString(JSON.stringify({ sub: 'u' }));
    const res = await verifyJwtSignature({
      parsed: parseJwtToken(`${h}.${p}.sig`),
      expectedAlgorithm: 'HS256',
      keyFormat: 'secret',
      keyInput: 'secret',
    });
    expect(res.status).toBe('unsupported');
  });

  it('rejects malformed verification keys cleanly', async () => {
    const token = await signJwtToken({
      header: { alg: 'RS256' },
      payload: { sub: 'x' },
      algorithm: 'RS256',
      keyFormat: 'jwk',
      keyInput: JSON.stringify(
        await crypto.subtle.exportKey(
          'jwk',
          (
            await crypto.subtle.generateKey(
              {
                name: 'RSASSA-PKCS1-v1_5',
                modulusLength: 2048,
                publicExponent: new Uint8Array([1, 0, 1]),
                hash: 'SHA-256',
              },
              true,
              ['sign', 'verify']
            )
          ).privateKey
        )
      ),
    });

    const res = await verifyJwtSignature({
      parsed: parseJwtToken(token),
      expectedAlgorithm: 'RS256',
      keyFormat: 'pem',
      keyInput: '-----BEGIN PUBLIC KEY-----\nNOT_VALID\n-----END PUBLIC KEY-----',
    });
    expect(res.status).toBe('invalid_key');
  });
});
