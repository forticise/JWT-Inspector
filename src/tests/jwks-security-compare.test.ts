import { describe, expect, it } from 'vitest';
import { findKeysByKid, parseJwksJson } from '../services/jwks-service';
import { analyzeJwtSecurity } from '../services/security-analyzer';
import { DEFAULT_CLAIM_CONFIG, validateClaims } from '../services/claim-validator';
import { parseJwtToken } from '../services/jwt-parser';
import { compareJwtTokens } from '../services/token-comparator';
import { base64UrlEncodeString } from '../utils/base64url';

describe('JWKS Inspector Service', () => {
  it('parses valid JWKS and detects duplicate kid ambiguity', () => {
    const jwks = parseJwksJson(
      JSON.stringify({
        keys: [
          { kty: 'EC', crv: 'P-256', x: 'abc', y: 'def', kid: 'dup-1', alg: 'ES256', use: 'sig' },
          { kty: 'EC', crv: 'P-256', x: 'ghi', y: 'jkl', kid: 'dup-1', alg: 'ES256', use: 'sig' },
        ],
      })
    );
    expect(jwks.valid).toBe(true);
    expect(jwks.warnings.some((w) => /Ambiguous JWKS/i.test(w))).toBe(true);
    const lookup = findKeysByKid(jwks, 'dup-1');
    expect(lookup.ambiguous).toBe(true);
    expect(lookup.matches).toHaveLength(2);
  });

  it('strips private key parameters from exposed JWKS objects', () => {
    const jwks = parseJwksJson(
      JSON.stringify({
        keys: [{ kty: 'EC', crv: 'P-256', x: 'abc', y: 'def', d: 'SUPER_SECRET_D', kid: 'priv-test' }],
      })
    );
    expect(jwks.keys[0].hasPrivateMaterial).toBe(true);
    expect('d' in jwks.keys[0].jwk).toBe(false);
    expect(jwks.warnings.length).toBeGreaterThan(0);
  });
});

describe('Security Analyzer', () => {
  it('detects sensitive claim names without leaking claim values', () => {
    const h = base64UrlEncodeString(JSON.stringify({ alg: 'none', jku: 'http://evil.test/jwks', crit: ['x-foo'] }));
    const secretValue = 'TOP_SECRET_VALUE_MUST_NOT_APPEAR';
    const p = base64UrlEncodeString(JSON.stringify({ password: secretValue, api_key: 'KEY_123' }));
    const parsed = parseJwtToken(`${h}.${p}.`);
    const summary = validateClaims(parsed.payload, DEFAULT_CLAIM_CONFIG);
    const findings = analyzeJwtSecurity({
      parsed,
      claimSummary: summary,
      claimConfig: DEFAULT_CLAIM_CONFIG,
      verification: null,
    });

    expect(findings.some((f) => f.id === 'alg-none' && f.severity === 'critical')).toBe(true);
    expect(findings.some((f) => f.id === 'hdr-jku')).toBe(true);
    expect(findings.some((f) => f.id === 'hdr-crit-unknown')).toBe(true);

    const sensitiveFinding = findings.find((f) => f.id === 'sensitive-claims');
    expect(sensitiveFinding).toBeDefined();
    expect(sensitiveFinding?.explanation).toContain('password');
    expect(sensitiveFinding?.explanation).toContain('api_key');
    expect(sensitiveFinding?.explanation).not.toContain(secretValue);
    expect(sensitiveFinding?.explanation).not.toContain('KEY_123');
  });
});

describe('Token Comparator', () => {
  it('highlights added, removed, modified, and unchanged claims', () => {
    const hA = base64UrlEncodeString(JSON.stringify({ alg: 'HS256', kid: '1' }));
    const pA = base64UrlEncodeString(JSON.stringify({ iss: 'a', sub: 'u1', old_claim: true, exp: 1000 }));
    const hB = base64UrlEncodeString(JSON.stringify({ alg: 'RS256', kid: '1' }));
    const pB = base64UrlEncodeString(JSON.stringify({ iss: 'a', sub: 'u1', new_claim: 42, exp: 4600 }));

    const result = compareJwtTokens(parseJwtToken(`${hA}.${pA}.sigA`), parseJwtToken(`${hB}.${pB}.sigB`));
    expect(result.algorithmChanged).toBe(true);
    expect(result.signatureChanged).toBe(true);
    expect(result.issuerChanged).toBe(false);
    expect(result.summary.added).toBe(1);
    expect(result.summary.removed).toBe(1);
    expect(result.summary.modified).toBe(2); // alg + exp
  });
});
