import { describe, expect, it } from 'vitest';
import { DEFAULT_CLAIM_CONFIG, validateClaims } from '../services/claim-validator';

const BASE_NOW_MS = 1750000000 * 1000;
const BASE_NOW_SEC = 1750000000;

describe('Claim Validation Engine', () => {
  it('separates missing claims from invalid claims', () => {
    const res = validateClaims({}, DEFAULT_CLAIM_CONFIG, BASE_NOW_MS);
    const exp = res.evaluations.find((e) => e.claim === 'exp');
    const iss = res.evaluations.find((e) => e.claim === 'iss');
    expect(exp?.status).toBe('missing');
    expect(iss?.status).toBe('missing');
    expect(res.missingCount).toBe(7);
  });

  it('flags expired tokens beyond clock tolerance', () => {
    const res = validateClaims(
      { exp: BASE_NOW_SEC - 120 },
      { ...DEFAULT_CLAIM_CONFIG, clockToleranceSeconds: 30 },
      BASE_NOW_MS
    );
    expect(res.overallStatus).toBe('expired');
    expect(res.evaluations.find((e) => e.claim === 'exp')?.status).toBe('expired');
  });

  it('flags not-yet-valid tokens with future nbf', () => {
    const res = validateClaims(
      { nbf: BASE_NOW_SEC + 300, exp: BASE_NOW_SEC + 3600 },
      { ...DEFAULT_CLAIM_CONFIG, clockToleranceSeconds: 30 },
      BASE_NOW_MS
    );
    expect(res.overallStatus).toBe('not_yet_valid');
    expect(res.evaluations.find((e) => e.claim === 'nbf')?.status).toBe('not_yet_valid');
  });

  it('warns on future iat timestamps', () => {
    const res = validateClaims(
      { iat: BASE_NOW_SEC + 600 },
      { ...DEFAULT_CLAIM_CONFIG, clockToleranceSeconds: 60 },
      BASE_NOW_MS
    );
    expect(res.evaluations.find((e) => e.claim === 'iat')?.status).toBe('warning');
  });

  it('validates expected issuer and audience accurately', () => {
    const validRes = validateClaims(
      { iss: 'https://issuer.test', aud: ['api-1', 'api-2'], exp: BASE_NOW_SEC + 600 },
      { expectedIssuer: 'https://issuer.test', expectedAudience: 'api-2', maxAgeSeconds: '', clockToleranceSeconds: 60 },
      BASE_NOW_MS
    );
    expect(validRes.overallStatus).toBe('valid');
    expect(validRes.evaluations.find((e) => e.claim === 'iss')?.status).toBe('valid');
    expect(validRes.evaluations.find((e) => e.claim === 'aud')?.status).toBe('valid');

    const badRes = validateClaims(
      { iss: 'https://wrong.test', aud: 'api-1' },
      { expectedIssuer: 'https://issuer.test', expectedAudience: 'api-2', maxAgeSeconds: '', clockToleranceSeconds: 60 },
      BASE_NOW_MS
    );
    expect(badRes.overallStatus).toBe('invalid');
    expect(badRes.evaluations.find((e) => e.claim === 'iss')?.status).toBe('invalid');
    expect(badRes.evaluations.find((e) => e.claim === 'aud')?.status).toBe('invalid');
  });

  it('enforces maxAgeSeconds against iat', () => {
    const res = validateClaims(
      { iat: BASE_NOW_SEC - 7200, exp: BASE_NOW_SEC + 3600 },
      { ...DEFAULT_CLAIM_CONFIG, maxAgeSeconds: '3600', clockToleranceSeconds: 30 },
      BASE_NOW_MS
    );
    expect(res.overallStatus).toBe('invalid');
    expect(res.evaluations.find((e) => e.claim === 'iat')?.status).toBe('invalid');
  });

  it('warns when numeric date claims look like milliseconds', () => {
    const res = validateClaims({ exp: BASE_NOW_MS + 60000 }, DEFAULT_CLAIM_CONFIG, BASE_NOW_MS);
    expect(res.evaluations.find((e) => e.claim === 'exp')?.status).toBe('warning');
  });
});
