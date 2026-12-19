import type {
  ClaimEvaluation,
  ClaimValidationConfig,
  ClaimValidationSummary,
  JwtPayload,
} from '../types/jwt';
import { formatDurationExact, formatUtcAndLocal } from '../utils/date-utils';

export const DEFAULT_CLAIM_CONFIG: ClaimValidationConfig = {
  expectedIssuer: '',
  expectedAudience: '',
  maxAgeSeconds: '',
  clockToleranceSeconds: 60,
};

export const HEADER_PARAMETER_DESCRIPTIONS: Record<string, string> = {
  alg: 'Algorithm used to sign or encrypt the token (e.g., HS256, RS256, ES256).',
  typ: 'Media type of the complete JWT (typically "JWT").',
  cty: 'Content type of the payload (used for nested JWTs when set to "JWT").',
  kid: 'Key ID hint identifying which key was used to secure the token.',
  jku: 'JWK Set URL pointing to remote public keys (never auto-fetched due to SSRF/spoofing risk).',
  jwk: 'Embedded JSON Web Key corresponding to the signing key (untrusted unless pinned).',
  x5u: 'X.509 URL pointing to a remote certificate chain (never auto-fetched).',
  x5c: 'Embedded X.509 certificate chain in Base64 DER format.',
  crit: 'Critical header parameters that a verifier must understand and process, or reject.',
  b64: 'RFC 7797 flag controlling whether payload is Base64URL-encoded before signing.',
  enc: 'JWE content encryption algorithm used to encrypt the payload.',
  zip: 'JWE compression algorithm applied to plaintext before encryption.',
};

export const STANDARD_CLAIM_DESCRIPTIONS: Record<string, string> = {
  iss: 'Issuer — identifies the principal that issued the JWT.',
  sub: 'Subject — identifies the principal that is the subject of the JWT.',
  aud: 'Audience — identifies the intended recipient(s) of the JWT.',
  exp: 'Expiration Time — Unix timestamp (seconds) on or after which the token must not be accepted.',
  nbf: 'Not Before — Unix timestamp (seconds) before which the token must not be accepted.',
  iat: 'Issued At — Unix timestamp (seconds) when the token was issued.',
  jti: 'JWT ID — unique identifier for the token, often used to prevent replay attacks.',
};

export const KNOWN_CRIT_EXTENSIONS = new Set(['exp', 'nbf', 'b64']);

export function validateClaims(
  payload: JwtPayload | undefined,
  config: ClaimValidationConfig = DEFAULT_CLAIM_CONFIG,
  nowMs: number = Date.now()
): ClaimValidationSummary {
  const nowSec = nowMs / 1000;
  const skew = Math.max(0, Number.isFinite(config.clockToleranceSeconds) ? config.clockToleranceSeconds : 0);
  const evaluations: ClaimEvaluation[] = [];

  if (!payload) {
    return {
      evaluations: [],
      overallStatus: 'incomplete',
      issuesCount: 0,
      missingCount: 0,
    };
  }

  let hasExpired = false;
  let hasNotYetValid = false;
  let hasInvalid = false;

  // 1. iss (Issuer)
  const expectedIss = config.expectedIssuer.trim();
  if (!('iss' in payload) || payload.iss === undefined) {
    evaluations.push({
      claim: 'iss',
      label: 'Issuer',
      present: false,
      rawValue: undefined,
      status: expectedIss ? 'invalid' : 'missing',
      message: expectedIss
        ? `Expected issuer "${expectedIss}", but "iss" claim is missing.`
        : 'Optional "iss" claim is not present.',
    });
    if (expectedIss) hasInvalid = true;
  } else if (typeof payload.iss !== 'string' || payload.iss.length === 0) {
    evaluations.push({
      claim: 'iss',
      label: 'Issuer',
      present: true,
      rawValue: payload.iss,
      status: 'invalid',
      message: 'Malformed "iss" claim: expected a non-empty string.',
    });
    hasInvalid = true;
  } else if (expectedIss && payload.iss !== expectedIss) {
    evaluations.push({
      claim: 'iss',
      label: 'Issuer',
      present: true,
      rawValue: payload.iss,
      status: 'invalid',
      message: `Issuer mismatch: expected "${expectedIss}", received "${payload.iss}".`,
    });
    hasInvalid = true;
  } else {
    evaluations.push({
      claim: 'iss',
      label: 'Issuer',
      present: true,
      rawValue: payload.iss,
      status: expectedIss ? 'valid' : 'info',
      message: expectedIss
        ? `Matches expected issuer "${expectedIss}".`
        : 'Present (not verified against an expected issuer).',
    });
  }

  // 2. sub (Subject)
  if (!('sub' in payload) || payload.sub === undefined) {
    evaluations.push({
      claim: 'sub',
      label: 'Subject',
      present: false,
      rawValue: undefined,
      status: 'missing',
      message: 'Optional "sub" claim is not present.',
    });
  } else if (typeof payload.sub !== 'string') {
    evaluations.push({
      claim: 'sub',
      label: 'Subject',
      present: true,
      rawValue: payload.sub,
      status: 'invalid',
      message: 'Malformed "sub" claim: expected a string.',
    });
    hasInvalid = true;
  } else {
    evaluations.push({
      claim: 'sub',
      label: 'Subject',
      present: true,
      rawValue: payload.sub,
      status: 'info',
      message: 'Subject claim is present.',
    });
  }

  // 3. aud (Audience)
  const expectedAud = config.expectedAudience.trim();
  if (!('aud' in payload) || payload.aud === undefined) {
    evaluations.push({
      claim: 'aud',
      label: 'Audience',
      present: false,
      rawValue: undefined,
      status: expectedAud ? 'invalid' : 'missing',
      message: expectedAud
        ? `Expected audience "${expectedAud}", but "aud" claim is missing.`
        : 'Optional "aud" claim is not present.',
    });
    if (expectedAud) hasInvalid = true;
  } else {
    const validType =
      typeof payload.aud === 'string' ||
      (Array.isArray(payload.aud) && payload.aud.every((item) => typeof item === 'string'));
    if (!validType) {
      evaluations.push({
        claim: 'aud',
        label: 'Audience',
        present: true,
        rawValue: payload.aud,
        status: 'invalid',
        message: 'Malformed "aud" claim: expected a string or array of strings.',
      });
      hasInvalid = true;
    } else {
      const audiences = Array.isArray(payload.aud) ? payload.aud : [payload.aud];
      if (expectedAud && !audiences.includes(expectedAud)) {
        evaluations.push({
          claim: 'aud',
          label: 'Audience',
          present: true,
          rawValue: payload.aud,
          status: 'invalid',
          message: `Audience mismatch: expected "${expectedAud}" in [${audiences.join(', ')}].`,
        });
        hasInvalid = true;
      } else {
        evaluations.push({
          claim: 'aud',
          label: 'Audience',
          present: true,
          rawValue: payload.aud,
          status: expectedAud ? 'valid' : 'info',
          message: expectedAud
            ? `Includes expected audience "${expectedAud}".`
            : 'Present (not verified against an expected audience).',
        });
      }
    }
  }

  // 4. exp (Expiration Time)
  if (!('exp' in payload) || payload.exp === undefined) {
    evaluations.push({
      claim: 'exp',
      label: 'Expiration Time',
      present: false,
      rawValue: undefined,
      status: 'missing',
      message: 'Missing "exp" claim. Tokens without an expiration never expire by claim check.',
    });
  } else if (typeof payload.exp !== 'number' || !Number.isFinite(payload.exp)) {
    evaluations.push({
      claim: 'exp',
      label: 'Expiration Time',
      present: true,
      rawValue: payload.exp,
      status: 'invalid',
      message: 'Malformed "exp" claim: expected a finite NumericDate (Unix seconds).',
    });
    hasInvalid = true;
  } else if (Math.abs(payload.exp) >= 1e11) {
    evaluations.push({
      claim: 'exp',
      label: 'Expiration Time',
      present: true,
      rawValue: payload.exp,
      status: 'warning',
      message: 'Value looks like milliseconds instead of Unix seconds (RFC 7519 requires seconds).',
    });
    hasInvalid = true;
  } else {
    const formatted = formatUtcAndLocal(payload.exp, nowMs);
    if (nowSec >= payload.exp + skew) {
      hasExpired = true;
      evaluations.push({
        claim: 'exp',
        label: 'Expiration Time',
        present: true,
        rawValue: payload.exp,
        status: 'expired',
        message: `Token expired ${formatted.relative.replace(' ago', '')} ago${skew > 0 ? ` (beyond ${skew}s skew tolerance)` : ''}.`,
        ...formatted,
      });
    } else if (nowSec >= payload.exp && nowSec < payload.exp + skew) {
      evaluations.push({
        claim: 'exp',
        label: 'Expiration Time',
        present: true,
        rawValue: payload.exp,
        status: 'warning',
        message: `Token passed exp timestamp (${formatted.relative}) but is within ${skew}s clock skew tolerance.`,
        ...formatted,
      });
    } else {
      evaluations.push({
        claim: 'exp',
        label: 'Expiration Time',
        present: true,
        rawValue: payload.exp,
        status: 'valid',
        message: `Expires ${formatted.relative} (${formatDurationExact(payload.exp - nowSec)} remaining).`,
        ...formatted,
      });
    }
  }

  // 5. nbf (Not Before)
  if (!('nbf' in payload) || payload.nbf === undefined) {
    evaluations.push({
      claim: 'nbf',
      label: 'Not Before',
      present: false,
      rawValue: undefined,
      status: 'missing',
      message: 'Optional "nbf" claim is not present.',
    });
  } else if (typeof payload.nbf !== 'number' || !Number.isFinite(payload.nbf)) {
    evaluations.push({
      claim: 'nbf',
      label: 'Not Before',
      present: true,
      rawValue: payload.nbf,
      status: 'invalid',
      message: 'Malformed "nbf" claim: expected a finite NumericDate (Unix seconds).',
    });
    hasInvalid = true;
  } else if (Math.abs(payload.nbf) >= 1e11) {
    evaluations.push({
      claim: 'nbf',
      label: 'Not Before',
      present: true,
      rawValue: payload.nbf,
      status: 'warning',
      message: 'Value looks like milliseconds instead of Unix seconds.',
    });
    hasInvalid = true;
  } else {
    const formatted = formatUtcAndLocal(payload.nbf, nowMs);
    if (nowSec + skew < payload.nbf) {
      hasNotYetValid = true;
      evaluations.push({
        claim: 'nbf',
        label: 'Not Before',
        present: true,
        rawValue: payload.nbf,
        status: 'not_yet_valid',
        message: `Token is not yet valid; active ${formatted.relative}.`,
        ...formatted,
      });
    } else {
      evaluations.push({
        claim: 'nbf',
        label: 'Not Before',
        present: true,
        rawValue: payload.nbf,
        status: 'valid',
        message: `Active since ${formatted.relative}.`,
        ...formatted,
      });
    }
  }

  // 6. iat (Issued At) + maxAge check
  const maxAgeRaw = config.maxAgeSeconds.trim();
  const maxAge = maxAgeRaw ? Number(maxAgeRaw) : NaN;
  const maxAgeEnabled = maxAgeRaw !== '' && Number.isFinite(maxAge) && maxAge > 0;

  if (!('iat' in payload) || payload.iat === undefined) {
    evaluations.push({
      claim: 'iat',
      label: 'Issued At',
      present: false,
      rawValue: undefined,
      status: maxAgeEnabled ? 'invalid' : 'missing',
      message: maxAgeEnabled
        ? 'Maximum token age is configured, but "iat" claim is missing.'
        : 'Optional "iat" claim is not present.',
    });
    if (maxAgeEnabled) hasInvalid = true;
  } else if (typeof payload.iat !== 'number' || !Number.isFinite(payload.iat)) {
    evaluations.push({
      claim: 'iat',
      label: 'Issued At',
      present: true,
      rawValue: payload.iat,
      status: 'invalid',
      message: 'Malformed "iat" claim: expected a finite NumericDate (Unix seconds).',
    });
    hasInvalid = true;
  } else if (Math.abs(payload.iat) >= 1e11) {
    evaluations.push({
      claim: 'iat',
      label: 'Issued At',
      present: true,
      rawValue: payload.iat,
      status: 'warning',
      message: 'Value looks like milliseconds instead of Unix seconds.',
    });
    hasInvalid = true;
  } else {
    const formatted = formatUtcAndLocal(payload.iat, nowMs);
    if (payload.iat > nowSec + skew) {
      hasInvalid = true;
      evaluations.push({
        claim: 'iat',
        label: 'Issued At',
        present: true,
        rawValue: payload.iat,
        status: 'warning',
        message: `Token appears issued in the future (${formatted.relative}).`,
        ...formatted,
      });
    } else if (maxAgeEnabled && nowSec - payload.iat > maxAge + skew) {
      hasInvalid = true;
      evaluations.push({
        claim: 'iat',
        label: 'Issued At',
        present: true,
        rawValue: payload.iat,
        status: 'invalid',
        message: `Token age (${formatDurationExact(nowSec - payload.iat)}) exceeds configured max age (${formatDurationExact(maxAge)}).`,
        ...formatted,
      });
    } else {
      evaluations.push({
        claim: 'iat',
        label: 'Issued At',
        present: true,
        rawValue: payload.iat,
        status: 'valid',
        message: `Issued ${formatted.relative}.`,
        ...formatted,
      });
    }
  }

  // 7. jti (JWT ID)
  if (!('jti' in payload) || payload.jti === undefined) {
    evaluations.push({
      claim: 'jti',
      label: 'JWT ID',
      present: false,
      rawValue: undefined,
      status: 'missing',
      message: 'Optional "jti" claim is not present.',
    });
  } else if (typeof payload.jti !== 'string') {
    evaluations.push({
      claim: 'jti',
      label: 'JWT ID',
      present: true,
      rawValue: payload.jti,
      status: 'invalid',
      message: 'Malformed "jti" claim: expected a string.',
    });
    hasInvalid = true;
  } else {
    evaluations.push({
      claim: 'jti',
      label: 'JWT ID',
      present: true,
      rawValue: payload.jti,
      status: 'info',
      message: 'Unique token identifier is present.',
    });
  }

  const issuesCount = evaluations.filter((e) =>
    ['invalid', 'expired', 'not_yet_valid', 'warning'].includes(e.status)
  ).length;
  const missingCount = evaluations.filter((e) => e.status === 'missing').length;

  let overallStatus: ClaimValidationSummary['overallStatus'] = 'valid';
  if (hasExpired) overallStatus = 'expired';
  else if (hasNotYetValid) overallStatus = 'not_yet_valid';
  else if (hasInvalid) overallStatus = 'invalid';

  return {
    evaluations,
    overallStatus,
    issuesCount,
    missingCount,
  };
}
