import type {
  ClaimValidationConfig,
  ClaimValidationSummary,
  FindingSeverity,
  ParsedJwt,
  SecurityFinding,
  VerificationResult,
} from '../types/jwt';
import { getAlgorithmFamily, isSupportedAlgorithm } from '../utils/key-import';
import { findSensitiveClaimKeys, isValidUrlSyntax } from '../utils/validation';
import { KNOWN_CRIT_EXTENSIONS } from './claim-validator';

const SEVERITY_ORDER: Record<FindingSeverity, number> = {
  critical: 0,
  high: 1,
  medium: 2,
  low: 3,
  info: 4,
};

const MAX_RECOMMENDED_LIFETIME_SECONDS = 60 * 60 * 24 * 7; // 7 days

export interface SecurityAnalysisInput {
  parsed: ParsedJwt;
  claimSummary: ClaimValidationSummary;
  claimConfig: ClaimValidationConfig;
  verification: VerificationResult | null;
  nowMs?: number;
}

export function analyzeJwtSecurity(input: SecurityAnalysisInput): SecurityFinding[] {
  const { parsed, claimSummary, claimConfig, verification, nowMs = Date.now() } = input;
  const findings: SecurityFinding[] = [];

  if (parsed.kind === 'empty') {
    return findings;
  }

  // Structure issues
  if (parsed.kind === 'invalid') {
    for (let i = 0; i < parsed.errors.length; i += 1) {
      findings.push({
        id: `struct-err-${i}`,
        severity: 'high',
        category: 'Structure',
        title: 'Malformed JWT Structure or Encoding',
        explanation: parsed.errors[i],
        recommendation:
          'Verify that the token uses valid compact serialization (3 dot-separated Base64URL segments for JWS, or 5 for JWE) with valid UTF-8 JSON.',
      });
    }
    return findings;
  }

  if (parsed.kind === 'jwe') {
    findings.push({
      id: 'jwe-encrypted',
      severity: 'info',
      category: 'Structure',
      title: 'Encrypted JWE Token Detected',
      explanation:
        'This token uses 5-segment JSON Web Encryption (JWE). Its payload is encrypted and cannot be inspected without the appropriate decryption key.',
      recommendation:
        'Inspect the protected header parameters (alg, enc, kid) here, and decrypt only inside a trusted environment with proper key management.',
    });
    if (parsed.jwe?.protectedHeader?.jku) {
      findings.push({
        id: 'jwe-jku',
        severity: 'medium',
        category: 'Header',
        title: 'Remote JWK Set URL (jku) in JWE Protected Header',
        explanation: 'The protected header contains a "jku" URL. Untrusted remote key URLs should never be fetched automatically.',
        recommendation: 'Pin trusted issuer keys locally or validate the URL against a strict server-side allowlist.',
      });
    }
    return findings.sort((a, b) => SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity]);
  }

  const header = parsed.header ?? {};
  const payload = parsed.payload ?? {};
  const alg = typeof header.alg === 'string' ? header.alg : undefined;
  const algFamily = getAlgorithmFamily(alg);

  // Algorithm checks
  if (!alg) {
    findings.push({
      id: 'alg-missing',
      severity: 'critical',
      category: 'Algorithm',
      title: 'Missing Algorithm ("alg") Header',
      explanation: 'The JWT header does not declare a signing algorithm.',
      recommendation: 'Always reject tokens without an explicit, allowlisted "alg" parameter.',
    });
  } else if (algFamily === 'NONE') {
    findings.push({
      id: 'alg-none',
      severity: 'critical',
      category: 'Algorithm',
      title: 'Insecure Algorithm: "alg: none"',
      explanation:
        'The token declares the unsecured "none" algorithm, meaning it carries no cryptographic signature and can be forged trivially by anyone.',
      recommendation:
        'Never accept "alg: none" in production authentication flows. Enforce an explicit server-side allowlist of strong algorithms (e.g., RS256, ES256, EdDSA).',
    });
  } else if (!isSupportedAlgorithm(alg)) {
    findings.push({
      id: 'alg-unsupported',
      severity: 'medium',
      category: 'Algorithm',
      title: `Unsupported Algorithm: "${alg}"`,
      explanation: `Forticise JWT Inspector cannot cryptographically verify "${alg}" in the browser.`,
      recommendation: 'Confirm whether this algorithm is intentional and verify it with an audited cryptographic library.',
    });
  } else if (algFamily === 'HMAC') {
    findings.push({
      id: 'alg-hmac-info',
      severity: 'info',
      category: 'Algorithm',
      title: `Symmetric Signing Algorithm (${alg})`,
      explanation:
        'HMAC tokens use a single shared secret for both signing and verification. Anyone possessing the secret can forge valid tokens.',
      recommendation:
        'Use a high-entropy secret (at least 256 bits) and prefer asymmetric algorithms (RS256, PS256, ES256, EdDSA) when multiple services verify tokens.',
    });
  }

  // Empty signature
  if (!parsed.signatureRaw || parsed.signatureRaw.length === 0) {
    findings.push({
      id: 'sig-empty',
      severity: algFamily === 'NONE' ? 'high' : 'critical',
      category: 'Structure',
      title: 'Empty Signature Segment',
      explanation: 'The third JWT segment (signature) is empty, so token integrity cannot be verified.',
      recommendation: 'Reject unsigned tokens unless your protocol explicitly wraps them in an outer verified channel.',
    });
  }

  // Header checks
  if ('jku' in header && header.jku !== undefined) {
    const jkuStr = String(header.jku);
    const isHttp = isValidUrlSyntax(jkuStr) && jkuStr.startsWith('http://');
    findings.push({
      id: 'hdr-jku',
      severity: isHttp ? 'high' : 'medium',
      category: 'Header',
      title: 'Untrusted Remote Key URL ("jku")',
      explanation: isHttp
        ? 'The "jku" header uses unencrypted HTTP and points to an attacker-influenceable key URL. Forticise does not fetch it.'
        : 'The "jku" header references an external JWK Set URL. Blindly fetching it enables SSRF and key-spoofing attacks. Forticise never auto-fetches "jku".',
      recommendation:
        'Resolve verification keys from a pre-configured, pinned local store or strict hostname allowlist rather than trusting the token header.',
    });
  }

  if ('x5u' in header && header.x5u !== undefined) {
    const x5uStr = String(header.x5u);
    const isHttp = isValidUrlSyntax(x5uStr) && x5uStr.startsWith('http://');
    findings.push({
      id: 'hdr-x5u',
      severity: isHttp ? 'high' : 'medium',
      category: 'Header',
      title: 'Untrusted Remote Certificate URL ("x5u")',
      explanation: 'The "x5u" header points to an external X.509 certificate URL. Forticise never fetches remote URLs from token headers.',
      recommendation: 'Ignore attacker-controlled certificate URLs and rely solely on pinned trust roots.',
    });
  }

  if ('jwk' in header && header.jwk !== undefined) {
    findings.push({
      id: 'hdr-jwk',
      severity: 'high',
      category: 'Header',
      title: 'Embedded Public Key ("jwk") in Header',
      explanation:
        'The token embeds a public key directly in its header. Verifying a token against its own embedded key allows attackers to self-sign forged payloads.',
      recommendation:
        'Never trust an embedded "jwk" unless its thumbprint or key material matches a trusted, pre-registered key.',
    });
  }

  if ('x5c' in header && header.x5c !== undefined) {
    findings.push({
      id: 'hdr-x5c',
      severity: 'medium',
      category: 'Header',
      title: 'Embedded X.509 Certificate Chain ("x5c")',
      explanation: 'The header includes an embedded certificate chain. An untrusted chain must never be used to verify the token without full PKI validation.',
      recommendation: 'Validate the full certificate chain, revocation, hostname/usage, and root trust anchor before accepting keys from "x5c".',
    });
  }

  if ('crit' in header && header.crit !== undefined) {
    if (!Array.isArray(header.crit) || header.crit.length === 0 || !header.crit.every((item) => typeof item === 'string')) {
      findings.push({
        id: 'hdr-crit-malformed',
        severity: 'high',
        category: 'Header',
        title: 'Malformed Critical Header ("crit")',
        explanation: 'RFC 7515 requires "crit" to be a non-empty array of header parameter names.',
        recommendation: 'Reject tokens with malformed "crit" parameters.',
      });
    } else {
      const unknownCrit = header.crit.filter((item) => !KNOWN_CRIT_EXTENSIONS.has(item));
      if (unknownCrit.length > 0) {
        findings.push({
          id: 'hdr-crit-unknown',
          severity: 'high',
          category: 'Header',
          title: `Unrecognized Critical Header Extension: ${unknownCrit.join(', ')}`,
          explanation:
            'Per RFC 7515 Section 4.1.11, verifiers must reject tokens containing critical ("crit") header extensions they do not understand.',
          recommendation: `Ensure your verifier explicitly implements and validates: ${unknownCrit.join(', ')}, or reject the token.`,
        });
      }
      const missingInHeader = header.crit.filter((item) => !(item in header));
      if (missingInHeader.length > 0) {
        findings.push({
          id: 'hdr-crit-absent',
          severity: 'medium',
          category: 'Header',
          title: `Critical Header Missing Value: ${missingInHeader.join(', ')}`,
          explanation: 'A parameter listed in "crit" is not present in the protected header.',
          recommendation: 'Ensure every parameter declared in "crit" is included and validated.',
        });
      }
    }
  }

  if (typeof header.kid === 'string' && (/(\.\.|\/|\\|;|SELECT\s)/i.test(header.kid))) {
    findings.push({
      id: 'hdr-kid-suspicious',
      severity: 'high',
      category: 'Header',
      title: 'Suspicious Characters in Key ID ("kid")',
      explanation:
        'The "kid" value contains path traversal or SQL-like characters. Vulnerable verifiers that pass "kid" into filesystem paths or SQL queries can be exploited.',
      recommendation: 'Treat "kid" as untrusted input and look up keys strictly in an allowlisted in-memory map.',
    });
  }

  // Verification outcome findings
  if (!verification || verification.status === 'unverified' || verification.status === 'missing_key') {
    findings.push({
      id: 'ver-unverified',
      severity: 'info',
      category: 'Verification',
      title: 'Signature Not Yet Verified',
      explanation:
        'Decoded JWT headers and payloads are untrusted data. Anyone can Base64URL-encode arbitrary claims without knowing the signing key.',
      recommendation:
        'Supply the trusted public key or shared secret in the Signature Verification panel to confirm authenticity.',
    });
  } else if (verification.status === 'invalid') {
    findings.push({
      id: 'ver-invalid',
      severity: 'critical',
      category: 'Verification',
      title: 'Cryptographic Signature Invalid',
      explanation: verification.message,
      recommendation: 'Reject this token immediately. Confirm the token was not tampered with and that the correct verification key is selected.',
    });
  } else if (verification.status === 'algorithm_mismatch') {
    findings.push({
      id: 'ver-alg-mismatch',
      severity: 'high',
      category: 'Verification',
      title: 'Algorithm Mismatch Detected',
      explanation: verification.message,
      recommendation:
        'Ensure your application enforces a strict expected algorithm rather than blindly honoring the token header "alg" claim.',
    });
  }

  // Claim checks
  const evalMap = new Map(claimSummary.evaluations.map((e) => [e.claim, e]));
  const expEval = evalMap.get('exp');
  const iatEval = evalMap.get('iat');
  const nbfEval = evalMap.get('nbf');
  const issEval = evalMap.get('iss');
  const audEval = evalMap.get('aud');

  if (expEval?.status === 'missing') {
    findings.push({
      id: 'claim-exp-missing',
      severity: 'medium',
      category: 'Claims',
      title: 'Missing Expiration ("exp") Claim',
      explanation: 'Without an "exp" claim, this token does not self-expire during standard claim validation.',
      recommendation: 'Issue short-lived access tokens with an explicit "exp" timestamp (typically 5–60 minutes).',
    });
  } else if (expEval?.status === 'expired') {
    findings.push({
      id: 'claim-exp-expired',
      severity: 'high',
      category: 'Claims',
      title: 'Token Is Expired',
      explanation: expEval.message,
      recommendation: 'Reject expired tokens and prompt the client to re-authenticate or use a refresh flow.',
    });
  }

  if (nbfEval?.status === 'not_yet_valid') {
    findings.push({
      id: 'claim-nbf-future',
      severity: 'medium',
      category: 'Claims',
      title: 'Token Not Yet Valid ("nbf")',
      explanation: nbfEval.message,
      recommendation: 'Check system clocks across issuer and verifier or reject until the "nbf" timestamp passes.',
    });
  }

  if (iatEval?.status === 'missing') {
    findings.push({
      id: 'claim-iat-missing',
      severity: 'low',
      category: 'Claims',
      title: 'Missing Issued-At ("iat") Claim',
      explanation: 'The token omits "iat", making it harder to audit token age or apply max-age revocation policies.',
      recommendation: 'Include "iat" in issued tokens to support auditing and maximum-age validation.',
    });
  } else if (typeof payload.iat === 'number' && Number.isFinite(payload.iat) && payload.iat > nowMs / 1000 + claimConfig.clockToleranceSeconds) {
    findings.push({
      id: 'claim-iat-future',
      severity: 'medium',
      category: 'Claims',
      title: 'Token Issued in the Future ("iat")',
      explanation: 'The "iat" claim is ahead of the current browser clock beyond the configured clock skew tolerance.',
      recommendation: 'Verify NTP clock synchronization on the issuing service.',
    });
  }

  if (
    typeof payload.exp === 'number' &&
    typeof payload.iat === 'number' &&
    Number.isFinite(payload.exp) &&
    Number.isFinite(payload.iat) &&
    payload.exp < 1e11 &&
    payload.iat < 1e11
  ) {
    const lifetime = payload.exp - payload.iat;
    if (lifetime < 0) {
      findings.push({
        id: 'claim-lifetime-negative',
        severity: 'high',
        category: 'Claims',
        title: 'Expiration Earlier Than Issued-At',
        explanation: 'The "exp" timestamp precedes "iat", indicating a malformed or incorrectly generated token.',
        recommendation: 'Inspect the token issuer clock and expiration calculation logic.',
      });
    } else if (lifetime > MAX_RECOMMENDED_LIFETIME_SECONDS) {
      const days = Math.round(lifetime / 86400);
      findings.push({
        id: 'claim-lifetime-long',
        severity: 'medium',
        category: 'Claims',
        title: `Excessively Long Token Lifetime (~${days} days)`,
        explanation: 'Long-lived bearer JWTs widen the blast radius if a token is leaked, because stateless JWTs are hard to revoke immediately.',
        recommendation: 'Prefer shorter access token lifetimes (e.g., 5–60 minutes) paired with revocable refresh tokens.',
      });
    }
  }

  if (issEval?.status === 'invalid') {
    findings.push({
      id: 'claim-iss-invalid',
      severity: 'high',
      category: 'Claims',
      title: 'Issuer ("iss") Validation Failed',
      explanation: issEval.message,
      recommendation: 'Confirm the token originates from the exact expected issuer string.',
    });
  }

  if (audEval?.status === 'invalid') {
    findings.push({
      id: 'claim-aud-invalid',
      severity: 'high',
      category: 'Claims',
      title: 'Audience ("aud") Validation Failed',
      explanation: audEval.message,
      recommendation: 'Ensure your API only accepts tokens explicitly intended for its audience identifier.',
    });
  }

  // Malformed claim types
  for (const ev of claimSummary.evaluations) {
    if (ev.status === 'invalid' && ev.claim !== 'iss' && ev.claim !== 'aud') {
      findings.push({
        id: `claim-type-${ev.claim}`,
        severity: 'medium',
        category: 'Claims',
        title: `Invalid "${ev.claim}" Claim`,
        explanation: ev.message,
        recommendation: `Validate "${ev.claim}" type and semantics per RFC 7519 before relying on it.`,
      });
    }
  }

  // Sensitive claim names (never print values!)
  const sensitiveKeys = findSensitiveClaimKeys(payload);
  if (sensitiveKeys.length > 0) {
    findings.push({
      id: 'sensitive-claims',
      severity: 'high',
      category: 'Sensitive Data',
      title: 'Potentially Sensitive Claim Names Detected',
      explanation: `The payload contains claim name(s) that may hold sensitive data: ${sensitiveKeys.join(', ')}. Claim values are intentionally omitted from this warning. Remember that JWS payloads are Base64URL-encoded, not encrypted.`,
      recommendation:
        'Remove secrets, passwords, API keys, and tokens from JWS payloads, or use JWE encryption when confidential claims must travel in a token.',
    });
  }

  return findings.sort((a, b) => SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity]);
}
