import type {
  JwtHeader,
  JwtPayload,
  ParsedJwt,
  SupportedAlgorithm,
  VerificationKeyFormat,
  VerificationResult,
} from '../types/jwt';
import { base64UrlEncodeString, bytesToArrayBuffer, bytesToBase64Url, stringToArrayBuffer } from '../utils/base64url';
import {
  detectEd25519Support,
  getAlgorithmFamily,
  getExpectedEcSignatureLength,
  getSubtleAlgorithm,
  importSigningKey,
  importVerificationKey,
  isSupportedAlgorithm,
} from '../utils/key-import';

export interface VerifyOptions {
  parsed: ParsedJwt;
  expectedAlgorithm: SupportedAlgorithm | '';
  keyFormat: VerificationKeyFormat;
  keyInput: string;
  secretIsBase64Url?: boolean;
}

export async function verifyJwtSignature(options: VerifyOptions): Promise<VerificationResult> {
  const { parsed, expectedAlgorithm, keyFormat, keyInput, secretIsBase64Url = false } = options;

  if (parsed.kind !== 'jws' || !parsed.header || !parsed.signingInput) {
    return {
      status: 'error',
      message:
        parsed.kind === 'jwe'
          ? 'Encrypted JWE tokens cannot be verified as JWS signatures.'
          : 'A valid three-segment JWS token is required before verifying its signature.',
    };
  }

  const tokenAlg = typeof parsed.header.alg === 'string' ? parsed.header.alg : undefined;

  if (!tokenAlg) {
    return {
      status: 'unsupported',
      message: 'Token header is missing the "alg" parameter. Signature verification refused.',
      tokenAlgorithm: undefined,
    };
  }

  if (tokenAlg.toLowerCase() === 'none') {
    return {
      status: 'unsupported',
      message: 'Algorithm "none" is strictly rejected. Unsigned tokens can never produce a valid signature.',
      tokenAlgorithm: tokenAlg,
    };
  }

  if (!isSupportedAlgorithm(tokenAlg)) {
    return {
      status: 'unsupported',
      message: `Algorithm "${tokenAlg}" is not supported for cryptographic verification in this inspector.`,
      tokenAlgorithm: tokenAlg,
    };
  }

  if (!expectedAlgorithm) {
    return {
      status: 'algorithm_mismatch',
      message: 'Select an allowed verification algorithm explicitly before verifying.',
      tokenAlgorithm: tokenAlg,
    };
  }

  if (tokenAlg !== expectedAlgorithm) {
    return {
      status: 'algorithm_mismatch',
      message: `Algorithm mismatch blocked: token header declares "${tokenAlg}", but trusted configuration allows "${expectedAlgorithm}".`,
      tokenAlgorithm: tokenAlg,
      algorithmUsed: expectedAlgorithm,
    };
  }

  if (!keyInput.trim() && keyInput.length === 0) {
    return {
      status: 'missing_key',
      message:
        keyFormat === 'secret'
          ? 'Provide the HMAC shared secret to verify this signature.'
          : keyFormat === 'pem'
          ? 'Provide the SPKI public key (PEM) to verify this signature.'
          : 'Provide a public JWK JSON object to verify this signature.',
      tokenAlgorithm: tokenAlg,
      algorithmUsed: expectedAlgorithm,
    };
  }

  if (expectedAlgorithm === 'EdDSA') {
    const edSupported = await detectEd25519Support();
    if (!edSupported) {
      return {
        status: 'unsupported',
        message: 'Ed25519 (EdDSA) verification is not supported by your current browser Web Crypto API.',
        tokenAlgorithm: tokenAlg,
        algorithmUsed: expectedAlgorithm,
      };
    }
  }

  // Enforce signature presence and ECDSA raw r||s length before calling SubtleCrypto
  const signatureBytes = parsed.signatureBytes;
  if (!signatureBytes || signatureBytes.length === 0) {
    return {
      status: 'invalid',
      message: 'Token signature segment is empty. Signature verification failed.',
      tokenAlgorithm: tokenAlg,
      algorithmUsed: expectedAlgorithm,
    };
  }

  const family = getAlgorithmFamily(expectedAlgorithm);
  if (family === 'ECDSA') {
    const expectedLen = getExpectedEcSignatureLength(expectedAlgorithm);
    if (signatureBytes.length !== expectedLen) {
      return {
        status: 'invalid',
        message: `Invalid ${expectedAlgorithm} signature length: expected ${expectedLen} bytes (raw r||s IEEE P1363), found ${signatureBytes.length} bytes.`,
        tokenAlgorithm: tokenAlg,
        algorithmUsed: expectedAlgorithm,
      };
    }
  }

  let cryptoKey: CryptoKey;
  let warnings: string[] = [];
  try {
    const imported = await importVerificationKey(expectedAlgorithm, keyFormat, keyInput, secretIsBase64Url);
    cryptoKey = imported.key;
    warnings = imported.warnings;
  } catch (err) {
    return {
      status: 'invalid_key',
      message: err instanceof Error ? err.message : 'Failed to parse or import verification key.',
      tokenAlgorithm: tokenAlg,
      algorithmUsed: expectedAlgorithm,
    };
  }

  try {
    const algorithmParams = getSubtleAlgorithm(expectedAlgorithm, 'verify');
    const isValid = await globalThis.crypto.subtle.verify(
      algorithmParams,
      cryptoKey,
      bytesToArrayBuffer(signatureBytes),
      stringToArrayBuffer(parsed.signingInput)
    );

    const verifiedAt = new Date().toISOString();
    if (isValid) {
      return {
        status: 'verified',
        message: `Cryptographic signature verified with ${expectedAlgorithm} using Web Crypto API.`,
        tokenAlgorithm: tokenAlg,
        algorithmUsed: expectedAlgorithm,
        details: warnings.length > 0 ? warnings.join(' ') : undefined,
        verifiedAt,
      };
    }
    return {
      status: 'invalid',
      message: `Signature verification failed: the signature does not match the header, payload, and supplied ${expectedAlgorithm} key.`,
      tokenAlgorithm: tokenAlg,
      algorithmUsed: expectedAlgorithm,
      details: warnings.length > 0 ? warnings.join(' ') : undefined,
      verifiedAt,
    };
  } catch (err) {
    return {
      status: 'error',
      message: `Verification error: ${err instanceof Error ? err.message : 'Unexpected Web Crypto failure.'}`,
      tokenAlgorithm: tokenAlg,
      algorithmUsed: expectedAlgorithm,
    };
  }
}

export interface SignJwtOptions {
  header: JwtHeader;
  payload: JwtPayload;
  algorithm: SupportedAlgorithm;
  keyFormat: VerificationKeyFormat;
  keyInput: string;
  secretIsBase64Url?: boolean;
}

export async function signJwtToken(options: SignJwtOptions): Promise<string> {
  const { header, payload, algorithm, keyFormat, keyInput, secretIsBase64Url = false } = options;

  if (!isSupportedAlgorithm(algorithm)) {
    throw new Error(`Algorithm "${algorithm}" is not supported for signing.`);
  }

  const normalizedHeader: JwtHeader = {
    ...header,
    alg: algorithm,
    typ: header.typ ?? 'JWT',
  };

  const encodedHeader = base64UrlEncodeString(JSON.stringify(normalizedHeader));
  const encodedPayload = base64UrlEncodeString(JSON.stringify(payload));
  const signingInput = `${encodedHeader}.${encodedPayload}`;

  const cryptoKey = await importSigningKey(algorithm, keyFormat, keyInput, secretIsBase64Url);
  const subtleAlg = getSubtleAlgorithm(algorithm, 'sign');
  const signatureBuffer = await globalThis.crypto.subtle.sign(
    subtleAlg,
    cryptoKey,
    stringToArrayBuffer(signingInput)
  );

  const encodedSig = bytesToBase64Url(new Uint8Array(signatureBuffer));
  return `${signingInput}.${encodedSig}`;
}
