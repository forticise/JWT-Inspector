import type { AlgorithmFamily, SupportedAlgorithm } from '../types/jwt';
import {
  ECDSA_ALGORITHMS,
  HMAC_ALGORITHMS,
  RSA_PKCS1_ALGORITHMS,
  RSA_PSS_ALGORITHMS,
  SUPPORTED_ALGORITHMS,
} from '../types/jwt';
import { base64UrlToBytes, bytesToArrayBuffer, encodeUtf8 } from './base64url';
import { getPrivateJwkParamsPresent, isPlainObject } from './validation';

export function getAlgorithmFamily(alg?: string): AlgorithmFamily {
  if (!alg) return 'UNSUPPORTED';
  if (alg.toLowerCase() === 'none') return 'NONE';
  if ((HMAC_ALGORITHMS as readonly string[]).includes(alg)) return 'HMAC';
  if ((RSA_PKCS1_ALGORITHMS as readonly string[]).includes(alg)) return 'RSA';
  if ((RSA_PSS_ALGORITHMS as readonly string[]).includes(alg)) return 'RSA-PSS';
  if ((ECDSA_ALGORITHMS as readonly string[]).includes(alg)) return 'ECDSA';
  if (alg === 'EdDSA') return 'EdDSA';
  return 'UNSUPPORTED';
}

export function isSupportedAlgorithm(alg?: string): alg is SupportedAlgorithm {
  return !!alg && (SUPPORTED_ALGORITHMS as readonly string[]).includes(alg);
}

export function getHashForAlgorithm(alg: SupportedAlgorithm): 'SHA-256' | 'SHA-384' | 'SHA-512' | null {
  switch (alg) {
    case 'HS256':
    case 'RS256':
    case 'PS256':
    case 'ES256':
      return 'SHA-256';
    case 'HS384':
    case 'RS384':
    case 'PS384':
    case 'ES384':
      return 'SHA-384';
    case 'HS512':
    case 'RS512':
    case 'PS512':
    case 'ES512':
      return 'SHA-512';
    case 'EdDSA':
      return null;
  }
}

export function getSaltLengthForPss(alg: SupportedAlgorithm): number {
  switch (alg) {
    case 'PS256':
      return 32;
    case 'PS384':
      return 48;
    case 'PS512':
      return 64;
    default:
      return 32;
  }
}

export function getExpectedEcCurve(alg: SupportedAlgorithm): 'P-256' | 'P-384' | 'P-521' | null {
  switch (alg) {
    case 'ES256':
      return 'P-256';
    case 'ES384':
      return 'P-384';
    case 'ES512':
      return 'P-521';
    default:
      return null;
  }
}

export function getExpectedEcSignatureLength(alg: SupportedAlgorithm): number {
  switch (alg) {
    case 'ES256':
      return 64;
    case 'ES384':
      return 96;
    case 'ES512':
      return 132;
    default:
      return 0;
  }
}

export function getSubtleAlgorithm(alg: SupportedAlgorithm, usage: 'sign' | 'verify'): AlgorithmIdentifier | RsaPssParams | EcdsaParams {
  const family = getAlgorithmFamily(alg);
  if (family === 'HMAC') {
    return { name: 'HMAC' };
  }
  if (family === 'RSA') {
    return { name: 'RSASSA-PKCS1-v1_5' };
  }
  if (family === 'RSA-PSS') {
    return { name: 'RSA-PSS', saltLength: getSaltLengthForPss(alg) };
  }
  if (family === 'ECDSA') {
    const hash = getHashForAlgorithm(alg)!;
    return { name: 'ECDSA', hash: { name: hash } };
  }
  if (family === 'EdDSA') {
    return { name: 'Ed25519' };
  }
  throw new Error(`Unsupported algorithm for ${usage}: ${alg}`);
}

export function getImportAlgorithm(alg: SupportedAlgorithm): HmacImportParams | RsaHashedImportParams | EcKeyImportParams | AlgorithmIdentifier {
  const family = getAlgorithmFamily(alg);
  if (family === 'HMAC') {
    return { name: 'HMAC', hash: { name: getHashForAlgorithm(alg)! } };
  }
  if (family === 'RSA') {
    return { name: 'RSASSA-PKCS1-v1_5', hash: { name: getHashForAlgorithm(alg)! } };
  }
  if (family === 'RSA-PSS') {
    return { name: 'RSA-PSS', hash: { name: getHashForAlgorithm(alg)! } };
  }
  if (family === 'ECDSA') {
    return { name: 'ECDSA', namedCurve: getExpectedEcCurve(alg)! };
  }
  if (family === 'EdDSA') {
    return { name: 'Ed25519' };
  }
  throw new Error(`Unsupported algorithm: ${alg}`);
}

let cachedEd25519Support: boolean | null = null;

export async function detectEd25519Support(): Promise<boolean> {
  if (cachedEd25519Support !== null) {
    return cachedEd25519Support;
  }
  if (typeof globalThis.crypto?.subtle === 'undefined') {
    cachedEd25519Support = false;
    return false;
  }
  try {
    // Public RFC 8037 test vector x coordinate
    await globalThis.crypto.subtle.importKey(
      'jwk',
      {
        kty: 'OKP',
        crv: 'Ed25519',
        x: '11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo',
        key_ops: ['verify'],
        ext: true,
      },
      { name: 'Ed25519' },
      false,
      ['verify']
    );
    cachedEd25519Support = true;
  } catch {
    cachedEd25519Support = false;
  }
  return cachedEd25519Support;
}

export function pemToDerBytes(pem: string, expectedLabel: 'PUBLIC KEY' | 'PRIVATE KEY'): Uint8Array {
  const trimmed = pem.trim();

  if (expectedLabel === 'PUBLIC KEY' && /-----BEGIN CERTIFICATE-----/.test(trimmed)) {
    throw new Error(
      'X.509 certificate PEM detected. Please provide an SPKI public key (-----BEGIN PUBLIC KEY-----) or a public JWK instead.'
    );
  }
  if (expectedLabel === 'PUBLIC KEY' && /-----BEGIN (RSA )?PRIVATE KEY-----/.test(trimmed)) {
    throw new Error(
      'Private key detected. Signature verification should only use a public key (-----BEGIN PUBLIC KEY-----) or public JWK.'
    );
  }
  if (expectedLabel === 'PUBLIC KEY' && /-----BEGIN RSA PUBLIC KEY-----/.test(trimmed)) {
    throw new Error(
      'PKCS#1 RSA public key detected. Convert to SPKI format (-----BEGIN PUBLIC KEY-----) or provide the key as a JWK.'
    );
  }
  if (expectedLabel === 'PRIVATE KEY' && /-----BEGIN RSA PRIVATE KEY-----/.test(trimmed)) {
    throw new Error(
      'PKCS#1 private key detected. Web Crypto requires PKCS#8 format (-----BEGIN PRIVATE KEY-----) or a private JWK.'
    );
  }
  if (expectedLabel === 'PRIVATE KEY' && /-----BEGIN EC PRIVATE KEY-----/.test(trimmed)) {
    throw new Error(
      'SEC1 EC private key detected. Web Crypto requires PKCS#8 format (-----BEGIN PRIVATE KEY-----) or a private JWK.'
    );
  }

  const header = `-----BEGIN ${expectedLabel}-----`;
  const footer = `-----END ${expectedLabel}-----`;
  const start = trimmed.indexOf(header);
  const end = trimmed.indexOf(footer);
  if (start === -1 || end === -1 || end <= start) {
    throw new Error(`Invalid PEM format. Expected "${header}" and "${footer}" block.`);
  }

  const base64Body = trimmed
    .slice(start + header.length, end)
    .replace(/\s+/g, '');

  if (!/^[A-Za-z0-9+/=]+$/.test(base64Body) || base64Body.length === 0) {
    throw new Error('PEM body contains invalid Base64 characters or is empty.');
  }

  const binary = atob(base64Body);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

export function validateJwkForAlgorithm(
  jwk: Record<string, unknown>,
  alg: SupportedAlgorithm,
  mode: 'verify' | 'sign'
): { valid: boolean; errors: string[]; warnings: string[] } {
  const errors: string[] = [];
  const warnings: string[] = [];
  const family = getAlgorithmFamily(alg);

  if (typeof jwk.kty !== 'string' || !jwk.kty) {
    errors.push('JWK is missing the required "kty" (key type) property.');
    return { valid: false, errors, warnings };
  }

  // Check declared alg compatibility if present on JWK
  if (typeof jwk.alg === 'string' && jwk.alg !== alg) {
    errors.push(`JWK declares algorithm "${jwk.alg}", which conflicts with selected algorithm "${alg}".`);
  }

  // Check key use
  if (typeof jwk.use === 'string' && jwk.use !== 'sig') {
    errors.push(`JWK "use" is "${jwk.use}". Expected "sig" for JWS signature operations.`);
  }

  // Check key_ops
  if (Array.isArray(jwk.key_ops)) {
    const requiredOp = mode === 'verify' ? 'verify' : 'sign';
    if (!jwk.key_ops.includes(requiredOp)) {
      errors.push(`JWK "key_ops" (${jwk.key_ops.join(', ')}) does not permit "${requiredOp}".`);
    }
  }

  const privateParams = getPrivateJwkParamsPresent(jwk);
  if (mode === 'verify' && privateParams.length > 0 && family !== 'HMAC') {
    warnings.push(
      `This JWK contains private key parameters (${privateParams.join(', ')}). Only the public portion is needed for verification and private fields will be ignored.`
    );
  }

  if (family === 'HMAC') {
    if (jwk.kty !== 'oct') {
      errors.push(`Algorithm confusion prevented: "${alg}" requires JWK kty "oct", not "${jwk.kty}".`);
    } else if (typeof jwk.k !== 'string' || !jwk.k) {
      errors.push('Symmetric JWK (kty: "oct") is missing required secret parameter "k".');
    }
  } else if (family === 'RSA' || family === 'RSA-PSS') {
    if (jwk.kty !== 'RSA') {
      errors.push(`Algorithm confusion prevented: "${alg}" requires JWK kty "RSA", not "${jwk.kty}".`);
    } else {
      if (typeof jwk.n !== 'string' || typeof jwk.e !== 'string') {
        errors.push('RSA JWK is missing required public parameters "n" and/or "e".');
      }
      if (mode === 'sign' && typeof jwk.d !== 'string') {
        errors.push('RSA signing requires a private JWK containing parameter "d".');
      }
    }
  } else if (family === 'ECDSA') {
    const expectedCurve = getExpectedEcCurve(alg)!;
    if (jwk.kty !== 'EC') {
      errors.push(`Algorithm confusion prevented: "${alg}" requires JWK kty "EC", not "${jwk.kty}".`);
    } else {
      if (jwk.crv !== expectedCurve) {
        errors.push(`ECDSA curve mismatch: "${alg}" requires curve "${expectedCurve}", but JWK specifies "${String(jwk.crv ?? 'missing')}".`);
      }
      if (typeof jwk.x !== 'string' || typeof jwk.y !== 'string') {
        errors.push('EC JWK is missing required public coordinates "x" and/or "y".');
      }
      if (mode === 'sign' && typeof jwk.d !== 'string') {
        errors.push('ECDSA signing requires a private JWK containing parameter "d".');
      }
    }
  } else if (family === 'EdDSA') {
    if (jwk.kty !== 'OKP') {
      errors.push(`Algorithm confusion prevented: "EdDSA" requires JWK kty "OKP", not "${jwk.kty}".`);
    } else {
      if (jwk.crv !== 'Ed25519') {
        errors.push(`Only curve "Ed25519" is supported for EdDSA in this browser inspector (got "${String(jwk.crv ?? 'missing')}").`);
      }
      if (typeof jwk.x !== 'string') {
        errors.push('OKP JWK is missing required public parameter "x".');
      }
      if (mode === 'sign' && typeof jwk.d !== 'string') {
        errors.push('Ed25519 signing requires a private JWK containing parameter "d".');
      }
    }
  }

  return { valid: errors.length === 0, errors, warnings };
}

export async function importVerificationKey(
  alg: SupportedAlgorithm,
  format: 'secret' | 'pem' | 'jwk',
  keyInput: string,
  secretIsBase64Url = false
): Promise<{ key: CryptoKey; warnings: string[] }> {
  const family = getAlgorithmFamily(alg);
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) {
    throw new Error('Web Crypto API (crypto.subtle) is not available in this browser context.');
  }

  if (family === 'EdDSA') {
    const supported = await detectEd25519Support();
    if (!supported) {
      throw new Error('Ed25519 (EdDSA) is not supported by your current browser Web Crypto API implementation.');
    }
  }

  const importAlg = getImportAlgorithm(alg);
  const warnings: string[] = [];

  if (format === 'secret') {
    if (family !== 'HMAC') {
      throw new Error(`Shared secret input is only valid for HMAC algorithms (HS256/384/512), not ${alg}.`);
    }
    if (!keyInput) {
      throw new Error('HMAC shared secret cannot be empty.');
    }
    const keyBytes = secretIsBase64Url ? base64UrlToBytes(keyInput.trim()) : encodeUtf8(keyInput);
    if (keyBytes.length === 0) {
      throw new Error('Decoded HMAC secret is empty.');
    }
    if (keyBytes.length < 32) {
      warnings.push(
        `Shared secret is ${keyBytes.length} bytes. NIST/RFC 7518 recommends at least 32 bytes (256 bits) for HS256 and matching hash length for HS384/HS512.`
      );
    }
    const key = await subtle.importKey('raw', bytesToArrayBuffer(keyBytes), importAlg, false, ['verify']);
    return { key, warnings };
  }

  if (format === 'pem') {
    if (family === 'HMAC') {
      throw new Error(`PEM public keys cannot be used with HMAC algorithm "${alg}". Algorithm confusion prevented.`);
    }
    const der = pemToDerBytes(keyInput, 'PUBLIC KEY');
    const key = await subtle.importKey('spki', bytesToArrayBuffer(der), importAlg, false, ['verify']);
    return { key, warnings };
  }

  // JWK format
  let parsed: unknown;
  try {
    parsed = JSON.parse(keyInput);
  } catch {
    throw new Error('Invalid JWK JSON syntax.');
  }
  if (!isPlainObject(parsed)) {
    throw new Error('JWK must be a JSON object.');
  }

  const validation = validateJwkForAlgorithm(parsed, alg, 'verify');
  warnings.push(...validation.warnings);
  if (!validation.valid) {
    throw new Error(validation.errors.join(' '));
  }

  // Strip private parameters for asymmetric verification so we only ever import public key material
  const jwkToImport: JsonWebKey =
    family === 'HMAC'
      ? { ...(parsed as JsonWebKey), key_ops: ['verify'] }
      : {
          kty: parsed.kty as string,
          crv: parsed.crv as string | undefined,
          n: parsed.n as string | undefined,
          e: parsed.e as string | undefined,
          x: parsed.x as string | undefined,
          y: parsed.y as string | undefined,
          use: 'sig',
          key_ops: ['verify'],
          ext: true,
        };

  const key = await subtle.importKey('jwk', jwkToImport, importAlg, false, ['verify']);
  return { key, warnings };
}

export async function importSigningKey(
  alg: SupportedAlgorithm,
  format: 'secret' | 'pem' | 'jwk',
  keyInput: string,
  secretIsBase64Url = false
): Promise<CryptoKey> {
  const family = getAlgorithmFamily(alg);
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) {
    throw new Error('Web Crypto API (crypto.subtle) is not available in this browser context.');
  }

  if (family === 'EdDSA') {
    const supported = await detectEd25519Support();
    if (!supported) {
      throw new Error('Ed25519 (EdDSA) signing is not supported by your current browser Web Crypto API implementation.');
    }
  }

  const importAlg = getImportAlgorithm(alg);

  if (format === 'secret') {
    if (family !== 'HMAC') {
      throw new Error(`Shared secret signing is only valid for HMAC algorithms, not ${alg}.`);
    }
    if (!keyInput) {
      throw new Error('Shared secret cannot be empty.');
    }
    const keyBytes = secretIsBase64Url ? base64UrlToBytes(keyInput.trim()) : encodeUtf8(keyInput);
    if (keyBytes.length === 0) {
      throw new Error('Decoded secret is empty.');
    }
    return subtle.importKey('raw', bytesToArrayBuffer(keyBytes), importAlg, false, ['sign']);
  }

  if (format === 'pem') {
    if (family === 'HMAC') {
      throw new Error(`PEM private keys cannot be used with HMAC algorithm "${alg}".`);
    }
    const der = pemToDerBytes(keyInput, 'PRIVATE KEY');
    return subtle.importKey('pkcs8', bytesToArrayBuffer(der), importAlg, false, ['sign']);
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(keyInput);
  } catch {
    throw new Error('Invalid JWK JSON syntax.');
  }
  if (!isPlainObject(parsed)) {
    throw new Error('JWK must be a JSON object.');
  }
  const validation = validateJwkForAlgorithm(parsed, alg, 'sign');
  if (!validation.valid) {
    throw new Error(validation.errors.join(' '));
  }
  const cleanJwk: JsonWebKey = { ...(parsed as JsonWebKey), key_ops: ['sign'], ext: true };
  delete cleanJwk.alg;
  return subtle.importKey('jwk', cleanJwk, importAlg, false, ['sign']);
}
