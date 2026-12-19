import type { JwkKeyInfo, ParsedJwks, SupportedAlgorithm } from '../types/jwt';
import { getPrivateJwkParamsPresent, isPlainObject, stripPrivateJwkMaterial } from '../utils/validation';

export function inferCompatibleAlgorithms(jwk: Record<string, unknown>): SupportedAlgorithm[] {
  const kty = typeof jwk.kty === 'string' ? jwk.kty : '';
  const crv = typeof jwk.crv === 'string' ? jwk.crv : '';

  if (kty === 'RSA') {
    return ['RS256', 'RS384', 'RS512', 'PS256', 'PS384', 'PS512'];
  }
  if (kty === 'EC') {
    if (crv === 'P-256') return ['ES256'];
    if (crv === 'P-384') return ['ES384'];
    if (crv === 'P-521') return ['ES512'];
    return [];
  }
  if (kty === 'OKP') {
    if (crv === 'Ed25519') return ['EdDSA'];
    return [];
  }
  if (kty === 'oct') {
    return ['HS256', 'HS384', 'HS512'];
  }
  return [];
}

export function parseJwksJson(rawJson: string): ParsedJwks {
  const trimmed = rawJson.trim();
  if (!trimmed) {
    return {
      valid: false,
      keys: [],
      errors: ['Paste a JWKS JSON object containing a "keys" array.'],
      warnings: [],
    };
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(trimmed);
  } catch {
    return {
      valid: false,
      keys: [],
      errors: ['Invalid JSON syntax in JWKS input.'],
      warnings: [],
    };
  }

  if (!isPlainObject(parsed)) {
    return {
      valid: false,
      keys: [],
      errors: ['JWKS must be a JSON object with a "keys" array.'],
      warnings: [],
    };
  }

  if (!Array.isArray(parsed.keys)) {
    return {
      valid: false,
      keys: [],
      errors: ['JWKS JSON is missing the required "keys" array property.'],
      warnings: [],
    };
  }

  const globalWarnings: string[] = [];
  const keys: JwkKeyInfo[] = [];

  parsed.keys.forEach((rawKey, index) => {
    const warnings: string[] = [];
    const errors: string[] = [];

    if (!isPlainObject(rawKey)) {
      errors.push(`Entry at index ${index} is not a JSON object.`);
      keys.push({
        index,
        jwk: {},
        hasPrivateMaterial: false,
        compatibleAlgorithms: [],
        warnings,
        errors,
        isPublicCompatible: false,
      });
      return;
    }

    const kty = typeof rawKey.kty === 'string' ? rawKey.kty : undefined;
    const kid = typeof rawKey.kid === 'string' ? rawKey.kid : undefined;
    const alg = typeof rawKey.alg === 'string' ? rawKey.alg : undefined;
    const use = typeof rawKey.use === 'string' ? rawKey.use : undefined;
    const crv = typeof rawKey.crv === 'string' ? rawKey.crv : undefined;
    const keyOps = Array.isArray(rawKey.key_ops)
      ? rawKey.key_ops.filter((item): item is string => typeof item === 'string')
      : undefined;

    if (!kty) {
      errors.push('Missing required "kty" property.');
    }

    const privateFields = getPrivateJwkParamsPresent(rawKey);
    const isSymmetric = kty === 'oct';
    const hasPrivateMaterial = privateFields.length > 0 || (isSymmetric && typeof rawKey.k === 'string');

    if (hasPrivateMaterial) {
      warnings.push(
        isSymmetric
          ? 'Symmetric key ("oct") contains secret material. Secret values are hidden from public exports.'
          : `Contains private key parameters (${privateFields.join(', ')}). Private fields are stripped and never displayed or exported.`
      );
      globalWarnings.push(
        `Key #${index + 1}${kid ? ` (kid: ${kid})` : ''} contains sensitive key material. Never share private keys or symmetric secrets in a public JWKS.`
      );
    }

    const compatibleAlgorithms = inferCompatibleAlgorithms(rawKey);
    if (kty && compatibleAlgorithms.length === 0) {
      warnings.push(`Key type "${kty}"${crv ? ` with curve "${crv}"` : ''} is not supported for verification here.`);
    }

    if (use && use !== 'sig') {
      warnings.push(`Key "use" is "${use}" (expected "sig" for JWS signature verification).`);
    }

    if (keyOps && !keyOps.includes('verify')) {
      warnings.push(`Key "key_ops" (${keyOps.join(', ')}) does not include "verify".`);
    }

    if (kty === 'RSA' && (typeof rawKey.n !== 'string' || typeof rawKey.e !== 'string')) {
      errors.push('RSA key is missing required public parameters "n" and/or "e".');
    }
    if (kty === 'EC' && (typeof rawKey.x !== 'string' || typeof rawKey.y !== 'string' || !crv)) {
      errors.push('EC key is missing required public parameters "crv", "x", and/or "y".');
    }
    if (kty === 'OKP' && (typeof rawKey.x !== 'string' || !crv)) {
      errors.push('OKP key is missing required public parameters "crv" and/or "x".');
    }

    // Store sanitized copy with private/secret material stripped for safe UI display
    const sanitizedJwk = stripPrivateJwkMaterial(rawKey);
    const isPublicCompatible =
      errors.length === 0 &&
      !isSymmetric &&
      compatibleAlgorithms.length > 0 &&
      (!use || use === 'sig') &&
      (!keyOps || keyOps.includes('verify'));

    keys.push({
      index,
      jwk: sanitizedJwk,
      kid,
      kty,
      alg,
      use,
      keyOps,
      crv,
      hasPrivateMaterial,
      compatibleAlgorithms,
      warnings,
      errors,
      isPublicCompatible,
    });
  });

  // Detect duplicate kids
  const kidCounts = new Map<string, number>();
  for (const key of keys) {
    if (key.kid) {
      kidCounts.set(key.kid, (kidCounts.get(key.kid) ?? 0) + 1);
    }
  }
  for (const [kid, count] of kidCounts.entries()) {
    if (count > 1) {
      globalWarnings.push(
        `Ambiguous JWKS: ${count} keys share the same key ID "${kid}". Explicit manual key selection is required.`
      );
    }
  }

  return {
    valid: true,
    keys,
    errors: [],
    warnings: globalWarnings,
  };
}

export function findKeysByKid(jwks: ParsedJwks, kid?: string): {
  matches: JwkKeyInfo[];
  ambiguous: boolean;
} {
  if (!jwks.valid || !kid) {
    return { matches: [], ambiguous: false };
  }
  const matches = jwks.keys.filter((k) => k.kid === kid);
  return { matches, ambiguous: matches.length > 1 };
}
