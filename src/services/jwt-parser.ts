import type { JwtHeader, JwtPayload, ParsedJwt } from '../types/jwt';
import { base64UrlDecodeString, base64UrlToBytes, encodeUtf8, isValidBase64Url } from '../utils/base64url';
import { isPlainObject, MAX_TOKEN_LENGTH, normalizeTokenInput } from '../utils/validation';

export function parseJwtToken(rawInput: string): ParsedJwt {
  const normalized = normalizeTokenInput(rawInput);
  const sizeBytes = encodeUtf8(normalized).length;

  if (!normalized) {
    return {
      kind: 'empty',
      raw: '',
      segments: [],
      errors: [],
      warnings: [],
      sizeBytes: 0,
    };
  }

  const errors: string[] = [];
  const warnings: string[] = [];

  if (sizeBytes > MAX_TOKEN_LENGTH) {
    return {
      kind: 'invalid',
      raw: normalized,
      segments: [],
      errors: [
        `Token size (${sizeBytes.toLocaleString()} bytes) exceeds the safe local inspection limit of ${MAX_TOKEN_LENGTH.toLocaleString()} bytes.`,
      ],
      warnings: [],
      sizeBytes,
    };
  }

  const segments = normalized.split('.');

  // JWE compact serialization: 5 dot-separated segments
  if (segments.length === 5) {
    const [protectedHeaderRaw, encryptedKeyRaw, ivRaw, ciphertextRaw, authTagRaw] = segments;

    let protectedHeader: JwtHeader | null = null;
    let protectedHeaderError: string | undefined;

    if (!protectedHeaderRaw) {
      protectedHeaderError = 'JWE protected header segment is empty.';
      errors.push(protectedHeaderError);
    } else if (!isValidBase64Url(protectedHeaderRaw)) {
      protectedHeaderError = 'JWE protected header contains invalid Base64URL characters.';
      errors.push(protectedHeaderError);
    } else {
      try {
        const { text } = base64UrlDecodeString(protectedHeaderRaw);
        const parsed = JSON.parse(text);
        if (!isPlainObject(parsed)) {
          protectedHeaderError = 'JWE protected header JSON must be an object.';
          errors.push(protectedHeaderError);
        } else {
          protectedHeader = parsed as JwtHeader;
        }
      } catch (err) {
        protectedHeaderError = `Failed to decode JWE protected header: ${
          err instanceof Error ? err.message : 'Invalid encoding or JSON.'
        }`;
        errors.push(protectedHeaderError);
      }
    }

    const segmentLabels: Array<[string, string]> = [
      ['Encrypted key', encryptedKeyRaw],
      ['Initialization vector', ivRaw],
      ['Ciphertext', ciphertextRaw],
      ['Authentication tag', authTagRaw],
    ];
    for (const [label, value] of segmentLabels) {
      if (value && !isValidBase64Url(value)) {
        errors.push(`JWE ${label} segment contains invalid Base64URL characters.`);
      }
    }

    warnings.push(
      'This token uses JWE (JSON Web Encryption) 5-segment compact serialization. Its payload is encrypted and cannot be decoded like a 3-segment JWS. Decryption is not performed in this release.'
    );

    return {
      kind: 'jwe',
      raw: normalized,
      segments,
      jwe: {
        protectedHeaderRaw,
        encryptedKeyRaw,
        ivRaw,
        ciphertextRaw,
        authTagRaw,
        protectedHeader,
        protectedHeaderError,
      },
      errors,
      warnings,
      sizeBytes,
    };
  }

  // JWS compact serialization requires exactly 3 segments
  if (segments.length !== 3) {
    return {
      kind: 'invalid',
      raw: normalized,
      segments,
      errors: [
        `Malformed compact JWT structure: expected 3 dot-separated segments (header.payload.signature) for JWS or 5 for JWE, but found ${segments.length}.`,
      ],
      warnings: [],
      sizeBytes,
    };
  }

  const [headerRaw, payloadRaw, signatureRaw] = segments;
  let header: JwtHeader | undefined;
  let payload: JwtPayload | undefined;
  let headerBytes: Uint8Array | undefined;
  let payloadBytes: Uint8Array | undefined;
  let signatureBytes: Uint8Array | undefined;

  // Validate header segment
  if (!headerRaw) {
    errors.push('Header segment is empty.');
  } else if (!isValidBase64Url(headerRaw)) {
    errors.push('Header segment contains invalid Base64URL characters or invalid length.');
  } else {
    try {
      const decoded = base64UrlDecodeString(headerRaw);
      headerBytes = decoded.bytes;
      let parsed: unknown;
      try {
        parsed = JSON.parse(decoded.text);
      } catch {
        throw new Error('Header does not contain valid JSON.');
      }
      if (!isPlainObject(parsed)) {
        throw new Error('Header JSON must be an object.');
      }
      header = parsed as JwtHeader;
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Unable to decode header.';
      errors.push(msg.includes('UTF-8') || msg.includes('encoded') ? `Header UTF-8 decoding failed: ${msg}` : msg);
    }
  }

  // Validate payload segment
  if (!payloadRaw) {
    errors.push('Payload segment is empty.');
  } else if (!isValidBase64Url(payloadRaw)) {
    errors.push('Payload segment contains invalid Base64URL characters or invalid length.');
  } else {
    try {
      const decoded = base64UrlDecodeString(payloadRaw);
      payloadBytes = decoded.bytes;
      let parsed: unknown;
      try {
        parsed = JSON.parse(decoded.text);
      } catch {
        throw new Error('Payload does not contain valid JSON.');
      }
      if (!isPlainObject(parsed)) {
        throw new Error('Payload JSON must be an object.');
      }
      payload = parsed as JwtPayload;
    } catch (err) {
      const msg = err instanceof Error ? err.message : 'Unable to decode payload.';
      errors.push(msg.includes('UTF-8') || msg.includes('encoded') ? `Payload UTF-8 decoding failed: ${msg}` : msg);
    }
  }

  // Validate signature segment (empty signature allowed structurally so alg:none / unsigned tokens are flagged properly)
  if (!signatureRaw) {
    warnings.push('Signature segment is empty. This token is unsigned and cannot be verified.');
    signatureBytes = new Uint8Array(0);
  } else if (!isValidBase64Url(signatureRaw)) {
    errors.push('Signature segment contains invalid Base64URL characters or invalid length.');
  } else {
    try {
      signatureBytes = base64UrlToBytes(signatureRaw);
    } catch (err) {
      errors.push(
        `Signature Base64URL decoding failed: ${err instanceof Error ? err.message : 'Invalid Base64URL.'}`
      );
    }
  }

  if (errors.length > 0 && (!header || !payload)) {
    return {
      kind: 'invalid',
      raw: normalized,
      segments,
      headerRaw,
      payloadRaw,
      signatureRaw,
      header,
      payload,
      headerBytes,
      payloadBytes,
      signatureBytes,
      signingInput: `${headerRaw}.${payloadRaw}`,
      errors,
      warnings,
      sizeBytes,
    };
  }

  return {
    kind: 'jws',
    raw: normalized,
    segments,
    headerRaw,
    payloadRaw,
    signatureRaw,
    header,
    payload,
    headerBytes,
    payloadBytes,
    signatureBytes,
    signingInput: `${headerRaw}.${payloadRaw}`,
    errors,
    warnings,
    sizeBytes,
  };
}
