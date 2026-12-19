export const MAX_TOKEN_LENGTH = 65536; // 64 KB sanity limit for browser inspection

export const SENSITIVE_CLAIM_PATTERNS: readonly RegExp[] = [
  /^pass(word|phrase|code)?$/i,
  /^pwd$/i,
  /^secret/i,
  /client_?secret/i,
  /api_?key/i,
  /access_?token/i,
  /refresh_?token/i,
  /id_?token/i,
  /private_?key/i,
  /auth_?token/i,
  /session_?key/i,
  /credit_?card/i,
  /card_?number/i,
  /cvv|cvc/i,
  /ssn|social_?security/i,
  /bearer/i,
  /credential/i,
];

export function isSensitiveClaimName(key: string): boolean {
  const normalized = key.trim();
  return SENSITIVE_CLAIM_PATTERNS.some((pattern) => pattern.test(normalized));
}

export function findSensitiveClaimKeys(obj: unknown, prefix = '', maxDepth = 6): string[] {
  if (!obj || typeof obj !== 'object' || maxDepth <= 0) {
    return [];
  }
  const found: string[] = [];
  if (Array.isArray(obj)) {
    obj.slice(0, 50).forEach((item, idx) => {
      found.push(...findSensitiveClaimKeys(item, `${prefix}[${idx}]`, maxDepth - 1));
    });
    return found;
  }
  for (const [k, v] of Object.entries(obj as Record<string, unknown>)) {
    const path = prefix ? `${prefix}.${k}` : k;
    if (isSensitiveClaimName(k)) {
      found.push(path);
    }
    if (v && typeof v === 'object') {
      found.push(...findSensitiveClaimKeys(v, path, maxDepth - 1));
    }
  }
  return Array.from(new Set(found));
}

export function normalizeTokenInput(raw: string): string {
  let trimmed = raw.trim();
  // Remove accidental surrounding quotes when copied from JSON strings
  if (
    (trimmed.startsWith('"') && trimmed.endsWith('"')) ||
    (trimmed.startsWith("'") && trimmed.endsWith("'"))
  ) {
    trimmed = trimmed.slice(1, -1).trim();
  }
  // Trim optional "Bearer " prefix safely
  if (/^bearer\s+/i.test(trimmed)) {
    trimmed = trimmed.replace(/^bearer\s+/i, '').trim();
  }
  // Strip accidental line breaks inside copied tokens
  return trimmed.replace(/[\r\n\t ]+/g, '');
}

export function isPlainObject(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null && !Array.isArray(value);
}

export function isValidUrlSyntax(value: string): boolean {
  try {
    const parsed = new URL(value);
    return parsed.protocol === 'https:' || parsed.protocol === 'http:';
  } catch {
    return false;
  }
}

export function getPrivateJwkParamsPresent(jwk: Record<string, unknown>): string[] {
  const privateFields = ['d', 'p', 'q', 'dp', 'dq', 'qi', 'oth'];
  return privateFields.filter((field) => field in jwk && jwk[field] !== undefined);
}

export function stripPrivateJwkMaterial(jwk: Record<string, unknown>): Record<string, unknown> {
  const privateFields = new Set(['d', 'p', 'q', 'dp', 'dq', 'qi', 'oth', 'k']);
  const sanitized: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(jwk)) {
    if (!privateFields.has(key)) {
      sanitized[key] = value;
    }
  }
  return sanitized;
}
