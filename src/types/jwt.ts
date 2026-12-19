export type JwtTokenKind = 'jws' | 'jwe' | 'invalid' | 'empty';

export type SupportedAlgorithm =
  | 'HS256'
  | 'HS384'
  | 'HS512'
  | 'RS256'
  | 'RS384'
  | 'RS512'
  | 'PS256'
  | 'PS384'
  | 'PS512'
  | 'ES256'
  | 'ES384'
  | 'ES512'
  | 'EdDSA';

export const SUPPORTED_ALGORITHMS: readonly SupportedAlgorithm[] = [
  'HS256',
  'HS384',
  'HS512',
  'RS256',
  'RS384',
  'RS512',
  'PS256',
  'PS384',
  'PS512',
  'ES256',
  'ES384',
  'ES512',
  'EdDSA',
] as const;

export const HMAC_ALGORITHMS: readonly SupportedAlgorithm[] = ['HS256', 'HS384', 'HS512'];
export const RSA_PKCS1_ALGORITHMS: readonly SupportedAlgorithm[] = ['RS256', 'RS384', 'RS512'];
export const RSA_PSS_ALGORITHMS: readonly SupportedAlgorithm[] = ['PS256', 'PS384', 'PS512'];
export const ECDSA_ALGORITHMS: readonly SupportedAlgorithm[] = ['ES256', 'ES384', 'ES512'];

export type AlgorithmFamily = 'HMAC' | 'RSA' | 'RSA-PSS' | 'ECDSA' | 'EdDSA' | 'NONE' | 'UNSUPPORTED';

export interface JwtHeader {
  alg?: string;
  typ?: string;
  cty?: string;
  kid?: string;
  jku?: string;
  jwk?: Record<string, unknown>;
  x5u?: string;
  x5c?: string[];
  crit?: string[];
  b64?: boolean;
  [key: string]: unknown;
}

export interface JwtPayload {
  iss?: unknown;
  sub?: unknown;
  aud?: unknown;
  exp?: unknown;
  nbf?: unknown;
  iat?: unknown;
  jti?: unknown;
  [key: string]: unknown;
}

export interface JweSegments {
  protectedHeaderRaw: string;
  encryptedKeyRaw: string;
  ivRaw: string;
  ciphertextRaw: string;
  authTagRaw: string;
  protectedHeader: JwtHeader | null;
  protectedHeaderError?: string;
}

export interface ParsedJwt {
  kind: JwtTokenKind;
  raw: string;
  segments: string[];
  // JWS fields
  headerRaw?: string;
  payloadRaw?: string;
  signatureRaw?: string;
  header?: JwtHeader;
  payload?: JwtPayload;
  headerBytes?: Uint8Array;
  payloadBytes?: Uint8Array;
  signatureBytes?: Uint8Array;
  signingInput?: string;
  // JWE fields
  jwe?: JweSegments;
  // Diagnostics
  errors: string[];
  warnings: string[];
  sizeBytes: number;
}

export type ClaimStatus = 'valid' | 'invalid' | 'missing' | 'expired' | 'not_yet_valid' | 'warning' | 'info';

export interface ClaimValidationConfig {
  expectedIssuer: string;
  expectedAudience: string;
  maxAgeSeconds: string; // empty string disables check
  clockToleranceSeconds: number;
}

export interface ClaimEvaluation {
  claim: string;
  label: string;
  present: boolean;
  rawValue: unknown;
  status: ClaimStatus;
  message: string;
  utc?: string;
  local?: string;
  relative?: string;
}

export interface ClaimValidationSummary {
  evaluations: ClaimEvaluation[];
  overallStatus: 'valid' | 'expired' | 'not_yet_valid' | 'invalid' | 'incomplete';
  issuesCount: number;
  missingCount: number;
}

export type VerificationStatus =
  | 'unverified'
  | 'verified'
  | 'invalid'
  | 'missing_key'
  | 'unsupported'
  | 'invalid_key'
  | 'algorithm_mismatch'
  | 'error';

export type VerificationKeyFormat = 'secret' | 'pem' | 'jwk';

export interface VerificationResult {
  status: VerificationStatus;
  message: string;
  algorithmUsed?: string;
  tokenAlgorithm?: string;
  details?: string;
  verifiedAt?: string;
}

export interface JwkKeyInfo {
  index: number;
  jwk: Record<string, unknown>;
  kid?: string;
  kty?: string;
  alg?: string;
  use?: string;
  keyOps?: string[];
  crv?: string;
  hasPrivateMaterial: boolean;
  compatibleAlgorithms: SupportedAlgorithm[];
  warnings: string[];
  errors: string[];
  isPublicCompatible: boolean;
}

export interface ParsedJwks {
  valid: boolean;
  keys: JwkKeyInfo[];
  errors: string[];
  warnings: string[];
}

export type FindingSeverity = 'critical' | 'high' | 'medium' | 'low' | 'info';

export interface SecurityFinding {
  id: string;
  severity: FindingSeverity;
  category: 'Algorithm' | 'Header' | 'Claims' | 'Structure' | 'Sensitive Data' | 'Verification';
  title: string;
  explanation: string;
  recommendation: string;
}

export interface DiffEntry {
  path: string;
  status: 'added' | 'removed' | 'modified' | 'unchanged';
  leftValue?: unknown;
  rightValue?: unknown;
  note?: string;
}

export interface TokenComparisonResult {
  headerDiffs: DiffEntry[];
  payloadDiffs: DiffEntry[];
  signatureChanged: boolean;
  algorithmChanged: boolean;
  expirationDiff?: string;
  issuerChanged: boolean;
  audienceChanged: boolean;
  summary: {
    added: number;
    removed: number;
    modified: number;
    unchanged: number;
  };
}

export type TokenOverallState =
  | 'verified'
  | 'invalid'
  | 'expired'
  | 'not_yet_valid'
  | 'unverified'
  | 'unsupported'
  | 'malformed';

export interface HandoffVerificationState {
  jwkJson?: string;
  algorithm?: SupportedAlgorithm;
  kid?: string;
}
