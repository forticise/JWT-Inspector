import { base64UrlEncodeString } from '../utils/base64url';
import { signJwtToken } from '../services/signature-verifier';
import type { SupportedAlgorithm, VerificationKeyFormat } from '../types/jwt';

export interface DemoTokenPreset {
  id: string;
  label: string;
  description: string;
  token: string;
  algorithm: SupportedAlgorithm | 'none' | 'JWE';
  keyFormat?: VerificationKeyFormat;
  keyValue?: string;
  isSignedExample: boolean;
}

export const DEMO_HMAC_SECRET = 'forticise-demo-non-production-secret-32b!';

export async function generateDemoHmacToken(): Promise<DemoTokenPreset> {
  const now = Math.floor(Date.now() / 1000);
  const token = await signJwtToken({
    header: {
      alg: 'HS256',
      typ: 'JWT',
      kid: 'demo-hmac-2026',
    },
    payload: {
      iss: 'https://demo.forticise.local',
      sub: 'user_demo_1042',
      aud: 'forticise-inspector-demo',
      name: 'Demo Developer',
      role: 'security_analyst',
      scope: 'read:tokens inspect:claims',
      iat: now - 120,
      nbf: now - 120,
      exp: now + 3600,
      jti: 'demo-jti-7f9a2c1e',
    },
    algorithm: 'HS256',
    keyFormat: 'secret',
    keyInput: DEMO_HMAC_SECRET,
  });

  return {
    id: 'hs256-valid',
    label: 'HS256 Valid Demo',
    description: 'Non-production HS256 token signed locally in your browser with a demo secret.',
    token,
    algorithm: 'HS256',
    keyFormat: 'secret',
    keyValue: DEMO_HMAC_SECRET,
    isSignedExample: true,
  };
}

export async function generateDemoEs256Token(): Promise<DemoTokenPreset> {
  const now = Math.floor(Date.now() / 1000);
  const pair = await crypto.subtle.generateKey(
    { name: 'ECDSA', namedCurve: 'P-256' },
    true,
    ['sign', 'verify']
  );
  const privJwk = await crypto.subtle.exportKey('jwk', pair.privateKey);
  const pubJwk = await crypto.subtle.exportKey('jwk', pair.publicKey);
  const publicJwkWithMeta = {
    ...pubJwk,
    kid: 'demo-ec-p256-key-1',
    alg: 'ES256',
    use: 'sig',
  };

  const token = await signJwtToken({
    header: {
      alg: 'ES256',
      typ: 'JWT',
      kid: 'demo-ec-p256-key-1',
    },
    payload: {
      iss: 'https://auth.example.test',
      sub: 'svc-demo-worker',
      aud: ['api.example.test'],
      iat: now - 300,
      exp: now + 1800,
      jti: 'demo-es256-0091',
      env: 'sandbox-demo',
    },
    algorithm: 'ES256',
    keyFormat: 'jwk',
    keyInput: JSON.stringify(privJwk),
  });

  return {
    id: 'es256-ephemeral',
    label: 'ES256 Demo + Public JWK',
    description: 'Ephemeral P-256 demo token generated locally with its matching public JWK.',
    token,
    algorithm: 'ES256',
    keyFormat: 'jwk',
    keyValue: JSON.stringify(publicJwkWithMeta, null, 2),
    isSignedExample: true,
  };
}

export function buildDemoExpiredAndWarningToken(): DemoTokenPreset {
  const now = Math.floor(Date.now() / 1000);
  const header = base64UrlEncodeString(
    JSON.stringify({
      alg: 'none',
      typ: 'JWT',
      jku: 'http://untrusted.example.test/.well-known/jwks.json',
      crit: ['custom_ext'],
      custom_ext: true,
    })
  );
  const payload = base64UrlEncodeString(
    JSON.stringify({
      iss: 'https://legacy.example.test',
      sub: 'demo-audit-subject',
      iat: now - 86400 * 14,
      exp: now - 86400 * 2,
      api_key: 'REDACTED_DEMO_PLACEHOLDER',
    })
  );
  return {
    id: 'insecure-demo',
    label: 'Insecure Warnings Demo',
    description: 'Unsigned alg:none expired demo token demonstrating security analyzer findings.',
    token: `${header}.${payload}.`,
    algorithm: 'none',
    isSignedExample: false,
  };
}

export function buildDemoJweToken(): DemoTokenPreset {
  const header = base64UrlEncodeString(
    JSON.stringify({
      alg: 'RSA-OAEP-256',
      enc: 'A256GCM',
      typ: 'JWE',
      kid: 'demo-enc-key-1',
    })
  );
  // Clearly synthetic non-decryptable demo segments illustrating 5-part JWE structure
  return {
    id: 'jwe-structure-demo',
    label: 'JWE 5-Segment Demo',
    description: 'Illustrative 5-segment compact JWE token for structure inspection.',
    token: `${header}.ZGVtby1lbmNyeXB0ZWQta2V5.ZGVtby1pdi0xMjM0NQ.ZGVtby1jaXBoZXJ0ZXh0LXBheWxvYWQ.ZGVtby1hdXRoLXRhZw`,
    algorithm: 'JWE',
    isSignedExample: false,
  };
}

export async function generateDemoJwksSample(): Promise<string> {
  const ecPair = await crypto.subtle.generateKey(
    { name: 'ECDSA', namedCurve: 'P-256' },
    true,
    ['sign', 'verify']
  );
  const rsaPair = await crypto.subtle.generateKey(
    {
      name: 'RSASSA-PKCS1-v1_5',
      modulusLength: 2048,
      publicExponent: new Uint8Array([1, 0, 1]),
      hash: 'SHA-256',
    },
    true,
    ['sign', 'verify']
  );
  const ecPub = await crypto.subtle.exportKey('jwk', ecPair.publicKey);
  const rsaPub = await crypto.subtle.exportKey('jwk', rsaPair.publicKey);

  return JSON.stringify(
    {
      keys: [
        {
          ...ecPub,
          kid: 'demo-ec-2026-01',
          use: 'sig',
          alg: 'ES256',
        },
        {
          ...rsaPub,
          kid: 'demo-rsa-2026-01',
          use: 'sig',
          alg: 'RS256',
        },
      ],
    },
    null,
    2
  );
}
