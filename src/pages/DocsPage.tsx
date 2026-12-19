import { useState } from 'react';
import { BookOpen } from 'lucide-react';

interface DocSection {
  id: string;
  title: string;
  body: string[];
  code?: string;
}

const DOC_SECTIONS: DocSection[] = [
  {
    id: 'what-is-jwt',
    title: '1. What is JWT?',
    body: [
      'A JSON Web Token (JWT, RFC 7519) is a compact, URL-safe format for representing claims transferred between two parties. Claims are encoded as a JSON object and protected either by a digital signature/MAC (JWS) or by encryption (JWE).',
      'JWTs are widely used in OAuth 2.0, OpenID Connect (OIDC), API authorization, and stateless session verification. Because standard JWS tokens are only encoded rather than encrypted, anyone who obtains the token can read its contents.',
    ],
  },
  {
    id: 'what-is-jws',
    title: '2. What is JWS?',
    body: [
      'JSON Web Signature (JWS, RFC 7515) represents integrity-protected content using three dot-separated Base64URL segments: header.payload.signature.',
      'The signature is computed over the exact ASCII signing input (base64url(header) + "." + base64url(payload)). Any change to either segment invalidates the signature.',
    ],
  },
  {
    id: 'what-is-jwe',
    title: '3. What is JWE?',
    body: [
      'JSON Web Encryption (JWE, RFC 7516) provides confidentiality as well as authenticated integrity using five dot-separated Base64URL segments: protectedHeader.encryptedKey.iv.ciphertext.authenticationTag.',
      'Unlike JWS, a JWE payload cannot be decoded with Base64URL alone—you must possess the appropriate decryption key. Forticise detects 5-segment JWE tokens and inspects the protected header without promising decryption.',
    ],
  },
  {
    id: 'jwt-structure',
    title: '4. JWT Structure',
    body: [
      'Compact JWS: header.payload.signature (3 segments).',
      'Compact JWE: protectedHeader.encryptedKey.iv.ciphertext.authTag (5 segments).',
    ],
    code: 'eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxMjM0NTY3ODkwIn0.<signature>',
  },
  {
    id: 'base64url',
    title: '5. Base64URL Encoding',
    body: [
      'Base64URL (RFC 4648 Section 5) is a URL-safe variant of Base64 that replaces "+" with "-", "/" with "_", and omits trailing "=" padding characters so tokens can travel cleanly in HTTP headers and URIs.',
      'Encoding is completely reversible without a key. It provides zero confidentiality.',
    ],
  },
  {
    id: 'headers',
    title: '6. JWT Headers',
    body: [
      'The protected header describes metadata required to verify or decrypt the token. Common parameters include alg (algorithm), typ (token type, usually "JWT"), cty (content type), kid (key ID), jku (remote JWK Set URL), jwk (embedded key), x5u/x5c (X.509 references), crit (critical extensions that must be understood), and b64 (unencoded payload flag).',
      'Never blindly trust attacker-controlled header parameters such as jku, x5u, embedded jwk, or unsanitized kid values.',
    ],
  },
  {
    id: 'claims',
    title: '7. JWT Claims',
    body: [
      'RFC 7519 defines registered claim names: iss (issuer), sub (subject), aud (audience), exp (expiration time), nbf (not before), iat (issued at), and jti (JWT ID). NumericDate claims (exp, nbf, iat) must be Unix timestamps in seconds, not milliseconds.',
      'Applications may also define custom claims, but must never store secrets, passwords, or private credentials inside JWS payloads.',
    ],
  },
  {
    id: 'signature-verification',
    title: '8. Signature Verification',
    body: [
      'Signature verification recomputes or mathematically validates the JWS signature using a trusted key and an explicitly allowlisted algorithm. Always constrain the allowed algorithm on the verifier side instead of reading "alg" blindly from the untrusted header.',
      'Forticise performs all cryptographic verification locally in your browser via the standard Web Crypto API (crypto.subtle).',
    ],
  },
  {
    id: 'hmac-vs-rsa',
    title: '9. HMAC vs. RSA',
    body: [
      'HMAC (HS256, HS384, HS512) is symmetric: the same shared secret both signs and verifies tokens. Anyone with the secret can forge valid tokens, making HMAC unsuitable when untrusted or multiple independent consumers verify tokens.',
      'RSA (RS256/384/512 PKCS#1 v1.5 and PS256/384/512 RSA-PSS) is asymmetric: only the issuer holds the private key to sign, while verifiers only need the public key.',
    ],
  },
  {
    id: 'ecdsa',
    title: '10. ECDSA',
    body: [
      'ECDSA (ES256 on P-256, ES384 on P-384, ES512 on P-521) provides strong asymmetric security with much smaller keys and signatures than RSA. In JWS, ECDSA signatures use fixed-length raw IEEE P1363 concatenation (r || s): 64 bytes for ES256, 96 bytes for ES384, and 132 bytes for ES512.',
    ],
  },
  {
    id: 'eddsa',
    title: '11. EdDSA',
    body: [
      'EdDSA with Ed25519 (RFC 8037) offers fast, deterministic, side-channel-resistant signatures with compact 32-byte keys and 64-byte signatures.',
      'Support depends on your browser’s Web Crypto API implementation. Forticise detects native Ed25519 support at runtime and reports clearly when unavailable instead of simulating verification.',
    ],
  },
  {
    id: 'jwks',
    title: '12. JWKS (JSON Web Key Set)',
    body: [
      'A JWKS (RFC 7517) is a JSON object containing a "keys" array of public JWK entries, often identified by "kid" so issuers can rotate keys smoothly.',
      'For security, Forticise never auto-fetches remote JWKS URLs from an untrusted token header or issuer claim. Always paste or pin trusted JWKS documents explicitly.',
    ],
  },
  {
    id: 'expiration',
    title: '13. Token Expiration',
    body: [
      'Short-lived tokens limit the impact of theft because stateless JWTs are difficult to revoke immediately. Always include "exp" and validate both "exp" and "nbf" with a small clock skew tolerance (e.g., 30–60 seconds).',
    ],
  },
  {
    id: 'common-mistakes',
    title: '14. Common JWT Security Mistakes',
    body: [
      'Accepting "alg: none" unsigned tokens.',
      'Algorithm confusion (passing an RSA/EC public key as an HMAC shared secret).',
      'Trusting remote "jku" or "x5u" URLs or embedded "jwk" headers without pinning.',
      'Ignoring "crit" critical header extensions.',
      'Skipping "iss", "aud", "exp", or "nbf" validation.',
      'Storing passwords, API keys, or sensitive PII in unencrypted JWS payloads.',
      'Passing unsanitized "kid" strings into SQL queries or file paths.',
    ],
  },
  {
    id: 'decoding-vs-verification',
    title: '15. Why Decoding Is Not Verification',
    body: [
      'Anyone can create a valid-looking Base64URL header and payload claiming role: "admin" in seconds without any key. Decoding merely reveals untrusted bytes. Only cryptographic signature verification using a trusted key proves the token was signed by the expected party and has not been altered.',
    ],
  },
  {
    id: 'valid-sig-vs-authz',
    title: '16. Why a Valid Signature Does Not Guarantee Authorization',
    body: [
      'Even after a signature verifies mathematically, the token may be expired, revoked, intended for a different audience (aud), issued by an untrusted tenant (iss), or lack the required scopes/permissions for the requested action. Always combine signature verification with full claim validation and server-side authorization checks.',
    ],
  },
];

export function DocsPage() {
  const [activeId, setActiveId] = useState(DOC_SECTIONS[0].id);

  return (
    <div className="space-y-6">
      <div className="space-y-1.5 border-b border-slate-200 dark:border-slate-800 pb-5">
        <h1 className="text-2xl font-bold tracking-tight text-slate-900 dark:text-white flex items-center gap-2.5">
          <BookOpen className="h-6 w-6 text-blue-600 dark:text-cyan-400" aria-hidden="true" />
          <span>Documentation & Security Reference</span>
        </h1>
        <p className="text-sm text-slate-600 dark:text-slate-400 max-w-3xl">
          Accurate technical guidance on JSON Web Tokens, cryptographic algorithms, JWKS key management, and common authentication vulnerabilities.
        </p>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
        <nav
          aria-label="Documentation topics"
          className="lg:col-span-3 lg:sticky lg:top-20 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0b1120] p-3 space-y-0.5 max-h-[75vh] overflow-y-auto"
        >
          {DOC_SECTIONS.map((sec) => (
            <a
              key={sec.id}
              href={`#${sec.id}`}
              onClick={() => setActiveId(sec.id)}
              className={`block rounded-md px-3 py-1.5 text-xs font-medium transition-colors ${
                activeId === sec.id
                  ? 'bg-blue-50 dark:bg-cyan-500/10 text-blue-600 dark:text-cyan-400'
                  : 'text-slate-600 dark:text-slate-400 hover:bg-slate-100 dark:hover:bg-slate-800 hover:text-slate-900 dark:hover:text-slate-100'
              }`}
            >
              {sec.title}
            </a>
          ))}
        </nav>

        <div className="lg:col-span-9 space-y-6">
          {DOC_SECTIONS.map((sec) => (
            <article
              key={sec.id}
              id={sec.id}
              className="scroll-mt-20 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0b1120] p-6 space-y-3"
            >
              <h2 className="text-base font-semibold text-slate-900 dark:text-white">
                {sec.title}
              </h2>
              <div className="space-y-2.5 text-sm leading-relaxed text-slate-600 dark:text-slate-300 max-w-prose">
                {sec.body.map((paragraph, i) => (
                  <p key={i}>{paragraph}</p>
                ))}
              </div>
              {sec.code && (
                <pre className="rounded-md border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#070c17] p-3 font-mono text-xs text-slate-800 dark:text-cyan-300 overflow-x-auto">
                  <code>{sec.code}</code>
                </pre>
              )}
            </article>
          ))}
        </div>
      </div>
    </div>
  );
}
