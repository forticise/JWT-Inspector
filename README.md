# Forticise JWT Inspector

Free, open-source JWT decoder, signature verifier, and security inspector. Analyze JSON Web Tokens locally in your browser with Forticise.

## Screenshots

- _Placeholder:_ Main Inspector workspace (Dark mode)
- _Placeholder:_ Signature Verification & Claim Validation panel
- _Placeholder:_ JWKS Inspector & Token Comparison views

## Features

- **Local JWS Decoding**: Strict 3-segment compact Base64URL decoding, UTF-8 validation, JSON parsing, searchable syntax-highlighted JSON viewer, copy/download controls.
- **JWE Structure Inspection**: Detects 5-segment compact JWE tokens and inspects protected headers and segment lengths without pretending to decrypt.
- **Real Web Crypto Signature Verification**: Explicitly allowlisted algorithm verification using `crypto.subtle` with algorithm-confusion protection, PEM (SPKI) and JWK validation, and clear rejection of `alg: none` and tampered tokens.
- **Claim Validation**: Configurable validation for `iss`, `aud`, `exp`, `nbf`, `iat`, max token age, and clock skew tolerance, separating missing claims from invalid claims.
- **Security Analyzer**: Flags `alg: none`, untrusted `jku`/`x5u`/embedded `jwk`, unrecognized `crit` extensions, suspicious `kid` values, long lifetimes, and sensitive claim names (without printing claim values).
- **JWKS Inspector**: Manual JWKS parsing (never auto-fetched), `kid` matching, duplicate `kid` ambiguity warnings, private field sanitization, and one-click public JWK handoff to the verifier.
- **Token Comparison**: Structured diff view highlighting added, removed, and modified header/payload fields, expiration deltas, and signature differences.
- **Test Token Generator**: Sign demonstration JWTs locally using your own supplied secrets or private keys.
- **Timestamp Converter**: Unix seconds/milliseconds conversion with automatic unit warning, UTC/local times, and delta calculation.
- **Documentation**: 16-topic security reference covering JWT, JWS, JWE, Base64URL, algorithms, JWKS, and common mistakes.
- **Dual Theme & Responsive UI**: Dark navy developer theme (default) and light mode.

## Supported JWT Algorithms

Verification and signing use the browser's native Web Crypto API (`crypto.subtle`):

- **HMAC**: `HS256`, `HS384`, `HS512` (raw UTF-8 or Base64URL shared secret, or `oct` JWK)
- **RSA PKCS#1 v1.5**: `RS256`, `RS384`, `RS512` (SPKI PEM / JWK; PKCS#8 PEM / JWK for signing)
- **RSA-PSS**: `PS256`, `PS384`, `PS512` (saltLength matching hash digest size)
- **ECDSA**: `ES256` (P-256), `ES384` (P-384), `ES512` (P-521) using IEEE P1363 raw `r || s` signatures
- **EdDSA**: `Ed25519` — feature-detected at runtime; supported only where the browser's Web Crypto implementation provides native Ed25519 support

## Unsupported Features

- JWE decryption (structure inspection only)
- Automatic fetching of remote `jku`, `x5u`, or JWKS URLs (intentionally disabled for security)
- `alg: none` acceptance (intentionally rejected)
- PKCS#1 (`BEGIN RSA PUBLIC KEY`) or X.509 certificate PEM direct import (use SPKI `BEGIN PUBLIC KEY` or JWK)
- Curves other than P-256, P-384, P-521, and Ed25519

## Technology Stack

- React 19, TypeScript, Vite, Tailwind CSS v4
- React Router v7
- Lucide React
- Web Crypto API (`crypto.subtle`) — zero third-party cryptography libraries
- Vitest & React Testing Library

## Installation & Development

```bash
npm install
npm run dev
```

## Build

```bash
npm run build
npm run preview
```

## Testing

```bash
npm test          # Run Vitest unit and component tests
npm run lint      # Type-check with TypeScript
```

Essential Playwright E2E spec lives in `e2e/inspector.spec.ts` with config in `playwright.config.ts`. To run it locally, install `@playwright/test` and browsers (`npx playwright install chromium`) and run `npx playwright test`.

## Deployment (Cloudflare Pages)

This app is a pure static SPA with no backend required.

1. Build command: `npm run build`
2. Build output directory: `dist`
3. SPA routing is pre-configured via `public/_redirects`.
4. Strict security headers (including `connect-src 'self'` and `Referrer-Policy: no-referrer`) are pre-configured via `public/_headers`.

## Privacy Architecture & Security Limitations

- **Zero transmission**: All decoding, verification, validation, and signing run in browser memory.
- **No default token persistence**: Pasted tokens, shared secrets, and private keys are never saved to `localStorage`, `sessionStorage`, URLs, or console logs. Only the UI theme preference (`dark` / `light`) is stored locally.
- **Static analysis limits**: Inspecting a JWT cannot prove that the issuing system, key storage, revocation flow, or authorization logic is secure. A valid cryptographic signature does not automatically authorize a request.

## Browser Compatibility

Compatible with modern Chromium, Firefox, Safari, and Edge browsers supporting Web Crypto API (`crypto.subtle`). Ed25519 support varies by browser version and is detected automatically at runtime.

## Suggested Repository Metadata

- **Name**: `forticise-jwt-inspector`
- **Description**: Free, open-source JWT decoder, signature verifier and security inspector. Analyze JSON Web Tokens locally in your browser with Forticise.
- **Topics**: `jwt`, `jwt-decoder`, `jwt-inspector`, `jwt-verification`, `web-security`, `authentication`, `cybersecurity`, `developer-tools`, `typescript`, `open-source`, `forticise`

## Contributing & License

See [CONTRIBUTING.md](CONTRIBUTING.md). Released under the [MIT License](LICENSE).
