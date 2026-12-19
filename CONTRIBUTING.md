# Contributing to Forticise JWT Inspector

Thank you for helping improve Forticise JWT Inspector!

## Principles

1. **Client-Side Privacy First**: Never transmit tokens, keys, or user claims to external servers. Never log token values to the browser console or save tokens/keys to `localStorage` or URLs.
2. **Real Cryptography Only**: Use the browser's Web Crypto API (`crypto.subtle`). Never implement cryptographic primitives from scratch, never simulate signature verification, and never silently fall back between algorithms.
3. **Security Honesty**: Never treat a decoded token as verified. Always report unsupported algorithms or runtime gaps accurately.

## Development Workflow

```bash
npm install
npm run dev
npm test
npm run lint
npm run build
```

## Pull Requests

- Keep changes focused and modular.
- Add or update Vitest unit tests under `src/tests/` for any parsing, validation, JWKS, security analysis, or cryptographic change.
- Never include real production tokens, private keys, or secrets in commits or tests.
- Ensure `npm test`, `npm run lint`, and `npm run build` pass before opening a PR.
