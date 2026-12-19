import { useEffect, useState } from 'react';
import { CheckCircle2, Info, KeyRound, Loader2, ShieldAlert, ShieldCheck, XCircle } from 'lucide-react';
import {
  SUPPORTED_ALGORITHMS,
  type ParsedJwt,
  type SupportedAlgorithm,
  type VerificationKeyFormat,
  type VerificationResult,
} from '../../types/jwt';
import { detectEd25519Support, getAlgorithmFamily, isSupportedAlgorithm } from '../../utils/key-import';
import { findKeysByKid, parseJwksJson } from '../../services/jwks-service';
import { VerificationStatusText } from '../common/StatusBadge';

interface VerificationPanelProps {
  parsed: ParsedJwt;
  selectedAlgorithm: SupportedAlgorithm | '';
  onAlgorithmChange: (alg: SupportedAlgorithm | '') => void;
  keyFormat: VerificationKeyFormat;
  onKeyFormatChange: (fmt: VerificationKeyFormat) => void;
  keyInput: string;
  onKeyInputChange: (val: string) => void;
  secretIsBase64Url: boolean;
  onSecretIsBase64UrlChange: (checked: boolean) => void;
  result: VerificationResult | null;
  verifying: boolean;
  onVerify: () => void;
}

export function VerificationPanel({
  parsed,
  selectedAlgorithm,
  onAlgorithmChange,
  keyFormat,
  onKeyFormatChange,
  keyInput,
  onKeyInputChange,
  secretIsBase64Url,
  onSecretIsBase64UrlChange,
  result,
  verifying,
  onVerify,
}: VerificationPanelProps) {
  const [ed25519Supported, setEd25519Supported] = useState<boolean | null>(null);
  const [showJwksPicker, setShowJwksPicker] = useState(false);
  const [jwksInput, setJwksInput] = useState('');

  useEffect(() => {
    let active = true;
    detectEd25519Support().then((supported) => {
      if (active) setEd25519Supported(supported);
    });
    return () => {
      active = false;
    };
  }, []);

  const tokenAlg = parsed.kind === 'jws' ? parsed.header?.alg : undefined;
  const tokenKid = parsed.kind === 'jws' && typeof parsed.header?.kid === 'string' ? parsed.header.kid : undefined;
  const selectedFamily = selectedAlgorithm ? getAlgorithmFamily(selectedAlgorithm) : null;
  const isHmac = selectedFamily === 'HMAC';
  const parsedJwks = jwksInput.trim() ? parseJwksJson(jwksInput) : null;
  const kidMatch = parsedJwks?.valid ? findKeysByKid(parsedJwks, tokenKid) : { matches: [], ambiguous: false };

  const handleSelectJwksKey = (jwk: Record<string, unknown>, alg?: string) => {
    onKeyFormatChange('jwk');
    onKeyInputChange(JSON.stringify(jwk, null, 2));
    if (alg && isSupportedAlgorithm(alg)) {
      onAlgorithmChange(alg);
    }
    setShowJwksPicker(false);
  };

  return (
    <section
      id="verification-panel"
      aria-labelledby="verification-heading"
      className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0b1120] overflow-hidden"
    >
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-200 dark:border-slate-800 px-4 py-3">
        <div className="flex items-center gap-2">
          <KeyRound className="h-4 w-4 text-blue-600 dark:text-cyan-400 shrink-0" aria-hidden="true" />
          <h3 id="verification-heading" className="text-sm font-semibold text-slate-900 dark:text-slate-100">
            Signature Verification
          </h3>
        </div>
        {result && <VerificationStatusText status={result.status} />}
      </div>

      <div className="p-4 space-y-4">
        {/* Algorithm allowlist selection */}
        <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
          <div>
            <label
              htmlFor="verify-algorithm"
              className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5"
            >
              Allowed algorithm (explicit trust)
            </label>
            <select
              id="verify-algorithm"
              value={selectedAlgorithm}
              onChange={(e) => {
                const next = e.target.value as SupportedAlgorithm | '';
                onAlgorithmChange(next);
                if (next && getAlgorithmFamily(next) === 'HMAC') {
                  onKeyFormatChange('secret');
                } else if (next && keyFormat === 'secret') {
                  onKeyFormatChange('jwk');
                }
              }}
              className="w-full rounded-md border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-[#070c17] px-3 py-2 text-xs font-mono text-slate-900 dark:text-slate-100 focus:border-cyan-500 focus:outline-none"
            >
              <option value="">Select allowed algorithm...</option>
              <optgroup label="HMAC (Symmetric)">
                <option value="HS256">HS256</option>
                <option value="HS384">HS384</option>
                <option value="HS512">HS512</option>
              </optgroup>
              <optgroup label="RSA PKCS#1 v1.5">
                <option value="RS256">RS256</option>
                <option value="RS384">RS384</option>
                <option value="RS512">RS512</option>
              </optgroup>
              <optgroup label="RSA-PSS">
                <option value="PS256">PS256</option>
                <option value="PS384">PS384</option>
                <option value="PS512">PS512</option>
              </optgroup>
              <optgroup label="ECDSA">
                <option value="ES256">ES256 (P-256)</option>
                <option value="ES384">ES384 (P-384)</option>
                <option value="ES512">ES512 (P-521)</option>
              </optgroup>
              <optgroup label="EdDSA">
                <option value="EdDSA">
                  EdDSA (Ed25519){ed25519Supported === false ? ' — unsupported in this browser' : ''}
                </option>
              </optgroup>
            </select>
            {tokenAlg && selectedAlgorithm && tokenAlg !== selectedAlgorithm && (
              <p className="mt-1.5 text-xs text-rose-600 dark:text-rose-400">
                Mismatch: token declares <span className="font-mono font-semibold">{tokenAlg}</span> while allowlist requires{' '}
                <span className="font-mono font-semibold">{selectedAlgorithm}</span>.
              </p>
            )}
            {tokenAlg && !isSupportedAlgorithm(tokenAlg) && (
              <p className="mt-1.5 text-xs text-amber-600 dark:text-amber-400">
                Token header declares <span className="font-mono font-semibold">{tokenAlg}</span>, which cannot be verified.
              </p>
            )}
          </div>

          <div>
            <span className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1.5">
              Verification key format
            </span>
            <div className="flex items-center gap-1 p-1 rounded-md border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-[#070c17]">
              {(isHmac
                ? (['secret', 'jwk'] as const)
                : (['jwk', 'pem'] as const)
              ).map((fmt) => (
                <button
                  key={fmt}
                  type="button"
                  onClick={() => onKeyFormatChange(fmt)}
                  className={`flex-1 rounded px-2.5 py-1.5 text-xs font-medium transition-colors whitespace-nowrap ${
                    keyFormat === fmt
                      ? 'bg-white dark:bg-slate-800 text-blue-600 dark:text-cyan-400 shadow-xs'
                      : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100'
                  }`}
                >
                  {fmt === 'secret' ? 'Shared Secret' : fmt === 'pem' ? 'Public PEM' : 'Public JWK'}
                </button>
              ))}
              {!isHmac && (
                <button
                  type="button"
                  onClick={() => setShowJwksPicker((prev) => !prev)}
                  className={`rounded px-2.5 py-1.5 text-xs font-medium transition-colors whitespace-nowrap ${
                    showJwksPicker
                      ? 'bg-blue-600 text-white'
                      : 'text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100'
                  }`}
                >
                  From JWKS
                </button>
              )}
            </div>
          </div>
        </div>

        {/* Inline JWKS quick picker */}
        {showJwksPicker && !isHmac && (
          <div className="rounded-md border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-[#070c17] p-3 space-y-2.5">
            <div className="flex items-center justify-between gap-2">
              <span className="text-xs font-semibold text-slate-800 dark:text-slate-200">
                Select a public key from pasted JWKS (never auto-fetched)
              </span>
              {tokenKid && (
                <span className="text-xs text-slate-500 dark:text-slate-400 font-mono">
                  Token kid: {tokenKid}
                </span>
              )}
            </div>
            <textarea
              rows={4}
              value={jwksInput}
              onChange={(e) => setJwksInput(e.target.value)}
              placeholder='{"keys": [{"kty": "EC", "crv": "P-256", "kid": "...", "x": "...", "y": "..."}]}'
              className="w-full rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-[#0b1120] p-2.5 text-xs font-mono text-slate-900 dark:text-slate-100 focus:border-cyan-500 focus:outline-none"
            />
            {parsedJwks && !parsedJwks.valid && (
              <p className="text-xs text-rose-600 dark:text-rose-400">{parsedJwks.errors.join(' ')}</p>
            )}
            {parsedJwks?.valid && kidMatch.ambiguous && (
              <p className="text-xs text-amber-600 dark:text-amber-400">
                Multiple keys match kid "{tokenKid}". Select the intended key explicitly below.
              </p>
            )}
            {parsedJwks?.valid && parsedJwks.keys.length > 0 && (
              <div className="space-y-1.5 max-h-40 overflow-y-auto">
                {parsedJwks.keys.map((k) => {
                  const isKidMatch = tokenKid && k.kid === tokenKid;
                  return (
                    <div
                      key={k.index}
                      className="flex items-center justify-between gap-2 rounded border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0b1120] px-3 py-2 text-xs"
                    >
                      <div className="min-w-0">
                        <span className="font-mono font-medium text-slate-900 dark:text-slate-100">
                          {k.kid ?? `Key #${k.index + 1}`}
                        </span>
                        <span className="mx-1.5 text-slate-400">·</span>
                        <span className="text-slate-600 dark:text-slate-400">
                          {k.kty ?? 'Unknown'}
                          {k.crv ? ` (${k.crv})` : ''}
                          {k.alg ? ` · ${k.alg}` : ''}
                        </span>
                        {isKidMatch && (
                          <span className="ml-2 text-cyan-600 dark:text-cyan-400 font-medium">
                            Matches kid
                          </span>
                        )}
                      </div>
                      <button
                        type="button"
                        disabled={!k.isPublicCompatible}
                        onClick={() => handleSelectJwksKey(k.jwk, k.alg)}
                        className="rounded px-2.5 py-1 text-xs font-medium bg-blue-600 text-white hover:bg-blue-500 disabled:opacity-40 disabled:cursor-not-allowed whitespace-nowrap shrink-0"
                      >
                        Use key
                      </button>
                    </div>
                  );
                })}
              </div>
            )}
          </div>
        )}

        {/* Key input */}
        <div>
          <div className="flex flex-wrap items-center justify-between gap-2 mb-1.5">
            <label
              htmlFor="verify-key-input"
              className="text-xs font-medium text-slate-700 dark:text-slate-300"
            >
              {keyFormat === 'secret'
                ? 'HMAC shared secret'
                : keyFormat === 'pem'
                ? 'Public key (SPKI PEM: -----BEGIN PUBLIC KEY-----)'
                : 'Public JWK (JSON Web Key)'}
            </label>
            {keyFormat === 'secret' && (
              <label className="inline-flex items-center gap-1.5 text-xs text-slate-600 dark:text-slate-400 cursor-pointer">
                <input
                  type="checkbox"
                  checked={secretIsBase64Url}
                  onChange={(e) => onSecretIsBase64UrlChange(e.target.checked)}
                  className="rounded border-slate-300 dark:border-slate-600 accent-cyan-500"
                />
                <span>Secret is Base64URL-encoded</span>
              </label>
            )}
          </div>

          {keyFormat === 'secret' ? (
            <input
              id="verify-key-input"
              type="text"
              autoComplete="off"
              spellCheck={false}
              value={keyInput}
              onChange={(e) => onKeyInputChange(e.target.value)}
              placeholder={
                secretIsBase64Url
                  ? 'Enter Base64URL-encoded HMAC shared secret...'
                  : 'Enter shared secret string...'
              }
              className="w-full rounded-md border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-[#070c17] px-3 py-2 text-xs font-mono text-slate-900 dark:text-slate-100 placeholder:text-slate-400 focus:border-cyan-500 focus:outline-none"
            />
          ) : (
            <textarea
              id="verify-key-input"
              rows={5}
              spellCheck={false}
              value={keyInput}
              onChange={(e) => onKeyInputChange(e.target.value)}
              placeholder={
                keyFormat === 'pem'
                  ? '-----BEGIN PUBLIC KEY-----\n...\n-----END PUBLIC KEY-----'
                  : '{\n  "kty": "RSA",\n  "n": "...",\n  "e": "AQAB"\n}'
              }
              className="w-full rounded-md border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-[#070c17] p-3 text-xs font-mono text-slate-900 dark:text-slate-100 placeholder:text-slate-400 focus:border-cyan-500 focus:outline-none"
            />
          )}
        </div>

        {/* HMAC note or asymmetric note */}
        <p className="flex items-start gap-2 text-xs text-slate-600 dark:text-slate-400 leading-relaxed">
          <Info className="h-3.5 w-3.5 mt-0.5 shrink-0 text-cyan-600 dark:text-cyan-400" aria-hidden="true" />
          <span>
            {isHmac
              ? 'HMAC verification requires the shared secret. Anyone who possesses this secret can both verify and forge valid HMAC signatures. Never paste production secrets into untrusted tools.'
              : 'Verification uses only your public key locally via the Web Crypto API. Keys are never transmitted or saved to browser storage.'}
          </span>
        </p>

        {/* Verify button */}
        <div className="flex flex-wrap items-center gap-3">
          <button
            type="button"
            onClick={onVerify}
            disabled={verifying || parsed.kind !== 'jws'}
            className="inline-flex items-center justify-center gap-2 rounded-md bg-blue-600 hover:bg-blue-500 px-4 py-2 text-xs font-semibold text-white transition-colors disabled:opacity-45 disabled:cursor-not-allowed whitespace-nowrap"
          >
            {verifying ? (
              <Loader2 className="h-3.5 w-3.5 animate-spin" aria-hidden="true" />
            ) : (
              <ShieldCheck className="h-3.5 w-3.5" aria-hidden="true" />
            )}
            <span>{verifying ? 'Verifying...' : 'Verify Signature'}</span>
          </button>
          <span className="text-xs text-slate-500 dark:text-slate-400">
            Supported: {SUPPORTED_ALGORITHMS.join(', ')}
            {ed25519Supported === false ? ' (EdDSA unavailable in this browser)' : ''}
          </span>
        </div>

        {/* Result readout */}
        {result && (
          <div
            role="status"
            aria-live="polite"
            className={`rounded-md border p-3 text-xs leading-relaxed ${
              result.status === 'verified'
                ? 'border-emerald-500/40 bg-emerald-50 dark:bg-emerald-950/25 text-emerald-900 dark:text-emerald-200'
                : result.status === 'invalid' || result.status === 'algorithm_mismatch' || result.status === 'invalid_key' || result.status === 'error'
                ? 'border-rose-500/40 bg-rose-50 dark:bg-rose-950/25 text-rose-900 dark:text-rose-200'
                : 'border-amber-500/40 bg-amber-50 dark:bg-amber-950/25 text-amber-900 dark:text-amber-200'
            }`}
          >
            <div className="flex items-start gap-2">
              {result.status === 'verified' ? (
                <CheckCircle2 className="h-4 w-4 shrink-0 mt-0.5 text-emerald-600 dark:text-emerald-400" />
              ) : result.status === 'invalid' || result.status === 'algorithm_mismatch' || result.status === 'invalid_key' || result.status === 'error' ? (
                <XCircle className="h-4 w-4 shrink-0 mt-0.5 text-rose-600 dark:text-rose-400" />
              ) : (
                <ShieldAlert className="h-4 w-4 shrink-0 mt-0.5 text-amber-600 dark:text-amber-400" />
              )}
              <div className="space-y-1">
                <p className="font-semibold">{result.message}</p>
                {result.details && <p className="opacity-90">{result.details}</p>}
                {result.status === 'verified' && (
                  <p className="opacity-85">
                    Note: A valid cryptographic signature confirms integrity against the supplied key, not that the token is authorized or trusted by your application.
                  </p>
                )}
              </div>
            </div>
          </div>
        )}
      </div>
    </section>
  );
}
