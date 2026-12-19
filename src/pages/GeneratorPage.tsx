import { useEffect, useState } from 'react';
import { AlertTriangle, FileKey2, Loader2, ShieldAlert } from 'lucide-react';
import type { JwtHeader, JwtPayload, SupportedAlgorithm, VerificationKeyFormat } from '../types/jwt';
import { signJwtToken } from '../services/signature-verifier';
import { detectEd25519Support, getAlgorithmFamily } from '../utils/key-import';
import { CopyButton } from '../components/common/CopyButton';
import { useToast } from '../context/ToastContext';

export function GeneratorPage() {
  const { showToast } = useToast();
  const [algorithm, setAlgorithm] = useState<SupportedAlgorithm>('HS256');
  const [keyFormat, setKeyFormat] = useState<VerificationKeyFormat>('secret');
  const [keyInput, setKeyInput] = useState('');
  const [secretIsBase64Url, setSecretIsBase64Url] = useState(false);

  const [kid, setKid] = useState('');
  const [iss, setIss] = useState('https://demo.forticise.local');
  const [sub, setSub] = useState('demo-user-01');
  const [aud, setAud] = useState('demo-client-app');
  const [expiresInSec, setExpiresInSec] = useState('3600');
  const [extraHeaderJson, setExtraHeaderJson] = useState('{}');
  const [extraPayloadJson, setExtraPayloadJson] = useState('{\n  "role": "tester"\n}');

  const [generatedToken, setGeneratedToken] = useState('');
  const [error, setError] = useState('');
  const [signing, setSigning] = useState(false);
  const [ed25519Supported, setEd25519Supported] = useState<boolean | null>(null);

  useEffect(() => {
    let active = true;
    detectEd25519Support().then((s) => {
      if (active) setEd25519Supported(s);
    });
    return () => {
      active = false;
    };
  }, []);

  const family = getAlgorithmFamily(algorithm);
  const isHmac = family === 'HMAC';

  const handleAlgorithmChange = (next: SupportedAlgorithm) => {
    setAlgorithm(next);
    if (getAlgorithmFamily(next) === 'HMAC') {
      setKeyFormat('secret');
    } else if (keyFormat === 'secret') {
      setKeyFormat('jwk');
    }
    setGeneratedToken('');
    setError('');
  };

  const handleGenerate = async () => {
    setError('');
    setGeneratedToken('');
    if (!keyInput.trim()) {
      setError(
        isHmac
          ? 'Please supply a shared secret for HMAC signing.'
          : 'Please supply a private PKCS#8 PEM key or private JWK for signing.'
      );
      return;
    }

    let extraHeader: Record<string, unknown> = {};
    let extraPayload: Record<string, unknown> = {};
    try {
      extraHeader = JSON.parse(extraHeaderJson || '{}');
      if (typeof extraHeader !== 'object' || extraHeader === null || Array.isArray(extraHeader)) {
        throw new Error('Custom header must be a JSON object.');
      }
    } catch (e) {
      setError(`Header JSON error: ${e instanceof Error ? e.message : 'Invalid JSON'}`);
      return;
    }
    try {
      extraPayload = JSON.parse(extraPayloadJson || '{}');
      if (typeof extraPayload !== 'object' || extraPayload === null || Array.isArray(extraPayload)) {
        throw new Error('Custom claims must be a JSON object.');
      }
    } catch (e) {
      setError(`Payload JSON error: ${e instanceof Error ? e.message : 'Invalid JSON'}`);
      return;
    }

    const now = Math.floor(Date.now() / 1000);
    const header: JwtHeader = {
      ...extraHeader,
      alg: algorithm,
      typ: 'JWT',
      ...(kid.trim() ? { kid: kid.trim() } : {}),
    };

    const expDelta = Number(expiresInSec);
    const payload: JwtPayload = {
      ...extraPayload,
      ...(iss.trim() ? { iss: iss.trim() } : {}),
      ...(sub.trim() ? { sub: sub.trim() } : {}),
      ...(aud.trim() ? { aud: aud.trim() } : {}),
      iat: now,
      ...(Number.isFinite(expDelta) && expDelta > 0 ? { exp: now + Math.round(expDelta) } : {}),
    };

    setSigning(true);
    try {
      const token = await signJwtToken({
        header,
        payload,
        algorithm,
        keyFormat,
        keyInput,
        secretIsBase64Url,
      });
      setGeneratedToken(token);
      showToast('Signed user-generated test token locally.', 'success');
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to sign JWT.');
    } finally {
      setSigning(false);
    }
  };

  return (
    <div className="space-y-6">
      <div className="space-y-1.5 border-b border-slate-200 dark:border-slate-800 pb-5">
        <h1 className="text-2xl font-bold tracking-tight text-slate-900 dark:text-white">
          Test Token Generator
        </h1>
        <p className="text-sm text-slate-600 dark:text-slate-400 max-w-3xl">
          Create real, cryptographically signed demonstration JWTs locally using your own keys. Private keys are never stored or transmitted.
        </p>
      </div>

      <div className="flex items-start gap-2.5 rounded-lg border border-amber-500/30 bg-amber-50/70 dark:bg-amber-950/20 px-4 py-3 text-xs text-amber-900 dark:text-amber-200">
        <AlertTriangle className="h-4 w-4 shrink-0 mt-0.5 text-amber-600 dark:text-amber-400" aria-hidden="true" />
        <span>
          Generated tokens are <strong>user-generated test tokens</strong> only. Do not use browser-generated tokens or pasted private keys for production authentication without proper KMS/HSM key management.
        </span>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
        <section className="lg:col-span-7 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0b1120] p-5 space-y-4">
          <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
            Token Configuration
          </h2>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div>
              <label htmlFor="gen-alg" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                Signing algorithm
              </label>
              <select
                id="gen-alg"
                value={algorithm}
                onChange={(e) => handleAlgorithmChange(e.target.value as SupportedAlgorithm)}
                className="w-full rounded-md border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-[#070c17] px-3 py-2 text-xs font-mono text-slate-900 dark:text-slate-100 focus:border-cyan-500 focus:outline-none"
              >
                <option value="HS256">HS256</option>
                <option value="HS384">HS384</option>
                <option value="HS512">HS512</option>
                <option value="RS256">RS256</option>
                <option value="RS384">RS384</option>
                <option value="RS512">RS512</option>
                <option value="PS256">PS256</option>
                <option value="PS384">PS384</option>
                <option value="PS512">PS512</option>
                <option value="ES256">ES256 (P-256)</option>
                <option value="ES384">ES384 (P-384)</option>
                <option value="ES512">ES512 (P-521)</option>
                <option value="EdDSA">
                  EdDSA (Ed25519){ed25519Supported === false ? ' — unsupported' : ''}
                </option>
              </select>
            </div>
            <div>
              <label htmlFor="gen-kid" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                Key ID (kid, optional)
              </label>
              <input
                id="gen-kid"
                type="text"
                value={kid}
                onChange={(e) => setKid(e.target.value)}
                placeholder="demo-key-1"
                className="w-full rounded-md border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-[#070c17] px-3 py-2 text-xs font-mono text-slate-900 dark:text-slate-100 focus:border-cyan-500 focus:outline-none"
              />
            </div>
            <div>
              <label htmlFor="gen-iss" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                Issuer (iss)
              </label>
              <input
                id="gen-iss"
                type="text"
                value={iss}
                onChange={(e) => setIss(e.target.value)}
                className="w-full rounded-md border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-[#070c17] px-3 py-2 text-xs font-mono text-slate-900 dark:text-slate-100 focus:border-cyan-500 focus:outline-none"
              />
            </div>
            <div>
              <label htmlFor="gen-sub" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                Subject (sub)
              </label>
              <input
                id="gen-sub"
                type="text"
                value={sub}
                onChange={(e) => setSub(e.target.value)}
                className="w-full rounded-md border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-[#070c17] px-3 py-2 text-xs font-mono text-slate-900 dark:text-slate-100 focus:border-cyan-500 focus:outline-none"
              />
            </div>
            <div>
              <label htmlFor="gen-aud" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                Audience (aud)
              </label>
              <input
                id="gen-aud"
                type="text"
                value={aud}
                onChange={(e) => setAud(e.target.value)}
                className="w-full rounded-md border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-[#070c17] px-3 py-2 text-xs font-mono text-slate-900 dark:text-slate-100 focus:border-cyan-500 focus:outline-none"
              />
            </div>
            <div>
              <label htmlFor="gen-exp" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                Expires in (seconds, blank/0 = none)
              </label>
              <input
                id="gen-exp"
                type="number"
                min={0}
                value={expiresInSec}
                onChange={(e) => setExpiresInSec(e.target.value)}
                className="w-full rounded-md border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-[#070c17] px-3 py-2 text-xs font-mono tabular-nums text-slate-900 dark:text-slate-100 focus:border-cyan-500 focus:outline-none"
              />
            </div>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            <div>
              <label htmlFor="gen-hdr-extra" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                Additional header JSON
              </label>
              <textarea
                id="gen-hdr-extra"
                rows={4}
                spellCheck={false}
                value={extraHeaderJson}
                onChange={(e) => setExtraHeaderJson(e.target.value)}
                className="w-full rounded-md border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-[#070c17] p-2.5 font-mono text-xs text-slate-900 dark:text-slate-100 focus:border-cyan-500 focus:outline-none"
              />
            </div>
            <div>
              <label htmlFor="gen-pay-extra" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                Custom payload claims JSON
              </label>
              <textarea
                id="gen-pay-extra"
                rows={4}
                spellCheck={false}
                value={extraPayloadJson}
                onChange={(e) => setExtraPayloadJson(e.target.value)}
                className="w-full rounded-md border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-[#070c17] p-2.5 font-mono text-xs text-slate-900 dark:text-slate-100 focus:border-cyan-500 focus:outline-none"
              />
            </div>
          </div>
        </section>

        <section className="lg:col-span-5 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0b1120] p-5 space-y-4">
          <div className="flex items-center justify-between gap-2">
            <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100 flex items-center gap-2">
              <FileKey2 className="h-4 w-4 text-blue-600 dark:text-cyan-400" aria-hidden="true" />
              <span>Signing Key</span>
            </h2>
            <div className="flex items-center gap-1 p-0.5 rounded border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-[#070c17]">
              {(isHmac ? (['secret', 'jwk'] as const) : (['jwk', 'pem'] as const)).map((fmt) => (
                <button
                  key={fmt}
                  type="button"
                  onClick={() => setKeyFormat(fmt)}
                  className={`rounded px-2 py-1 text-xs font-medium ${
                    keyFormat === fmt
                      ? 'bg-white dark:bg-slate-800 text-blue-600 dark:text-cyan-400'
                      : 'text-slate-600 dark:text-slate-400'
                  }`}
                >
                  {fmt === 'secret' ? 'Secret' : fmt === 'pem' ? 'PKCS#8 PEM' : 'Private JWK'}
                </button>
              ))}
            </div>
          </div>

          {keyFormat === 'secret' ? (
            <div className="space-y-2">
              <input
                type="text"
                autoComplete="off"
                spellCheck={false}
                value={keyInput}
                onChange={(e) => setKeyInput(e.target.value)}
                placeholder="Enter HMAC shared secret..."
                aria-label="HMAC shared secret"
                className="w-full rounded-md border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-[#070c17] px-3 py-2 text-xs font-mono text-slate-900 dark:text-slate-100 focus:border-cyan-500 focus:outline-none"
              />
              <label className="inline-flex items-center gap-1.5 text-xs text-slate-600 dark:text-slate-400 cursor-pointer">
                <input
                  type="checkbox"
                  checked={secretIsBase64Url}
                  onChange={(e) => setSecretIsBase64Url(e.target.checked)}
                  className="accent-cyan-500"
                />
                <span>Secret is Base64URL-encoded</span>
              </label>
            </div>
          ) : (
            <textarea
              rows={7}
              spellCheck={false}
              value={keyInput}
              onChange={(e) => setKeyInput(e.target.value)}
              placeholder={
                keyFormat === 'pem'
                  ? '-----BEGIN PRIVATE KEY-----\n...\n-----END PRIVATE KEY-----'
                  : '{"kty": "EC", "crv": "P-256", "x": "...", "y": "...", "d": "..."}'
              }
              aria-label="Private signing key"
              className="w-full rounded-md border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-[#070c17] p-3 text-xs font-mono text-slate-900 dark:text-slate-100 focus:border-cyan-500 focus:outline-none"
            />
          )}

          <p className="text-[11px] text-slate-500 dark:text-slate-400 leading-relaxed flex items-start gap-1.5">
            <ShieldAlert className="h-3.5 w-3.5 shrink-0 mt-0.5 text-cyan-600 dark:text-cyan-400" />
            <span>Signing runs strictly in browser memory via Web Crypto API. Keys are cleared on reload and never persisted.</span>
          </p>

          <button
            type="button"
            disabled={signing}
            onClick={handleGenerate}
            className="w-full inline-flex items-center justify-center gap-2 rounded-md bg-blue-600 hover:bg-blue-500 px-4 py-2.5 text-xs font-semibold text-white transition-colors disabled:opacity-50"
          >
            {signing && <Loader2 className="h-3.5 w-3.5 animate-spin" />}
            <span>{signing ? 'Signing locally...' : `Sign Test Token (${algorithm})`}</span>
          </button>

          {error && (
            <div role="alert" className="rounded-md border border-rose-500/40 bg-rose-50 dark:bg-rose-950/25 p-3 text-xs text-rose-800 dark:text-rose-200">
              {error}
            </div>
          )}

          {generatedToken && (
            <div className="rounded-md border border-emerald-500/40 bg-emerald-50/60 dark:bg-emerald-950/20 p-3 space-y-2">
              <div className="flex items-center justify-between gap-2">
                <span className="text-xs font-semibold text-emerald-800 dark:text-emerald-300">
                  User-generated test token
                </span>
                <CopyButton text={generatedToken} label="Copy JWT" toastMessage="Test token copied." />
              </div>
              <p className="font-mono text-[11px] break-all text-slate-800 dark:text-slate-200 leading-relaxed">
                {generatedToken}
              </p>
            </div>
          )}
        </section>
      </div>
    </div>
  );
}
