import { useCallback, useEffect, useMemo, useState } from 'react';
import { useLocation } from 'react-router-dom';
import {
  AlertTriangle,
  ClipboardPaste,
  Download,
  Lock,
  Search,
  ShieldAlert,
  ShieldCheck,
  Trash2,
  X,
} from 'lucide-react';
import type {
  ClaimValidationConfig,
  HandoffVerificationState,
  SupportedAlgorithm,
  TokenOverallState,
  VerificationKeyFormat,
  VerificationResult,
} from '../types/jwt';
import { parseJwtToken } from '../services/jwt-parser';
import { DEFAULT_CLAIM_CONFIG, HEADER_PARAMETER_DESCRIPTIONS, STANDARD_CLAIM_DESCRIPTIONS, validateClaims } from '../services/claim-validator';
import { verifyJwtSignature } from '../services/signature-verifier';
import { analyzeJwtSecurity } from '../services/security-analyzer';
import { isSupportedAlgorithm } from '../utils/key-import';
import {
  buildDemoExpiredAndWarningToken,
  buildDemoJweToken,
  generateDemoEs256Token,
  generateDemoHmacToken,
} from '../utils/demo-tokens';
import { JsonViewer } from '../components/common/JsonViewer';
import { CopyButton } from '../components/common/CopyButton';
import { TokenStateLabel } from '../components/common/StatusBadge';
import { VerificationPanel } from '../components/signature/VerificationPanel';
import { SecurityAnalysisPanel } from '../components/security-analysis/SecurityAnalysisPanel';
import { ConfirmDialog } from '../components/common/ConfirmDialog';
import { useToast } from '../context/ToastContext';

export function InspectorPage() {
  const { showToast } = useToast();
  const location = useLocation();

  const [rawToken, setRawToken] = useState('');
  const [globalSearch, setGlobalSearch] = useState('');
  const [claimConfig, setClaimConfig] = useState<ClaimValidationConfig>(DEFAULT_CLAIM_CONFIG);

  // Verification inputs (never persisted to storage!)
  const [selectedAlgorithm, setSelectedAlgorithm] = useState<SupportedAlgorithm | ''>('');
  const [keyFormat, setKeyFormat] = useState<VerificationKeyFormat>('secret');
  const [keyInput, setKeyInput] = useState('');
  const [secretIsBase64Url, setSecretIsBase64Url] = useState(false);
  const [verificationResult, setVerificationResult] = useState<VerificationResult | null>(null);
  const [verifying, setVerifying] = useState(false);

  const [confirmClearOpen, setConfirmClearOpen] = useState(false);
  const [demoMenuOpen, setDemoMenuOpen] = useState(false);
  const [loadingDemo, setLoadingDemo] = useState(false);

  // Accept optional public JWK handoff from JWKS Inspector via router memory state (never URL)
  useEffect(() => {
    const state = location.state as HandoffVerificationState | null;
    if (state?.jwkJson) {
      setKeyFormat('jwk');
      setKeyInput(state.jwkJson);
      if (state.algorithm) {
        setSelectedAlgorithm(state.algorithm);
      }
      showToast(
        state.kid
          ? `Loaded public key "${state.kid}" from JWKS Inspector.`
          : 'Loaded public key from JWKS Inspector.',
        'info'
      );
    }
  }, [location.state, showToast]);

  const parsed = useMemo(() => parseJwtToken(rawToken), [rawToken]);
  const claimSummary = useMemo(
    () => validateClaims(parsed.payload, claimConfig),
    [parsed.payload, claimConfig]
  );
  const findings = useMemo(
    () =>
      analyzeJwtSecurity({
        parsed,
        claimSummary,
        claimConfig,
        verification: verificationResult,
      }),
    [parsed, claimSummary, claimConfig, verificationResult]
  );

  // Reset verification result when token or key changes so stale green state can never linger
  useEffect(() => {
    setVerificationResult(null);
  }, [rawToken, selectedAlgorithm, keyFormat, keyInput, secretIsBase64Url]);

  const overallState: TokenOverallState = useMemo(() => {
    if (parsed.kind === 'empty') return 'unverified';
    if (parsed.kind === 'invalid') return 'malformed';
    if (parsed.kind === 'jwe') return 'unsupported';
    if (verificationResult?.status === 'invalid' || verificationResult?.status === 'algorithm_mismatch' || verificationResult?.status === 'error') {
      return 'invalid';
    }
    if (verificationResult?.status === 'unsupported') return 'unsupported';
    if (parsed.header?.alg && !isSupportedAlgorithm(parsed.header.alg)) return 'unsupported';
    if (claimSummary.overallStatus === 'expired') return 'expired';
    if (claimSummary.overallStatus === 'not_yet_valid') return 'not_yet_valid';
    if (verificationResult?.status === 'verified') return 'verified';
    return 'unverified';
  }, [parsed, verificationResult, claimSummary.overallStatus]);

  const handleDecodeExplicit = () => {
    if (!rawToken.trim()) {
      showToast('Paste a compact JWT token first.', 'warning');
      return;
    }
    if (parsed.kind === 'invalid') {
      showToast('Token could not be decoded cleanly. Check error details.', 'error');
    } else if (parsed.kind === 'jwe') {
      showToast('Detected 5-segment encrypted JWE token.', 'info');
    } else {
      showToast('Decoded locally. Remember: decoded claims are unverified.', 'info');
    }
  };

  const handlePasteClipboard = async () => {
    try {
      const text = await navigator.clipboard.readText();
      if (!text.trim()) {
        showToast('Clipboard is empty.', 'warning');
        return;
      }
      setRawToken(text.trim());
      showToast('Pasted token from clipboard (processed locally).', 'info');
    } catch {
      showToast('Clipboard read blocked by browser. Use Ctrl/Cmd+V in the input area.', 'warning');
    }
  };

  const handleVerify = useCallback(async () => {
    if (parsed.kind !== 'jws') {
      showToast('Paste a valid 3-segment JWS token before verifying.', 'warning');
      return;
    }
    setVerifying(true);
    try {
      const res = await verifyJwtSignature({
        parsed,
        expectedAlgorithm: selectedAlgorithm,
        keyFormat,
        keyInput,
        secretIsBase64Url,
      });
      setVerificationResult(res);
      if (res.status === 'verified') {
        showToast('Signature cryptographically verified.', 'success');
      } else if (res.status === 'invalid') {
        showToast('Signature verification failed.', 'error');
      } else {
        showToast(res.message, 'warning');
      }
    } finally {
      setVerifying(false);
    }
  }, [parsed, selectedAlgorithm, keyFormat, keyInput, secretIsBase64Url, showToast]);

  const handleLoadDemo = async (type: 'hs256' | 'es256' | 'insecure' | 'jwe') => {
    setDemoMenuOpen(false);
    setLoadingDemo(true);
    try {
      if (type === 'hs256') {
        const preset = await generateDemoHmacToken();
        setRawToken(preset.token);
        setSelectedAlgorithm('HS256');
        setKeyFormat('secret');
        setKeyInput(preset.keyValue ?? '');
        setSecretIsBase64Url(false);
        showToast('Loaded non-production HS256 demo token and matching demo secret.', 'info');
      } else if (type === 'es256') {
        const preset = await generateDemoEs256Token();
        setRawToken(preset.token);
        setSelectedAlgorithm('ES256');
        setKeyFormat('jwk');
        setKeyInput(preset.keyValue ?? '');
        showToast('Loaded ephemeral ES256 demo token and matching public JWK.', 'info');
      } else if (type === 'insecure') {
        const preset = buildDemoExpiredAndWarningToken();
        setRawToken(preset.token);
        setSelectedAlgorithm('');
        setKeyInput('');
        showToast('Loaded unsigned, expired demonstration token to preview security findings.', 'warning');
      } else {
        const preset = buildDemoJweToken();
        setRawToken(preset.token);
        setSelectedAlgorithm('');
        setKeyInput('');
        showToast('Loaded illustrative 5-segment JWE token.', 'info');
      }
    } catch {
      showToast('Could not generate demo token in this browser context.', 'error');
    } finally {
      setLoadingDemo(false);
    }
  };

  const handleClearConfirmed = () => {
    setRawToken('');
    setKeyInput('');
    setSelectedAlgorithm('');
    setVerificationResult(null);
    setGlobalSearch('');
    setConfirmClearOpen(false);
    showToast('Cleared token and verification key from memory.', 'info');
  };

  const handleDownloadJson = () => {
    if (parsed.kind !== 'jws' && parsed.kind !== 'jwe') return;
    const exportObj =
      parsed.kind === 'jws'
        ? {
            tokenKind: 'JWS',
            header: parsed.header,
            payload: parsed.payload,
            signatureSegment: parsed.signatureRaw,
            verification: verificationResult ?? { status: 'unverified' },
            claimValidation: claimSummary.evaluations,
            securityFindings: findings,
            notice: 'Exported locally by Forticise JWT Inspector. Decoded data is untrusted unless signature verification succeeded.',
          }
        : {
            tokenKind: 'JWE',
            protectedHeader: parsed.jwe?.protectedHeader,
            segments: {
              encryptedKeyLength: parsed.jwe?.encryptedKeyRaw.length ?? 0,
              ivLength: parsed.jwe?.ivRaw.length ?? 0,
              ciphertextLength: parsed.jwe?.ciphertextRaw.length ?? 0,
              authTagLength: parsed.jwe?.authTagRaw.length ?? 0,
            },
            notice: 'Encrypted JWE payload cannot be decoded without decryption keys.',
          };

    const blob = new Blob([JSON.stringify(exportObj, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'forticise-jwt-inspection.json';
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
    showToast('Downloaded decoded inspection JSON.', 'success');
  };

  // Highlighted compact token preview with distinct colors per segment
  const tokenSegments = rawToken.trim().split('.');

  return (
    <div className="space-y-6">
      {/* Compact Page Intro & Warning */}
      <div className="flex flex-col lg:flex-row lg:items-end justify-between gap-4 border-b border-slate-200 dark:border-slate-800 pb-5">
        <div className="space-y-1.5 max-w-3xl">
          <h1 className="text-2xl font-bold tracking-tight text-slate-900 dark:text-white">
            JWT Decoder & Signature Inspector
          </h1>
          <p className="text-sm text-slate-600 dark:text-slate-400 leading-relaxed">
            Decode headers and claims, validate standard timestamps, analyze configurations, and verify cryptographic signatures locally with Web Crypto API.
          </p>
        </div>
        <div className="flex items-center gap-2 text-xs text-slate-600 dark:text-slate-400 lg:text-right shrink-0">
          <Lock className="h-3.5 w-3.5 text-cyan-600 dark:text-cyan-400 shrink-0" aria-hidden="true" />
          <span>No server transmission · No token storage · Zero analytics</span>
        </div>
      </div>

      {/* Warning banner */}
      <div className="flex items-start gap-2.5 rounded-lg border border-amber-500/30 bg-amber-50/70 dark:bg-amber-950/20 px-4 py-3 text-xs text-amber-900 dark:text-amber-200 leading-relaxed">
        <AlertTriangle className="h-4 w-4 shrink-0 mt-0.5 text-amber-600 dark:text-amber-400" aria-hidden="true" />
        <span>
          JWTs may contain sensitive information. Never paste production tokens into tools you do not trust. Forticise processes tokens locally in your browser.
        </span>
      </div>

      {/* Main 3-Section Workspace */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
        {/* SECTION A + B (Left 7/12) */}
        <div className="lg:col-span-7 space-y-6 min-w-0">
          {/* Section A: JWT Input */}
          <section
            aria-labelledby="jwt-input-heading"
            className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0b1120] overflow-hidden"
          >
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-200 dark:border-slate-800 px-4 py-3">
              <div className="flex items-center gap-2.5">
                <h2 id="jwt-input-heading" className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                  Encoded Token
                </h2>
                {parsed.kind !== 'empty' && (
                  <span className="text-xs text-slate-500 dark:text-slate-400 tabular-nums">
                    · {parsed.sizeBytes} bytes · {parsed.segments.length}{' '}
                    {parsed.segments.length === 1 ? 'segment' : 'segments'}
                  </span>
                )}
              </div>

              <div className="flex items-center gap-1.5 flex-wrap">
                <button
                  type="button"
                  onClick={handlePasteClipboard}
                  className="inline-flex items-center gap-1.5 rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900/70 px-2.5 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 whitespace-nowrap"
                >
                  <ClipboardPaste className="h-3.5 w-3.5" aria-hidden="true" />
                  <span>Paste</span>
                </button>

                <div className="relative">
                  <button
                    type="button"
                    disabled={loadingDemo}
                    onClick={() => setDemoMenuOpen((prev) => !prev)}
                    className="inline-flex items-center gap-1.5 rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900/70 px-2.5 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 whitespace-nowrap"
                  >
                    <span>{loadingDemo ? 'Generating...' : 'Example Token'}</span>
                  </button>
                  {demoMenuOpen && (
                    <div
                      className="absolute right-0 mt-1.5 z-30 w-72 rounded-lg border border-slate-200 dark:border-slate-700 bg-white dark:bg-[#0f172a] shadow-xl p-1.5 space-y-0.5"
                      role="menu"
                    >
                      <div className="px-2.5 py-1.5 text-[11px] font-medium text-slate-500 dark:text-slate-400">
                        Non-production demonstration tokens
                      </div>
                      <button
                        type="button"
                        role="menuitem"
                        onClick={() => handleLoadDemo('hs256')}
                        className="w-full text-left rounded-md px-2.5 py-2 text-xs hover:bg-slate-100 dark:hover:bg-slate-800"
                      >
                        <div className="font-semibold text-slate-900 dark:text-slate-100">HS256 Valid Demo</div>
                        <div className="text-slate-500 dark:text-slate-400">Signed locally with demo secret</div>
                      </button>
                      <button
                        type="button"
                        role="menuitem"
                        onClick={() => handleLoadDemo('es256')}
                        className="w-full text-left rounded-md px-2.5 py-2 text-xs hover:bg-slate-100 dark:hover:bg-slate-800"
                      >
                        <div className="font-semibold text-slate-900 dark:text-slate-100">ES256 Demo + Public JWK</div>
                        <div className="text-slate-500 dark:text-slate-400">Ephemeral P-256 key pair generated locally</div>
                      </button>
                      <button
                        type="button"
                        role="menuitem"
                        onClick={() => handleLoadDemo('insecure')}
                        className="w-full text-left rounded-md px-2.5 py-2 text-xs hover:bg-slate-100 dark:hover:bg-slate-800"
                      >
                        <div className="font-semibold text-slate-900 dark:text-slate-100">Insecure Warnings Demo</div>
                        <div className="text-slate-500 dark:text-slate-400">alg:none, expired, jku, crit, sensitive claim</div>
                      </button>
                      <button
                        type="button"
                        role="menuitem"
                        onClick={() => handleLoadDemo('jwe')}
                        className="w-full text-left rounded-md px-2.5 py-2 text-xs hover:bg-slate-100 dark:hover:bg-slate-800"
                      >
                        <div className="font-semibold text-slate-900 dark:text-slate-100">JWE 5-Segment Demo</div>
                        <div className="text-slate-500 dark:text-slate-400">Encrypted structure inspection example</div>
                      </button>
                    </div>
                  )}
                </div>

                <CopyButton
                  text={parsed.raw}
                  label="Copy Token"
                  size="sm"
                  toastMessage="Complete token copied to clipboard."
                />

                <button
                  type="button"
                  onClick={() => (rawToken || keyInput ? setConfirmClearOpen(true) : undefined)}
                  disabled={!rawToken && !keyInput}
                  className="inline-flex items-center gap-1.5 rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900/70 px-2.5 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-200 hover:bg-rose-50 dark:hover:bg-rose-950/30 hover:text-rose-700 dark:hover:text-rose-300 disabled:opacity-40 disabled:cursor-not-allowed whitespace-nowrap"
                >
                  <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
                  <span>Clear</span>
                </button>
              </div>
            </div>

            <div className="p-4 space-y-3">
              <label htmlFor="jwt-input-textarea" className="sr-only">
                Compact JWT token input
              </label>
              <textarea
                id="jwt-input-textarea"
                rows={6}
                value={rawToken}
                onChange={(e) => setRawToken(e.target.value)}
                onFocus={() => setDemoMenuOpen(false)}
                spellCheck={false}
                autoComplete="off"
                placeholder="Paste a compact JWT (header.payload.signature) or encrypted JWE (5 segments)..."
                className="jwt-input w-full rounded-md border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-[#070c17] p-3.5 text-[13px] leading-relaxed text-slate-900 dark:text-slate-100 placeholder:text-slate-400 focus:border-cyan-500 focus:outline-none break-all resize-y"
              />

              {/* Color-segmented compact overview */}
              {rawToken.trim().length > 0 && (tokenSegments.length === 3 || tokenSegments.length === 5) && (
                <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] text-slate-500 dark:text-slate-400">
                  <div className="flex items-center gap-3 flex-wrap">
                    <span className="font-medium text-sky-700 dark:text-cyan-400">
                      {tokenSegments.length === 5 ? 'Protected Header' : 'Header'} ({tokenSegments[0].length})
                    </span>
                    <span aria-hidden="true">·</span>
                    <span className="font-medium text-blue-700 dark:text-blue-400">
                      {tokenSegments.length === 5 ? 'Encrypted Key' : 'Payload'} ({tokenSegments[1].length})
                    </span>
                    <span aria-hidden="true">·</span>
                    <span className="font-medium text-emerald-700 dark:text-emerald-400">
                      {tokenSegments.length === 5
                        ? `IV (${tokenSegments[2].length}) · Ciphertext (${tokenSegments[3].length}) · Tag (${tokenSegments[4].length})`
                        : `Signature (${tokenSegments[2].length})`}
                    </span>
                  </div>
                  <TokenStateLabel state={overallState} size="sm" />
                </div>
              )}

              {/* Primary action row */}
              <div className="flex flex-wrap items-center justify-between gap-3 pt-1">
                <div className="flex items-center gap-2 flex-wrap">
                  <button
                    type="button"
                    onClick={handleDecodeExplicit}
                    className="rounded-md bg-slate-900 dark:bg-slate-100 px-3.5 py-2 text-xs font-semibold text-white dark:text-slate-900 hover:bg-slate-800 dark:hover:bg-white transition-colors whitespace-nowrap"
                  >
                    Decode Token
                  </button>
                  <button
                    type="button"
                    onClick={() => {
                      const el = document.getElementById('verification-panel');
                      el?.scrollIntoView({ behavior: 'smooth', block: 'center' });
                      if (keyInput.trim()) {
                        void handleVerify();
                      }
                    }}
                    className="inline-flex items-center gap-1.5 rounded-md bg-blue-600 hover:bg-blue-500 px-3.5 py-2 text-xs font-semibold text-white transition-colors whitespace-nowrap"
                  >
                    <ShieldCheck className="h-3.5 w-3.5" aria-hidden="true" />
                    <span>Verify Signature</span>
                  </button>
                </div>

                {(parsed.kind === 'jws' || parsed.kind === 'jwe') && (
                  <button
                    type="button"
                    onClick={handleDownloadJson}
                    className="inline-flex items-center gap-1.5 rounded-md border border-slate-200 dark:border-slate-700 px-3 py-2 text-xs font-medium text-slate-700 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 whitespace-nowrap"
                  >
                    <Download className="h-3.5 w-3.5" aria-hidden="true" />
                    <span>Download JSON</span>
                  </button>
                )}
              </div>

              {/* Parse errors */}
              {parsed.errors.length > 0 && (
                <div
                  role="alert"
                  className="rounded-md border border-rose-500/40 bg-rose-50 dark:bg-rose-950/25 p-3 text-xs text-rose-800 dark:text-rose-200 space-y-1"
                >
                  {parsed.errors.map((err, i) => (
                    <p key={i}>{err}</p>
                  ))}
                </div>
              )}
            </div>
          </section>

          {/* Section B: Decoded Token */}
          {parsed.kind === 'empty' && (
            <section className="rounded-lg border border-dashed border-slate-300 dark:border-slate-700 bg-white/60 dark:bg-[#0b1120]/60 px-6 py-10 text-center space-y-3">
              <p className="text-sm font-semibold text-slate-800 dark:text-slate-200">
                No token loaded yet
              </p>
              <p className="text-xs text-slate-500 dark:text-slate-400 max-w-md mx-auto leading-relaxed">
                Paste a compact JWS or JWE token above to inspect its structure, decoded claims, timestamp validity, and security posture—or load a clearly labeled demo token.
              </p>
              <div className="pt-1 flex items-center justify-center gap-2 flex-wrap">
                <button
                  type="button"
                  onClick={() => handleLoadDemo('hs256')}
                  className="rounded-md bg-blue-600 hover:bg-blue-500 px-3.5 py-2 text-xs font-semibold text-white transition-colors"
                >
                  Load HS256 Demo Token
                </button>
                <button
                  type="button"
                  onClick={() => handleLoadDemo('insecure')}
                  className="rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 px-3.5 py-2 text-xs font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors"
                >
                  Load Insecure Token Example
                </button>
              </div>
            </section>
          )}

          {parsed.kind === 'jwe' && parsed.jwe && (
            <div className="space-y-4">
              <div className="rounded-lg border border-cyan-500/35 bg-cyan-50/60 dark:bg-cyan-950/20 px-4 py-3 text-xs text-cyan-900 dark:text-cyan-200 leading-relaxed flex items-start gap-2.5">
                <Lock className="h-4 w-4 shrink-0 mt-0.5 text-cyan-600 dark:text-cyan-400" aria-hidden="true" />
                <div>
                  <p className="font-semibold">Encrypted JWE (JSON Web Encryption) detected</p>
                  <p className="mt-0.5 opacity-90">
                    This token contains 5 Base64URL segments. Unlike a 3-segment JWS, the payload is encrypted and cannot be decoded here. Structure inspection is shown below without attempting decryption.
                  </p>
                </div>
              </div>

              <JsonViewer
                title="JWE Protected Header"
                subtitle="Algorithm & encryption parameters"
                data={parsed.jwe.protectedHeader}
                descriptions={HEADER_PARAMETER_DESCRIPTIONS}
                emptyMessage={parsed.jwe.protectedHeaderError ?? 'Protected header unavailable.'}
              />

              <section className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0b1120] overflow-hidden">
                <div className="border-b border-slate-200 dark:border-slate-800 px-4 py-2.5">
                  <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                    JWE Encrypted Segments
                  </h3>
                </div>
                <dl className="divide-y divide-slate-200 dark:divide-slate-800 text-xs">
                  {[
                    ['Encrypted Key', parsed.jwe.encryptedKeyRaw],
                    ['Initialization Vector (IV)', parsed.jwe.ivRaw],
                    ['Ciphertext', parsed.jwe.ciphertextRaw],
                    ['Authentication Tag', parsed.jwe.authTagRaw],
                  ].map(([label, seg]) => (
                    <div key={label} className="px-4 py-3 space-y-1.5">
                      <div className="flex items-center justify-between gap-2">
                        <dt className="font-semibold text-slate-800 dark:text-slate-200">
                          {label} <span className="font-normal text-slate-500">({seg.length} chars)</span>
                        </dt>
                        <CopyButton text={seg} label="Copy" />
                      </div>
                      <dd className="font-mono break-all text-slate-600 dark:text-slate-400">
                        {seg || '(empty segment)'}
                      </dd>
                    </div>
                  ))}
                </dl>
              </section>
            </div>
          )}

          {parsed.kind === 'jws' && (
            <div className="space-y-4">
              {/* Trust reminder + global search */}
              <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                <div className="flex items-center gap-2 text-xs text-slate-600 dark:text-slate-400">
                  {verificationResult?.status === 'verified' ? (
                    <>
                      <ShieldCheck className="h-4 w-4 text-emerald-500 shrink-0" />
                      <span className="text-emerald-700 dark:text-emerald-400 font-medium">
                        Signature verified locally against supplied key.
                      </span>
                    </>
                  ) : (
                    <>
                      <ShieldAlert className="h-4 w-4 text-amber-500 shrink-0" />
                      <span>
                        Decoded content is <strong className="text-slate-800 dark:text-slate-200">untrusted</strong> until signature verification succeeds.
                      </span>
                    </>
                  )}
                </div>

                <div className="relative flex items-center sm:w-64 shrink-0">
                  <Search className="h-3.5 w-3.5 text-slate-400 absolute left-2.5 pointer-events-none" />
                  <input
                    type="text"
                    value={globalSearch}
                    onChange={(e) => setGlobalSearch(e.target.value)}
                    placeholder="Search header & payload..."
                    aria-label="Search decoded header and payload"
                    className="w-full rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-[#0b1120] pl-8 pr-7 py-1.5 text-xs text-slate-900 dark:text-slate-100 placeholder:text-slate-400 focus:border-cyan-500 focus:outline-none"
                  />
                  {globalSearch && (
                    <button
                      type="button"
                      onClick={() => setGlobalSearch('')}
                      className="absolute right-2 text-slate-400 hover:text-slate-700 dark:hover:text-slate-200"
                      aria-label="Clear search"
                    >
                      <X className="h-3.5 w-3.5" />
                    </button>
                  )}
                </div>
              </div>

              <JsonViewer
                title="Header"
                subtitle={typeof parsed.header?.alg === 'string' ? `alg: ${parsed.header.alg}` : 'missing alg'}
                data={parsed.header}
                searchQuery={globalSearch}
                copyLabel="Copy Header"
                descriptions={HEADER_PARAMETER_DESCRIPTIONS}
              />

              <JsonViewer
                title="Payload"
                subtitle="Claims & custom data"
                data={parsed.payload}
                searchQuery={globalSearch}
                copyLabel="Copy Payload"
                descriptions={STANDARD_CLAIM_DESCRIPTIONS}
              />

              {/* Signature Segment */}
              <section className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0b1120] overflow-hidden">
                <div className="flex items-center justify-between gap-2 border-b border-slate-200 dark:border-slate-800 px-4 py-2.5">
                  <div className="flex items-center gap-2">
                    <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                      Signature Segment
                    </h3>
                    <span className="text-xs text-slate-500 dark:text-slate-400 tabular-nums">
                      · {parsed.signatureBytes?.length ?? 0} bytes
                    </span>
                  </div>
                  <CopyButton
                    text={parsed.signatureRaw ?? ''}
                    label="Copy Signature"
                    toastMessage="Signature segment copied to clipboard."
                  />
                </div>
                <div className="p-4">
                  <p className="font-mono text-[13px] break-all leading-relaxed text-emerald-700 dark:text-emerald-300">
                    {parsed.signatureRaw || (
                      <span className="font-sans text-xs text-amber-700 dark:text-amber-400">
                        (empty signature segment — token is unsigned)
                      </span>
                    )}
                  </p>
                </div>
              </section>
            </div>
          )}
        </div>

        {/* SECTION C: Verification & Security Analysis (Right 5/12) */}
        <div className="lg:col-span-5 space-y-6 min-w-0">
          <VerificationPanel
            parsed={parsed}
            selectedAlgorithm={selectedAlgorithm}
            onAlgorithmChange={setSelectedAlgorithm}
            keyFormat={keyFormat}
            onKeyFormatChange={setKeyFormat}
            keyInput={keyInput}
            onKeyInputChange={setKeyInput}
            secretIsBase64Url={secretIsBase64Url}
            onSecretIsBase64UrlChange={setSecretIsBase64Url}
            result={verificationResult}
            verifying={verifying}
            onVerify={handleVerify}
          />

          <SecurityAnalysisPanel
            parsed={parsed}
            claimSummary={claimSummary}
            claimConfig={claimConfig}
            onClaimConfigChange={setClaimConfig}
            verification={verificationResult}
            findings={findings}
            overallState={overallState}
          />
        </div>
      </div>

      <ConfirmDialog
        open={confirmClearOpen}
        title="Clear token and key from memory?"
        description="This removes the current JWT and any verification key you entered from the workspace. Nothing has been saved to browser storage."
        confirmLabel="Clear workspace"
        destructive
        onConfirm={handleClearConfirmed}
        onCancel={() => setConfirmClearOpen(false)}
      />
    </div>
  );
}
