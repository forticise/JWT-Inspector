import { useMemo, useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { AlertTriangle, ArrowRight, KeyRound, Lock, Search, Trash2 } from 'lucide-react';
import { findKeysByKid, parseJwksJson } from '../services/jwks-service';
import { generateDemoJwksSample } from '../utils/demo-tokens';
import { isSupportedAlgorithm } from '../utils/key-import';
import type { HandoffVerificationState, SupportedAlgorithm } from '../types/jwt';
import { CopyButton } from '../components/common/CopyButton';
import { JsonViewer } from '../components/common/JsonViewer';
import { useToast } from '../context/ToastContext';

export function JwksPage() {
  const navigate = useNavigate();
  const { showToast } = useToast();
  const [rawJwks, setRawJwks] = useState('');
  const [kidFilter, setKidFilter] = useState('');
  const [loadingSample, setLoadingSample] = useState(false);

  const parsed = useMemo(() => (rawJwks.trim() ? parseJwksJson(rawJwks) : null), [rawJwks]);
  const filtered = useMemo(() => {
    if (!parsed?.valid) return [];
    const q = kidFilter.trim();
    if (!q) return parsed.keys;
    return parsed.keys.filter(
      (k) =>
        (k.kid && k.kid.toLowerCase().includes(q.toLowerCase())) ||
        (k.kty && k.kty.toLowerCase().includes(q.toLowerCase())) ||
        (k.alg && k.alg.toLowerCase().includes(q.toLowerCase()))
    );
  }, [parsed, kidFilter]);

  const kidLookup = useMemo(() => {
    if (!parsed?.valid || !kidFilter.trim()) return null;
    return findKeysByKid(parsed, kidFilter.trim());
  }, [parsed, kidFilter]);

  const handleLoadSample = async () => {
    setLoadingSample(true);
    try {
      const sample = await generateDemoJwksSample();
      setRawJwks(sample);
      showToast('Generated ephemeral sample JWKS (public keys only).', 'info');
    } catch {
      showToast('Failed to generate sample JWKS in this browser.', 'error');
    } finally {
      setLoadingSample(false);
    }
  };

  const handleUseInInspector = (jwk: Record<string, unknown>, alg?: string, kid?: string) => {
    const handoff: HandoffVerificationState = {
      jwkJson: JSON.stringify(jwk, null, 2),
      algorithm: alg && isSupportedAlgorithm(alg) ? (alg as SupportedAlgorithm) : undefined,
      kid,
    };
    navigate('/', { state: handoff });
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col md:flex-row md:items-end justify-between gap-4 border-b border-slate-200 dark:border-slate-800 pb-5">
        <div className="space-y-1.5 max-w-3xl">
          <h1 className="text-2xl font-bold tracking-tight text-slate-900 dark:text-white">
            JWKS Inspector
          </h1>
          <p className="text-sm text-slate-600 dark:text-slate-400 leading-relaxed">
            Paste a JSON Web Key Set manually to validate key metadata, match key IDs (kid), check algorithm compatibility, and load a public key into the Signature Verifier.
          </p>
        </div>
        <div className="flex items-center gap-1.5 text-xs text-slate-500 dark:text-slate-400 shrink-0">
          <Lock className="h-3.5 w-3.5 text-cyan-600 dark:text-cyan-400" aria-hidden="true" />
          <span>Remote JWKS URLs are never auto-fetched</span>
        </div>
      </div>

      {/* Input panel */}
      <section className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0b1120] overflow-hidden">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-200 dark:border-slate-800 px-4 py-3">
          <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
            JWKS JSON Input
          </h2>
          <div className="flex items-center gap-2">
            <button
              type="button"
              disabled={loadingSample}
              onClick={handleLoadSample}
              className="rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 whitespace-nowrap"
            >
              {loadingSample ? 'Generating...' : 'Load Sample JWKS'}
            </button>
            <button
              type="button"
              disabled={!rawJwks}
              onClick={() => {
                setRawJwks('');
                setKidFilter('');
              }}
              className="inline-flex items-center gap-1.5 rounded-md border border-slate-200 dark:border-slate-700 px-2.5 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-300 hover:bg-rose-50 dark:hover:bg-rose-950/30 hover:text-rose-700 dark:hover:text-rose-300 disabled:opacity-40"
            >
              <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
              <span>Clear</span>
            </button>
          </div>
        </div>
        <div className="p-4 space-y-3">
          <textarea
            rows={7}
            spellCheck={false}
            value={rawJwks}
            onChange={(e) => setRawJwks(e.target.value)}
            placeholder='{"keys": [{"kty": "RSA", "kid": "key-1", "use": "sig", "alg": "RS256", "n": "...", "e": "AQAB"}]}'
            aria-label="JWKS JSON input"
            className="w-full rounded-md border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-[#070c17] p-3 font-mono text-xs text-slate-900 dark:text-slate-100 placeholder:text-slate-400 focus:border-cyan-500 focus:outline-none"
          />

          {parsed && !parsed.valid && (
            <div role="alert" className="rounded-md border border-rose-500/40 bg-rose-50 dark:bg-rose-950/25 p-3 text-xs text-rose-800 dark:text-rose-200">
              {parsed.errors.join(' ')}
            </div>
          )}

          {parsed?.warnings.map((w, i) => (
            <div key={i} className="flex items-start gap-2 rounded-md border border-amber-500/35 bg-amber-50/80 dark:bg-amber-950/20 px-3 py-2 text-xs text-amber-900 dark:text-amber-200">
              <AlertTriangle className="h-4 w-4 shrink-0 mt-0.5 text-amber-600 dark:text-amber-400" />
              <span>{w}</span>
            </div>
          ))}
        </div>
      </section>

      {/* Results */}
      {parsed?.valid && (
        <div className="space-y-4">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
            <div className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              Parsed Keys <span className="font-normal text-slate-500 dark:text-slate-400 tabular-nums">({parsed.keys.length} total)</span>
            </div>
            <div className="relative flex items-center sm:w-72">
              <Search className="h-3.5 w-3.5 text-slate-400 absolute left-2.5 pointer-events-none" />
              <input
                type="text"
                value={kidFilter}
                onChange={(e) => setKidFilter(e.target.value)}
                placeholder="Filter or select by kid, kty, alg..."
                aria-label="Filter keys by kid, kty, or alg"
                className="w-full rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-[#0b1120] pl-8 pr-3 py-1.5 text-xs text-slate-900 dark:text-slate-100 focus:border-cyan-500 focus:outline-none"
              />
            </div>
          </div>

          {kidLookup?.ambiguous && (
            <div className="rounded-md border border-amber-500/40 bg-amber-50 dark:bg-amber-950/25 px-4 py-2.5 text-xs text-amber-900 dark:text-amber-200">
              Multiple keys match exact kid "{kidFilter.trim()}". Review parameters carefully and select the intended key explicitly.
            </div>
          )}

          {filtered.length === 0 ? (
            <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0b1120] p-6 text-center text-xs text-slate-500 dark:text-slate-400">
              No keys match your filter.
            </div>
          ) : (
            <div className="space-y-4">
              {filtered.map((key) => (
                <article
                  key={key.index}
                  className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0b1120] overflow-hidden"
                >
                  <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-200 dark:border-slate-800 px-4 py-3">
                    <div className="flex items-center gap-2.5 min-w-0">
                      <KeyRound className="h-4 w-4 text-blue-600 dark:text-cyan-400 shrink-0" aria-hidden="true" />
                      <div className="min-w-0">
                        <div className="font-mono text-sm font-semibold text-slate-900 dark:text-slate-100 truncate">
                          {key.kid ?? `Key #${key.index + 1}`}
                        </div>
                        <div className="text-xs text-slate-500 dark:text-slate-400">
                          {key.kty ?? 'Unknown type'}
                          {key.crv ? ` · ${key.crv}` : ''}
                          {key.alg ? ` · ${key.alg}` : ''}
                          {key.use ? ` · use: ${key.use}` : ''}
                        </div>
                      </div>
                    </div>

                    <div className="flex items-center gap-2 flex-wrap">
                      <CopyButton
                        text={JSON.stringify(key.jwk, null, 2)}
                        label="Copy Public JWK"
                        toastMessage="Sanitized public JWK copied."
                      />
                      <button
                        type="button"
                        disabled={!key.isPublicCompatible}
                        onClick={() => handleUseInInspector(key.jwk, key.alg, key.kid)}
                        className="inline-flex items-center gap-1.5 rounded-md bg-blue-600 hover:bg-blue-500 px-3 py-1.5 text-xs font-semibold text-white disabled:opacity-40 disabled:cursor-not-allowed whitespace-nowrap"
                      >
                        <span>Use in Inspector</span>
                        <ArrowRight className="h-3.5 w-3.5" aria-hidden="true" />
                      </button>
                    </div>
                  </div>

                  <div className="p-4 space-y-3">
                    <div className="flex flex-wrap gap-x-6 gap-y-1.5 text-xs">
                      <span>
                        <span className="text-slate-500 dark:text-slate-400">Compatible algorithms: </span>
                        <span className="font-mono text-slate-900 dark:text-slate-100">
                          {key.compatibleAlgorithms.length > 0 ? key.compatibleAlgorithms.join(', ') : 'None supported'}
                        </span>
                      </span>
                      <span>
                        <span className="text-slate-500 dark:text-slate-400">Public verification ready: </span>
                        <span className={key.isPublicCompatible ? 'text-emerald-700 dark:text-emerald-400 font-semibold' : 'text-rose-700 dark:text-rose-400 font-semibold'}>
                          {key.isPublicCompatible ? 'Yes' : 'No'}
                        </span>
                      </span>
                    </div>

                    {key.errors.map((err, i) => (
                      <p key={i} className="text-xs text-rose-700 dark:text-rose-400">{err}</p>
                    ))}
                    {key.warnings.map((w, i) => (
                      <p key={i} className="text-xs text-amber-700 dark:text-amber-400">{w}</p>
                    ))}

                    <JsonViewer
                      title="Sanitized Public JWK"
                      subtitle={key.hasPrivateMaterial ? 'Sensitive fields stripped' : 'Public parameters'}
                      data={key.jwk}
                      defaultExpanded={false}
                      copyLabel="Copy JSON"
                    />
                  </div>
                </article>
              ))}
            </div>
          )}
        </div>
      )}
    </div>
  );
}
