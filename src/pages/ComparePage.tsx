import { useMemo, useState } from 'react';
import { ArrowLeftRight, Trash2 } from 'lucide-react';
import { parseJwtToken } from '../services/jwt-parser';
import { compareJwtTokens } from '../services/token-comparator';
import { base64UrlEncodeString } from '../utils/base64url';
import type { DiffEntry } from '../types/jwt';

function formatValue(val: unknown): string {
  if (val === undefined) return '—';
  if (typeof val === 'string') return val;
  return JSON.stringify(val);
}

function DiffTable({ title, entries }: { title: string; entries: DiffEntry[] }) {
  return (
    <section className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0b1120] overflow-hidden">
      <div className="border-b border-slate-200 dark:border-slate-800 px-4 py-3 flex items-center justify-between">
        <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">{title}</h3>
        <span className="text-xs text-slate-500 dark:text-slate-400 tabular-nums">
          {entries.length} {entries.length === 1 ? 'field' : 'fields'}
        </span>
      </div>
      {entries.length === 0 ? (
        <p className="p-4 text-xs text-slate-500 dark:text-slate-400">No fields to compare.</p>
      ) : (
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs border-collapse">
            <thead>
              <tr className="border-b border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#070c17] text-slate-600 dark:text-slate-400">
                <th className="px-4 py-2.5 font-medium">Field</th>
                <th className="px-4 py-2.5 font-medium">Change</th>
                <th className="px-4 py-2.5 font-medium">Token A</th>
                <th className="px-4 py-2.5 font-medium">Token B</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-200 dark:divide-slate-800/80">
              {entries.map((entry) => (
                <tr
                  key={entry.path}
                  className={
                    entry.status === 'added'
                      ? 'bg-emerald-50/60 dark:bg-emerald-950/15'
                      : entry.status === 'removed'
                      ? 'bg-rose-50/60 dark:bg-rose-950/15'
                      : entry.status === 'modified'
                      ? 'bg-amber-50/60 dark:bg-amber-950/15'
                      : ''
                  }
                >
                  <td className="px-4 py-2.5 font-mono font-semibold text-slate-900 dark:text-slate-100 whitespace-nowrap">
                    {entry.path}
                  </td>
                  <td className="px-4 py-2.5 font-semibold whitespace-nowrap">
                    <span
                      className={
                        entry.status === 'added'
                          ? 'text-emerald-700 dark:text-emerald-400'
                          : entry.status === 'removed'
                          ? 'text-rose-700 dark:text-rose-400'
                          : entry.status === 'modified'
                          ? 'text-amber-700 dark:text-amber-400'
                          : 'text-slate-500 dark:text-slate-400'
                      }
                    >
                      {entry.status === 'added'
                        ? 'Added'
                        : entry.status === 'removed'
                        ? 'Removed'
                        : entry.status === 'modified'
                        ? 'Modified'
                        : 'Unchanged'}
                    </span>
                  </td>
                  <td className="px-4 py-2.5 font-mono text-slate-700 dark:text-slate-300 break-all max-w-xs">
                    {formatValue(entry.leftValue)}
                  </td>
                  <td className="px-4 py-2.5 font-mono text-slate-700 dark:text-slate-300 break-all max-w-xs">
                    {formatValue(entry.rightValue)}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
}

export function ComparePage() {
  const [tokenA, setTokenA] = useState('');
  const [tokenB, setTokenB] = useState('');

  const parsedA = useMemo(() => parseJwtToken(tokenA), [tokenA]);
  const parsedB = useMemo(() => parseJwtToken(tokenB), [tokenB]);
  const comparison = useMemo(() => {
    if (
      (parsedA.kind === 'jws' || parsedA.kind === 'jwe') &&
      (parsedB.kind === 'jws' || parsedB.kind === 'jwe')
    ) {
      return compareJwtTokens(parsedA, parsedB);
    }
    return null;
  }, [parsedA, parsedB]);

  const loadSamplePair = () => {
    const now = Math.floor(Date.now() / 1000);
    const hA = base64UrlEncodeString(JSON.stringify({ alg: 'HS256', typ: 'JWT', kid: 'v1' }));
    const pA = base64UrlEncodeString(
      JSON.stringify({ iss: 'https://auth.example.test', sub: 'user-42', aud: 'api-v1', role: 'viewer', iat: now - 3600, exp: now + 300 })
    );
    const hB = base64UrlEncodeString(JSON.stringify({ alg: 'RS256', typ: 'JWT', kid: 'v2' }));
    const pB = base64UrlEncodeString(
      JSON.stringify({ iss: 'https://auth.example.test', sub: 'user-42', aud: 'api-v2', role: 'editor', scope: 'write:docs', iat: now - 60, exp: now + 7200 })
    );
    setTokenA(`${hA}.${pA}.demo_sig_a`);
    setTokenB(`${hB}.${pB}.demo_sig_b`);
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-4 border-b border-slate-200 dark:border-slate-800 pb-5">
        <div className="space-y-1.5 max-w-3xl">
          <h1 className="text-2xl font-bold tracking-tight text-slate-900 dark:text-white">
            Token Comparison
          </h1>
          <p className="text-sm text-slate-600 dark:text-slate-400">
            Compare two compact JWTs side by side to spot header, algorithm, claim, expiration, issuer, audience, and signature segment differences. Neither token is signature-verified on this view.
          </p>
        </div>
        <div className="flex items-center gap-2 shrink-0">
          <button
            type="button"
            onClick={loadSamplePair}
            className="rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 px-3 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 whitespace-nowrap"
          >
            Load Demo Pair
          </button>
          <button
            type="button"
            disabled={!tokenA && !tokenB}
            onClick={() => {
              setTokenA('');
              setTokenB('');
            }}
            className="inline-flex items-center gap-1.5 rounded-md border border-slate-200 dark:border-slate-700 px-2.5 py-1.5 text-xs font-medium text-slate-700 dark:text-slate-300 hover:bg-rose-50 dark:hover:bg-rose-950/30 disabled:opacity-40"
          >
            <Trash2 className="h-3.5 w-3.5" aria-hidden="true" />
            <span>Clear</span>
          </button>
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        <section className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0b1120] p-4 space-y-2">
          <label htmlFor="compare-token-a" className="text-xs font-semibold text-slate-800 dark:text-slate-200 block">
            Token A (Baseline)
          </label>
          <textarea
            id="compare-token-a"
            rows={5}
            spellCheck={false}
            value={tokenA}
            onChange={(e) => setTokenA(e.target.value)}
            placeholder="Paste first JWT..."
            className="w-full rounded-md border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-[#070c17] p-3 font-mono text-xs text-slate-900 dark:text-slate-100 break-all focus:border-cyan-500 focus:outline-none"
          />
          {parsedA.errors.length > 0 && (
            <p className="text-xs text-rose-600 dark:text-rose-400">{parsedA.errors[0]}</p>
          )}
        </section>

        <section className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0b1120] p-4 space-y-2">
          <label htmlFor="compare-token-b" className="text-xs font-semibold text-slate-800 dark:text-slate-200 block">
            Token B (Comparison)
          </label>
          <textarea
            id="compare-token-b"
            rows={5}
            spellCheck={false}
            value={tokenB}
            onChange={(e) => setTokenB(e.target.value)}
            placeholder="Paste second JWT..."
            className="w-full rounded-md border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-[#070c17] p-3 font-mono text-xs text-slate-900 dark:text-slate-100 break-all focus:border-cyan-500 focus:outline-none"
          />
          {parsedB.errors.length > 0 && (
            <p className="text-xs text-rose-600 dark:text-rose-400">{parsedB.errors[0]}</p>
          )}
        </section>
      </div>

      {comparison && (
        <div className="space-y-5">
          <section className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0b1120] p-4">
            <div className="flex flex-wrap items-center gap-x-6 gap-y-2 text-xs">
              <div className="flex items-center gap-1.5 font-semibold text-slate-900 dark:text-slate-100">
                <ArrowLeftRight className="h-4 w-4 text-cyan-600 dark:text-cyan-400" aria-hidden="true" />
                <span>Comparison Summary</span>
              </div>
              <span className="text-emerald-700 dark:text-emerald-400 tabular-nums">
                {comparison.summary.added} added
              </span>
              <span className="text-rose-700 dark:text-rose-400 tabular-nums">
                {comparison.summary.removed} removed
              </span>
              <span className="text-amber-700 dark:text-amber-400 tabular-nums">
                {comparison.summary.modified} modified
              </span>
              <span className="text-slate-500 dark:text-slate-400 tabular-nums">
                {comparison.summary.unchanged} unchanged
              </span>
            </div>

            <dl className="mt-4 grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4 border-t border-slate-200 dark:border-slate-800 pt-4 text-xs">
              <div>
                <dt className="text-slate-500 dark:text-slate-400">Algorithm</dt>
                <dd className={`mt-1 font-semibold ${comparison.algorithmChanged ? 'text-amber-700 dark:text-amber-400' : 'text-slate-900 dark:text-slate-100'}`}>
                  {comparison.algorithmChanged ? 'Changed' : 'Identical'}
                </dd>
              </div>
              <div>
                <dt className="text-slate-500 dark:text-slate-400">Issuer (iss)</dt>
                <dd className={`mt-1 font-semibold ${comparison.issuerChanged ? 'text-amber-700 dark:text-amber-400' : 'text-slate-900 dark:text-slate-100'}`}>
                  {comparison.issuerChanged ? 'Changed' : 'Identical'}
                </dd>
              </div>
              <div>
                <dt className="text-slate-500 dark:text-slate-400">Audience (aud)</dt>
                <dd className={`mt-1 font-semibold ${comparison.audienceChanged ? 'text-amber-700 dark:text-amber-400' : 'text-slate-900 dark:text-slate-100'}`}>
                  {comparison.audienceChanged ? 'Changed' : 'Identical'}
                </dd>
              </div>
              <div>
                <dt className="text-slate-500 dark:text-slate-400">Signature Segment</dt>
                <dd className={`mt-1 font-semibold ${comparison.signatureChanged ? 'text-amber-700 dark:text-amber-400' : 'text-slate-900 dark:text-slate-100'}`}>
                  {comparison.signatureChanged ? 'Different' : 'Identical'}
                </dd>
              </div>
            </dl>
            {comparison.expirationDiff && (
              <p className="mt-3 text-xs text-slate-600 dark:text-slate-400">
                Expiration delta: <span className="font-medium text-slate-900 dark:text-slate-100">{comparison.expirationDiff}</span>
              </p>
            )}
          </section>

          <DiffTable title="Header Differences" entries={comparison.headerDiffs} />
          <DiffTable title="Payload & Claim Differences" entries={comparison.payloadDiffs} />
        </div>
      )}
    </div>
  );
}
