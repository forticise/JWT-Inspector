import { useState } from 'react';
import { ChevronDown, ChevronUp, Clock, Settings2, ShieldAlert } from 'lucide-react';
import type {
  ClaimStatus,
  ClaimValidationConfig,
  ClaimValidationSummary,
  ParsedJwt,
  SecurityFinding,
  TokenOverallState,
  VerificationResult,
} from '../../types/jwt';
import { HEADER_PARAMETER_DESCRIPTIONS } from '../../services/claim-validator';
import { SeverityLabel, TokenStateLabel } from '../common/StatusBadge';

interface SecurityAnalysisPanelProps {
  parsed: ParsedJwt;
  claimSummary: ClaimValidationSummary;
  claimConfig: ClaimValidationConfig;
  onClaimConfigChange: (next: ClaimValidationConfig) => void;
  verification: VerificationResult | null;
  findings: SecurityFinding[];
  overallState: TokenOverallState;
}

const CLAIM_STATUS_LABEL: Record<ClaimStatus, { text: string; cls: string }> = {
  valid: { text: 'Valid', cls: 'text-emerald-700 dark:text-emerald-400' },
  invalid: { text: 'Invalid', cls: 'text-rose-700 dark:text-rose-400' },
  expired: { text: 'Expired', cls: 'text-amber-700 dark:text-amber-400' },
  not_yet_valid: { text: 'Not yet valid', cls: 'text-amber-700 dark:text-amber-400' },
  missing: { text: 'Missing', cls: 'text-slate-500 dark:text-slate-400' },
  warning: { text: 'Warning', cls: 'text-amber-700 dark:text-amber-400' },
  info: { text: 'Present', cls: 'text-sky-700 dark:text-cyan-400' },
};

export function SecurityAnalysisPanel({
  parsed,
  claimSummary,
  claimConfig,
  onClaimConfigChange,
  verification,
  findings,
  overallState,
}: SecurityAnalysisPanelProps) {
  const [configOpen, setConfigOpen] = useState(false);

  const header = parsed.kind === 'jws' ? parsed.header : parsed.jwe?.protectedHeader ?? undefined;
  const alg = typeof header?.alg === 'string' ? header.alg : 'Missing';
  const kid = typeof header?.kid === 'string' ? header.kid : 'Not present';

  const evalMap = new Map(claimSummary.evaluations.map((e) => [e.claim, e]));
  const iatEval = evalMap.get('iat');
  const expEval = evalMap.get('exp');
  const nbfEval = evalMap.get('nbf');

  return (
    <div className="space-y-5">
      {/* Summary & Token Facts */}
      <section className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0b1120] overflow-hidden">
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-200 dark:border-slate-800 px-4 py-3">
          <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
            Security Summary
          </h3>
          <TokenStateLabel state={overallState} />
        </div>

        <dl className="divide-y divide-slate-200 dark:divide-slate-800/80 text-xs">
          <div className="flex items-center justify-between gap-4 px-4 py-2.5">
            <dt className="text-slate-500 dark:text-slate-400">Token structure</dt>
            <dd className="font-mono font-medium text-slate-900 dark:text-slate-100 text-right">
              {parsed.kind === 'jws'
                ? 'JWS (3 segments)'
                : parsed.kind === 'jwe'
                ? 'JWE (5 segments, encrypted)'
                : 'Malformed'}
            </dd>
          </div>
          <div className="flex items-center justify-between gap-4 px-4 py-2.5">
            <dt className="text-slate-500 dark:text-slate-400">Declared algorithm</dt>
            <dd className="font-mono font-medium text-slate-900 dark:text-slate-100">{alg}</dd>
          </div>
          <div className="flex items-center justify-between gap-4 px-4 py-2.5">
            <dt className="text-slate-500 dark:text-slate-400">Key ID (kid)</dt>
            <dd className="font-mono text-slate-900 dark:text-slate-100 truncate max-w-[200px]" title={kid}>
              {kid}
            </dd>
          </div>
          <div className="flex items-center justify-between gap-4 px-4 py-2.5">
            <dt className="text-slate-500 dark:text-slate-400">Signature check</dt>
            <dd className="font-medium text-slate-900 dark:text-slate-100">
              {verification ? verification.status.replace(/_/g, ' ') : 'Not run (unverified)'}
            </dd>
          </div>
          <div className="flex items-center justify-between gap-4 px-4 py-2.5">
            <dt className="text-slate-500 dark:text-slate-400">Issued at (iat)</dt>
            <dd className="font-mono text-right text-slate-900 dark:text-slate-100 tabular-nums">
              {iatEval?.present && iatEval.relative ? iatEval.relative : iatEval?.present ? 'Invalid' : 'Missing'}
            </dd>
          </div>
          <div className="flex items-center justify-between gap-4 px-4 py-2.5">
            <dt className="text-slate-500 dark:text-slate-400">Expiration (exp)</dt>
            <dd className="font-mono text-right text-slate-900 dark:text-slate-100 tabular-nums">
              {expEval?.present && expEval.relative ? expEval.relative : expEval?.present ? 'Invalid' : 'Missing'}
            </dd>
          </div>
          <div className="flex items-center justify-between gap-4 px-4 py-2.5">
            <dt className="text-slate-500 dark:text-slate-400">Not before (nbf)</dt>
            <dd className="font-mono text-right text-slate-900 dark:text-slate-100 tabular-nums">
              {nbfEval?.present && nbfEval.relative ? nbfEval.relative : nbfEval?.present ? 'Invalid' : 'Missing'}
            </dd>
          </div>
        </dl>
      </section>

      {/* Header Parameter Reference */}
      {header && Object.keys(header).length > 0 && (
        <section className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0b1120] overflow-hidden">
          <div className="border-b border-slate-200 dark:border-slate-800 px-4 py-3">
            <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              Header Parameters
            </h3>
          </div>
          <div className="divide-y divide-slate-200 dark:divide-slate-800/80 text-xs">
            {Object.entries(header).map(([param, value]) => {
              const desc = HEADER_PARAMETER_DESCRIPTIONS[param];
              return (
                <div key={param} className="px-4 py-2.5 space-y-1">
                  <div className="flex items-baseline justify-between gap-3">
                    <span className="font-mono font-semibold text-sky-700 dark:text-cyan-400">
                      {param}
                    </span>
                    <span className="font-mono text-slate-800 dark:text-slate-200 truncate max-w-[65%] text-right">
                      {typeof value === 'string' ? value : JSON.stringify(value)}
                    </span>
                  </div>
                  <p className="text-slate-500 dark:text-slate-400 leading-relaxed">
                    {desc ?? 'Custom or extension header parameter.'}
                  </p>
                </div>
              );
            })}
          </div>
        </section>
      )}

      {/* Claim Validation */}
      {parsed.kind === 'jws' && parsed.payload && (
        <section className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0b1120] overflow-hidden">
          <div className="flex items-center justify-between gap-2 border-b border-slate-200 dark:border-slate-800 px-4 py-3">
            <div className="flex items-center gap-2">
              <Clock className="h-4 w-4 text-blue-600 dark:text-cyan-400 shrink-0" aria-hidden="true" />
              <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                Claim Validation
              </h3>
            </div>
            <button
              type="button"
              onClick={() => setConfigOpen((prev) => !prev)}
              className="inline-flex items-center gap-1.5 rounded-md border border-slate-200 dark:border-slate-700 px-2.5 py-1 text-xs font-medium text-slate-700 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 whitespace-nowrap"
            >
              <Settings2 className="h-3.5 w-3.5" aria-hidden="true" />
              <span>Expected values</span>
              {configOpen ? <ChevronUp className="h-3 w-3" /> : <ChevronDown className="h-3 w-3" />}
            </button>
          </div>

          {configOpen && (
            <div className="border-b border-slate-200 dark:border-slate-800 bg-slate-50/70 dark:bg-[#070c17]/60 p-4 grid grid-cols-1 sm:grid-cols-2 gap-3">
              <div>
                <label htmlFor="cfg-iss" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                  Expected issuer (iss)
                </label>
                <input
                  id="cfg-iss"
                  type="text"
                  value={claimConfig.expectedIssuer}
                  onChange={(e) =>
                    onClaimConfigChange({ ...claimConfig, expectedIssuer: e.target.value })
                  }
                  placeholder="https://auth.example.com"
                  className="w-full rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-[#0b1120] px-2.5 py-1.5 text-xs font-mono text-slate-900 dark:text-slate-100 focus:border-cyan-500 focus:outline-none"
                />
              </div>
              <div>
                <label htmlFor="cfg-aud" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                  Expected audience (aud)
                </label>
                <input
                  id="cfg-aud"
                  type="text"
                  value={claimConfig.expectedAudience}
                  onChange={(e) =>
                    onClaimConfigChange({ ...claimConfig, expectedAudience: e.target.value })
                  }
                  placeholder="my-api-audience"
                  className="w-full rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-[#0b1120] px-2.5 py-1.5 text-xs font-mono text-slate-900 dark:text-slate-100 focus:border-cyan-500 focus:outline-none"
                />
              </div>
              <div>
                <label htmlFor="cfg-max-age" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                  Max token age (seconds)
                </label>
                <input
                  id="cfg-max-age"
                  type="number"
                  min={1}
                  value={claimConfig.maxAgeSeconds}
                  onChange={(e) =>
                    onClaimConfigChange({ ...claimConfig, maxAgeSeconds: e.target.value })
                  }
                  placeholder="Optional, e.g. 3600"
                  className="w-full rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-[#0b1120] px-2.5 py-1.5 text-xs font-mono tabular-nums text-slate-900 dark:text-slate-100 focus:border-cyan-500 focus:outline-none"
                />
              </div>
              <div>
                <label htmlFor="cfg-skew" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
                  Clock skew tolerance (seconds)
                </label>
                <input
                  id="cfg-skew"
                  type="number"
                  min={0}
                  max={600}
                  value={claimConfig.clockToleranceSeconds}
                  onChange={(e) =>
                    onClaimConfigChange({
                      ...claimConfig,
                      clockToleranceSeconds: Math.max(0, Number(e.target.value) || 0),
                    })
                  }
                  className="w-full rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-[#0b1120] px-2.5 py-1.5 text-xs font-mono tabular-nums text-slate-900 dark:text-slate-100 focus:border-cyan-500 focus:outline-none"
                />
              </div>
            </div>
          )}

          <div className="divide-y divide-slate-200 dark:divide-slate-800/80">
            {claimSummary.evaluations.map((ev) => {
              const badge = CLAIM_STATUS_LABEL[ev.status];
              return (
                <div key={ev.claim} className="px-4 py-3 text-xs space-y-1">
                  <div className="flex items-center justify-between gap-2">
                    <div className="flex items-center gap-2 min-w-0">
                      <span className="font-mono font-semibold text-slate-900 dark:text-slate-100">
                        {ev.claim}
                      </span>
                      <span className="text-slate-500 dark:text-slate-400 truncate">
                        {ev.label}
                      </span>
                    </div>
                    <span className={`font-semibold whitespace-nowrap ${badge.cls}`}>
                      {badge.text}
                    </span>
                  </div>
                  <p className="text-slate-600 dark:text-slate-400 leading-relaxed">{ev.message}</p>
                  {ev.utc && (
                    <div className="font-mono text-[11px] text-slate-500 dark:text-slate-400 space-y-0.5 pt-0.5 tabular-nums">
                      <div>UTC: {ev.utc}</div>
                      <div>Local: {ev.local}</div>
                    </div>
                  )}
                </div>
              );
            })}
          </div>
          <div className="border-t border-slate-200 dark:border-slate-800 px-4 py-2.5 text-[11px] text-slate-500 dark:text-slate-400">
            Presence of a claim does not make it trustworthy until the signature is cryptographically verified.
          </div>
        </section>
      )}

      {/* Security Findings */}
      <section className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0b1120] overflow-hidden">
        <div className="flex items-center justify-between gap-2 border-b border-slate-200 dark:border-slate-800 px-4 py-3">
          <div className="flex items-center gap-2">
            <ShieldAlert className="h-4 w-4 text-blue-600 dark:text-cyan-400 shrink-0" aria-hidden="true" />
            <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
              Security Findings
            </h3>
          </div>
          <span className="text-xs text-slate-500 dark:text-slate-400 tabular-nums">
            {findings.length} {findings.length === 1 ? 'item' : 'items'}
          </span>
        </div>

        {findings.length === 0 ? (
          <div className="px-4 py-5 text-xs text-slate-500 dark:text-slate-400">
            Paste a JWT to run static security checks and recommendations.
          </div>
        ) : (
          <div className="divide-y divide-slate-200 dark:divide-slate-800/80">
            {findings.map((finding) => (
              <article key={finding.id} className="px-4 py-3 space-y-1.5 text-xs">
                <div className="flex items-center justify-between gap-2 flex-wrap">
                  <SeverityLabel severity={finding.severity} />
                  <span className="text-slate-500 dark:text-slate-400">{finding.category}</span>
                </div>
                <h4 className="font-semibold text-slate-900 dark:text-slate-100">
                  {finding.title}
                </h4>
                <p className="text-slate-600 dark:text-slate-400 leading-relaxed">
                  {finding.explanation}
                </p>
                <p className="text-slate-700 dark:text-slate-300 leading-relaxed">
                  <span className="font-medium text-sky-700 dark:text-cyan-400">Recommendation:</span>{' '}
                  {finding.recommendation}
                </p>
              </article>
            ))}
          </div>
        )}

        <div className="border-t border-slate-200 dark:border-slate-800 px-4 py-2.5 text-[11px] text-slate-500 dark:text-slate-400 leading-relaxed">
          Static token inspection identifies common misconfigurations but cannot prove that the issuing service, key storage, or authorization logic is secure.
        </div>
      </section>
    </div>
  );
}
