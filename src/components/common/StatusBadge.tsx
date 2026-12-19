import {
  AlertOctagon,
  AlertTriangle,
  Clock,
  HelpCircle,
  Info,
  ShieldAlert,
  ShieldCheck,
  ShieldOff,
  XCircle,
} from 'lucide-react';
import type { FindingSeverity, TokenOverallState, VerificationStatus } from '../../types/jwt';

const STATE_CONFIG: Record<
  TokenOverallState,
  { label: string; colorClass: string; Icon: typeof ShieldCheck }
> = {
  verified: {
    label: 'Verified',
    colorClass: 'text-emerald-700 dark:text-emerald-400',
    Icon: ShieldCheck,
  },
  invalid: {
    label: 'Invalid',
    colorClass: 'text-rose-700 dark:text-rose-400',
    Icon: XCircle,
  },
  expired: {
    label: 'Expired',
    colorClass: 'text-amber-700 dark:text-amber-400',
    Icon: Clock,
  },
  not_yet_valid: {
    label: 'Not yet valid',
    colorClass: 'text-amber-700 dark:text-amber-400',
    Icon: Clock,
  },
  unverified: {
    label: 'Unverified',
    colorClass: 'text-sky-700 dark:text-cyan-400',
    Icon: ShieldAlert,
  },
  unsupported: {
    label: 'Unsupported',
    colorClass: 'text-amber-700 dark:text-amber-400',
    Icon: ShieldOff,
  },
  malformed: {
    label: 'Malformed',
    colorClass: 'text-rose-700 dark:text-rose-400',
    Icon: AlertOctagon,
  },
};

export function TokenStateLabel({ state, size = 'md' }: { state: TokenOverallState; size?: 'sm' | 'md' }) {
  const { label, colorClass, Icon } = STATE_CONFIG[state];
  return (
    <span className={`inline-flex items-center gap-1.5 font-semibold whitespace-nowrap ${colorClass} ${size === 'sm' ? 'text-xs' : 'text-sm'}`}>
      <Icon className={size === 'sm' ? 'h-3.5 w-3.5 shrink-0' : 'h-4 w-4 shrink-0'} aria-hidden="true" />
      <span>{label}</span>
    </span>
  );
}

const VERIFY_LABELS: Record<VerificationStatus, { label: string; colorClass: string; Icon: typeof ShieldCheck }> = {
  verified: {
    label: 'Signature verified',
    colorClass: 'text-emerald-700 dark:text-emerald-400',
    Icon: ShieldCheck,
  },
  invalid: {
    label: 'Signature invalid',
    colorClass: 'text-rose-700 dark:text-rose-400',
    Icon: XCircle,
  },
  missing_key: {
    label: 'Missing verification key',
    colorClass: 'text-slate-600 dark:text-slate-300',
    Icon: HelpCircle,
  },
  unsupported: {
    label: 'Unsupported algorithm',
    colorClass: 'text-amber-700 dark:text-amber-400',
    Icon: ShieldOff,
  },
  invalid_key: {
    label: 'Invalid key format',
    colorClass: 'text-rose-700 dark:text-rose-400',
    Icon: AlertTriangle,
  },
  algorithm_mismatch: {
    label: 'Algorithm mismatch',
    colorClass: 'text-rose-700 dark:text-rose-400',
    Icon: ShieldAlert,
  },
  error: {
    label: 'Verification error',
    colorClass: 'text-rose-700 dark:text-rose-400',
    Icon: AlertOctagon,
  },
  unverified: {
    label: 'Unverified',
    colorClass: 'text-sky-700 dark:text-cyan-400',
    Icon: ShieldAlert,
  },
};

export function VerificationStatusText({ status }: { status: VerificationStatus }) {
  const cfg = VERIFY_LABELS[status];
  const Icon = cfg.Icon;
  return (
    <span className={`inline-flex items-center gap-1.5 text-sm font-semibold ${cfg.colorClass}`}>
      <Icon className="h-4 w-4 shrink-0" aria-hidden="true" />
      <span>{cfg.label}</span>
    </span>
  );
}

const SEVERITY_MAP: Record<FindingSeverity, { label: string; textClass: string; Icon: typeof Info }> = {
  critical: { label: 'Critical', textClass: 'text-rose-700 dark:text-rose-400', Icon: AlertOctagon },
  high: { label: 'High', textClass: 'text-orange-700 dark:text-orange-400', Icon: AlertTriangle },
  medium: { label: 'Medium', textClass: 'text-amber-700 dark:text-amber-400', Icon: ShieldAlert },
  low: { label: 'Low', textClass: 'text-sky-700 dark:text-cyan-400', Icon: Info },
  info: { label: 'Informational', textClass: 'text-slate-600 dark:text-slate-400', Icon: Info },
};

export function SeverityLabel({ severity }: { severity: FindingSeverity }) {
  const cfg = SEVERITY_MAP[severity];
  const Icon = cfg.Icon;
  return (
    <span className={`inline-flex items-center gap-1 text-xs font-semibold whitespace-nowrap ${cfg.textClass}`}>
      <Icon className="h-3.5 w-3.5 shrink-0" aria-hidden="true" />
      <span>{cfg.label}</span>
    </span>
  );
}
