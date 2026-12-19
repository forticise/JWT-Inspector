export interface TimestampAnalysis {
  input: number;
  unit: 'seconds' | 'milliseconds';
  unixSeconds: number;
  unixMilliseconds: number;
  date: Date;
  utc: string;
  local: string;
  iso: string;
  relative: string;
  isPast: boolean;
  isFuture: boolean;
  warning?: string;
}

export function detectTimestampUnit(raw: number): { unit: 'seconds' | 'milliseconds'; warning?: string } {
  const abs = Math.abs(raw);
  // Threshold: 1e12 ms is Sep 2001, whereas 1e12 s is year 33658.
  if (abs >= 1e11) {
    return {
      unit: 'milliseconds',
      warning: 'Detected milliseconds timestamp. JWT NumericDate claims (exp, nbf, iat) must use Unix seconds.',
    };
  }
  return { unit: 'seconds' };
}

export function formatRelativeDuration(diffMs: number): string {
  const abs = Math.abs(diffMs);
  const isPast = diffMs < 0;

  if (abs < 1000) {
    return 'just now';
  }

  const seconds = Math.floor(abs / 1000);
  const minutes = Math.floor(seconds / 60);
  const hours = Math.floor(minutes / 60);
  const days = Math.floor(hours / 24);
  const years = Math.floor(days / 365);

  let label: string;
  if (years >= 1) {
    const remDays = days % 365;
    label = remDays > 0 ? `${years}y ${remDays}d` : `${years}y`;
  } else if (days >= 1) {
    const remHours = hours % 24;
    label = remHours > 0 ? `${days}d ${remHours}h` : `${days}d`;
  } else if (hours >= 1) {
    const remMin = minutes % 60;
    label = remMin > 0 ? `${hours}h ${remMin}m` : `${hours}h`;
  } else if (minutes >= 1) {
    const remSec = seconds % 60;
    label = remSec > 0 ? `${minutes}m ${remSec}s` : `${minutes}m`;
  } else {
    label = `${seconds}s`;
  }

  return isPast ? `${label} ago` : `in ${label}`;
}

export function formatDurationExact(totalSeconds: number): string {
  const abs = Math.abs(Math.round(totalSeconds));
  const sign = totalSeconds < 0 ? '-' : '';
  const days = Math.floor(abs / 86400);
  const hours = Math.floor((abs % 86400) / 3600);
  const minutes = Math.floor((abs % 3600) / 60);
  const seconds = abs % 60;

  const parts: string[] = [];
  if (days > 0) parts.push(`${days}d`);
  if (hours > 0) parts.push(`${hours}h`);
  if (minutes > 0) parts.push(`${minutes}m`);
  if (seconds > 0 || parts.length === 0) parts.push(`${seconds}s`);
  return `${sign}${parts.join(' ')}`;
}

export function analyzeUnixTimestamp(
  rawValue: number,
  nowMs: number = Date.now(),
  explicitUnit?: 'seconds' | 'milliseconds'
): TimestampAnalysis | null {
  if (typeof rawValue !== 'number' || !Number.isFinite(rawValue)) {
    return null;
  }

  const detected = detectTimestampUnit(rawValue);
  const unit = explicitUnit ?? detected.unit;
  const unixMilliseconds = unit === 'milliseconds' ? rawValue : rawValue * 1000;
  const unixSeconds = unit === 'seconds' ? rawValue : rawValue / 1000;

  const date = new Date(unixMilliseconds);
  if (Number.isNaN(date.getTime())) {
    return null;
  }

  const diffMs = unixMilliseconds - nowMs;

  return {
    input: rawValue,
    unit,
    unixSeconds,
    unixMilliseconds,
    date,
    utc: date.toUTCString(),
    local: date.toLocaleString(undefined, {
      dateStyle: 'medium',
      timeStyle: 'long',
    }),
    iso: date.toISOString(),
    relative: formatRelativeDuration(diffMs),
    isPast: diffMs < 0,
    isFuture: diffMs > 0,
    warning: detected.warning,
  };
}

export function formatUtcAndLocal(unixSeconds: number, nowMs: number = Date.now()): {
  utc: string;
  local: string;
  relative: string;
  iso: string;
} {
  const date = new Date(unixSeconds * 1000);
  return {
    utc: date.toUTCString(),
    local: date.toLocaleString(undefined, {
      dateStyle: 'medium',
      timeStyle: 'long',
    }),
    relative: formatRelativeDuration(unixSeconds * 1000 - nowMs),
    iso: date.toISOString(),
  };
}
