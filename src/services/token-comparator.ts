import type { DiffEntry, ParsedJwt, TokenComparisonResult } from '../types/jwt';
import { formatDurationExact } from '../utils/date-utils';
import { isPlainObject } from '../utils/validation';

function valuesEqual(a: unknown, b: unknown): boolean {
  if (a === b) return true;
  if (typeof a !== typeof b) return false;
  if (Array.isArray(a) && Array.isArray(b)) {
    if (a.length !== b.length) return false;
    return a.every((item, idx) => valuesEqual(item, b[idx]));
  }
  if (isPlainObject(a) && isPlainObject(b)) {
    const keysA = Object.keys(a);
    const keysB = Object.keys(b);
    if (keysA.length !== keysB.length) return false;
    return keysA.every((k) => k in b && valuesEqual(a[k], b[k]));
  }
  return false;
}

function diffObjects(
  left: Record<string, unknown>,
  right: Record<string, unknown>,
  prefix = ''
): DiffEntry[] {
  const keys = Array.from(new Set([...Object.keys(left), ...Object.keys(right)])).sort();
  const entries: DiffEntry[] = [];

  for (const key of keys) {
    const path = prefix ? `${prefix}.${key}` : key;
    const inLeft = key in left;
    const inRight = key in right;

    if (!inLeft && inRight) {
      entries.push({ path, status: 'added', rightValue: right[key] });
    } else if (inLeft && !inRight) {
      entries.push({ path, status: 'removed', leftValue: left[key] });
    } else if (isPlainObject(left[key]) && isPlainObject(right[key])) {
      entries.push(
        ...diffObjects(
          left[key] as Record<string, unknown>,
          right[key] as Record<string, unknown>,
          path
        )
      );
    } else if (!valuesEqual(left[key], right[key])) {
      entries.push({ path, status: 'modified', leftValue: left[key], rightValue: right[key] });
    } else {
      entries.push({ path, status: 'unchanged', leftValue: left[key], rightValue: right[key] });
    }
  }

  return entries;
}

export function compareJwtTokens(left: ParsedJwt, right: ParsedJwt): TokenComparisonResult {
  const leftHeader = (left.header ?? left.jwe?.protectedHeader ?? {}) as Record<string, unknown>;
  const rightHeader = (right.header ?? right.jwe?.protectedHeader ?? {}) as Record<string, unknown>;
  const leftPayload = (left.payload ?? {}) as Record<string, unknown>;
  const rightPayload = (right.payload ?? {}) as Record<string, unknown>;

  const headerDiffs = diffObjects(leftHeader, rightHeader);
  const payloadDiffs = diffObjects(leftPayload, rightPayload);

  const signatureChanged = (left.signatureRaw ?? '') !== (right.signatureRaw ?? '');
  const algorithmChanged = leftHeader.alg !== rightHeader.alg;
  const issuerChanged = !valuesEqual(leftPayload.iss, rightPayload.iss);
  const audienceChanged = !valuesEqual(leftPayload.aud, rightPayload.aud);

  let expirationDiff: string | undefined;
  const lExp = leftPayload.exp;
  const rExp = rightPayload.exp;
  if (typeof lExp === 'number' && typeof rExp === 'number' && lExp < 1e11 && rExp < 1e11) {
    const delta = rExp - lExp;
    if (delta === 0) {
      expirationDiff = 'Identical expiration timestamp';
    } else {
      expirationDiff = `Token B expires ${formatDurationExact(Math.abs(delta))} ${delta > 0 ? 'later' : 'earlier'} than Token A`;
    }
  } else if (lExp !== rExp) {
    expirationDiff = 'Expiration claim added, removed, or changed type';
  }

  const allDiffs = [...headerDiffs, ...payloadDiffs];
  const summary = {
    added: allDiffs.filter((d) => d.status === 'added').length,
    removed: allDiffs.filter((d) => d.status === 'removed').length,
    modified: allDiffs.filter((d) => d.status === 'modified').length,
    unchanged: allDiffs.filter((d) => d.status === 'unchanged').length,
  };

  return {
    headerDiffs,
    payloadDiffs,
    signatureChanged,
    algorithmChanged,
    expirationDiff,
    issuerChanged,
    audienceChanged,
    summary,
  };
}
