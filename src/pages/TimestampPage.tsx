import { useMemo, useState } from 'react';
import { Clock } from 'lucide-react';
import { analyzeUnixTimestamp, formatDurationExact } from '../utils/date-utils';
import { CopyButton } from '../components/common/CopyButton';

export function TimestampPage() {
  const [unixInput, setUnixInput] = useState(() => String(Math.floor(Date.now() / 1000)));
  const [dateInput, setDateInput] = useState(() => {
    const now = new Date();
    const pad = (n: number) => String(n).padStart(2, '0');
    return `${now.getFullYear()}-${pad(now.getMonth() + 1)}-${pad(now.getDate())}T${pad(now.getHours())}:${pad(now.getMinutes())}`;
  });
  const [diffA, setDiffA] = useState(() => String(Math.floor(Date.now() / 1000)));
  const [diffB, setDiffB] = useState(() => String(Math.floor(Date.now() / 1000) + 3600));

  const parsedUnix = useMemo(() => {
    const trimmed = unixInput.trim();
    if (!trimmed) return null;
    const num = Number(trimmed);
    if (!Number.isFinite(num)) return null;
    return analyzeUnixTimestamp(num);
  }, [unixInput]);

  const parsedDate = useMemo(() => {
    if (!dateInput) return null;
    const ms = Date.parse(dateInput);
    if (Number.isNaN(ms)) return null;
    return {
      seconds: Math.floor(ms / 1000),
      milliseconds: ms,
      utc: new Date(ms).toUTCString(),
      iso: new Date(ms).toISOString(),
    };
  }, [dateInput]);

  const diffResult = useMemo(() => {
    const a = Number(diffA.trim());
    const b = Number(diffB.trim());
    if (!Number.isFinite(a) || !Number.isFinite(b)) return null;
    const aSec = Math.abs(a) >= 1e11 ? a / 1000 : a;
    const bSec = Math.abs(b) >= 1e11 ? b / 1000 : b;
    const delta = bSec - aSec;
    return {
      deltaSeconds: Math.round(delta),
      human: formatDurationExact(delta),
      direction: delta === 0 ? 'identical' : delta > 0 ? 'later than A' : 'earlier than A',
    };
  }, [diffA, diffB]);

  return (
    <div className="space-y-6">
      <div className="space-y-1.5 border-b border-slate-200 dark:border-slate-800 pb-5">
        <h1 className="text-2xl font-bold tracking-tight text-slate-900 dark:text-white">
          JWT Timestamp Converter
        </h1>
        <p className="text-sm text-slate-600 dark:text-slate-400 max-w-3xl">
          Convert Unix timestamps to readable UTC and local times, detect seconds vs. milliseconds mistakes in NumericDate claims, and calculate token expiration deltas.
        </p>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        {/* Unix -> Date */}
        <section className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0b1120] p-5 space-y-4">
          <div className="flex items-center justify-between gap-2">
            <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100 flex items-center gap-2">
              <Clock className="h-4 w-4 text-blue-600 dark:text-cyan-400" aria-hidden="true" />
              <span>Unix Timestamp to Date</span>
            </h2>
            <button
              type="button"
              onClick={() => setUnixInput(String(Math.floor(Date.now() / 1000)))}
              className="rounded-md border border-slate-200 dark:border-slate-700 px-2.5 py-1 text-xs font-medium text-slate-700 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800"
            >
              Use Now
            </button>
          </div>

          <input
            type="text"
            value={unixInput}
            onChange={(e) => setUnixInput(e.target.value)}
            placeholder="e.g. 1767225600"
            aria-label="Unix timestamp"
            className="w-full rounded-md border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-[#070c17] px-3 py-2 font-mono text-sm tabular-nums text-slate-900 dark:text-slate-100 focus:border-cyan-500 focus:outline-none"
          />

          {parsedUnix ? (
            <div className="space-y-3 text-xs">
              {parsedUnix.warning && (
                <div className="rounded-md border border-amber-500/35 bg-amber-50 dark:bg-amber-950/20 p-2.5 text-amber-900 dark:text-amber-200">
                  {parsedUnix.warning}
                </div>
              )}
              <dl className="divide-y divide-slate-200 dark:divide-slate-800 rounded-md border border-slate-200 dark:border-slate-800">
                <div className="flex items-center justify-between gap-4 px-3 py-2.5">
                  <dt className="text-slate-500 dark:text-slate-400">Detected unit</dt>
                  <dd className="font-mono font-semibold text-slate-900 dark:text-slate-100 capitalize">
                    {parsedUnix.unit}
                  </dd>
                </div>
                <div className="flex items-center justify-between gap-4 px-3 py-2.5">
                  <dt className="text-slate-500 dark:text-slate-400">UTC</dt>
                  <dd className="font-mono text-slate-900 dark:text-slate-100 text-right tabular-nums">
                    {parsedUnix.utc}
                  </dd>
                </div>
                <div className="flex items-center justify-between gap-4 px-3 py-2.5">
                  <dt className="text-slate-500 dark:text-slate-400">Local time</dt>
                  <dd className="font-mono text-slate-900 dark:text-slate-100 text-right tabular-nums">
                    {parsedUnix.local}
                  </dd>
                </div>
                <div className="flex items-center justify-between gap-4 px-3 py-2.5">
                  <dt className="text-slate-500 dark:text-slate-400">ISO 8601</dt>
                  <dd className="font-mono text-slate-900 dark:text-slate-100 text-right tabular-nums">
                    {parsedUnix.iso}
                  </dd>
                </div>
                <div className="flex items-center justify-between gap-4 px-3 py-2.5">
                  <dt className="text-slate-500 dark:text-slate-400">Relative to now</dt>
                  <dd className={`font-semibold tabular-nums ${parsedUnix.isPast ? 'text-amber-700 dark:text-amber-400' : 'text-sky-700 dark:text-cyan-400'}`}>
                    {parsedUnix.relative}
                  </dd>
                </div>
              </dl>
            </div>
          ) : (
            <p className="text-xs text-slate-500 dark:text-slate-400">Enter a valid numeric Unix timestamp.</p>
          )}
        </section>

        {/* Date -> Unix */}
        <section className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0b1120] p-5 space-y-4">
          <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
            Date to Unix Timestamp
          </h2>
          <input
            type="datetime-local"
            value={dateInput}
            onChange={(e) => setDateInput(e.target.value)}
            aria-label="Date and time"
            className="w-full rounded-md border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-[#070c17] px-3 py-2 font-mono text-sm text-slate-900 dark:text-slate-100 focus:border-cyan-500 focus:outline-none"
          />

          {parsedDate && (
            <dl className="divide-y divide-slate-200 dark:divide-slate-800 rounded-md border border-slate-200 dark:border-slate-800 text-xs">
              <div className="flex items-center justify-between gap-3 px-3 py-2.5">
                <dt className="text-slate-500 dark:text-slate-400">Unix seconds (JWT standard)</dt>
                <dd className="flex items-center gap-2 font-mono font-semibold tabular-nums text-slate-900 dark:text-slate-100">
                  <span>{parsedDate.seconds}</span>
                  <CopyButton text={String(parsedDate.seconds)} label="Copy" />
                </dd>
              </div>
              <div className="flex items-center justify-between gap-3 px-3 py-2.5">
                <dt className="text-slate-500 dark:text-slate-400">Unix milliseconds</dt>
                <dd className="flex items-center gap-2 font-mono tabular-nums text-slate-900 dark:text-slate-100">
                  <span>{parsedDate.milliseconds}</span>
                  <CopyButton text={String(parsedDate.milliseconds)} label="Copy" />
                </dd>
              </div>
              <div className="flex items-center justify-between gap-3 px-3 py-2.5">
                <dt className="text-slate-500 dark:text-slate-400">UTC</dt>
                <dd className="font-mono text-right text-slate-900 dark:text-slate-100 tabular-nums">
                  {parsedDate.utc}
                </dd>
              </div>
            </dl>
          )}
        </section>
      </div>

      {/* Difference calculator */}
      <section className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0b1120] p-5 space-y-4">
        <h2 className="text-sm font-semibold text-slate-900 dark:text-slate-100">
          Time Difference Calculator (e.g., iat vs. exp)
        </h2>
        <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
          <div>
            <label htmlFor="diff-a" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
              Timestamp A (iat / start)
            </label>
            <input
              id="diff-a"
              type="text"
              value={diffA}
              onChange={(e) => setDiffA(e.target.value)}
              className="w-full rounded-md border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-[#070c17] px-3 py-2 font-mono text-xs tabular-nums text-slate-900 dark:text-slate-100 focus:border-cyan-500 focus:outline-none"
            />
          </div>
          <div>
            <label htmlFor="diff-b" className="block text-xs font-medium text-slate-700 dark:text-slate-300 mb-1">
              Timestamp B (exp / end)
            </label>
            <input
              id="diff-b"
              type="text"
              value={diffB}
              onChange={(e) => setDiffB(e.target.value)}
              className="w-full rounded-md border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-[#070c17] px-3 py-2 font-mono text-xs tabular-nums text-slate-900 dark:text-slate-100 focus:border-cyan-500 focus:outline-none"
            />
          </div>
        </div>
        {diffResult && (
          <div className="rounded-md border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-[#070c17] px-4 py-3 text-xs flex flex-wrap items-center gap-x-6 gap-y-1">
            <span>
              <span className="text-slate-500 dark:text-slate-400">Difference: </span>
              <span className="font-mono font-semibold text-slate-900 dark:text-slate-100 tabular-nums">
                {diffResult.human}
              </span>
            </span>
            <span className="text-slate-500 dark:text-slate-400 tabular-nums">
              ({diffResult.deltaSeconds.toLocaleString()} seconds — Timestamp B is {diffResult.direction})
            </span>
          </div>
        )}
      </section>
    </div>
  );
}
