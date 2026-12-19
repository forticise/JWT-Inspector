import { useMemo, useState } from 'react';
import { ChevronDown, ChevronRight, Search, X } from 'lucide-react';
import { CopyButton } from './CopyButton';

interface JsonViewerProps {
  title: string;
  data: unknown;
  searchQuery?: string;
  onSearchChange?: (q: string) => void;
  showInternalSearch?: boolean;
  copyLabel?: string;
  descriptions?: Record<string, string>;
  subtitle?: string;
  defaultExpanded?: boolean;
  emptyMessage?: string;
}

function escapeMatches(text: string, query: string) {
  if (!query) return text;
  const lower = text.toLowerCase();
  const q = query.toLowerCase();
  const parts: Array<{ text: string; hit: boolean }> = [];
  let idx = 0;
  while (idx < text.length) {
    const pos = lower.indexOf(q, idx);
    if (pos === -1) {
      parts.push({ text: text.slice(idx), hit: false });
      break;
    }
    if (pos > idx) {
      parts.push({ text: text.slice(idx, pos), hit: false });
    }
    parts.push({ text: text.slice(pos, pos + query.length), hit: true });
    idx = pos + query.length;
  }
  return parts.map((part, i) =>
    part.hit ? (
      <mark
        key={i}
        className="rounded bg-cyan-500/25 px-0.5 text-cyan-900 dark:text-cyan-200"
      >
        {part.text}
      </mark>
    ) : (
      <span key={i}>{part.text}</span>
    )
  );
}

interface JsonNodeProps {
  name?: string;
  value: unknown;
  depth: number;
  forceExpand: boolean | null;
  query: string;
  isLast: boolean;
  description?: string;
}

function JsonNode({
  name,
  value,
  depth,
  forceExpand,
  query,
  isLast,
  description,
}: JsonNodeProps) {
  const isObject = value !== null && typeof value === 'object' && !Array.isArray(value);
  const isArray = Array.isArray(value);
  const isExpandable = isObject || isArray;
  const [localExpanded, setLocalExpanded] = useState(depth < 3);

  const expanded = forceExpand !== null ? forceExpand : localExpanded;
  const indentStyle = { paddingLeft: `${depth * 14}px` };

  const renderKey = () => {
    if (name === undefined) return null;
    return (
      <span className="group/key inline-flex items-baseline">
        <span
          className="text-sky-700 dark:text-cyan-300"
          title={description}
        >
          "{escapeMatches(name, query)}"
        </span>
        <span className="text-slate-500 dark:text-slate-400 mr-1.5">:</span>
      </span>
    );
  };

  if (!isExpandable) {
    let valueNode;
    if (typeof value === 'string') {
      valueNode = (
        <span className="text-emerald-700 dark:text-emerald-300 break-all">
          "{escapeMatches(value, query)}"
        </span>
      );
    } else if (typeof value === 'number') {
      valueNode = (
        <span className="text-amber-700 dark:text-amber-300 tabular-nums">
          {escapeMatches(String(value), query)}
        </span>
      );
    } else if (typeof value === 'boolean') {
      valueNode = (
        <span className="text-blue-700 dark:text-blue-300">
          {escapeMatches(String(value), query)}
        </span>
      );
    } else if (value === null) {
      valueNode = <span className="text-slate-500 dark:text-slate-400 italic">null</span>;
    } else {
      valueNode = <span className="text-slate-600 dark:text-slate-300">{String(value)}</span>;
    }

    return (
      <div
        className="leading-relaxed hover:bg-slate-100/70 dark:hover:bg-slate-800/40 rounded px-1"
        style={indentStyle}
      >
        {renderKey()}
        {valueNode}
        {!isLast && <span className="text-slate-400">,</span>}
      </div>
    );
  }

  const entries = isArray
    ? value.map((item, index) => [String(index), item] as const)
    : Object.entries(value as Record<string, unknown>);
  const openChar = isArray ? '[' : '{';
  const closeChar = isArray ? ']' : '}';

  if (entries.length === 0) {
    return (
      <div className="leading-relaxed px-1" style={indentStyle}>
        {renderKey()}
        <span className="text-slate-500 dark:text-slate-400">
          {openChar}
          {closeChar}
        </span>
        {!isLast && <span className="text-slate-400">,</span>}
      </div>
    );
  }

  return (
    <div>
      <div
        className="leading-relaxed hover:bg-slate-100/70 dark:hover:bg-slate-800/40 rounded px-1 flex items-center"
        style={indentStyle}
      >
        <button
          type="button"
          onClick={() => setLocalExpanded((prev) => !prev)}
          className="inline-flex items-center mr-1 -ml-4 w-4 h-4 text-slate-400 hover:text-slate-700 dark:hover:text-slate-200 shrink-0"
          aria-expanded={expanded}
          aria-label={expanded ? `Collapse ${name ?? 'object'}` : `Expand ${name ?? 'object'}`}
        >
          {expanded ? (
            <ChevronDown className="h-3 w-3" />
          ) : (
            <ChevronRight className="h-3 w-3" />
          )}
        </button>
        {renderKey()}
        <span className="text-slate-500 dark:text-slate-400">{openChar}</span>
        {!expanded && (
          <button
            type="button"
            onClick={() => setLocalExpanded(true)}
            className="mx-1 text-xs text-slate-500 dark:text-slate-400 hover:text-cyan-600 dark:hover:text-cyan-400"
          >
            {entries.length} {entries.length === 1 ? 'item' : 'items'}
          </button>
        )}
        {!expanded && (
          <span className="text-slate-500 dark:text-slate-400">
            {closeChar}
            {!isLast && ','}
          </span>
        )}
      </div>
      {expanded && (
        <>
          {entries.map(([k, v], idx) => (
            <JsonNode
              key={k}
              name={isArray ? undefined : k}
              value={v}
              depth={depth + 1}
              forceExpand={forceExpand}
              query={query}
              isLast={idx === entries.length - 1}
            />
          ))}
          <div className="leading-relaxed px-1 text-slate-500 dark:text-slate-400" style={indentStyle}>
            {closeChar}
            {!isLast && ','}
          </div>
        </>
      )}
    </div>
  );
}

export function JsonViewer({
  title,
  data,
  searchQuery = '',
  onSearchChange,
  showInternalSearch = false,
  copyLabel = 'Copy JSON',
  descriptions,
  subtitle,
  defaultExpanded = true,
  emptyMessage = 'No decoded JSON available.',
}: JsonViewerProps) {
  const [internalQuery, setInternalQuery] = useState('');
  const [forceExpand, setForceExpand] = useState<boolean | null>(defaultExpanded ? null : false);
  const [expandVersion, setExpandVersion] = useState(0);

  const activeQuery = (onSearchChange ? searchQuery : internalQuery).trim();
  const prettyJson = useMemo(() => {
    if (data === undefined || data === null) return '';
    try {
      return JSON.stringify(data, null, 2);
    } catch {
      return '';
    }
  }, [data]);

  const matchCount = useMemo(() => {
    if (!activeQuery || !prettyJson) return 0;
    const escaped = activeQuery.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    const hits = prettyJson.match(new RegExp(escaped, 'gi'));
    return hits ? hits.length : 0;
  }, [activeQuery, prettyJson]);

  const handleExpandAll = () => {
    setForceExpand(true);
    setExpandVersion((v) => v + 1);
  };

  const handleCollapseAll = () => {
    setForceExpand(false);
    setExpandVersion((v) => v + 1);
  };

  return (
    <section className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-[#0b1120] overflow-hidden">
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-200 dark:border-slate-800 px-4 py-2.5">
        <div className="min-w-0">
          <div className="flex items-center gap-2">
            <h3 className="text-sm font-semibold text-slate-900 dark:text-slate-100 whitespace-nowrap">
              {title}
            </h3>
            {subtitle && (
              <span className="text-xs text-slate-500 dark:text-slate-400 truncate">
                · {subtitle}
              </span>
            )}
          </div>
        </div>
        <div className="flex items-center gap-1.5 flex-wrap">
          {activeQuery && (
            <span className="text-xs text-cyan-700 dark:text-cyan-400 mr-1 tabular-nums">
              {matchCount} {matchCount === 1 ? 'match' : 'matches'}
            </span>
          )}
          <button
            type="button"
            onClick={handleExpandAll}
            className="rounded-md px-2 py-1 text-xs font-medium text-slate-600 dark:text-slate-400 hover:bg-slate-100 dark:hover:bg-slate-800 hover:text-slate-900 dark:hover:text-slate-100 whitespace-nowrap shrink-0"
          >
            Expand
          </button>
          <button
            type="button"
            onClick={handleCollapseAll}
            className="rounded-md px-2 py-1 text-xs font-medium text-slate-600 dark:text-slate-400 hover:bg-slate-100 dark:hover:bg-slate-800 hover:text-slate-900 dark:hover:text-slate-100 whitespace-nowrap shrink-0"
          >
            Collapse
          </button>
          <CopyButton
            text={prettyJson}
            label={copyLabel}
            toastMessage={`${title} JSON copied to clipboard.`}
          />
        </div>
      </div>

      {showInternalSearch && (
        <div className="border-b border-slate-200 dark:border-slate-800 px-3 py-2 bg-slate-50/70 dark:bg-[#070c17]/60">
          <div className="relative flex items-center">
            <Search className="h-3.5 w-3.5 text-slate-400 absolute left-2.5 pointer-events-none" />
            <input
              type="text"
              value={onSearchChange ? searchQuery : internalQuery}
              onChange={(e) => (onSearchChange ? onSearchChange(e.target.value) : setInternalQuery(e.target.value))}
              placeholder={`Search inside ${title.toLowerCase()}...`}
              className="w-full rounded-md border border-slate-200 dark:border-slate-700 bg-white dark:bg-[#0b1120] pl-8 pr-7 py-1.5 text-xs text-slate-900 dark:text-slate-100 placeholder:text-slate-400 focus:border-cyan-500 focus:outline-none"
            />
            {(onSearchChange ? searchQuery : internalQuery) && (
              <button
                type="button"
                onClick={() => (onSearchChange ? onSearchChange('') : setInternalQuery(''))}
                className="absolute right-2 text-slate-400 hover:text-slate-700 dark:hover:text-slate-200"
                aria-label="Clear search"
              >
                <X className="h-3.5 w-3.5" />
              </button>
            )}
          </div>
        </div>
      )}

      <div className="p-4 overflow-x-auto font-mono text-[13px] max-h-[380px] overflow-y-auto">
        {data === undefined || data === null ? (
          <p className="text-xs text-slate-500 dark:text-slate-400 font-sans">{emptyMessage}</p>
        ) : (
          <div key={expandVersion} className="pl-3">
            {descriptions && typeof data === 'object' && !Array.isArray(data) ? (
              <div>
                <div className="text-slate-500 dark:text-slate-400">{'{'}</div>
                {Object.entries(data as Record<string, unknown>).map(([k, v], idx, arr) => (
                  <JsonNode
                    key={k}
                    name={k}
                    value={v}
                    depth={1}
                    forceExpand={forceExpand}
                    query={activeQuery}
                    isLast={idx === arr.length - 1}
                    description={descriptions[k]}
                  />
                ))}
                <div className="text-slate-500 dark:text-slate-400">{'}'}</div>
              </div>
            ) : (
              <JsonNode
                value={data}
                depth={0}
                forceExpand={forceExpand}
                query={activeQuery}
                isLast={true}
              />
            )}
          </div>
        )}
      </div>
    </section>
  );
}
