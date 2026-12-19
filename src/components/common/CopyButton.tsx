import { useState } from 'react';
import { Check, Copy } from 'lucide-react';
import { useToast } from '../../context/ToastContext';

interface CopyButtonProps {
  text: string;
  label?: string;
  toastMessage?: string;
  className?: string;
  size?: 'sm' | 'xs';
  ariaLabel?: string;
}

export function CopyButton({
  text,
  label = 'Copy',
  toastMessage = 'Copied to clipboard.',
  className = '',
  size = 'xs',
  ariaLabel,
}: CopyButtonProps) {
  const [copied, setCopied] = useState(false);
  const { showToast } = useToast();

  const handleCopy = async () => {
    if (!text) return;
    try {
      await navigator.clipboard.writeText(text);
      setCopied(true);
      showToast(toastMessage, 'success');
      window.setTimeout(() => setCopied(false), 1800);
    } catch {
      try {
        const el = document.createElement('textarea');
        el.value = text;
        el.setAttribute('readonly', '');
        el.style.position = 'fixed';
        el.style.opacity = '0';
        document.body.appendChild(el);
        el.select();
        document.execCommand('copy');
        document.body.removeChild(el);
        setCopied(true);
        showToast(toastMessage, 'success');
        window.setTimeout(() => setCopied(false), 1800);
      } catch {
        showToast('Clipboard access blocked by browser.', 'error');
      }
    }
  };

  return (
    <button
      type="button"
      onClick={handleCopy}
      disabled={!text}
      aria-label={ariaLabel ?? label}
      className={`inline-flex items-center gap-1.5 rounded-md border border-slate-200 dark:border-slate-700/80 bg-white dark:bg-slate-900/60 font-medium text-slate-700 dark:text-slate-300 transition-colors hover:bg-slate-100 dark:hover:bg-slate-800 hover:text-slate-900 dark:hover:text-white disabled:opacity-40 disabled:cursor-not-allowed whitespace-nowrap shrink-0 ${
        size === 'sm' ? 'px-3 py-1.5 text-xs' : 'px-2 py-1 text-xs'
      } ${className}`}
    >
      {copied ? (
        <Check className="h-3.5 w-3.5 text-emerald-500" aria-hidden="true" />
      ) : (
        <Copy className="h-3.5 w-3.5" aria-hidden="true" />
      )}
      <span>{copied ? 'Copied' : label}</span>
    </button>
  );
}
