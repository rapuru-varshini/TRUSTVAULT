import React from 'react';
import { AlertCircle, CheckCircle2, Clock, Info, X } from 'lucide-react';

export type AlertVariant = 'info' | 'success' | 'warning' | 'error';

interface AlertBannerProps {
  variant: AlertVariant;
  title: string;
  message: string;
  actionLabel?: string;
  onAction?: () => void;
  actionLoading?: boolean;
  onDismiss?: () => void;
}

const VARIANT_STYLES: Record<
  AlertVariant,
  { container: string; iconColor: string; titleColor: string; textColor: string }
> = {
  info: {
    container: 'bg-blue-50/70 border-blue-200',
    iconColor: 'text-blue-700',
    titleColor: 'text-slate-900',
    textColor: 'text-slate-700',
  },
  success: {
    container: 'bg-emerald-50/70 border-emerald-200',
    iconColor: 'text-emerald-700',
    titleColor: 'text-slate-900',
    textColor: 'text-slate-700',
  },
  warning: {
    container: 'bg-amber-50/80 border-amber-200',
    iconColor: 'text-amber-700',
    titleColor: 'text-slate-900',
    textColor: 'text-slate-700',
  },
  error: {
    container: 'bg-red-50/80 border-red-200',
    iconColor: 'text-red-700',
    titleColor: 'text-slate-900',
    textColor: 'text-slate-700',
  },
};

export function AlertBanner({
  variant,
  title,
  message,
  actionLabel,
  onAction,
  actionLoading = false,
  onDismiss,
}: AlertBannerProps) {
  const styles = VARIANT_STYLES[variant];

  const Icon =
    variant === 'success'
      ? CheckCircle2
      : variant === 'warning'
      ? Clock
      : variant === 'error'
      ? AlertCircle
      : Info;

  return (
    <div
      role="status"
      className={`border rounded-lg px-4 py-3.5 flex items-start justify-between gap-4 ${styles.container}`}
    >
      <div className="flex items-start gap-3 min-w-0">
        <Icon className={`w-5 h-5 mt-0.5 shrink-0 ${styles.iconColor}`} aria-hidden="true" />
        <div className="min-w-0">
          <p className={`text-sm font-semibold ${styles.titleColor}`}>{title}</p>
          <p className={`mt-0.5 text-sm leading-relaxed ${styles.textColor}`}>{message}</p>
          {actionLabel && onAction && (
            <button
              type="button"
              onClick={onAction}
              disabled={actionLoading}
              className="mt-2.5 inline-flex items-center px-3 py-1.5 text-xs font-semibold text-white bg-blue-600 hover:bg-blue-700 disabled:opacity-60 rounded-md transition-colors whitespace-nowrap focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-blue-600"
            >
              {actionLoading ? 'Processing...' : actionLabel}
            </button>
          )}
        </div>
      </div>
      {onDismiss && (
        <button
          type="button"
          onClick={onDismiss}
          aria-label="Dismiss notification"
          className="p-1 text-slate-500 hover:text-slate-800 rounded transition-colors shrink-0 focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-blue-600"
        >
          <X className="w-4 h-4" />
        </button>
      )}
    </div>
  );
}
