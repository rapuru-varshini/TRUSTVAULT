interface StatBlockProps {
  label: string;
  value: number | string;
  caption: string;
  loading?: boolean;
}

export function StatBlock({ label, value, caption, loading = false }: StatBlockProps) {
  return (
    <div className="bg-white border border-slate-200 rounded-lg p-5">
      <p className="text-xs font-medium text-slate-500">{label}</p>
      {loading ? (
        <div className="mt-2.5 h-8 w-16 bg-slate-100 rounded animate-pulse" />
      ) : (
        <p className="mt-2 text-3xl font-semibold tracking-tight text-slate-900 font-mono tabular-nums">
          {value}
        </p>
      )}
      <p className="mt-2 text-xs text-slate-500">{caption}</p>
    </div>
  );
}
