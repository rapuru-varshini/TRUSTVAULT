export function TableSkeleton({ rows = 4, columns = 5 }: { rows?: number; columns?: number }) {
  return (
    <div className="divide-y divide-slate-200" aria-busy="true" aria-label="Loading records">
      {Array.from({ length: rows }).map((_, rowIdx) => (
        <div key={rowIdx} className="px-6 py-4 flex items-center gap-4">
          {Array.from({ length: columns }).map((__, colIdx) => (
            <div
              key={colIdx}
              className={`h-4 bg-slate-100 rounded animate-pulse ${
                colIdx === 0 ? 'flex-1 max-w-xs' : 'w-24'
              }`}
            />
          ))}
        </div>
      ))}
    </div>
  );
}
