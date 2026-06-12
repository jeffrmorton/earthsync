interface EmptyStateProps {
  label: string;
  hint?: string;
  className?: string;
  'data-testid'?: string;
}

/** Shared empty-state treatment: centered glyph + label + optional hint. */
export function EmptyState({
  label,
  hint,
  className = '',
  'data-testid': testId = 'empty-state',
}: EmptyStateProps) {
  return (
    <div
      data-testid={testId}
      className={`flex flex-col items-center justify-center gap-1 p-6 text-center ${className}`.trim()}
    >
      <span aria-hidden="true" className="font-mono text-lg text-text-muted">
        ~
      </span>
      <span className="text-sm text-text-secondary">{label}</span>
      {hint && <span className="text-xs text-text-muted">{hint}</span>}
    </div>
  );
}
