export type StatusChipVariant = 'success' | 'warning' | 'danger';

const PILL_CLASS: Record<StatusChipVariant, string> = {
  success: 'bg-success/10 text-success ring-success/20',
  warning: 'bg-warning/10 text-warning ring-warning/20',
  danger: 'bg-danger/10 text-danger ring-danger/20',
};

const DOT_CLASS: Record<StatusChipVariant, string> = {
  success: 'bg-success',
  warning: 'bg-warning',
  danger: 'bg-danger',
};

interface StatusChipProps {
  variant: StatusChipVariant;
  label: string;
}

/** Soft status pill (dot + label); announces changes politely to AT. */
export function StatusChip({ variant, label }: StatusChipProps) {
  return (
    <span
      role="status"
      data-testid="status-chip"
      className={`inline-flex items-center gap-1.5 rounded-full px-2 py-0.5 text-xs ring-1 ring-inset ${PILL_CLASS[variant]}`}
    >
      <span aria-hidden="true" className={`h-1.5 w-1.5 rounded-full ${DOT_CLASS[variant]}`} />
      {label}
    </span>
  );
}
