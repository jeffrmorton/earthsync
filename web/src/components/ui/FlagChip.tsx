/** Canonical quality-flag chip; render lists inside `flex flex-wrap gap-1`. */
export function FlagChip({ flag }: { flag: string }) {
  return (
    <span data-testid="flag-chip" className="rounded bg-danger/20 px-2 py-0.5 text-xs text-danger">
      {flag}
    </span>
  );
}
