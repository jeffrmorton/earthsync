/** A station is considered live if it reported within this window. */
export const STATION_ACTIVE_WINDOW_MS = 30_000;

/** Single definition of station liveness used by every status dot/marker. */
export function isStationActive(lastUpdate: number, now: number): boolean {
  return now - lastUpdate < STATION_ACTIVE_WINDOW_MS;
}

interface StatusDotProps {
  active: boolean;
  size?: 'sm' | 'md';
}

/**
 * Station liveness dot with a screen-reader text alternative
 * (green/red alone is a WCAG 1.4.1 color-only failure).
 */
export function StatusDot({ active, size = 'md' }: StatusDotProps) {
  return (
    <>
      <span
        aria-hidden="true"
        title={active ? 'Active' : 'Offline'}
        data-testid="status-dot"
        className={`shrink-0 rounded-full ${size === 'sm' ? 'h-1.5 w-1.5' : 'h-2 w-2'} ${
          active ? 'bg-success' : 'bg-danger'
        }`}
      />
      <span className="sr-only">{active ? 'active' : 'offline'}</span>
    </>
  );
}
