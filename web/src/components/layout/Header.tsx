import { StatusChip } from '@/components/ui/StatusChip';

interface HeaderProps {
  connected: boolean;
  stationCount: number;
  activeQBurst?: { stationId: string; details: string } | null;
}

export function Header({ connected, stationCount, activeQBurst }: HeaderProps) {
  return (
    <header
      className="flex items-center justify-between border-b border-border bg-bg-secondary px-4 py-3"
      data-testid="header"
    >
      <div className="flex items-center gap-3">
        <span
          aria-hidden="true"
          className="flex h-7 w-7 items-center justify-center rounded-md bg-accent/15 font-mono text-sm font-bold text-accent-bright"
        >
          ~
        </span>
        <div className="flex items-baseline gap-3">
          <h1 className="text-lg font-bold text-text-primary">EarthSync</h1>
          <span className="text-xs text-text-secondary">Schumann Resonance Monitor</span>
        </div>
      </div>
      <div className="flex items-center gap-3">
        {/* Always-mounted polite live region so Q-burst alerts are announced. */}
        <div role="status" data-testid="qburst-region">
          {activeQBurst && (
            <div
              className="flex animate-pulse items-center gap-2 rounded-full bg-warning/10 px-2.5 py-0.5 ring-1 ring-warning/20 ring-inset motion-reduce:animate-none"
              data-testid="qburst-indicator"
            >
              <span className="text-xs font-bold text-warning">Q-BURST</span>
              <span className="font-mono text-xs text-text-secondary">
                {activeQBurst.stationId}
              </span>
            </div>
          )}
        </div>
        <StatusChip
          variant={connected ? 'success' : 'danger'}
          label={connected ? 'Connected' : 'Disconnected'}
        />
        <span className="rounded-full bg-bg-raised px-2.5 py-0.5 text-xs text-text-secondary ring-1 ring-border-strong ring-inset">
          <span className="font-mono tabular-nums">{stationCount}</span> station
          {stationCount !== 1 ? 's' : ''}
        </span>
      </div>
    </header>
  );
}
