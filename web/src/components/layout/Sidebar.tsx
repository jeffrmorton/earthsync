import { EmptyState } from '@/components/ui/EmptyState';
import { FOCUS_RING } from '@/components/ui/focus-ring';
import { isStationActive, StatusDot } from '@/components/ui/StatusDot';

export type Page = 'signals' | 'stations' | 'settings';

const PAGES: { id: Page; label: string; icon: string }[] = [
  { id: 'signals', label: 'Signals', icon: '~' },
  { id: 'stations', label: 'Stations', icon: '@' },
  { id: 'settings', label: 'Settings', icon: '#' },
];

interface SidebarStation {
  id: string;
  lastUpdate: number;
}

interface SidebarProps {
  currentPage: Page;
  onSelectPage: (page: Page) => void;
  stations: SidebarStation[];
  selectedStation: string | null;
  onSelectStation: (id: string) => void;
  /** Ticked clock so liveness dots decay without inbound traffic. */
  now: number;
}

/** The single sidebar implementation: primary nav + live station list. */
export function Sidebar({
  currentPage,
  onSelectPage,
  stations,
  selectedStation,
  onSelectStation,
  now,
}: SidebarProps) {
  return (
    <nav
      aria-label="Primary"
      className="flex w-48 flex-col border-r border-border bg-bg-secondary"
      data-testid="sidebar"
    >
      <div className="space-y-1 p-3">
        {PAGES.map((page) => (
          <button
            type="button"
            key={page.id}
            onClick={() => onSelectPage(page.id)}
            aria-current={currentPage === page.id ? 'page' : undefined}
            className={`flex w-full items-center gap-2 rounded-md px-3 py-2 text-left text-sm transition-colors ${FOCUS_RING} ${
              currentPage === page.id
                ? 'bg-accent/15 text-text-primary'
                : 'text-text-secondary hover:bg-bg-raised hover:text-text-primary'
            }`}
          >
            <span aria-hidden="true" className="font-mono text-accent-bright">
              {page.icon}
            </span>
            {page.label}
          </button>
        ))}
      </div>

      <div className="mt-4 flex-1 overflow-y-auto px-3 pb-3">
        <h2 className="mb-2 text-[11px] font-semibold uppercase tracking-wider text-text-secondary">
          Active Stations
        </h2>
        <div className="space-y-0.5">
          {stations.map((s) => (
            <button
              type="button"
              key={s.id}
              onClick={() => onSelectStation(s.id)}
              aria-pressed={selectedStation === s.id}
              className={`flex w-full items-center gap-2 rounded-md px-2 py-1.5 text-left text-xs transition-colors ${FOCUS_RING} ${
                selectedStation === s.id
                  ? 'bg-bg-raised text-text-primary'
                  : 'text-text-secondary hover:bg-bg-raised'
              }`}
            >
              <StatusDot active={isStationActive(s.lastUpdate, now)} size="sm" />
              <span className="font-mono">{s.id}</span>
            </button>
          ))}
          {stations.length === 0 && (
            <EmptyState
              data-testid="sidebar-empty"
              label="Waiting for data..."
              hint="Stations appear when they report"
              className="p-2"
            />
          )}
        </div>
      </div>
    </nav>
  );
}
