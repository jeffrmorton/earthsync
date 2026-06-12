import { Panel } from '@/components/ui/Panel';
import { StatusChip } from '@/components/ui/StatusChip';

interface SettingsPageProps {
  connected: boolean;
  stationCount: number;
}

export function SettingsPage({ connected, stationCount }: SettingsPageProps) {
  return (
    <div className="space-y-4 p-4" data-testid="settings-page">
      <h2 className="text-lg font-bold">Settings</h2>
      <div className="grid grid-cols-1 gap-4 md:grid-cols-2">
        <Panel title="Connection">
          <dl className="space-y-1.5 text-sm">
            <div className="flex items-center justify-between">
              <dt className="text-text-secondary">WebSocket</dt>
              <dd>
                <StatusChip
                  variant={connected ? 'success' : 'danger'}
                  label={connected ? 'Connected' : 'Disconnected'}
                />
              </dd>
            </div>
            <div className="flex justify-between">
              <dt className="text-text-secondary">Endpoint</dt>
              <dd className="font-mono tabular-nums text-text-primary">/ws/data</dd>
            </div>
            <div className="flex justify-between">
              <dt className="text-text-secondary">Stations</dt>
              <dd className="font-mono tabular-nums text-text-primary">{stationCount}</dd>
            </div>
          </dl>
        </Panel>
        <Panel title="Application">
          <dl className="space-y-1.5 text-sm">
            <div className="flex justify-between">
              <dt className="text-text-secondary">Version</dt>
              <dd className="font-mono tabular-nums text-text-primary">0.1.1</dd>
            </div>
            <div className="flex justify-between">
              <dt className="text-text-secondary">Display Grid</dt>
              <dd className="font-mono tabular-nums text-text-primary">1101 pts</dd>
            </div>
            <div className="flex justify-between">
              <dt className="text-text-secondary">Frequency Range</dt>
              <dd className="font-mono tabular-nums text-text-primary">0–55 Hz</dd>
            </div>
          </dl>
        </Panel>
      </div>
    </div>
  );
}
