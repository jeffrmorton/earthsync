import { EmptyState } from '@/components/ui/EmptyState';
import { FlagChip } from '@/components/ui/FlagChip';
import { Panel } from '@/components/ui/Panel';
import { isStationActive, StatusDot } from '@/components/ui/StatusDot';
import { formatRelativeTime } from '@/lib/format-time';

export interface StationInfo {
  id: string;
  location: { lat: number; lon: number };
  lastUpdate: number;
}

export interface StationMeta {
  noiseFloor: { median: number; std: number } | null;
  algorithmVersion: string;
  calibrationStatus: string;
  qualityFlags: string[];
  sampleRateHz: number;
}

interface StationsPageProps {
  stations: StationInfo[];
  metaMap: Record<string, StationMeta>;
  now: number;
}

export function StationsPage({ stations, metaMap, now }: StationsPageProps) {
  return (
    <div className="space-y-4 p-4" data-testid="stations-page">
      <h2 className="text-lg font-bold">Station Management</h2>
      {stations.length === 0 ? (
        <EmptyState
          data-testid="stations-empty"
          label="No stations connected yet"
          hint="Stations appear when they report data"
        />
      ) : (
        <div className="grid grid-cols-1 gap-4 md:grid-cols-2 xl:grid-cols-3">
          {stations.map((s) => {
            const meta = metaMap[s.id];
            const active = isStationActive(s.lastUpdate, now);
            return (
              <Panel
                key={s.id}
                title={
                  <span className="flex items-center gap-2 normal-case tracking-normal">
                    <StatusDot active={active} />
                    <span className="font-mono text-xs text-text-primary">{s.id}</span>
                  </span>
                }
                meta={formatRelativeTime(s.lastUpdate, now)}
              >
                <dl className="space-y-1.5 text-sm">
                  <div className="flex justify-between">
                    <dt className="text-text-secondary">Location</dt>
                    <dd className="font-mono tabular-nums text-text-primary">
                      {s.location.lat.toFixed(2)}°, {s.location.lon.toFixed(2)}°
                    </dd>
                  </div>
                  <div className="flex justify-between">
                    <dt className="text-text-secondary">Sample Rate</dt>
                    <dd className="font-mono tabular-nums text-text-primary">
                      {meta?.sampleRateHz ?? '—'} Hz
                    </dd>
                  </div>
                  <div className="flex justify-between">
                    <dt className="text-text-secondary">Calibration</dt>
                    <dd
                      className={
                        meta?.calibrationStatus === 'calibrated' ? 'text-success' : 'text-warning'
                      }
                    >
                      {meta?.calibrationStatus ?? '—'}
                    </dd>
                  </div>
                  <div className="flex justify-between">
                    <dt className="text-text-secondary">Algorithm</dt>
                    <dd className="font-mono tabular-nums text-text-primary">
                      {meta?.algorithmVersion ?? '—'}
                    </dd>
                  </div>
                  {meta?.noiseFloor && (
                    <div className="flex justify-between">
                      <dt className="text-text-secondary">Noise Floor</dt>
                      <dd className="font-mono tabular-nums text-text-primary">
                        {meta.noiseFloor.median.toExponential(2)}
                      </dd>
                    </div>
                  )}
                </dl>
                {meta?.qualityFlags && meta.qualityFlags.length > 0 && (
                  <div className="mt-2 flex flex-wrap gap-1">
                    {meta.qualityFlags.map((flag) => (
                      <FlagChip key={flag} flag={flag} />
                    ))}
                  </div>
                )}
              </Panel>
            );
          })}
        </div>
      )}
    </div>
  );
}
