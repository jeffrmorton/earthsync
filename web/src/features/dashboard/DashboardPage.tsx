import { EmptyState } from '@/components/ui/EmptyState';
import { Panel } from '@/components/ui/Panel';
import { isStationActive } from '@/components/ui/StatusDot';
import { PeakTrends } from '@/components/viz/PeakTrends';
import { PSDCurve } from '@/components/viz/PSDCurve';
import { SpectrogramCanvas } from '@/components/viz/SpectrogramCanvas';
import { StationGlobe } from '@/components/viz/StationGlobe';
import type { LorentzianFitData } from '@/types/websocket';
import { DashboardLayout } from './DashboardLayout';
import { QualityPanel } from './QualityPanel';

interface Station {
  id: string;
  location: { lat: number; lon: number };
  lastUpdate: number;
}

interface StationMeta {
  noiseFloor: { median: number; std: number } | null;
  algorithmVersion: string;
  calibrationStatus: string;
  qualityFlags: string[];
  sampleRateHz: number;
}

interface DashboardPageProps {
  spectrogramData: number[][];
  psdData: number[];
  peaks: Array<{
    freq: number;
    amp: number;
    qFactor: number | null;
    snr: number | null;
    freqErr: number | null;
    ampErr: number | null;
    qErr: number | null;
  }>;
  stations: Station[];
  selectedStation: string | null;
  onSelectStation: (id: string) => void;
  stationMeta: StationMeta | null;
  lorentzianFit?: LorentzianFitData | null;
  /** Ticked clock for liveness so markers decay without inbound traffic. */
  now: number;
}

export function DashboardPage({
  spectrogramData,
  psdData,
  peaks,
  stations,
  selectedStation,
  onSelectStation,
  stationMeta,
  lorentzianFit,
  now,
}: DashboardPageProps) {
  return (
    <DashboardLayout
      spectrogram={
        <Panel
          title="Spectrogram"
          meta={
            spectrogramData.length > 0
              ? `${spectrogramData.length} rows × ${spectrogramData[0].length} bins`
              : undefined
          }
          padded={false}
        >
          <SpectrogramCanvas data={spectrogramData} />
        </Panel>
      }
      psd={
        <Panel title="Power Spectral Density" meta="0–55 Hz" padded={false}>
          <PSDCurve psd={psdData} lorentzianFit={lorentzianFit} />
        </Panel>
      }
      globe={
        <Panel
          title="Station Network"
          meta={`${stations.length} station${stations.length !== 1 ? 's' : ''}`}
          padded={false}
        >
          <StationGlobe
            stations={stations.map((s) => ({
              id: s.id,
              lat: s.location.lat,
              lng: s.location.lon,
              active: isStationActive(s.lastUpdate, now),
            }))}
            selectedStation={selectedStation}
            onSelect={onSelectStation}
          />
        </Panel>
      }
      peaks={
        <Panel title="Detected Peaks" meta={peaks.length > 0 ? `${peaks.length} modes` : undefined}>
          <PeakTrends peaks={peaks} />
        </Panel>
      }
      quality={
        <Panel title="Quality">
          {stationMeta ? (
            <QualityPanel
              noiseFloor={stationMeta.noiseFloor}
              qualityFlags={stationMeta.qualityFlags}
              algorithmVersion={stationMeta.algorithmVersion}
              calibrationStatus={stationMeta.calibrationStatus}
              sampleRateHz={stationMeta.sampleRateHz}
              peakCount={peaks.length}
              lorentzianConverged={lorentzianFit?.converged}
              chiSquared={lorentzianFit?.chi_squared ?? null}
            />
          ) : (
            <EmptyState
              data-testid="quality-waiting"
              label="Select a station"
              hint="Quality metrics follow the selection"
              className="p-2"
            />
          )}
        </Panel>
      }
    />
  );
}
