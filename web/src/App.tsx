import { Provider } from 'jotai';
import { useEffect, useRef, useState } from 'react';
import { Header } from '@/components/layout/Header';
import { type Page, Sidebar } from '@/components/layout/Sidebar';
import { DashboardPage } from '@/features/dashboard/DashboardPage';
import { SettingsPage } from '@/features/settings/SettingsPage';
import { type StationInfo, type StationMeta, StationsPage } from '@/features/stations/StationsPage';
import { appendCapped } from '@/lib/append-capped';
import { pick } from '@/lib/pick';
import { wsUrl } from '@/lib/ws-url';
import type { LorentzianFitData } from '@/types/websocket';

const MAX_ROWS = 360;
const RECONNECT_DELAY_MS = 3000;
const QBURST_DISMISS_MS = 5000;
const CLOCK_TICK_MS = 10_000;

interface PeakData {
  freq: number;
  amp: number;
  qFactor: number | null;
  snr: number | null;
  freqErr: number | null;
  ampErr: number | null;
  qErr: number | null;
}

function Dashboard() {
  const [connected, setConnected] = useState(false);
  const [spectrogramRows, setSpectrogramRows] = useState<Record<string, number[][]>>({});
  const [peakData, setPeakData] = useState<Record<string, PeakData[]>>({});
  const [stationMap, setStationMap] = useState<Record<string, StationInfo>>({});
  const [metaMap, setMetaMap] = useState<Record<string, StationMeta>>({});
  const [selectedStation, setSelectedStation] = useState<string | null>(null);
  const [latestPsd, setLatestPsd] = useState<number[]>([]);
  const [currentPage, setCurrentPage] = useState<Page>('signals');
  const [lorentzianFits, setLorentzianFits] = useState<Record<string, LorentzianFitData>>({});
  const [activeQBurst, setActiveQBurst] = useState<{ stationId: string; details: string } | null>(
    null,
  );
  const [now, setNow] = useState(() => Date.now());
  const reconnectTimerRef = useRef<ReturnType<typeof setTimeout> | undefined>(undefined);
  const qburstTimerRef = useRef<ReturnType<typeof setTimeout> | undefined>(undefined);
  const wsRef = useRef<WebSocket | undefined>(undefined);
  const selectedStationRef = useRef<string | null>(null);

  // Keep the message handler's view of the selection current without
  // tearing the socket down on every station click.
  useEffect(() => {
    selectedStationRef.current = selectedStation;
  }, [selectedStation]);

  // Tick a clock so liveness indicators decay even when no traffic arrives.
  useEffect(() => {
    const timer = setInterval(() => setNow(Date.now()), CLOCK_TICK_MS);
    return () => clearInterval(timer);
  }, []);

  useEffect(() => {
    const url = wsUrl(window.location);
    let disposed = false;

    function connect() {
      const ws = new WebSocket(url);
      wsRef.current = ws;
      ws.onopen = () => setConnected(true);
      ws.onclose = () => {
        if (disposed) return;
        setConnected(false);
        reconnectTimerRef.current = setTimeout(connect, RECONNECT_DELAY_MS);
      };
      ws.onerror = () => ws.close();

      ws.onmessage = (event) => {
        try {
          const p = JSON.parse(event.data);
          const id: string = p.station_id;
          if (!id) return;

          setSpectrogramRows((prev) => ({
            ...prev,
            [id]: appendCapped(prev[id] ?? [], p.spectrogram, MAX_ROWS),
          }));

          const peaks: PeakData[] = (p.detected_peaks ?? []).map((pk: Record<string, unknown>) => ({
            freq: pk.freq as number,
            amp: pk.amp as number,
            qFactor: (pk.q_factor as number | null) ?? null,
            snr: (pk.snr as number | null) ?? null,
            freqErr: (pk.freq_err as number | null) ?? null,
            ampErr: (pk.amp_err as number | null) ?? null,
            qErr: (pk.q_err as number | null) ?? null,
          }));
          setPeakData((prev) => ({ ...prev, [id]: peaks }));

          // Lorentzian fit
          if (p.lorentzian_fit) {
            setLorentzianFits((prev) => ({ ...prev, [id]: p.lorentzian_fit }));
          }

          // Q-burst transient
          if (p.transient_info?.type !== 'none' && p.transient_info?.type != null) {
            setActiveQBurst({
              stationId: id,
              details: p.transient_info.details || 'Q-burst detected',
            });
            clearTimeout(qburstTimerRef.current);
            qburstTimerRef.current = setTimeout(() => setActiveQBurst(null), QBURST_DISMISS_MS);
          }

          setStationMap((prev) => ({
            ...prev,
            [id]: { id, location: p.location ?? { lat: 0, lon: 0 }, lastUpdate: Date.now() },
          }));

          setMetaMap((prev) => ({
            ...prev,
            [id]: {
              noiseFloor: p.noise_floor ?? null,
              algorithmVersion: p.algorithm_version ?? '0.1.1',
              calibrationStatus: p.calibration_status ?? 'uncalibrated',
              qualityFlags: p.quality_flags ?? [],
              sampleRateHz: p.sample_rate_hz ?? 256,
            },
          }));

          if (!selectedStationRef.current || id === selectedStationRef.current) {
            setLatestPsd(p.spectrogram);
          }
          setSelectedStation((prev) => prev ?? id);
        } catch {
          /* ignore */
        }
      };
    }

    connect();
    return () => {
      disposed = true;
      clearTimeout(reconnectTimerRef.current);
      clearTimeout(qburstTimerRef.current);
      wsRef.current?.close();
    };
  }, []);

  const stations = Object.values(stationMap);
  const displayRows = pick(spectrogramRows, selectedStation) ?? [];
  const displayPeaks = pick(peakData, selectedStation) ?? [];
  const stationMeta = pick(metaMap, selectedStation);
  const currentLorentzianFit = pick(lorentzianFits, selectedStation);

  return (
    <div className="flex min-h-screen flex-col bg-bg text-text-primary">
      <Header connected={connected} stationCount={stations.length} activeQBurst={activeQBurst} />
      <div className="flex flex-1 overflow-hidden">
        <Sidebar
          currentPage={currentPage}
          onSelectPage={setCurrentPage}
          stations={stations}
          selectedStation={selectedStation}
          onSelectStation={setSelectedStation}
          now={now}
        />
        <main className="flex-1 overflow-y-auto">
          {currentPage === 'signals' && (
            <DashboardPage
              spectrogramData={displayRows}
              psdData={latestPsd}
              peaks={displayPeaks}
              stations={stations}
              selectedStation={selectedStation}
              onSelectStation={setSelectedStation}
              stationMeta={stationMeta}
              lorentzianFit={currentLorentzianFit}
              now={now}
            />
          )}
          {currentPage === 'stations' && (
            <StationsPage stations={stations} metaMap={metaMap} now={now} />
          )}
          {currentPage === 'settings' && (
            <SettingsPage connected={connected} stationCount={stations.length} />
          )}
        </main>
      </div>
    </div>
  );
}

export function App() {
  return (
    <Provider>
      <Dashboard />
    </Provider>
  );
}
