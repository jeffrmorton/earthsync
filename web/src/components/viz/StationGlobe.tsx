import { useEffect, useRef, useState } from 'react';
import Globe from 'react-globe.gl';
import { themeColor } from '@/lib/theme-colors';

interface GlobeStation {
  id: string;
  lat: number;
  lng: number;
  active: boolean;
}

interface StationGlobeProps {
  stations: GlobeStation[];
  selectedStation: string | null;
  onSelect: (id: string) => void;
  height?: number;
}

const FALLBACK_WIDTH = 320;

export function StationGlobe({
  stations,
  selectedStation,
  onSelect,
  height = 340,
}: StationGlobeProps) {
  const globeEl = useRef<{ pointOfView: (coords: object) => void } | undefined>(undefined);
  const wrapperRef = useRef<HTMLDivElement>(null);
  const hasFlown = useRef(false);
  const [width, setWidth] = useState(0);

  // Track the container width so the WebGL canvas fills the panel and
  // adapts to resizes instead of overflowing at a hardcoded size.
  useEffect(() => {
    const el = wrapperRef.current;
    if (!el) return;
    setWidth(el.clientWidth);
    if (typeof ResizeObserver === 'undefined') return;
    const observer = new ResizeObserver(() => setWidth(el.clientWidth));
    observer.observe(el);
    return () => observer.disconnect();
  }, []);

  // Fly the camera to the first station ONCE; stations is rebuilt on every
  // WebSocket message, so re-flying per change would lock the camera.
  useEffect(() => {
    if (hasFlown.current || !globeEl.current || stations.length === 0) return;
    hasFlown.current = true;
    const first = stations[0];
    globeEl.current.pointOfView({ lat: first.lat, lng: first.lng, altitude: 2.2 });
  }, [stations]);

  // Same active/offline semantics (and colors) as StatusDot, read from the theme.
  const pointsData = stations.map((s) => ({
    lat: s.lat,
    lng: s.lng,
    size: s.id === selectedStation ? 0.8 : 0.4,
    color: s.active ? themeColor('success', '#4ade80') : themeColor('danger', '#f87171'),
    label: s.id,
    stationId: s.id,
  }));

  const activeCount = stations.filter((s) => s.active).length;
  return (
    <div
      ref={wrapperRef}
      role="img"
      aria-label={`Station network globe: ${stations.length} stations, ${activeCount} active. Use the station list to select a station.`}
      data-testid="station-globe"
      className="overflow-hidden"
      style={{ height: `${height}px` }}
    >
      <Globe
        ref={globeEl as never}
        width={width || FALLBACK_WIDTH}
        height={height}
        backgroundColor="rgba(0,0,0,0)"
        globeImageUrl="//unpkg.com/three-globe/example/img/earth-dark.jpg"
        pointsData={pointsData}
        pointAltitude={0.01}
        pointRadius="size"
        pointColor="color"
        pointLabel="label"
        onPointClick={(point: object) => {
          const p = point as Record<string, unknown>;
          if (p.stationId) onSelect(p.stationId as string);
        }}
      />
    </div>
  );
}
