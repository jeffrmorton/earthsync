import { render, screen } from '@testing-library/react';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import { DashboardPage } from './DashboardPage';

const NOW = 1_750_000_000_000;

function createMockCtx() {
  return {
    fillStyle: '',
    strokeStyle: '',
    lineWidth: 0,
    font: '',
    textAlign: 'left',
    textBaseline: 'alphabetic',
    fillRect: vi.fn(),
    fillText: vi.fn(),
    setLineDash: vi.fn(),
    beginPath: vi.fn(),
    moveTo: vi.fn(),
    lineTo: vi.fn(),
    stroke: vi.fn(),
    createImageData: vi.fn((w: number, h: number) => ({
      data: new Uint8ClampedArray(w * h * 4),
      width: w,
      height: h,
    })),
    putImageData: vi.fn(),
  } as unknown as CanvasRenderingContext2D;
}

const defaultProps = {
  spectrogramData: [] as number[][],
  psdData: [] as number[],
  peaks: [] as Array<{
    freq: number;
    amp: number;
    qFactor: number | null;
    snr: number | null;
    freqErr: number | null;
    ampErr: number | null;
    qErr: number | null;
  }>,
  stations: [],
  selectedStation: null,
  onSelectStation: vi.fn(),
  stationMeta: null,
  lorentzianFit: null,
  now: NOW,
};

const meta = {
  noiseFloor: { median: 0.01, std: 0.005 },
  algorithmVersion: '0.1.1',
  calibrationStatus: 'uncalibrated',
  qualityFlags: [],
  sampleRateHz: 256,
};

describe('DashboardPage', () => {
  beforeEach(() => {
    HTMLCanvasElement.prototype.getContext = vi.fn(() => createMockCtx()) as never;
  });

  it('renders dashboard layout with panel titles', () => {
    render(<DashboardPage {...defaultProps} />);
    expect(screen.getByTestId('dashboard-layout')).toBeTruthy();
    expect(screen.getByText('Spectrogram')).toBeTruthy();
    expect(screen.getByText('Power Spectral Density')).toBeTruthy();
    expect(screen.getByText('Detected Peaks')).toBeTruthy();
    expect(screen.getByText('Station Network')).toBeTruthy();
    expect(screen.getByText('Quality')).toBeTruthy();
  });

  it('omits count metas when data is empty', () => {
    render(<DashboardPage {...defaultProps} />);
    expect(screen.queryByText(/rows ×/)).toBeNull();
    expect(screen.queryByText(/^\d+ modes$/)).toBeNull();
    expect(screen.getByText('0 stations')).toBeTruthy();
  });

  it('shows row/bin and mode counts as panel metas when data flows', () => {
    render(
      <DashboardPage
        {...defaultProps}
        spectrogramData={[
          [1, 2, 3],
          [4, 5, 6],
        ]}
        psdData={[1, 2, 3]}
        peaks={[
          {
            freq: 7.83,
            amp: 0.5,
            qFactor: null,
            snr: null,
            freqErr: null,
            ampErr: null,
            qErr: null,
          },
        ]}
      />,
    );
    expect(screen.getByText('2 rows × 3 bins')).toBeTruthy();
    expect(screen.getByText('1 modes')).toBeTruthy();
  });

  it('renders the station globe with singular station meta', () => {
    render(
      <DashboardPage
        {...defaultProps}
        stations={[{ id: 'sim1', location: { lat: 37, lon: -3 }, lastUpdate: NOW }]}
      />,
    );
    expect(screen.getByText('1 station')).toBeTruthy();
    expect(screen.getByTestId('mock-globe')).toBeTruthy();
  });

  it('renders quality panel when station selected', () => {
    render(<DashboardPage {...defaultProps} selectedStation="sim1" stationMeta={meta} />);
    expect(screen.getByTestId('quality-panel')).toBeTruthy();
  });

  it('shows waiting message when no station selected', () => {
    render(<DashboardPage {...defaultProps} />);
    expect(screen.getByTestId('quality-waiting').textContent).toContain('Select a station');
  });

  it('passes lorentzian convergence status to quality panel', () => {
    render(
      <DashboardPage
        {...defaultProps}
        selectedStation="sim1"
        stationMeta={meta}
        lorentzianFit={{
          modes: [{ freq: 7.83, amp: 0.34, q_factor: 3.5 }],
          background: { slope: 0.0, intercept: 0.01 },
          converged: true,
          chi_squared: 1.42,
          degrees_of_freedom: 1090,
        }}
      />,
    );
    expect(screen.getByTestId('lorentzian-status').textContent).toContain('Converged');
    expect(screen.getByTestId('chi-squared').textContent).toContain('1.42');
  });

  it('renders without lorentzianFit prop', () => {
    render(<DashboardPage {...defaultProps} selectedStation="sim1" stationMeta={meta} />);
    expect(screen.getByTestId('quality-panel')).toBeTruthy();
  });
});
