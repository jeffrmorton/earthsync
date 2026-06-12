import { render, screen } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { StationsPage } from './StationsPage';

const NOW = 1_750_000_000_000;

const stations = [
  { id: 'sierra-nevada', location: { lat: 37.06, lon: -3.39 }, lastUpdate: NOW - 5000 },
  { id: 'modra', location: { lat: 48.37, lon: 17.27 }, lastUpdate: NOW - 120_000 },
];

const fullMeta = {
  noiseFloor: { median: 0.0123, std: 0.005 },
  algorithmVersion: '0.1.1',
  calibrationStatus: 'calibrated',
  qualityFlags: ['clipping'],
  sampleRateHz: 256,
};

describe('StationsPage', () => {
  it('renders the page heading', () => {
    render(<StationsPage stations={[]} metaMap={{}} now={NOW} />);
    expect(screen.getByRole('heading', { level: 2 }).textContent).toBe('Station Management');
  });

  it('shows the empty state when no stations exist', () => {
    render(<StationsPage stations={[]} metaMap={{}} now={NOW} />);
    expect(screen.getByTestId('stations-empty').textContent).toContain('No stations connected yet');
  });

  it('renders a card per station with name and status dot', () => {
    render(<StationsPage stations={stations} metaMap={{}} now={NOW} />);
    expect(screen.getByText('sierra-nevada')).toBeDefined();
    expect(screen.getByText('modra')).toBeDefined();
    const dots = screen.getAllByTestId('status-dot');
    expect(dots).toHaveLength(2);
    expect(dots[0].className).toContain('bg-success');
    expect(dots[1].className).toContain('bg-danger');
  });

  it('shows last-update relative time as the card meta', () => {
    render(<StationsPage stations={stations} metaMap={{}} now={NOW} />);
    expect(screen.getByText('5s ago')).toBeDefined();
    expect(screen.getByText('2m ago')).toBeDefined();
  });

  it('shows lat/lon as mono readouts', () => {
    render(<StationsPage stations={[stations[0]]} metaMap={{}} now={NOW} />);
    const location = screen.getByText('37.06°, -3.39°');
    expect(location.className).toContain('font-mono');
    expect(location.className).toContain('tabular-nums');
  });

  it('renders full metadata when available', () => {
    render(
      <StationsPage stations={[stations[0]]} metaMap={{ 'sierra-nevada': fullMeta }} now={NOW} />,
    );
    expect(screen.getByText('256 Hz')).toBeDefined();
    expect(screen.getByText('calibrated').className).toContain('text-success');
    expect(screen.getByText('0.1.1')).toBeDefined();
    expect(screen.getByText('1.23e-2')).toBeDefined();
    expect(screen.getByTestId('flag-chip').textContent).toBe('clipping');
  });

  it('renders placeholders when metadata is missing', () => {
    render(<StationsPage stations={[stations[0]]} metaMap={{}} now={NOW} />);
    expect(screen.getByText('— Hz')).toBeDefined();
    expect(screen.getAllByText('—')).toHaveLength(2);
    expect(screen.queryByTestId('flag-chip')).toBeNull();
  });

  it('styles non-calibrated status as a warning', () => {
    render(
      <StationsPage
        stations={[stations[0]]}
        metaMap={{ 'sierra-nevada': { ...fullMeta, calibrationStatus: 'uncalibrated' } }}
        now={NOW}
      />,
    );
    expect(screen.getByText('uncalibrated').className).toContain('text-warning');
  });

  it('omits the noise floor row when null and the flags row when empty', () => {
    render(
      <StationsPage
        stations={[stations[0]]}
        metaMap={{ 'sierra-nevada': { ...fullMeta, noiseFloor: null, qualityFlags: [] } }}
        now={NOW}
      />,
    );
    expect(screen.queryByText('Noise Floor')).toBeNull();
    expect(screen.queryByTestId('flag-chip')).toBeNull();
  });
});
