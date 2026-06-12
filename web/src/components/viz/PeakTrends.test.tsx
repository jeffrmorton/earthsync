import { render, screen } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { PeakTrends } from './PeakTrends';

const peak = {
  freq: 7.83,
  amp: 0.5,
  qFactor: null as number | null,
  snr: null as number | null,
  freqErr: null as number | null,
  ampErr: null as number | null,
  qErr: null as number | null,
};

describe('PeakTrends', () => {
  it('shows the shared empty state when no peaks', () => {
    render(<PeakTrends peaks={[]} />);
    const empty = screen.getByTestId('peak-trends-empty');
    expect(empty.textContent).toContain('No peaks detected');
  });

  it('renders peaks with frequency and amplitude readouts', () => {
    const peaks = [peak, { ...peak, freq: 14.3, amp: 0.3 }];
    render(<PeakTrends peaks={peaks} />);
    const container = screen.getByTestId('peak-trends');
    expect(container.textContent).toContain('7.83 Hz');
    expect(container.textContent).toContain('14.30 Hz');
    expect(container.textContent).toContain('A 0.500');
    expect(container.textContent).toContain('A 0.300');
  });

  it('uses mono tabular readout styling', () => {
    render(<PeakTrends peaks={[peak]} />);
    const container = screen.getByTestId('peak-trends');
    expect(container.className).toContain('font-mono');
    expect(container.className).toContain('tabular-nums');
  });

  it('chips each peak with its nearest SR mode color', () => {
    const peaks = [peak, { ...peak, freq: 21.0 }];
    render(<PeakTrends peaks={peaks} />);
    const chips = screen.getAllByTestId('sr-mode-chip');
    expect(chips).toHaveLength(2);
    expect(chips[0].getAttribute('aria-hidden')).toBe('true');
    expect(chips[0].style.backgroundColor).toBe('var(--color-sr-mode1)');
    expect(chips[1].style.backgroundColor).toBe('var(--color-sr-mode3)');
    const container = screen.getByTestId('peak-trends');
    expect(container.textContent).toContain('M1');
    expect(container.textContent).toContain('M3');
  });

  it('renders Q-factor when present', () => {
    render(<PeakTrends peaks={[{ ...peak, qFactor: 3.5 }]} />);
    expect(screen.getByTestId('peak-trends').textContent).toContain('Q 3.5');
  });

  it('does not render Q-factor when null', () => {
    render(<PeakTrends peaks={[peak]} />);
    expect(screen.getByTestId('peak-trends').textContent).not.toContain('Q ');
  });

  it('renders high SNR (>= 10) in the success tone with sr-only quality', () => {
    const { container } = render(<PeakTrends peaks={[{ ...peak, snr: 15.0 }]} />);
    const snrSpan = container.querySelector('.text-success');
    expect(snrSpan?.textContent).toContain('SNR 15.0 dB');
    expect(snrSpan?.querySelector('.sr-only')?.textContent).toBe(' (good)');
  });

  it('renders medium SNR (3-10) in the warning tone', () => {
    const { container } = render(<PeakTrends peaks={[{ ...peak, snr: 5.0 }]} />);
    const snrSpan = container.querySelector('.text-warning');
    expect(snrSpan?.textContent).toContain('SNR 5.0 dB');
    expect(snrSpan?.querySelector('.sr-only')?.textContent).toBe(' (marginal)');
  });

  it('renders low SNR (< 3) in the danger tone', () => {
    const { container } = render(<PeakTrends peaks={[{ ...peak, snr: 1.5 }]} />);
    const snrSpan = container.querySelector('.text-danger');
    expect(snrSpan?.textContent).toContain('SNR 1.5 dB');
    expect(snrSpan?.querySelector('.sr-only')?.textContent).toBe(' (poor)');
  });

  it('does not render SNR when null', () => {
    render(<PeakTrends peaks={[peak]} />);
    expect(screen.getByTestId('peak-trends').textContent).not.toContain('SNR');
  });

  it('renders all fields together', () => {
    render(
      <PeakTrends
        peaks={[
          {
            freq: 20.8,
            amp: 1.234,
            qFactor: 5.0,
            snr: 12.3,
            freqErr: null,
            ampErr: null,
            qErr: null,
          },
        ]}
      />,
    );
    const container = screen.getByTestId('peak-trends');
    expect(container.textContent).toContain('20.80 Hz');
    expect(container.textContent).toContain('A 1.234');
    expect(container.textContent).toContain('Q 5.0');
    expect(container.textContent).toContain('SNR 12.3 dB');
  });

  it('displays frequency uncertainty when freqErr is present', () => {
    render(<PeakTrends peaks={[{ ...peak, freqErr: 0.02 }]} />);
    expect(screen.getByTestId('peak-trends').textContent).toContain('±0.02');
  });

  it('displays amplitude uncertainty when ampErr is present', () => {
    render(<PeakTrends peaks={[{ ...peak, ampErr: 0.01 }]} />);
    expect(screen.getByTestId('peak-trends').textContent).toContain('±0.010');
  });

  it('displays Q-factor uncertainty when qErr is present', () => {
    render(<PeakTrends peaks={[{ ...peak, qFactor: 3.5, qErr: 0.3 }]} />);
    const container = screen.getByTestId('peak-trends');
    expect(container.textContent).toContain('Q 3.5');
    expect(container.textContent).toContain('±0.3');
  });

  it('does not display uncertainties when errors are null', () => {
    render(<PeakTrends peaks={[{ ...peak, qFactor: 3.5 }]} />);
    expect(screen.getByTestId('peak-trends').textContent).not.toContain('±');
  });

  it('displays all uncertainties together', () => {
    render(
      <PeakTrends
        peaks={[
          {
            freq: 7.83,
            amp: 0.34,
            qFactor: 3.5,
            snr: 15.2,
            freqErr: 0.02,
            ampErr: 0.01,
            qErr: 0.3,
          },
        ]}
      />,
    );
    const container = screen.getByTestId('peak-trends');
    expect(container.textContent).toContain('7.83');
    expect(container.textContent).toContain('±0.02');
    expect(container.textContent).toContain('A 0.340');
    expect(container.textContent).toContain('±0.010');
    expect(container.textContent).toContain('Q 3.5');
    expect(container.textContent).toContain('±0.3');
  });
});
