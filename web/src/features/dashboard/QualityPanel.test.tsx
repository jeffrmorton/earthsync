import { render, screen } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { QualityPanel } from './QualityPanel';

const baseProps = {
  noiseFloor: { median: 0.01, std: 0.005 },
  qualityFlags: [] as string[],
  algorithmVersion: '0.1.1',
  calibrationStatus: 'uncalibrated',
  sampleRateHz: 256,
  peakCount: 3,
};

describe('QualityPanel', () => {
  it('renders basic quality info', () => {
    render(<QualityPanel {...baseProps} />);
    const panel = screen.getByTestId('quality-panel');
    expect(panel.textContent).toContain('3');
    expect(panel.textContent).toContain('256 Hz');
    expect(panel.textContent).toContain('uncalibrated');
    expect(panel.textContent).toContain('0.1.1');
  });

  it('shows noise floor details', () => {
    render(<QualityPanel {...baseProps} />);
    const panel = screen.getByTestId('quality-panel');
    expect(panel.textContent).toContain('Noise Floor');
    expect(panel.textContent).toContain('1.00e-2');
  });

  it('hides noise floor when null', () => {
    render(<QualityPanel {...baseProps} noiseFloor={null} />);
    expect(screen.getByTestId('quality-panel').textContent).not.toContain('Noise Floor');
  });

  it('shows quality flags as shared chips', () => {
    render(<QualityPanel {...baseProps} qualityFlags={['clipping', 'mains']} />);
    const chips = screen.getAllByTestId('flag-chip');
    expect(chips).toHaveLength(2);
    expect(chips.map((c) => c.textContent)).toEqual(['clipping', 'mains']);
  });

  it('shows no quality issues when flags empty', () => {
    render(<QualityPanel {...baseProps} qualityFlags={[]} />);
    expect(screen.getByTestId('quality-panel').textContent).toContain('No quality issues');
  });

  it('shows calibrated status in the success tone', () => {
    const { container } = render(<QualityPanel {...baseProps} calibrationStatus="calibrated" />);
    expect(container.querySelector('.text-success')?.textContent).toBe('calibrated');
  });

  it('shows uncalibrated status in the warning tone', () => {
    const { container } = render(<QualityPanel {...baseProps} />);
    expect(container.querySelector('.text-warning')?.textContent).toBe('uncalibrated');
  });

  it('shows Lorentzian converged status', () => {
    render(<QualityPanel {...baseProps} lorentzianConverged={true} />);
    expect(screen.getByTestId('lorentzian-status').textContent).toContain('Converged');
  });

  it('shows Lorentzian failed status', () => {
    render(<QualityPanel {...baseProps} lorentzianConverged={false} />);
    expect(screen.getByTestId('lorentzian-status').textContent).toContain('Failed');
  });

  it('hides Lorentzian status when undefined', () => {
    render(<QualityPanel {...baseProps} />);
    expect(screen.queryByTestId('lorentzian-status')).toBeNull();
  });

  it('shows chi-squared in the success tone when < 2, with sr-only quality', () => {
    render(<QualityPanel {...baseProps} chiSquared={1.1} />);
    const chiEl = screen.getByTestId('chi-squared');
    expect(chiEl.textContent).toContain('1.10');
    const valueSpan = chiEl.querySelector('.text-success');
    expect(valueSpan).toBeTruthy();
    expect(valueSpan?.querySelector('.sr-only')?.textContent).toBe(' (good fit)');
  });

  it('shows chi-squared in the warning tone when 2-5', () => {
    render(<QualityPanel {...baseProps} chiSquared={3.5} />);
    const chiEl = screen.getByTestId('chi-squared');
    expect(chiEl.textContent).toContain('3.50');
    expect(chiEl.querySelector('.text-warning')).toBeTruthy();
  });

  it('shows chi-squared in the danger tone when >= 5', () => {
    render(<QualityPanel {...baseProps} chiSquared={7.2} />);
    const chiEl = screen.getByTestId('chi-squared');
    expect(chiEl.textContent).toContain('7.20');
    expect(chiEl.querySelector('.text-danger')).toBeTruthy();
  });

  it('hides chi-squared when null', () => {
    render(<QualityPanel {...baseProps} chiSquared={null} />);
    expect(screen.queryByTestId('chi-squared')).toBeNull();
  });

  it('hides chi-squared when undefined', () => {
    render(<QualityPanel {...baseProps} />);
    expect(screen.queryByTestId('chi-squared')).toBeNull();
  });
});
