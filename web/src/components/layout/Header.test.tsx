import { render, screen } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { Header } from './Header';

describe('Header', () => {
  it('renders the brand block with title and subtitle', () => {
    render(<Header connected={false} stationCount={0} />);
    const header = screen.getByTestId('header');
    expect(header.textContent).toContain('EarthSync');
    expect(header.textContent).toContain('Schumann Resonance Monitor');
    expect(screen.getByRole('heading', { level: 1 }).textContent).toBe('EarthSync');
  });

  it('hides the brand glyph from assistive technology', () => {
    const { container } = render(<Header connected={false} stationCount={0} />);
    const glyph = container.querySelector('[aria-hidden="true"]');
    expect(glyph?.textContent).toBe('~');
  });

  it('shows a success status chip when connected', () => {
    render(<Header connected={true} stationCount={0} />);
    const chip = screen.getByTestId('status-chip');
    expect(chip.textContent).toBe('Connected');
    expect(chip.className).toContain('text-success');
  });

  it('shows a danger status chip when disconnected', () => {
    render(<Header connected={false} stationCount={0} />);
    const chip = screen.getByTestId('status-chip');
    expect(chip.textContent).toBe('Disconnected');
    expect(chip.className).toContain('text-danger');
  });

  it('displays station count with plural', () => {
    render(<Header connected={false} stationCount={3} />);
    expect(screen.getByTestId('header').textContent).toContain('3 stations');
  });

  it('displays station count singular for 1', () => {
    render(<Header connected={false} stationCount={1} />);
    expect(screen.getByTestId('header').textContent).toContain('1 station');
    expect(screen.getByTestId('header').textContent).not.toContain('1 stations');
  });

  it('keeps the Q-burst live region mounted even when idle', () => {
    render(<Header connected={true} stationCount={1} activeQBurst={null} />);
    const region = screen.getByTestId('qburst-region');
    expect(region.getAttribute('role')).toBe('status');
    expect(screen.queryByTestId('qburst-indicator')).toBeNull();
  });

  it('renders the Q-burst indicator inside the live region when active', () => {
    render(
      <Header
        connected={true}
        stationCount={1}
        activeQBurst={{ stationId: 'sim1', details: 'Q-burst detected' }}
      />,
    );
    const indicator = screen.getByTestId('qburst-indicator');
    expect(indicator.textContent).toContain('Q-BURST');
    expect(indicator.textContent).toContain('sim1');
    expect(screen.getByTestId('qburst-region').contains(indicator)).toBe(true);
  });

  it('styles the Q-burst indicator as a warning with reduced-motion guard', () => {
    render(
      <Header
        connected={true}
        stationCount={1}
        activeQBurst={{ stationId: 'sim1', details: 'Q-burst detected' }}
      />,
    );
    const indicator = screen.getByTestId('qburst-indicator');
    expect(indicator.className).toContain('bg-warning/10');
    expect(indicator.className).toContain('motion-reduce:animate-none');
  });

  it('does not render the Q-burst indicator when undefined', () => {
    render(<Header connected={true} stationCount={1} />);
    expect(screen.queryByTestId('qburst-indicator')).toBeNull();
  });
});
