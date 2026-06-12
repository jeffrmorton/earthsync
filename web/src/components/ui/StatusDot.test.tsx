import { render, screen } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { isStationActive, STATION_ACTIVE_WINDOW_MS, StatusDot } from './StatusDot';

describe('isStationActive', () => {
  const now = 1_750_000_000_000;

  it('is active within the 30s window', () => {
    expect(isStationActive(now - 29_999, now)).toBe(true);
    expect(isStationActive(now, now)).toBe(true);
  });

  it('is inactive at and beyond the window', () => {
    expect(isStationActive(now - STATION_ACTIVE_WINDOW_MS, now)).toBe(false);
    expect(isStationActive(now - 60_000, now)).toBe(false);
  });
});

describe('StatusDot', () => {
  it('renders a green dot with sr-only "active" text when active', () => {
    render(<StatusDot active={true} />);
    const dot = screen.getByTestId('status-dot');
    expect(dot.className).toContain('bg-success');
    expect(dot.getAttribute('aria-hidden')).toBe('true');
    expect(screen.getByText('active').className).toContain('sr-only');
  });

  it('renders a red dot with sr-only "offline" text when inactive', () => {
    render(<StatusDot active={false} />);
    const dot = screen.getByTestId('status-dot');
    expect(dot.className).toContain('bg-danger');
    expect(dot.getAttribute('title')).toBe('Offline');
    expect(screen.getByText('offline').className).toContain('sr-only');
  });

  it('defaults to the md size', () => {
    render(<StatusDot active={true} />);
    expect(screen.getByTestId('status-dot').className).toContain('h-2 w-2');
  });

  it('supports the sm size', () => {
    render(<StatusDot active={true} size="sm" />);
    expect(screen.getByTestId('status-dot').className).toContain('h-1.5 w-1.5');
  });
});
