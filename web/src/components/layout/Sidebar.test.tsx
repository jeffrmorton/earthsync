import { fireEvent, render, screen } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import { Sidebar } from './Sidebar';

const NOW = 1_750_000_000_000;

const mockStations = [
  { id: 'sierra-nevada', lastUpdate: NOW - 1000 },
  { id: 'modra', lastUpdate: NOW - 60_000 },
];

const baseProps = {
  currentPage: 'signals' as const,
  onSelectPage: vi.fn(),
  stations: mockStations,
  selectedStation: null,
  onSelectStation: vi.fn(),
  now: NOW,
};

describe('Sidebar', () => {
  it('renders the sidebar container as a labeled nav', () => {
    render(<Sidebar {...baseProps} />);
    const sidebar = screen.getByTestId('sidebar');
    expect(sidebar.tagName).toBe('NAV');
    expect(sidebar.getAttribute('aria-label')).toBe('Primary');
  });

  it('renders the three page nav items', () => {
    render(<Sidebar {...baseProps} />);
    expect(screen.getByText('Signals')).toBeDefined();
    expect(screen.getByText('Stations')).toBeDefined();
    expect(screen.getByText('Settings')).toBeDefined();
  });

  it('marks the current page with aria-current and the active pill', () => {
    render(<Sidebar {...baseProps} currentPage="stations" />);
    const active = screen.getByText('Stations').closest('button');
    expect(active?.getAttribute('aria-current')).toBe('page');
    expect(active?.className).toContain('bg-accent/15');
    const inactive = screen.getByText('Signals').closest('button');
    expect(inactive?.getAttribute('aria-current')).toBeNull();
  });

  it('hides nav icons from assistive technology', () => {
    render(<Sidebar {...baseProps} />);
    const icon = screen.getByText('Signals').closest('button')?.querySelector('span');
    expect(icon?.getAttribute('aria-hidden')).toBe('true');
  });

  it('calls onSelectPage when a nav item is clicked', () => {
    const onSelectPage = vi.fn();
    render(<Sidebar {...baseProps} onSelectPage={onSelectPage} />);
    fireEvent.click(screen.getByText('Settings'));
    expect(onSelectPage).toHaveBeenCalledWith('settings');
  });

  it('renders station rows with status dots', () => {
    render(<Sidebar {...baseProps} />);
    expect(screen.getByText('sierra-nevada')).toBeDefined();
    expect(screen.getByText('modra')).toBeDefined();
    expect(screen.getAllByTestId('status-dot')).toHaveLength(2);
  });

  it('derives liveness from the ticked clock', () => {
    render(<Sidebar {...baseProps} />);
    const fresh = screen.getByText('sierra-nevada').closest('button');
    const stale = screen.getByText('modra').closest('button');
    expect(fresh?.querySelector('[data-testid="status-dot"]')?.className).toContain('bg-success');
    expect(stale?.querySelector('[data-testid="status-dot"]')?.className).toContain('bg-danger');
  });

  it('exposes the selection via aria-pressed', () => {
    render(<Sidebar {...baseProps} selectedStation="modra" />);
    const selected = screen.getByText('modra').closest('button');
    const unselected = screen.getByText('sierra-nevada').closest('button');
    expect(selected?.getAttribute('aria-pressed')).toBe('true');
    expect(selected?.className).toContain('bg-bg-raised');
    expect(unselected?.getAttribute('aria-pressed')).toBe('false');
  });

  it('calls onSelectStation when a station row is clicked', () => {
    const onSelectStation = vi.fn();
    render(<Sidebar {...baseProps} onSelectStation={onSelectStation} />);
    fireEvent.click(screen.getByText('modra'));
    expect(onSelectStation).toHaveBeenCalledWith('modra');
  });

  it('shows the empty state when there are no stations', () => {
    render(<Sidebar {...baseProps} stations={[]} />);
    expect(screen.getByTestId('sidebar-empty').textContent).toContain('Waiting for data...');
  });

  it('uses typed buttons with focus-visible rings', () => {
    render(<Sidebar {...baseProps} />);
    for (const button of screen.getAllByRole('button')) {
      expect(button.getAttribute('type')).toBe('button');
      expect(button.className).toContain('focus-visible:ring-2');
    }
  });
});
