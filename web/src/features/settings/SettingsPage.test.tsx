import { render, screen } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { SettingsPage } from './SettingsPage';

describe('SettingsPage', () => {
  it('renders the page heading and panel cards', () => {
    render(<SettingsPage connected={true} stationCount={2} />);
    expect(screen.getByRole('heading', { level: 2, name: 'Settings' })).toBeDefined();
    expect(screen.getByText('Connection')).toBeDefined();
    expect(screen.getByText('Application')).toBeDefined();
  });

  it('shows a success chip when the WebSocket is connected', () => {
    render(<SettingsPage connected={true} stationCount={2} />);
    const chip = screen.getByTestId('status-chip');
    expect(chip.textContent).toBe('Connected');
    expect(chip.className).toContain('text-success');
  });

  it('shows a danger chip when disconnected', () => {
    render(<SettingsPage connected={false} stationCount={0} />);
    const chip = screen.getByTestId('status-chip');
    expect(chip.textContent).toBe('Disconnected');
    expect(chip.className).toContain('text-danger');
  });

  it('shows connection and grid readouts in mono', () => {
    render(<SettingsPage connected={true} stationCount={3} />);
    expect(screen.getByText('/ws/data').className).toContain('font-mono');
    expect(screen.getByText('3')).toBeDefined();
    expect(screen.getByText('0.1.1')).toBeDefined();
    expect(screen.getByText('1101 pts')).toBeDefined();
    expect(screen.getByText('0–55 Hz')).toBeDefined();
  });
});
