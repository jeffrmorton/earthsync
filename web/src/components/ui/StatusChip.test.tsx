import { render, screen } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { StatusChip } from './StatusChip';

describe('StatusChip', () => {
  it('renders the label', () => {
    render(<StatusChip variant="success" label="Connected" />);
    expect(screen.getByTestId('status-chip').textContent).toBe('Connected');
  });

  it('is a polite live region so state changes are announced', () => {
    render(<StatusChip variant="success" label="Connected" />);
    expect(screen.getByRole('status')).toBeDefined();
  });

  it('hides the dot from assistive technology', () => {
    const { container } = render(<StatusChip variant="success" label="Connected" />);
    const dot = container.querySelector('[aria-hidden="true"]');
    expect(dot).toBeTruthy();
  });

  it('applies the success variant', () => {
    const chip = render(<StatusChip variant="success" label="Connected" />).container
      .firstElementChild;
    expect(chip?.className).toContain('bg-success/10');
    expect(chip?.className).toContain('text-success');
  });

  it('applies the warning variant', () => {
    const chip = render(<StatusChip variant="warning" label="Connecting" />).container
      .firstElementChild;
    expect(chip?.className).toContain('bg-warning/10');
    expect(chip?.className).toContain('text-warning');
  });

  it('applies the danger variant', () => {
    const chip = render(<StatusChip variant="danger" label="Offline" />).container
      .firstElementChild;
    expect(chip?.className).toContain('bg-danger/10');
    expect(chip?.className).toContain('text-danger');
  });
});
