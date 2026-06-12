import { render, screen } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { FlagChip } from './FlagChip';

describe('FlagChip', () => {
  it('renders the flag text', () => {
    render(<FlagChip flag="clipping" />);
    expect(screen.getByTestId('flag-chip').textContent).toBe('clipping');
  });

  it('uses the canonical danger chip styling', () => {
    render(<FlagChip flag="mains" />);
    const chip = screen.getByTestId('flag-chip');
    expect(chip.className).toContain('bg-danger/20');
    expect(chip.className).toContain('text-danger');
    expect(chip.className).toContain('px-2');
  });
});
