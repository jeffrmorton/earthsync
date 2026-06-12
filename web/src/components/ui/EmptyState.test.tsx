import { render, screen } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { EmptyState } from './EmptyState';

describe('EmptyState', () => {
  it('renders the label', () => {
    render(<EmptyState label="No peaks detected" />);
    expect(screen.getByTestId('empty-state').textContent).toContain('No peaks detected');
  });

  it('renders the hint when provided', () => {
    render(<EmptyState label="Waiting" hint="Data appears shortly" />);
    expect(screen.getByText('Data appears shortly').className).toContain('text-text-muted');
  });

  it('omits the hint when not provided', () => {
    render(<EmptyState label="Waiting" />);
    expect(screen.getByTestId('empty-state').textContent).toBe('~Waiting');
  });

  it('hides the glyph from assistive technology', () => {
    const { container } = render(<EmptyState label="Waiting" />);
    expect(container.querySelector('[aria-hidden="true"]')?.textContent).toBe('~');
  });

  it('supports a custom test id and extra classes', () => {
    render(<EmptyState label="Waiting" data-testid="custom-empty" className="p-2" />);
    expect(screen.getByTestId('custom-empty').className).toContain('p-2');
  });
});
