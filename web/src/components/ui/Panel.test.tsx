import { render, screen } from '@testing-library/react';
import { describe, expect, it } from 'vitest';
import { Panel } from './Panel';

describe('Panel', () => {
  it('renders title and children', () => {
    render(
      <Panel title="Spectrogram">
        <div data-testid="panel-child">body</div>
      </Panel>,
    );
    expect(screen.getByRole('heading', { level: 2 }).textContent).toBe('Spectrogram');
    expect(screen.getByTestId('panel-child')).toBeDefined();
  });

  it('renders the meta readout when provided', () => {
    render(
      <Panel title="Spectrogram" meta="360 rows × 1101 bins">
        body
      </Panel>,
    );
    expect(screen.getByText('360 rows × 1101 bins')).toBeDefined();
  });

  it('omits the meta slot when not provided', () => {
    const { container } = render(<Panel title="T">body</Panel>);
    expect(container.querySelector('header')?.children).toHaveLength(1);
  });

  it('pads the body by default', () => {
    const { container } = render(<Panel title="T">body</Panel>);
    const body = container.querySelector('section > div');
    expect(body?.className).toContain('p-4');
  });

  it('supports unpadded bodies for canvas panels', () => {
    const { container } = render(
      <Panel title="T" padded={false}>
        body
      </Panel>,
    );
    const body = container.querySelector('section > div');
    expect(body?.className).not.toContain('p-4');
  });

  it('applies the shared panel chrome and custom className', () => {
    const { container } = render(
      <Panel title="T" className="extra">
        body
      </Panel>,
    );
    const section = container.querySelector('section');
    expect(section?.className).toContain('bg-bg-panel');
    expect(section?.className).toContain('border-border');
    expect(section?.className).toContain('rounded-lg');
    expect(section?.className).toContain('extra');
  });

  it('accepts a ReactNode title', () => {
    render(<Panel title={<span data-testid="custom-title">custom</span>}>body</Panel>);
    expect(screen.getByTestId('custom-title')).toBeDefined();
  });
});
