import { render, screen } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { drawPSD, PSDCurve } from './PSDCurve';

function createMockCtx() {
  return {
    fillStyle: '',
    strokeStyle: '',
    lineWidth: 0,
    font: '',
    textAlign: 'left',
    textBaseline: 'alphabetic',
    fillRect: vi.fn(),
    fillText: vi.fn(),
    setLineDash: vi.fn(),
    beginPath: vi.fn(),
    moveTo: vi.fn(),
    lineTo: vi.fn(),
    stroke: vi.fn(),
  } as unknown as CanvasRenderingContext2D;
}

function textCalls(ctx: CanvasRenderingContext2D): string[] {
  return (ctx.fillText as ReturnType<typeof vi.fn>).mock.calls.map((c) => String(c[0]));
}

const fit = {
  modes: [{ freq: 7.83, amp: 0.34, q_factor: 3.5 }],
  background: { slope: 0.0, intercept: 0.01 },
  converged: true,
};

describe('drawPSD', () => {
  it('clears the canvas and returns the previous range when psd is empty', () => {
    const ctx = createMockCtx();
    const prev = { min: -10, max: 0 };
    const result = drawPSD(ctx, [], 55, 800, 150, undefined, null, prev);
    expect(ctx.fillRect).toHaveBeenCalledWith(0, 0, 800, 150);
    expect(ctx.stroke).not.toHaveBeenCalled();
    expect(result).toBe(prev);
  });

  it('draws all 8 SR mode markers with per-mode colors and labels', () => {
    const ctx = createMockCtx();
    drawPSD(ctx, [1, 10, 100, 50, 5], 55, 800, 150);
    // 8 markers + 1 PSD curve.
    expect(ctx.beginPath).toHaveBeenCalledTimes(9);
    expect(ctx.setLineDash).toHaveBeenCalledWith([4, 4]);
    expect(ctx.setLineDash).toHaveBeenCalledWith([]);
    const labels = textCalls(ctx);
    expect(labels).toContain('7.8');
    expect(labels).toContain('51.0');
  });

  it('draws axis range labels in Hz and dB', () => {
    const ctx = createMockCtx();
    const result = drawPSD(ctx, [1, 10, 100, 50, 5], 55, 800, 150);
    const labels = textCalls(ctx);
    expect(labels).toContain('0 Hz');
    expect(labels).toContain('55 Hz');
    expect(labels).toContain(`${Math.round(result?.max ?? 0)} dB`);
    expect(labels).toContain(`${Math.round(result?.min ?? 0)} dB`);
  });

  it('uses the inclusive-grid mapping so the last bin reaches the right edge', () => {
    const ctx = createMockCtx();
    drawPSD(ctx, [1, 10, 100], 55, 800, 150);
    const lineTo = (ctx.lineTo as ReturnType<typeof vi.fn>).mock.calls;
    const xs = lineTo.map((c) => c[0] as number);
    expect(Math.max(...xs)).toBe(800);
  });

  it('damps the scale across frames (contract slowly)', () => {
    const ctx = createMockCtx();
    const first = drawPSD(ctx, [1e-12, 1e-6], 55, 800, 150);
    const second = drawPSD(ctx, [1e-9, 1e-8], 55, 800, 150, undefined, null, first);
    expect(second?.min).toBeLessThan(-90);
    expect(second?.max).toBeGreaterThan(-80);
  });

  it('uses custom Schumann frequencies', () => {
    const ctx = createMockCtx();
    drawPSD(ctx, [1, 10, 100], 55, 800, 150, [8.0, 15.0]);
    // 2 markers + 1 curve.
    expect(ctx.beginPath).toHaveBeenCalledTimes(3);
  });

  it('handles uniform PSD values (max === min in dB)', () => {
    const ctx = createMockCtx();
    drawPSD(ctx, [10, 10, 10], 55, 800, 150);
    expect(ctx.stroke).toHaveBeenCalled();
  });

  it('handles very small PSD values (near zero)', () => {
    const ctx = createMockCtx();
    drawPSD(ctx, [0, 1e-30, 0], 55, 800, 150);
    expect(ctx.stroke).toHaveBeenCalled();
  });

  it('handles a single-point PSD without dividing by zero', () => {
    const ctx = createMockCtx();
    drawPSD(ctx, [42], 55, 800, 150);
    expect(ctx.moveTo).toHaveBeenCalled();
  });

  it('draws the Lorentzian model overlay when converged', () => {
    const ctx = createMockCtx();
    drawPSD(ctx, [1, 10, 100, 50, 5], 55, 800, 150, [7.83], fit);
    // 1 marker + measured curve + model curve.
    expect(ctx.beginPath).toHaveBeenCalledTimes(3);
  });

  it('skips the overlay when not converged', () => {
    const ctx = createMockCtx();
    drawPSD(ctx, [1, 10, 100, 50, 5], 55, 800, 150, [7.83], { ...fit, converged: false });
    expect(ctx.beginPath).toHaveBeenCalledTimes(2);
  });

  it('skips the overlay when modes are empty', () => {
    const ctx = createMockCtx();
    drawPSD(ctx, [1, 10, 100, 50, 5], 55, 800, 150, [7.83], { ...fit, modes: [] });
    expect(ctx.beginPath).toHaveBeenCalledTimes(2);
  });

  it('skips the overlay when fit is null', () => {
    const ctx = createMockCtx();
    drawPSD(ctx, [1, 10, 100, 50, 5], 55, 800, 150, [7.83], null);
    expect(ctx.beginPath).toHaveBeenCalledTimes(2);
  });

  it('scales dashes, line widths, and fonts by devicePixelRatio', () => {
    const ctx = createMockCtx();
    drawPSD(ctx, [1, 10, 100], 55, 1600, 300, [7.83], null, null, 2);
    expect(ctx.setLineDash).toHaveBeenCalledWith([8, 8]);
    expect(ctx.font).toContain('18px');
  });
});

describe('PSDCurve component', () => {
  beforeEach(() => {
    HTMLCanvasElement.prototype.getContext = vi.fn(() => createMockCtx()) as never;
  });

  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it('renders the shared empty state when psd is empty', () => {
    render(<PSDCurve psd={[]} />);
    expect(screen.getByTestId('psd-empty').textContent).toContain('Waiting for data...');
    expect(screen.queryByTestId('psd-canvas')).toBeNull();
  });

  it('renders a labeled canvas and legend for non-empty data', () => {
    render(<PSDCurve psd={[1, 2, 3]} />);
    const canvas = screen.getByTestId('psd-canvas');
    expect(canvas.getAttribute('role')).toBe('img');
    expect(canvas.getAttribute('aria-label')).toBe('Power spectral density curve, 0 to 55 Hz');
    expect(screen.getByText('Measured PSD')).toBeDefined();
    expect(screen.getByText('SR modes')).toBeDefined();
    expect(screen.queryByTestId('psd-legend-fit')).toBeNull();
  });

  it('mentions the fit overlay in the label and legend when converged', () => {
    render(<PSDCurve psd={[1, 2, 3]} lorentzianFit={fit} />);
    expect(screen.getByTestId('psd-canvas').getAttribute('aria-label')).toContain(
      'with Lorentzian fit overlay',
    );
    expect(screen.getByTestId('psd-legend-fit').textContent).toContain('Lorentzian fit');
  });

  it('does not advertise the fit when not converged', () => {
    render(<PSDCurve psd={[1, 2, 3]} lorentzianFit={{ ...fit, converged: false }} />);
    expect(screen.queryByTestId('psd-legend-fit')).toBeNull();
  });

  it('sizes the backing store from the width fallback, height prop, and dpr', () => {
    vi.stubGlobal('devicePixelRatio', 2);
    render(<PSDCurve psd={[1, 2, 3]} width={600} height={200} maxHz={100} />);
    const canvas = screen.getByTestId('psd-canvas') as HTMLCanvasElement;
    expect(canvas.width).toBe(1200);
    expect(canvas.height).toBe(400);
    expect(canvas.style.height).toBe('200px');
  });

  it('defaults devicePixelRatio to 1 when unset', () => {
    vi.stubGlobal('devicePixelRatio', 0);
    render(<PSDCurve psd={[1, 2, 3]} width={600} height={200} />);
    const canvas = screen.getByTestId('psd-canvas') as HTMLCanvasElement;
    expect(canvas.width).toBe(600);
  });

  it('uses the measured clientWidth when available', () => {
    Object.defineProperty(HTMLCanvasElement.prototype, 'clientWidth', {
      configurable: true,
      get: () => 512,
    });
    render(<PSDCurve psd={[1, 2, 3]} />);
    const canvas = screen.getByTestId('psd-canvas') as HTMLCanvasElement;
    expect(canvas.width).toBe(512);
    Object.defineProperty(HTMLCanvasElement.prototype, 'clientWidth', {
      configurable: true,
      get: () => 0,
    });
  });

  it('handles getContext returning null', () => {
    HTMLCanvasElement.prototype.getContext = vi.fn(() => null) as never;
    render(<PSDCurve psd={[1, 2, 3]} />);
    expect(screen.getByTestId('psd-canvas')).toBeDefined();
  });

  it('passes schumannFreqs through to the draw call', () => {
    const ctx = createMockCtx();
    HTMLCanvasElement.prototype.getContext = vi.fn(() => ctx) as never;
    render(<PSDCurve psd={[1, 2, 3]} schumannFreqs={[8.0]} />);
    // 1 marker + 1 curve.
    expect(ctx.beginPath).toHaveBeenCalledTimes(2);
  });

  it('re-renders via ResizeObserver and disconnects on unmount', () => {
    const observed: { cb: () => void; disconnect: ReturnType<typeof vi.fn> }[] = [];
    class MockResizeObserver {
      observe = vi.fn();
      disconnect = vi.fn();
      unobserve = vi.fn();
      constructor(cb: () => void) {
        observed.push({ cb, disconnect: this.disconnect });
      }
    }
    vi.stubGlobal('ResizeObserver', MockResizeObserver);
    const getContext = HTMLCanvasElement.prototype.getContext as ReturnType<typeof vi.fn>;
    const { unmount } = render(<PSDCurve psd={[1, 2, 3]} />);
    expect(observed).toHaveLength(1);
    const callsBefore = getContext.mock.calls.length;
    observed[0].cb();
    expect(getContext.mock.calls.length).toBeGreaterThan(callsBefore);
    unmount();
    expect(observed[0].disconnect).toHaveBeenCalledTimes(1);
  });
});
