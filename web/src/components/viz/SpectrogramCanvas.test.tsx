import { render, screen } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { drawSpectrogram, SpectrogramCanvas, type SpectrogramDrawState } from './SpectrogramCanvas';

function createMockCtx(width = 800, height = 600) {
  const created: { data: Uint8ClampedArray; width: number; height: number }[] = [];
  return {
    fillStyle: '',
    strokeStyle: '',
    lineWidth: 0,
    font: '',
    textAlign: 'left',
    textBaseline: 'alphabetic',
    fillRect: vi.fn(),
    fillText: vi.fn(),
    createImageData: vi.fn((w: number, h: number) => {
      const img = { data: new Uint8ClampedArray(w * h * 4), width: w, height: h };
      created.push(img);
      return img;
    }),
    putImageData: vi.fn(),
    _created: created,
    _w: width,
    _h: height,
  } as unknown as CanvasRenderingContext2D & {
    _created: { data: Uint8ClampedArray; width: number; height: number }[];
  };
}

const freshState = (): SpectrogramDrawState => ({ range: null, imageData: null });

describe('drawSpectrogram', () => {
  it('fills the background and returns state unchanged for empty data', () => {
    const ctx = createMockCtx();
    const state = freshState();
    const result = drawSpectrogram(ctx, [], 800, 600, state);
    expect(ctx.fillRect).toHaveBeenCalledWith(0, 0, 800, 600);
    expect(result).toBe(state);
    expect(ctx.putImageData).not.toHaveBeenCalled();
  });

  it('rasterizes data into the plot area and draws axes', () => {
    const ctx = createMockCtx();
    const result = drawSpectrogram(ctx, [[1e-12, 1e-10]], 800, 600, freshState());
    // ImageData sized to the plot area (gutters excluded).
    expect(ctx.createImageData).toHaveBeenCalledWith(800 - 46, 600 - 18);
    expect(ctx.putImageData).toHaveBeenCalled();
    expect(result.range).not.toBeNull();
    expect(result.imageData).not.toBeNull();
    // Frequency ticks, including the unit-bearing last tick.
    const labels = (ctx.fillText as ReturnType<typeof vi.fn>).mock.calls.map((c) => c[0]);
    expect(labels).toContain('0');
    expect(labels).toContain('50 Hz');
    // Relative-time labels (1 row = 10 s).
    expect(labels).toContain('-10s');
    expect(labels).toContain('now');
    // Colorbar dB annotations.
    expect(labels).toContain('dB');
  });

  it('formats the time axis in minutes for longer windows', () => {
    const ctx = createMockCtx();
    const data = Array.from({ length: 12 }, () => [1e-12, 1e-10]);
    drawSpectrogram(ctx, data, 800, 600, freshState());
    const labels = (ctx.fillText as ReturnType<typeof vi.fn>).mock.calls.map((c) => c[0]);
    expect(labels).toContain('-2m');
  });

  it('converts values to dB and paints pixels with full alpha', () => {
    const ctx = createMockCtx();
    const result = drawSpectrogram(ctx, [[1e-12, 1e-6]], 100, 100, freshState());
    const px = result.imageData?.data as Uint8ClampedArray;
    let painted = 0;
    for (let i = 3; i < px.length; i += 4) {
      if (px[i] === 255) painted++;
    }
    expect(painted).toBeGreaterThan(0);
    // dB span of 1e-12..1e-6 is 60 dB.
    expect(result.range && result.range.max - result.range.min).toBeCloseTo(60);
  });

  it('reuses the ImageData buffer across frames with stable dimensions', () => {
    const ctx = createMockCtx();
    const first = drawSpectrogram(ctx, [[1, 2]], 800, 600, freshState());
    const second = drawSpectrogram(ctx, [[2, 3]], 800, 600, first);
    expect(ctx.createImageData).toHaveBeenCalledTimes(1);
    expect(second.imageData).toBe(first.imageData);
  });

  it('reallocates the ImageData buffer when dimensions change', () => {
    const ctx = createMockCtx();
    const first = drawSpectrogram(ctx, [[1, 2]], 800, 600, freshState());
    drawSpectrogram(ctx, [[1, 2]], 400, 600, first);
    expect(ctx.createImageData).toHaveBeenCalledTimes(2);
  });

  it('damps the displayed range instead of hard-rescaling per frame', () => {
    const ctx = createMockCtx();
    const wide = drawSpectrogram(ctx, [[1e-12, 1e-6]], 800, 600, freshState());
    const narrow = drawSpectrogram(ctx, [[1e-9, 1e-8]], 800, 600, wide);
    // Contracting frame: range must shrink only partially toward the new extremes.
    expect(narrow.range?.min).toBeLessThan(-90);
    expect(narrow.range?.max).toBeGreaterThan(-80);
  });

  it('aggregates bins by max when there are more bins than pixel columns', () => {
    const ctx = createMockCtx();
    // 60px wide => plot width 14; 100 bins, all near-zero except one peak.
    const row = Array.from({ length: 100 }, () => 1e-12);
    row[50] = 1e-6;
    const result = drawSpectrogram(ctx, [row], 60, 60, freshState());
    const px = result.imageData?.data as Uint8ClampedArray;
    // The peak must survive decimation: at least one pixel at the top of
    // the viridis ramp (yellow has high red channel).
    let hasBright = false;
    for (let i = 0; i < px.length; i += 4) {
      if (px[i] > 200) hasBright = true;
    }
    expect(hasBright).toBe(true);
  });

  it('handles uniform data (zero dB span)', () => {
    const ctx = createMockCtx();
    const result = drawSpectrogram(ctx, [[5, 5]], 800, 600, freshState());
    expect(result.range?.min).toBe(result.range?.max);
    expect(ctx.putImageData).toHaveBeenCalled();
  });

  it('scales gutters and fonts by devicePixelRatio', () => {
    const ctx = createMockCtx();
    drawSpectrogram(ctx, [[1, 2]], 1600, 1200, freshState(), 2);
    expect(ctx.createImageData).toHaveBeenCalledWith(1600 - 92, 1200 - 36);
    expect(ctx.font).toContain('18px');
  });
});

describe('SpectrogramCanvas component', () => {
  beforeEach(() => {
    HTMLCanvasElement.prototype.getContext = vi.fn(() => createMockCtx()) as never;
  });

  afterEach(() => {
    vi.unstubAllGlobals();
  });

  it('renders the shared empty state when there is no data', () => {
    render(<SpectrogramCanvas data={[]} />);
    expect(screen.getByTestId('spectrogram-empty').textContent).toContain('Waiting for data...');
    expect(screen.queryByTestId('spectrogram-canvas')).toBeNull();
  });

  it('renders a labeled canvas for non-empty data', () => {
    render(<SpectrogramCanvas data={[[1, 2, 3]]} />);
    const canvas = screen.getByTestId('spectrogram-canvas');
    expect(canvas.tagName).toBe('CANVAS');
    expect(canvas.getAttribute('role')).toBe('img');
    expect(canvas.getAttribute('aria-label')).toBe(
      'Spectrogram: 1 time rows by 3 frequency bins, 0 to 55 Hz',
    );
  });

  it('sizes the backing store from the width fallback and height prop', () => {
    render(<SpectrogramCanvas data={[[1, 2]]} width={400} height={100} />);
    const canvas = screen.getByTestId('spectrogram-canvas') as HTMLCanvasElement;
    // jsdom has no layout, so clientWidth falls back to the width prop.
    expect(canvas.width).toBe(400);
    expect(canvas.height).toBe(100);
    expect(canvas.style.height).toBe('100px');
  });

  it('uses the measured clientWidth when available', () => {
    Object.defineProperty(HTMLCanvasElement.prototype, 'clientWidth', {
      configurable: true,
      get: () => 512,
    });
    render(<SpectrogramCanvas data={[[1, 2]]} height={100} />);
    const canvas = screen.getByTestId('spectrogram-canvas') as HTMLCanvasElement;
    expect(canvas.width).toBe(512);
    Object.defineProperty(HTMLCanvasElement.prototype, 'clientWidth', {
      configurable: true,
      get: () => 0,
    });
  });

  it('scales the backing store by devicePixelRatio', () => {
    vi.stubGlobal('devicePixelRatio', 2);
    render(<SpectrogramCanvas data={[[1, 2]]} width={400} height={100} />);
    const canvas = screen.getByTestId('spectrogram-canvas') as HTMLCanvasElement;
    expect(canvas.width).toBe(800);
    expect(canvas.height).toBe(200);
  });

  it('defaults devicePixelRatio to 1 when unset', () => {
    vi.stubGlobal('devicePixelRatio', 0);
    render(<SpectrogramCanvas data={[[1, 2]]} width={400} height={100} />);
    const canvas = screen.getByTestId('spectrogram-canvas') as HTMLCanvasElement;
    expect(canvas.width).toBe(400);
  });

  it('handles getContext returning null', () => {
    HTMLCanvasElement.prototype.getContext = vi.fn(() => null) as never;
    render(<SpectrogramCanvas data={[[1, 2]]} />);
    expect(screen.getByTestId('spectrogram-canvas')).toBeDefined();
  });

  it('re-renders via ResizeObserver when the canvas resizes', () => {
    const observed: {
      cb: () => void;
      observe: ReturnType<typeof vi.fn>;
      disconnect: ReturnType<typeof vi.fn>;
    }[] = [];
    class MockResizeObserver {
      observe = vi.fn();
      disconnect = vi.fn();
      unobserve = vi.fn();
      constructor(cb: () => void) {
        observed.push({ cb, observe: this.observe, disconnect: this.disconnect });
      }
    }
    vi.stubGlobal('ResizeObserver', MockResizeObserver);
    const getContext = HTMLCanvasElement.prototype.getContext as ReturnType<typeof vi.fn>;
    const { unmount } = render(<SpectrogramCanvas data={[[1, 2]]} />);
    expect(observed).toHaveLength(1);
    expect(observed[0].observe).toHaveBeenCalledTimes(1);
    const callsBefore = getContext.mock.calls.length;
    observed[0].cb();
    expect(getContext.mock.calls.length).toBeGreaterThan(callsBefore);
    unmount();
    expect(observed[0].disconnect).toHaveBeenCalledTimes(1);
  });
});
