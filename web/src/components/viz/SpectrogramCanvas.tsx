import { useCallback, useEffect, useRef } from 'react';
import { EmptyState } from '@/components/ui/EmptyState';
import { type Range, smoothRange } from '@/lib/auto-range';
import { viridisColor } from '@/lib/colormap';
import { themeColor, themeFontMono } from '@/lib/theme-colors';

interface SpectrogramCanvasProps {
  data: number[][];
  /** CSS-pixel fallback width when the canvas has no layout (tests). */
  width?: number;
  /** CSS-pixel height of the plot. */
  height?: number;
}

/** Mutable draw state owned by the component (range damping + ImageData reuse). */
export interface SpectrogramDrawState {
  range: Range | null;
  imageData: ImageData | null;
}

const MAX_HZ = 55;
const FREQ_TICKS = [0, 10, 20, 30, 40, 50];
const BOTTOM_GUTTER = 18;
const RIGHT_GUTTER = 46;
const COLORBAR_WIDTH = 8;
const SECONDS_PER_ROW = 10;

function formatAge(rows: number): string {
  const seconds = rows * SECONDS_PER_ROW;
  return seconds < 60 ? `-${seconds}s` : `-${Math.round(seconds / 60)}m`;
}

/**
 * Render the spectrogram in device pixels: dB-scaled viridis heatmap with a
 * frequency axis, relative-time labels, and an annotated colorbar.
 * All dimensions are device pixels; `dpr` scales gutters/fonts.
 */
export function drawSpectrogram(
  ctx: CanvasRenderingContext2D,
  data: number[][],
  width: number,
  height: number,
  state: SpectrogramDrawState = { range: null, imageData: null },
  dpr = 1,
): SpectrogramDrawState {
  ctx.fillStyle = themeColor('bg-panel', '#15151f');
  ctx.fillRect(0, 0, width, height);
  if (data.length === 0) return state;

  const bottomGutter = Math.round(BOTTOM_GUTTER * dpr);
  const rightGutter = Math.round(RIGHT_GUTTER * dpr);
  const plotW = Math.max(1, width - rightGutter);
  const plotH = Math.max(1, height - bottomGutter);

  // Convert to dB so modes 2-8 are distinguishable (matches the PSD panel).
  const rows = data.length;
  const cols = data[0].length;
  let frameMin = Number.POSITIVE_INFINITY;
  let frameMax = Number.NEGATIVE_INFINITY;
  const dB: number[][] = data.map((row) => row.map((v) => 10 * Math.log10(Math.max(v, 1e-20))));
  for (const row of dB) {
    for (const v of row) {
      if (v < frameMin) frameMin = v;
      if (v > frameMax) frameMax = v;
    }
  }
  const range = smoothRange(state.range, frameMin, frameMax);
  const span = range.max - range.min || 1;

  // Reuse the ImageData buffer between frames (reallocate only on resize).
  const imageData =
    state.imageData && state.imageData.width === plotW && state.imageData.height === plotH
      ? state.imageData
      : ctx.createImageData(plotW, plotH);
  const px = imageData.data;
  const cellH = plotH / rows;

  for (let r = 0; r < rows; r++) {
    const y0 = Math.floor(r * cellH);
    const y1 = Math.max(y0 + 1, Math.floor((r + 1) * cellH));
    if (cols > plotW) {
      // More bins than pixel columns: take the max of each column's bin
      // range (peak-preserving) instead of point-sampling, so narrow SR
      // peaks cannot be silently dropped by decimation.
      for (let x = 0; x < plotW; x++) {
        const b0 = Math.floor((x * cols) / plotW);
        const b1 = Math.max(b0 + 1, Math.floor(((x + 1) * cols) / plotW));
        let value = Number.NEGATIVE_INFINITY;
        for (let b = b0; b < b1; b++) {
          if (dB[r][b] > value) value = dB[r][b];
        }
        const [cr, cg, cb] = viridisColor((value - range.min) / span);
        for (let y = y0; y < y1 && y < plotH; y++) {
          const i = (y * plotW + x) * 4;
          px[i] = cr;
          px[i + 1] = cg;
          px[i + 2] = cb;
          px[i + 3] = 255;
        }
      }
    } else {
      const cellW = plotW / cols;
      for (let c = 0; c < cols; c++) {
        const x0 = Math.floor(c * cellW);
        const x1 = Math.max(x0 + 1, Math.floor((c + 1) * cellW));
        const [cr, cg, cb] = viridisColor((dB[r][c] - range.min) / span);
        for (let y = y0; y < y1 && y < plotH; y++) {
          for (let x = x0; x < x1 && x < plotW; x++) {
            const i = (y * plotW + x) * 4;
            px[i] = cr;
            px[i + 1] = cg;
            px[i + 2] = cb;
            px[i + 3] = 255;
          }
        }
      }
    }
  }
  ctx.putImageData(imageData, 0, 0);

  const fontPx = Math.round(9 * dpr);
  const mono = `${fontPx}px ${themeFontMono()}`;
  const tickColor = themeColor('text-secondary', '#9aa1b2');
  const mutedColor = themeColor('text-muted', '#5d6371');

  // Frequency axis (bottom gutter).
  ctx.font = mono;
  ctx.textBaseline = 'alphabetic';
  for (const f of FREQ_TICKS) {
    const x = Math.round((f / MAX_HZ) * plotW);
    ctx.fillStyle = mutedColor;
    ctx.fillRect(x, plotH, 1, Math.round(3 * dpr));
    ctx.fillStyle = tickColor;
    ctx.textAlign = f === 0 ? 'left' : 'center';
    ctx.fillText(f === FREQ_TICKS[FREQ_TICKS.length - 1] ? `${f} Hz` : `${f}`, x, height - 4 * dpr);
  }

  // Relative-time labels (newest row is at the bottom).
  ctx.textAlign = 'left';
  ctx.fillStyle = tickColor;
  ctx.fillText(formatAge(rows), 4 * dpr, 10 * dpr);
  ctx.fillText('now', 4 * dpr, plotH - 5 * dpr);

  // Colorbar (right gutter) annotated with the displayed dB range.
  const barX = plotW + Math.round(6 * dpr);
  const barW = Math.round(COLORBAR_WIDTH * dpr);
  for (let y = 0; y < plotH; y++) {
    const [cr, cg, cb] = viridisColor(1 - y / plotH);
    ctx.fillStyle = `rgb(${cr}, ${cg}, ${cb})`;
    ctx.fillRect(barX, y, barW, 1);
  }
  ctx.fillStyle = tickColor;
  ctx.fillText(`${Math.round(range.max)}`, barX + barW + 3 * dpr, 10 * dpr);
  ctx.fillText(`${Math.round(range.min)}`, barX + barW + 3 * dpr, plotH - 2 * dpr);
  ctx.fillStyle = mutedColor;
  ctx.fillText('dB', barX + barW + 3 * dpr, Math.round(plotH / 2));

  return { range, imageData };
}

export function SpectrogramCanvas({ data, width = 800, height = 600 }: SpectrogramCanvasProps) {
  const ref = useRef<HTMLCanvasElement>(null);
  const stateRef = useRef<SpectrogramDrawState>({ range: null, imageData: null });

  const render = useCallback(() => {
    const canvas = ref.current;
    if (!canvas) return;
    const ctx = canvas.getContext('2d');
    if (!ctx) return;
    // Size the backing store from layout and devicePixelRatio so the
    // heatmap is crisp on HiDPI displays and re-rasterizes on resize.
    const dpr = window.devicePixelRatio || 1;
    const cssWidth = canvas.clientWidth || width;
    canvas.width = Math.round(cssWidth * dpr);
    canvas.height = Math.round(height * dpr);
    stateRef.current = drawSpectrogram(
      ctx,
      data,
      canvas.width,
      canvas.height,
      stateRef.current,
      dpr,
    );
  }, [data, width, height]);

  useEffect(() => {
    render();
  }, [render]);

  useEffect(() => {
    const canvas = ref.current;
    if (!canvas || typeof ResizeObserver === 'undefined') return;
    const observer = new ResizeObserver(() => render());
    observer.observe(canvas);
    return () => observer.disconnect();
  }, [render]);

  if (data.length === 0) {
    return (
      <EmptyState
        data-testid="spectrogram-empty"
        label="Waiting for data..."
        hint="Spectrogram fills as stations report"
      />
    );
  }

  return (
    <canvas
      ref={ref}
      role="img"
      aria-label={`Spectrogram: ${data.length} time rows by ${data[0].length} frequency bins, 0 to ${MAX_HZ} Hz`}
      data-testid="spectrogram-canvas"
      className="block w-full"
      style={{ height: `${height}px` }}
    />
  );
}
