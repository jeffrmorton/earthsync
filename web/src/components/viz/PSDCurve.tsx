import { useCallback, useEffect, useRef } from 'react';
import { EmptyState } from '@/components/ui/EmptyState';
import { type Range, smoothRange } from '@/lib/auto-range';
import { SCHUMANN_FREQUENCIES, srModeColor } from '@/lib/sr-modes';
import { hexToRgba, themeColor, themeFontMono } from '@/lib/theme-colors';
import type { LorentzianFitData } from '@/types/websocket';

interface PSDCurveProps {
  psd: number[];
  maxHz?: number;
  /** CSS-pixel fallback width when the canvas has no layout (tests). */
  width?: number;
  /** CSS-pixel height of the plot. */
  height?: number;
  schumannFreqs?: readonly number[];
  lorentzianFit?: LorentzianFitData | null;
}

/**
 * Render the PSD curve in device pixels: per-mode SR markers, damped dB
 * scale with numeric range labels, and the Lorentzian model overlay.
 * Returns the displayed range so the caller can damp the next frame.
 */
export function drawPSD(
  ctx: CanvasRenderingContext2D,
  psd: number[],
  maxHz: number,
  width: number,
  height: number,
  schumannFreqs: readonly number[] = SCHUMANN_FREQUENCIES,
  lorentzianFit?: LorentzianFitData | null,
  prevRange: Range | null = null,
  dpr = 1,
): Range | null {
  ctx.fillStyle = themeColor('bg-panel', '#15151f');
  ctx.fillRect(0, 0, width, height);
  if (psd.length === 0) return prevRange;

  // Convert to dB with a damped scale (expand fast, contract slowly) so the
  // curve does not jump on every update.
  const dB = psd.map((v) => 10 * Math.log10(Math.max(v, 1e-20)));
  const range = smoothRange(prevRange, Math.min(...dB), Math.max(...dB));
  const span = range.max - range.min || 1;
  // Display grid is inclusive (1101 points span 0-55 Hz), so bin i sits at
  // i / (length - 1) -- the same mapping the SR markers use.
  const denom = psd.length - 1 || 1;

  const fontPx = Math.round(9 * dpr);
  ctx.font = `${fontPx}px ${themeFontMono()}`;
  ctx.textBaseline = 'alphabetic';

  // Per-mode SR markers with frequency labels.
  ctx.setLineDash([4 * dpr, 4 * dpr]);
  ctx.lineWidth = dpr;
  schumannFreqs.forEach((f, i) => {
    const x = (f / maxHz) * width;
    ctx.strokeStyle = hexToRgba(srModeColor(i), 0.35);
    ctx.beginPath();
    ctx.moveTo(x, 0);
    ctx.lineTo(x, height);
    ctx.stroke();
    ctx.fillStyle = hexToRgba(srModeColor(i), 0.8);
    ctx.textAlign = 'left';
    ctx.fillText(f.toFixed(1), x + 3 * dpr, 10 * dpr);
  });
  ctx.setLineDash([]);

  // Measured PSD curve.
  ctx.strokeStyle = themeColor('success', '#4ade80');
  ctx.lineWidth = 1.5 * dpr;
  ctx.beginPath();
  for (let i = 0; i < psd.length; i++) {
    const x = (i / denom) * width;
    const y = height - ((dB[i] - range.min) / span) * height;
    if (i === 0) ctx.moveTo(x, y);
    else ctx.lineTo(x, y);
  }
  ctx.stroke();

  // Lorentzian model overlay.
  if (lorentzianFit?.converged && lorentzianFit.modes.length > 0) {
    ctx.strokeStyle = themeColor('warning', '#fbbf24');
    ctx.lineWidth = 1.5 * dpr;
    ctx.setLineDash([4 * dpr, 4 * dpr]);
    ctx.beginPath();
    for (let i = 0; i < psd.length; i++) {
      const f = (i / denom) * maxHz;
      let model = lorentzianFit.background.slope * f + lorentzianFit.background.intercept;
      for (const mode of lorentzianFit.modes) {
        const gamma = mode.freq / (2 * mode.q_factor);
        model += mode.amp / ((f - mode.freq) ** 2 + gamma ** 2);
      }
      const modelDb = 10 * Math.log10(Math.max(model, 1e-20));
      const x = (i / denom) * width;
      const y = height - ((modelDb - range.min) / span) * height;
      if (i === 0) ctx.moveTo(x, y);
      else ctx.lineTo(x, y);
    }
    ctx.stroke();
    ctx.setLineDash([]);
  }

  // Axis range labels (x in Hz, y in dB).
  const axisColor = themeColor('text-secondary', '#9aa1b2');
  ctx.fillStyle = axisColor;
  ctx.textAlign = 'left';
  ctx.fillText('0 Hz', 4 * dpr, height - 4 * dpr);
  ctx.fillText(`${Math.round(range.max)} dB`, 4 * dpr, 22 * dpr);
  ctx.fillText(`${Math.round(range.min)} dB`, 4 * dpr, height - 14 * dpr);
  ctx.textAlign = 'right';
  ctx.fillText(`${maxHz} Hz`, width - 4 * dpr, height - 4 * dpr);

  return range;
}

export function PSDCurve({
  psd,
  maxHz = 55,
  width = 800,
  height = 200,
  schumannFreqs,
  lorentzianFit,
}: PSDCurveProps) {
  const ref = useRef<HTMLCanvasElement>(null);
  const rangeRef = useRef<Range | null>(null);

  const render = useCallback(() => {
    const canvas = ref.current;
    if (!canvas) return;
    const ctx = canvas.getContext('2d');
    if (!ctx) return;
    // HiDPI-aware backing store sized from layout (re-renders on resize).
    const dpr = window.devicePixelRatio || 1;
    const cssWidth = canvas.clientWidth || width;
    canvas.width = Math.round(cssWidth * dpr);
    canvas.height = Math.round(height * dpr);
    rangeRef.current = drawPSD(
      ctx,
      psd,
      maxHz,
      canvas.width,
      canvas.height,
      schumannFreqs,
      lorentzianFit,
      rangeRef.current,
      dpr,
    );
  }, [psd, maxHz, width, height, schumannFreqs, lorentzianFit]);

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

  if (psd.length === 0) {
    return (
      <EmptyState
        data-testid="psd-empty"
        label="Waiting for data..."
        hint="PSD updates with each station report"
      />
    );
  }

  const showFit = Boolean(lorentzianFit?.converged && lorentzianFit.modes.length > 0);
  return (
    <div data-testid="psd-curve">
      <canvas
        ref={ref}
        role="img"
        aria-label={`Power spectral density curve, 0 to ${maxHz} Hz${
          showFit ? ', with Lorentzian fit overlay' : ''
        }`}
        data-testid="psd-canvas"
        className="block w-full"
        style={{ height: `${height}px` }}
      />
      <div className="flex items-center gap-4 border-t border-border px-4 py-1.5 text-[11px] text-text-secondary">
        <span className="flex items-center gap-1.5">
          <span aria-hidden="true" className="h-0.5 w-3 rounded bg-success" />
          Measured PSD
        </span>
        {showFit && (
          <span className="flex items-center gap-1.5" data-testid="psd-legend-fit">
            <span aria-hidden="true" className="h-0.5 w-3 rounded bg-warning" />
            Lorentzian fit
          </span>
        )}
        <span className="flex items-center gap-1.5">
          <span aria-hidden="true" className="h-0.5 w-3 rounded bg-text-muted" />
          SR modes
        </span>
      </div>
    </div>
  );
}
