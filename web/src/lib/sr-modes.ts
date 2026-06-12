import { themeColor } from './theme-colors';

/**
 * Schumann resonance mode constants shared by the PSD markers and the
 * per-mode peak chips, so both visualizations agree on mode identity/color.
 */

/** Canonical SR mode center frequencies (Hz), modes 1-8. */
export const SCHUMANN_FREQUENCIES = [7.83, 14.3, 20.8, 27.3, 33.8, 39.0, 45.0, 51.0] as const;

/** Fallbacks mirroring the --color-sr-mode1..8 tokens in index.css. */
export const SR_MODE_FALLBACK_COLORS = [
  '#4a9eff',
  '#4ade80',
  '#fbbf24',
  '#f87171',
  '#a78bfa',
  '#38bdf8',
  '#fb923c',
  '#e879f9',
] as const;

/** Index (0-based) of the SR mode nearest to a frequency. */
export function srModeIndex(freq: number): number {
  let best = 0;
  let bestDistance = Number.POSITIVE_INFINITY;
  for (let i = 0; i < SCHUMANN_FREQUENCIES.length; i++) {
    const distance = Math.abs(freq - SCHUMANN_FREQUENCIES[i]);
    if (distance < bestDistance) {
      bestDistance = distance;
      best = i;
    }
  }
  return best;
}

/** Resolved theme color for an SR mode index (0-based). */
export function srModeColor(index: number): string {
  return themeColor(`sr-mode${index + 1}`, SR_MODE_FALLBACK_COLORS[index]);
}
