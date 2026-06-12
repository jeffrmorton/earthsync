/**
 * Quality-threshold classification helpers.
 *
 * Keeping the thresholds in pure functions (instead of nested ternaries in
 * className template literals) makes them directly unit-testable and keeps
 * the color semantics defined in one place.
 */

export type QualityTone = 'good' | 'marginal' | 'poor';

/** SNR classification: >= 10 dB good, >= 3 dB marginal, else poor. */
export function snrQuality(snr: number): QualityTone {
  if (snr >= 10) return 'good';
  if (snr >= 3) return 'marginal';
  return 'poor';
}

/** Reduced chi-squared classification: < 2 good, < 5 marginal, else poor. */
export function chiSquaredQuality(chiSquared: number): QualityTone {
  if (chiSquared < 2) return 'good';
  if (chiSquared < 5) return 'marginal';
  return 'poor';
}

/** Tailwind text-color class for a quality tone. */
export const TONE_TEXT_CLASS: Record<QualityTone, string> = {
  good: 'text-success',
  marginal: 'text-warning',
  poor: 'text-danger',
};
