/**
 * Damped autoscaling for live plots.
 *
 * Hard per-frame min/max autoscale makes the whole plot jump whenever a
 * strong row enters or leaves the window. This smoother expands immediately
 * (new extremes are never clipped) but contracts slowly via an exponential
 * moving average, so the scale settles instead of flickering.
 */

export interface Range {
  min: number;
  max: number;
}

/** EMA factor used when the range contracts. */
export const CONTRACT_ALPHA = 0.2;

/** Combine the previous displayed range with this frame's min/max. */
export function smoothRange(prev: Range | null | undefined, min: number, max: number): Range {
  if (!prev) return { min, max };
  const nextMin = min < prev.min ? min : prev.min + (min - prev.min) * CONTRACT_ALPHA;
  const nextMax = max > prev.max ? max : prev.max + (max - prev.max) * CONTRACT_ALPHA;
  return { min: nextMin, max: nextMax };
}
