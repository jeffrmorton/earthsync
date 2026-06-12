import { describe, expect, it } from 'vitest';
import type { RGB } from './colormap';
import { valueToColor, viridisColor } from './colormap';

describe('viridisColor', () => {
  it('returns the viridis dark-purple anchor at t=0', () => {
    expect(viridisColor(0)).toEqual([68, 1, 84]);
  });

  it('returns the viridis teal anchor at t=0.5', () => {
    expect(viridisColor(0.5)).toEqual([33, 145, 140]);
  });

  it('returns the viridis yellow anchor at t=1', () => {
    expect(viridisColor(1)).toEqual([253, 231, 37]);
  });

  it('clamps values below 0', () => {
    expect(viridisColor(-0.5)).toEqual(viridisColor(0));
  });

  it('clamps values above 1', () => {
    expect(viridisColor(1.5)).toEqual(viridisColor(1));
  });

  it('returns integer RGB values', () => {
    const [r, g, b] = viridisColor(0.33);
    expect(Number.isInteger(r)).toBe(true);
    expect(Number.isInteger(g)).toBe(true);
    expect(Number.isInteger(b)).toBe(true);
  });

  it('keeps all channels in 0-255 range across the ramp', () => {
    for (let i = 0; i <= 100; i++) {
      const [r, g, b] = viridisColor(i / 100);
      expect(r).toBeGreaterThanOrEqual(0);
      expect(r).toBeLessThanOrEqual(255);
      expect(g).toBeGreaterThanOrEqual(0);
      expect(g).toBeLessThanOrEqual(255);
      expect(b).toBeGreaterThanOrEqual(0);
      expect(b).toBeLessThanOrEqual(255);
    }
  });

  it('is monotonically increasing in luminance (perceptual ordering)', () => {
    // Viridis is designed so brightness increases with t.
    let prev = -1;
    for (let i = 0; i <= 255; i += 5) {
      const [r, g, b] = viridisColor(i / 255);
      const luma = 0.2126 * r + 0.7152 * g + 0.0722 * b;
      expect(luma).toBeGreaterThan(prev);
      prev = luma;
    }
  });
});

describe('valueToColor', () => {
  it('maps min value to t=0 color', () => {
    expect(valueToColor(0, 0, 100)).toEqual(viridisColor(0));
  });

  it('maps max value to t=1 color', () => {
    expect(valueToColor(100, 0, 100)).toEqual(viridisColor(1));
  });

  it('maps mid value to t=0.5 color', () => {
    expect(valueToColor(50, 0, 100)).toEqual(viridisColor(0.5));
  });

  it('handles equal min and max (division by zero guard)', () => {
    expect(valueToColor(5, 5, 5)).toEqual(viridisColor(0));
  });

  it('handles negative ranges', () => {
    expect(valueToColor(-50, -100, 0)).toEqual(viridisColor(0.5));
  });

  it('returns valid RGB type', () => {
    const result: RGB = valueToColor(25, 0, 100);
    expect(result).toHaveLength(3);
  });
});
