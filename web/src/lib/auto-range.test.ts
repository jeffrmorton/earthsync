import { describe, expect, it } from 'vitest';
import { CONTRACT_ALPHA, smoothRange } from './auto-range';

describe('smoothRange', () => {
  it('adopts the frame range directly when there is no previous range', () => {
    expect(smoothRange(null, -120, -40)).toEqual({ min: -120, max: -40 });
  });

  it('adopts the frame range when previous is undefined', () => {
    expect(smoothRange(undefined, 0, 10)).toEqual({ min: 0, max: 10 });
  });

  it('expands immediately when the frame exceeds the previous range', () => {
    const next = smoothRange({ min: -100, max: -50 }, -130, -20);
    expect(next).toEqual({ min: -130, max: -20 });
  });

  it('contracts slowly via EMA when the frame is inside the previous range', () => {
    const next = smoothRange({ min: -100, max: -50 }, -90, -60);
    expect(next.min).toBeCloseTo(-100 + (-90 - -100) * CONTRACT_ALPHA);
    expect(next.max).toBeCloseTo(-50 + (-60 - -50) * CONTRACT_ALPHA);
    expect(next.min).toBeGreaterThan(-100);
    expect(next.min).toBeLessThan(-90);
  });

  it('expands min while contracting max independently', () => {
    const next = smoothRange({ min: -100, max: -50 }, -110, -70);
    expect(next.min).toBe(-110);
    expect(next.max).toBeCloseTo(-54);
  });

  it('returns identical range when frame matches previous', () => {
    expect(smoothRange({ min: 1, max: 2 }, 1, 2)).toEqual({ min: 1, max: 2 });
  });
});
