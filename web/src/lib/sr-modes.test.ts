import { afterEach, describe, expect, it } from 'vitest';
import {
  SCHUMANN_FREQUENCIES,
  SR_MODE_FALLBACK_COLORS,
  srModeColor,
  srModeIndex,
} from './sr-modes';

describe('SCHUMANN_FREQUENCIES', () => {
  it('lists the eight canonical SR modes', () => {
    expect(SCHUMANN_FREQUENCIES).toHaveLength(8);
    expect(SCHUMANN_FREQUENCIES[0]).toBe(7.83);
    expect(SCHUMANN_FREQUENCIES[7]).toBe(51.0);
  });

  it('has a fallback color per mode', () => {
    expect(SR_MODE_FALLBACK_COLORS).toHaveLength(SCHUMANN_FREQUENCIES.length);
  });
});

describe('srModeIndex', () => {
  it('matches exact mode frequencies', () => {
    SCHUMANN_FREQUENCIES.forEach((f, i) => {
      expect(srModeIndex(f)).toBe(i);
    });
  });

  it('matches nearby frequencies to the nearest mode', () => {
    expect(srModeIndex(7.5)).toBe(0);
    expect(srModeIndex(14.0)).toBe(1);
    expect(srModeIndex(21.2)).toBe(2);
    expect(srModeIndex(52.7)).toBe(7);
  });

  it('clamps out-of-band frequencies to the closest end mode', () => {
    expect(srModeIndex(0)).toBe(0);
    expect(srModeIndex(100)).toBe(7);
  });
});

describe('srModeColor', () => {
  afterEach(() => {
    document.documentElement.style.removeProperty('--color-sr-mode3');
  });

  it('falls back to the palette mirror when tokens are undefined', () => {
    expect(srModeColor(0)).toBe('#4a9eff');
    expect(srModeColor(7)).toBe('#e879f9');
  });

  it('reads the theme token when defined', () => {
    document.documentElement.style.setProperty('--color-sr-mode3', '#010203');
    expect(srModeColor(2)).toBe('#010203');
  });
});
