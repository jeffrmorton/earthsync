import { afterEach, describe, expect, it } from 'vitest';
import { hexToRgba, themeColor, themeFont, themeFontMono, themeFontSans } from './theme-colors';

const root = document.documentElement;

afterEach(() => {
  root.style.removeProperty('--color-success');
  root.style.removeProperty('--font-mono');
});

describe('themeColor', () => {
  it('returns the fallback when the token is not defined (jsdom default)', () => {
    expect(themeColor('success', '#4ade80')).toBe('#4ade80');
  });

  it('returns the resolved token value when defined', () => {
    root.style.setProperty('--color-success', '#123456');
    expect(themeColor('success', '#4ade80')).toBe('#123456');
  });

  it('trims whitespace from resolved values', () => {
    root.style.setProperty('--color-success', '  #abcdef  ');
    expect(themeColor('success', '#4ade80')).toBe('#abcdef');
  });
});

describe('themeFont', () => {
  it('returns the fallback when the token is not defined', () => {
    expect(themeFont('mono', 'monospace')).toBe('monospace');
  });

  it('returns the resolved token value when defined', () => {
    root.style.setProperty('--font-mono', "'Fira Code', monospace");
    expect(themeFont('mono', 'monospace')).toBe("'Fira Code', monospace");
  });
});

describe('themeFontMono / themeFontSans', () => {
  it('default to the product-family stacks', () => {
    expect(themeFontMono()).toBe("'JetBrains Mono', ui-monospace, monospace");
    expect(themeFontSans()).toBe("'Inter', system-ui, sans-serif");
  });

  it('themeFontMono reads the token when defined', () => {
    root.style.setProperty('--font-mono', 'Menlo, monospace');
    expect(themeFontMono()).toBe('Menlo, monospace');
  });
});

describe('hexToRgba', () => {
  it('converts a 6-digit hex to rgba with alpha', () => {
    expect(hexToRgba('#4ade80', 0.35)).toBe('rgba(74, 222, 128, 0.35)');
  });

  it('handles uppercase hex', () => {
    expect(hexToRgba('#FBBF24', 0.5)).toBe('rgba(251, 191, 36, 0.5)');
  });

  it('trims whitespace before parsing', () => {
    expect(hexToRgba('  #f87171 ', 1)).toBe('rgba(248, 113, 113, 1)');
  });

  it('returns non-hex values unchanged', () => {
    expect(hexToRgba('rgb(1, 2, 3)', 0.5)).toBe('rgb(1, 2, 3)');
  });

  it('returns short-hex values unchanged', () => {
    expect(hexToRgba('#fff', 0.5)).toBe('#fff');
  });
});
