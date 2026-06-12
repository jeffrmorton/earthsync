import { describe, expect, it } from 'vitest';
import { formatRelativeTime } from './format-time';

const NOW = 1_750_000_000_000;

describe('formatRelativeTime', () => {
  it('formats sub-minute ages in seconds', () => {
    expect(formatRelativeTime(NOW - 12_000, NOW)).toBe('12s ago');
    expect(formatRelativeTime(NOW, NOW)).toBe('0s ago');
  });

  it('clamps future timestamps to zero', () => {
    expect(formatRelativeTime(NOW + 5000, NOW)).toBe('0s ago');
  });

  it('formats minute ages', () => {
    expect(formatRelativeTime(NOW - 90_000, NOW)).toBe('1m ago');
    expect(formatRelativeTime(NOW - 59 * 60_000, NOW)).toBe('59m ago');
  });

  it('formats hour ages', () => {
    expect(formatRelativeTime(NOW - 2 * 3_600_000, NOW)).toBe('2h ago');
    expect(formatRelativeTime(NOW - 23 * 3_600_000, NOW)).toBe('23h ago');
  });

  it('formats day ages', () => {
    expect(formatRelativeTime(NOW - 26 * 3_600_000, NOW)).toBe('1d ago');
    expect(formatRelativeTime(NOW - 72 * 3_600_000, NOW)).toBe('3d ago');
  });
});
