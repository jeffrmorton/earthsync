import { describe, expect, it } from 'vitest';
import { pick } from './pick';

describe('pick', () => {
  it('returns null when the key is null', () => {
    expect(pick({ a: 1 }, null)).toBeNull();
  });

  it('returns the value when the key exists', () => {
    expect(pick({ a: 1 }, 'a')).toBe(1);
  });

  it('returns null when the key is missing', () => {
    expect(pick({ a: 1 }, 'b')).toBeNull();
  });
});
