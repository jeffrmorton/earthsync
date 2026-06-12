import { describe, expect, it } from 'vitest';
import { appendCapped } from './append-capped';

describe('appendCapped', () => {
  it('appends below the cap', () => {
    expect(appendCapped([1, 2], 3, 5)).toEqual([1, 2, 3]);
  });

  it('drops the oldest item at the cap', () => {
    expect(appendCapped([1, 2, 3], 4, 3)).toEqual([2, 3, 4]);
  });

  it('does not mutate the input array', () => {
    const input = [1, 2, 3];
    appendCapped(input, 4, 3);
    expect(input).toEqual([1, 2, 3]);
  });

  it('handles an empty input', () => {
    expect(appendCapped<number>([], 1, 3)).toEqual([1]);
  });
});
