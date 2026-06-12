import { describe, expect, it } from 'vitest';
import { chiSquaredQuality, snrQuality, TONE_TEXT_CLASS } from './quality-tones';

describe('snrQuality', () => {
  it('classifies >= 10 dB as good (boundary included)', () => {
    expect(snrQuality(10)).toBe('good');
    expect(snrQuality(15.5)).toBe('good');
  });

  it('classifies 3-10 dB as marginal (boundary included)', () => {
    expect(snrQuality(3)).toBe('marginal');
    expect(snrQuality(9.99)).toBe('marginal');
  });

  it('classifies < 3 dB as poor', () => {
    expect(snrQuality(2.99)).toBe('poor');
    expect(snrQuality(-5)).toBe('poor');
  });
});

describe('chiSquaredQuality', () => {
  it('classifies < 2 as good', () => {
    expect(chiSquaredQuality(1.99)).toBe('good');
    expect(chiSquaredQuality(0)).toBe('good');
  });

  it('classifies 2-5 as marginal (lower boundary included)', () => {
    expect(chiSquaredQuality(2)).toBe('marginal');
    expect(chiSquaredQuality(4.99)).toBe('marginal');
  });

  it('classifies >= 5 as poor', () => {
    expect(chiSquaredQuality(5)).toBe('poor');
    expect(chiSquaredQuality(100)).toBe('poor');
  });
});

describe('TONE_TEXT_CLASS', () => {
  it('maps tones to the semantic text colors', () => {
    expect(TONE_TEXT_CLASS.good).toBe('text-success');
    expect(TONE_TEXT_CLASS.marginal).toBe('text-warning');
    expect(TONE_TEXT_CLASS.poor).toBe('text-danger');
  });
});
