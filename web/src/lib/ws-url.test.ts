import { describe, expect, it } from 'vitest';
import { wsUrl } from './ws-url';

describe('wsUrl', () => {
  it('uses ws: for http pages', () => {
    expect(wsUrl({ protocol: 'http:', host: 'localhost:3080' })).toBe(
      'ws://localhost:3080/ws/data',
    );
  });

  it('uses wss: for https pages', () => {
    expect(wsUrl({ protocol: 'https:', host: 'earthsync.example' })).toBe(
      'wss://earthsync.example/ws/data',
    );
  });
});
