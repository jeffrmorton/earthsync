import { act, fireEvent, render, screen, within } from '@testing-library/react';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { App } from './App';

function createMockCtx() {
  return {
    fillStyle: '',
    strokeStyle: '',
    lineWidth: 0,
    font: '',
    textAlign: 'left',
    textBaseline: 'alphabetic',
    fillRect: vi.fn(),
    fillText: vi.fn(),
    setLineDash: vi.fn(),
    beginPath: vi.fn(),
    moveTo: vi.fn(),
    lineTo: vi.fn(),
    stroke: vi.fn(),
    createImageData: vi.fn((w: number, h: number) => ({
      data: new Uint8ClampedArray(w * h * 4),
      width: w,
      height: h,
    })),
    putImageData: vi.fn(),
  } as unknown as CanvasRenderingContext2D;
}

class MockWebSocket {
  static readonly CONNECTING = 0;
  static readonly OPEN = 1;
  static readonly CLOSING = 2;
  static readonly CLOSED = 3;
  static instances: MockWebSocket[] = [];
  readyState = MockWebSocket.CONNECTING;
  url: string;
  onopen: ((ev: Event) => void) | null = null;
  onclose: ((ev: CloseEvent) => void) | null = null;
  onerror: ((ev: Event) => void) | null = null;
  onmessage: ((ev: MessageEvent) => void) | null = null;
  constructor(url: string) {
    this.url = url;
    MockWebSocket.instances.push(this);
  }
  close = vi.fn();
  send = vi.fn();
}

function lastSocket(): MockWebSocket {
  return MockWebSocket.instances[MockWebSocket.instances.length - 1];
}

function sendMessage(payload: unknown) {
  act(() => {
    lastSocket().onmessage?.({
      data: typeof payload === 'string' ? payload : JSON.stringify(payload),
    } as MessageEvent);
  });
}

const fullPayload = {
  station_id: 'sim1',
  spectrogram: [1e-12, 1e-10, 1e-11],
  detected_peaks: [
    { freq: 7.83, amp: 0.5, q_factor: 3.5, snr: 12.1, freq_err: 0.02, amp_err: 0.01, q_err: 0.3 },
    { freq: 14.3, amp: 0.3 },
  ],
  lorentzian_fit: {
    modes: [{ freq: 7.83, amp: 0.34, q_factor: 3.5 }],
    background: { slope: 0.0, intercept: 0.01 },
    converged: true,
    chi_squared: 1.42,
    degrees_of_freedom: 1090,
  },
  transient_info: { type: 'broadband', details: 'Q-burst detected' },
  location: { lat: 37.0, lon: -3.4 },
  noise_floor: { median: 0.01, std: 0.005 },
  algorithm_version: '0.1.1',
  calibration_status: 'calibrated',
  quality_flags: ['clipping'],
  sample_rate_hz: 256,
};

const minimalPayload = {
  station_id: 'sim2',
  spectrogram: [1, 2, 3],
  transient_info: { type: 'none' },
};

describe('App', () => {
  const OriginalWebSocket = globalThis.WebSocket;

  beforeEach(() => {
    vi.useFakeTimers();
    MockWebSocket.instances = [];
    globalThis.WebSocket = MockWebSocket as unknown as typeof WebSocket;
    HTMLCanvasElement.prototype.getContext = vi.fn(() => createMockCtx()) as never;
  });

  afterEach(() => {
    globalThis.WebSocket = OriginalWebSocket;
    vi.useRealTimers();
  });

  it('renders the shell: header, sidebar, dashboard', () => {
    render(<App />);
    expect(screen.getByTestId('header')).toBeDefined();
    expect(screen.getByTestId('sidebar')).toBeDefined();
    expect(screen.getByTestId('dashboard-layout')).toBeDefined();
    expect(screen.getByTestId('header').textContent).toContain('EarthSync');
  });

  it('shows disconnected status and 0 stations by default', () => {
    render(<App />);
    expect(screen.getByTestId('header').textContent).toContain('Disconnected');
    expect(screen.getByTestId('header').textContent).toContain('0 stations');
  });

  it('connects to /ws/data and reports connected on open', () => {
    render(<App />);
    expect(lastSocket().url).toContain('/ws/data');
    act(() => lastSocket().onopen?.(new Event('open')));
    expect(screen.getByTestId('header').textContent).toContain('Connected');
  });

  it('processes a full payload: station, peaks, fit, and meta', () => {
    render(<App />);
    sendMessage(fullPayload);
    expect(screen.getByTestId('header').textContent).toContain('1 station');
    expect(screen.getByTestId('sidebar').textContent).toContain('sim1');
    // First station is auto-selected, so its peaks render.
    expect(screen.getByTestId('peak-trends').textContent).toContain('7.83');
    expect(screen.getByTestId('quality-panel')).toBeDefined();
    expect(screen.getByTestId('lorentzian-status').textContent).toContain('Converged');
  });

  it('applies defaults for missing optional payload fields', () => {
    render(<App />);
    sendMessage(minimalPayload);
    fireEvent.click(screen.getByText('Stations'));
    const page = screen.getByTestId('stations-page');
    expect(page.textContent).toContain('sim2');
    expect(page.textContent).toContain('0.00°, 0.00°');
    expect(page.textContent).toContain('256 Hz');
    expect(page.textContent).toContain('uncalibrated');
  });

  it('ignores payloads without a station id', () => {
    render(<App />);
    sendMessage({ spectrogram: [1, 2, 3] });
    expect(screen.getByTestId('header').textContent).toContain('0 stations');
  });

  it('ignores invalid JSON payloads', () => {
    render(<App />);
    sendMessage('not json{');
    expect(screen.getByTestId('header').textContent).toContain('0 stations');
  });

  it('shows the Q-burst indicator and dismisses it after 5s', () => {
    render(<App />);
    sendMessage(fullPayload);
    expect(screen.getByTestId('qburst-indicator').textContent).toContain('sim1');
    act(() => vi.advanceTimersByTime(5000));
    expect(screen.queryByTestId('qburst-indicator')).toBeNull();
  });

  it('extends the Q-burst dismissal when a second burst arrives', () => {
    render(<App />);
    sendMessage(fullPayload);
    act(() => vi.advanceTimersByTime(3000));
    sendMessage({ ...fullPayload, transient_info: { type: 'broadband', details: '' } });
    // The first burst's timer must not dismiss the new banner early.
    act(() => vi.advanceTimersByTime(3000));
    expect(screen.getByTestId('qburst-indicator')).toBeDefined();
    act(() => vi.advanceTimersByTime(2000));
    expect(screen.queryByTestId('qburst-indicator')).toBeNull();
  });

  it('does not raise a Q-burst for type none or missing transient info', () => {
    render(<App />);
    sendMessage(minimalPayload);
    sendMessage({ station_id: 'sim3', spectrogram: [1] });
    expect(screen.queryByTestId('qburst-indicator')).toBeNull();
  });

  it('selects the first station and keeps psd updates gated by selection', () => {
    render(<App />);
    sendMessage(fullPayload);
    // sim1 auto-selected.
    const sidebar = screen.getByTestId('sidebar');
    const sim1Button = within(sidebar).getByText('sim1').closest('button');
    expect(sim1Button?.getAttribute('aria-pressed')).toBe('true');
    // A second station arrives; selection must not change.
    sendMessage(minimalPayload);
    expect(sim1Button?.getAttribute('aria-pressed')).toBe('true');
    // Selected-station updates still flow.
    sendMessage(fullPayload);
    expect(screen.getByTestId('header').textContent).toContain('2 stations');
  });

  it('switches the dashboard data when another station is selected', () => {
    render(<App />);
    sendMessage(fullPayload);
    sendMessage(minimalPayload);
    const sidebar = screen.getByTestId('sidebar');
    fireEvent.click(within(sidebar).getByText('sim2'));
    expect(within(sidebar).getByText('sim2').closest('button')?.getAttribute('aria-pressed')).toBe(
      'true',
    );
    // sim2 has no peaks, so the peaks panel shows its empty state.
    expect(screen.getByTestId('peak-trends-empty')).toBeDefined();
    // No socket teardown happened because of the selection change.
    expect(MockWebSocket.instances).toHaveLength(1);
  });

  it('navigates between Signals, Stations, and Settings pages', () => {
    render(<App />);
    fireEvent.click(screen.getByText('Stations'));
    expect(screen.getByTestId('stations-page')).toBeDefined();
    expect(screen.queryByTestId('dashboard-layout')).toBeNull();
    fireEvent.click(screen.getByText('Settings'));
    expect(screen.getByTestId('settings-page')).toBeDefined();
    fireEvent.click(screen.getByText('Signals'));
    expect(screen.getByTestId('dashboard-layout')).toBeDefined();
  });

  it('shows the stations empty state on the Stations page', () => {
    render(<App />);
    fireEvent.click(screen.getByText('Stations'));
    expect(screen.getByTestId('stations-empty')).toBeDefined();
  });

  it('reconnects 3s after an unexpected close', () => {
    render(<App />);
    act(() => lastSocket().onclose?.(new CloseEvent('close')));
    expect(screen.getByTestId('header').textContent).toContain('Disconnected');
    expect(MockWebSocket.instances).toHaveLength(1);
    act(() => vi.advanceTimersByTime(3000));
    expect(MockWebSocket.instances).toHaveLength(2);
  });

  it('closes the socket on error', () => {
    render(<App />);
    act(() => lastSocket().onerror?.(new Event('error')));
    expect(lastSocket().close).toHaveBeenCalled();
  });

  it('does not reconnect after unmount (disposed guard)', () => {
    const { unmount } = render(<App />);
    const socket = lastSocket();
    unmount();
    expect(socket.close).toHaveBeenCalled();
    act(() => socket.onclose?.(new CloseEvent('close')));
    act(() => vi.advanceTimersByTime(10_000));
    expect(MockWebSocket.instances).toHaveLength(1);
  });

  it('decays station liveness over time without new traffic', () => {
    render(<App />);
    sendMessage(fullPayload);
    const sidebar = screen.getByTestId('sidebar');
    const dot = () =>
      within(sidebar)
        .getByText('sim1')
        .closest('button')
        ?.querySelector('[data-testid="status-dot"]');
    expect(dot()?.className).toContain('bg-success');
    act(() => vi.advanceTimersByTime(40_000));
    expect(dot()?.className).toContain('bg-danger');
  });
});
