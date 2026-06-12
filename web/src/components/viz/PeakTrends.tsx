import { EmptyState } from '@/components/ui/EmptyState';
import { snrQuality, TONE_TEXT_CLASS } from '@/lib/quality-tones';
import { srModeIndex } from '@/lib/sr-modes';

interface PeakTrendsProps {
  peaks: Array<{
    freq: number;
    amp: number;
    qFactor: number | null;
    snr: number | null;
    freqErr: number | null;
    ampErr: number | null;
    qErr: number | null;
  }>;
}

/** Per-peak instrument readouts, chipped by nearest SR mode. */
export function PeakTrends({ peaks }: PeakTrendsProps) {
  if (peaks.length === 0) {
    return (
      <EmptyState
        data-testid="peak-trends-empty"
        label="No peaks detected"
        hint="Peaks appear as SR modes are resolved"
      />
    );
  }
  return (
    <div className="space-y-1.5 font-mono text-xs tabular-nums" data-testid="peak-trends">
      {peaks.map((p) => {
        const mode = srModeIndex(p.freq);
        return (
          <div
            key={`peak-${p.freq}-${p.amp}`}
            className="space-y-0.5 rounded-md bg-bg-raised px-2.5 py-1.5"
          >
            <div className="flex items-center justify-between gap-2">
              <span className="flex items-center gap-1.5">
                <span
                  aria-hidden="true"
                  data-testid="sr-mode-chip"
                  className="h-2 w-2 shrink-0 rounded-sm"
                  style={{ backgroundColor: `var(--color-sr-mode${mode + 1})` }}
                />
                <span className="text-text-secondary">M{mode + 1}</span>
                <span className="text-text-primary">
                  {p.freq.toFixed(2)}
                  {p.freqErr != null ? ` ±${p.freqErr.toFixed(2)}` : ''} Hz
                </span>
              </span>
              {p.snr != null && (
                <span className={TONE_TEXT_CLASS[snrQuality(p.snr)]}>
                  SNR {p.snr.toFixed(1)} dB
                  <span className="sr-only"> ({snrQuality(p.snr)})</span>
                </span>
              )}
            </div>
            <div className="flex gap-3 text-text-secondary">
              <span>
                A {p.amp.toFixed(3)}
                {p.ampErr != null ? ` ±${p.ampErr.toFixed(3)}` : ''}
              </span>
              {p.qFactor != null && (
                <span>
                  Q {p.qFactor.toFixed(1)}
                  {p.qErr != null ? ` ±${p.qErr.toFixed(1)}` : ''}
                </span>
              )}
            </div>
          </div>
        );
      })}
    </div>
  );
}
