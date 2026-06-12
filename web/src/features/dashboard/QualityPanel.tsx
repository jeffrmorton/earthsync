import { FlagChip } from '@/components/ui/FlagChip';
import { chiSquaredQuality, TONE_TEXT_CLASS } from '@/lib/quality-tones';

interface QualityPanelProps {
  noiseFloor: { median: number; std: number } | null;
  qualityFlags: string[];
  algorithmVersion: string;
  calibrationStatus: string;
  sampleRateHz: number;
  peakCount: number;
  lorentzianConverged?: boolean;
  chiSquared?: number | null;
}

export function QualityPanel({
  noiseFloor,
  qualityFlags,
  algorithmVersion,
  calibrationStatus,
  sampleRateHz,
  peakCount,
  lorentzianConverged,
  chiSquared,
}: QualityPanelProps) {
  return (
    <div className="space-y-3 text-sm" data-testid="quality-panel">
      <div className="space-y-1">
        <div className="flex justify-between">
          <span className="text-text-secondary">Peaks</span>
          <span className="font-mono tabular-nums text-text-primary">{peakCount}</span>
        </div>
        <div className="flex justify-between">
          <span className="text-text-secondary">Sample Rate</span>
          <span className="font-mono tabular-nums text-text-primary">{sampleRateHz} Hz</span>
        </div>
        <div className="flex justify-between">
          <span className="text-text-secondary">Calibration</span>
          <span className={calibrationStatus === 'calibrated' ? 'text-success' : 'text-warning'}>
            {calibrationStatus}
          </span>
        </div>
        <div className="flex justify-between">
          <span className="text-text-secondary">Algorithm</span>
          <span className="font-mono tabular-nums text-text-primary">{algorithmVersion}</span>
        </div>
        {lorentzianConverged !== undefined && (
          <div className="flex justify-between" data-testid="lorentzian-status">
            <span className="text-text-secondary">Lorentzian Fit</span>
            <span className={lorentzianConverged ? 'text-success' : 'text-danger'}>
              {lorentzianConverged ? 'Converged' : 'Failed'}
            </span>
          </div>
        )}
        {chiSquared != null && (
          <div className="flex justify-between" data-testid="chi-squared">
            <span className="text-text-secondary">Chi²/dof</span>
            <span
              className={`font-mono tabular-nums ${TONE_TEXT_CLASS[chiSquaredQuality(chiSquared)]}`}
            >
              {chiSquared.toFixed(2)}
              <span className="sr-only"> ({chiSquaredQuality(chiSquared)} fit)</span>
            </span>
          </div>
        )}
      </div>

      {noiseFloor && (
        <div className="space-y-1">
          <h3 className="text-[11px] font-semibold uppercase tracking-wider text-text-secondary">
            Noise Floor
          </h3>
          <div className="flex justify-between">
            <span className="text-text-secondary">Median</span>
            <span className="font-mono tabular-nums text-text-primary">
              {noiseFloor.median.toExponential(2)}
            </span>
          </div>
          <div className="flex justify-between">
            <span className="text-text-secondary">Std</span>
            <span className="font-mono tabular-nums text-text-primary">
              {noiseFloor.std.toExponential(2)}
            </span>
          </div>
        </div>
      )}

      {qualityFlags.length > 0 && (
        <div className="space-y-1">
          <h3 className="text-[11px] font-semibold uppercase tracking-wider text-text-secondary">
            Flags
          </h3>
          <div className="flex flex-wrap gap-1">
            {qualityFlags.map((flag) => (
              <FlagChip key={flag} flag={flag} />
            ))}
          </div>
        </div>
      )}

      {qualityFlags.length === 0 && <div className="text-xs text-success">No quality issues</div>}
    </div>
  );
}
