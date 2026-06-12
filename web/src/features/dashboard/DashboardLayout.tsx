import type { ReactNode } from 'react';

interface DashboardLayoutProps {
  spectrogram: ReactNode;
  psd: ReactNode;
  peaks: ReactNode;
  globe: ReactNode;
  quality: ReactNode;
}

/**
 * Signals-page grid: signal plots keep prominence in a wide left column
 * (spectrogram over PSD); the right third stacks globe, peak readouts,
 * and quality.
 */
export function DashboardLayout({ spectrogram, psd, peaks, globe, quality }: DashboardLayoutProps) {
  return (
    <div
      className="grid grid-cols-1 items-start gap-4 p-4 xl:grid-cols-3"
      data-testid="dashboard-layout"
    >
      <div className="space-y-4 xl:col-span-2">
        {spectrogram}
        {psd}
      </div>
      <div className="space-y-4">
        {globe}
        {peaks}
        {quality}
      </div>
    </div>
  );
}
