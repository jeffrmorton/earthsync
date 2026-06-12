import type { ReactNode } from 'react';

interface PanelProps {
  /** Panel title; strings get the standard uppercase chrome. */
  title: ReactNode;
  /** Optional right-aligned meta readout (mono). */
  meta?: ReactNode;
  children: ReactNode;
  /** Canvas-filling panels set this false for a p-0 body. */
  padded?: boolean;
  className?: string;
}

/** Standard panel chrome shared across the product family. */
export function Panel({ title, meta, children, padded = true, className = '' }: PanelProps) {
  return (
    <section className={`bg-bg-panel border border-border rounded-lg ${className}`.trim()}>
      <header className="flex items-center justify-between px-4 py-2.5 border-b border-border">
        <h2 className="text-[11px] font-semibold uppercase tracking-wider text-text-secondary">
          {title}
        </h2>
        {meta != null && (
          <span className="font-mono tabular-nums text-[11px] text-text-muted">{meta}</span>
        )}
      </header>
      <div className={padded ? 'p-4' : ''}>{children}</div>
    </section>
  );
}
