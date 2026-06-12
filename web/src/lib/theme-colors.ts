/**
 * Shared design-token access for canvas/WebGL code.
 *
 * Canvas 2D and WebGL props cannot use Tailwind utility classes, so drawing
 * code resolves the same `@theme` custom properties the DOM chrome uses.
 * jsdom returns '' for unknown custom properties, so every reader takes a
 * fallback that mirrors src/index.css — tests run without a real stylesheet.
 */

/** Resolve a `--color-<name>` token from the root element, or the fallback. */
export function themeColor(name: string, fallback: string): string {
  const value = getComputedStyle(document.documentElement)
    .getPropertyValue(`--color-${name}`)
    .trim();
  return value || fallback;
}

/** Resolve a `--font-<name>` token from the root element, or the fallback. */
export function themeFont(name: string, fallback: string): string {
  const value = getComputedStyle(document.documentElement)
    .getPropertyValue(`--font-${name}`)
    .trim();
  return value || fallback;
}

/** The product-family mono stack (JetBrains Mono). */
export function themeFontMono(): string {
  return themeFont('mono', "'JetBrains Mono', ui-monospace, monospace");
}

/** The product-family sans stack (Inter). */
export function themeFontSans(): string {
  return themeFont('sans', "'Inter', system-ui, sans-serif");
}

/**
 * Apply an alpha to a 6-digit hex color. Non-hex inputs (e.g. an rgb()/rgba()
 * value already resolved from a token) are returned unchanged.
 */
export function hexToRgba(hex: string, alpha: number): string {
  const match = /^#([0-9a-f]{6})$/i.exec(hex.trim());
  if (!match) return hex;
  const n = Number.parseInt(match[1], 16);
  const r = (n >> 16) & 255;
  const g = (n >> 8) & 255;
  const b = n & 255;
  return `rgba(${r}, ${g}, ${b}, ${alpha})`;
}
