/** Append to an array, keeping only the newest `cap` items (ring buffer). */
export function appendCapped<T>(items: T[], item: T, cap: number): T[] {
  const next = [...items, item];
  return next.length > cap ? next.slice(-cap) : next;
}
