/** Compact relative-time formatting for station freshness readouts. */
export function formatRelativeTime(timestamp: number, now: number): string {
  const seconds = Math.round(Math.max(0, now - timestamp) / 1000);
  if (seconds < 60) return `${seconds}s ago`;
  const minutes = Math.floor(seconds / 60);
  if (minutes < 60) return `${minutes}m ago`;
  const hours = Math.floor(minutes / 60);
  if (hours < 24) return `${hours}h ago`;
  return `${Math.floor(hours / 24)}d ago`;
}
