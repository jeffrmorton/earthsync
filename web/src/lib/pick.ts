/** Look up a nullable key in a record, returning null for misses. */
export function pick<T>(map: Record<string, T>, key: string | null): T | null {
  if (!key) return null;
  return map[key] ?? null;
}
