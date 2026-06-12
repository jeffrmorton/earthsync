/** Build the data-stream WebSocket URL for the current page location. */
export function wsUrl(location: { protocol: string; host: string }): string {
  const protocol = location.protocol === 'https:' ? 'wss:' : 'ws:';
  return `${protocol}//${location.host}/ws/data`;
}
