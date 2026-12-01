// Turns a server answer into the reason a control is unavailable.
// Only 501 (not implemented) and 503 (backend not configured) count: an
// embedded deployment without the backend answers that way, so the page
// holds the control off with the server's own words. Any other failure is
// an ordinary error and returns undefined.

const UNAVAILABLE_STATUSES = new Set([501, 503]);

function field(err: unknown, key: 'status' | 'message'): unknown {
  if (typeof err !== 'object' || err === null) return undefined;
  return (err as Record<string, unknown>)[key];
}

/** The message carried by an Error or an SDK `{ status, message }` error. */
export function errorMessage(err: unknown, fallback = 'Unknown error'): string {
  const message = field(err, 'message');
  return typeof message === 'string' && message !== '' ? message : fallback;
}

/** "message (HTTP status)" for a 501/503 answer, otherwise undefined. */
export function backendUnavailableReason(err: unknown): string | undefined {
  const status = field(err, 'status');
  if (typeof status !== 'number' || !UNAVAILABLE_STATUSES.has(status)) return undefined;
  return `${errorMessage(err, 'The server backend is unavailable')} (HTTP ${status})`;
}
