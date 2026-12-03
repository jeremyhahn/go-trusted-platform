// Turns a server answer into the reason a control is unavailable.
// Only 501 (not implemented) and the structured 503 for a backend that is
// not configured (reason SERVICE_NOT_CONFIGURED) count: an embedded
// deployment without the backend answers that way, so the page holds the
// control off with the server's own words. A bare 503 is a transient outage
// of a live service and, like any other failure, an ordinary error: it
// returns undefined.
import { isServiceNotConfigured } from 'trusted-platform-sdk';

function field(err: unknown, key: 'status' | 'message'): unknown {
  if (typeof err !== 'object' || err === null) return undefined;
  return (err as Record<string, unknown>)[key];
}

/** The message carried by an Error or an SDK `{ status, message }` error. */
export function errorMessage(err: unknown, fallback = 'Unknown error'): string {
  const message = field(err, 'message');
  return typeof message === 'string' && message !== '' ? message : fallback;
}

/** "message (HTTP status)" for a 501 or not-configured 503, otherwise undefined. */
export function backendUnavailableReason(err: unknown): string | undefined {
  const status = field(err, 'status');
  if (status !== 501 && !isServiceNotConfigured(err)) return undefined;
  return `${errorMessage(err, 'The server backend is unavailable')} (HTTP ${status})`;
}
