/**
 * The PXE operator routes the Web Console reaches, as the server's capability
 * op strings ("METHOD /api/v1/pxe/..."). Every <Gated op=...> on the PXE page,
 * the device dialog and the device page takes its op from here; the Go test
 * TestOperatorRoutes_WebConsolePXEOps (pkg/webservice/v1/rest/pxe) checks
 * each one is a route the operator router registers (#2062).
 */
export const PXE_OPS = {
  start: 'POST /api/v1/pxe/start',
  stop: 'POST /api/v1/pxe/stop',
  register: 'POST /api/v1/pxe/devices',
  getDevice: 'GET /api/v1/pxe/devices/{id}',
  getByMAC: 'GET /api/v1/pxe/devices/mac/{mac}',
  remove: 'DELETE /api/v1/pxe/devices/{id}',
  updateState: 'PUT /api/v1/pxe/devices/{id}/state',
  setEnrolled: 'POST /api/v1/pxe/devices/{id}/enrolled',
  authorize: 'POST /api/v1/pxe/devices/{id}/authorize',
  quarantine: 'POST /api/v1/pxe/devices/{id}/quarantine',
  retry: 'POST /api/v1/pxe/devices/{id}/retry',
  events: 'GET /api/v1/pxe/devices/{id}/events',
} as const;

export type PXEOp = (typeof PXE_OPS)[keyof typeof PXE_OPS];

/** The server's message from a refused SDK call, thrown or returned. */
export function pxeErrorMessage(res: unknown): string {
  if (res instanceof Error) return res.message;
  const err = (res as { error?: { message?: string } | string } | undefined)?.error;
  if (typeof err === 'string') return err;
  return err?.message ?? 'Unknown error';
}
