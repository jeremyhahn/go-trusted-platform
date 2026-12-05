'use client';

/**
 * useTenantBarrier reads and drives a tenant's barrier. The SDK has no barrier
 * methods on main yet, so the hook goes through the platform API client on the
 * paths the server serves: GET /v1/tenants/{id}/barrier and
 * POST /v1/tenants/{id}/barrier/init|unseal|seal (#2067). Each call answers the
 * SDK's ApiResponse `{ success, data?, error? }`. A per-tenant barrier
 * initializes with the operator's passphrase and takes no Shamir split: the
 * server refuses a threshold or share count and an empty passphrase, so init
 * sends only `{ passphrase }`. The passphrase is never stored.
 */

import { useMemo } from 'react';
import { usePlatformClient } from 'trusted-platform-sdk';
import { textToBase64 } from './use-vtpm-runtime';

export interface TenantBarrierStatus {
  tenantId?: string;
  sealed?: boolean;
  initialized?: boolean;
  strategy?: string;
  hardwareBacked?: boolean;
  /** The tenant's isolation type; only barrier, volume and raft tenants have a barrier. */
  isolation?: string;
}

export function useTenantBarrier() {
  const client = usePlatformClient();
  return useMemo(() => {
    const api = client.getApiClient();
    const base = (id: string) => `/v1/tenants/${encodeURIComponent(id)}/barrier`;
    // The barrier POSTs change state: a replay after a lost response could
    // initialize, unseal or seal a second time, so they are never retried.
    const noRetry = { retry: { enabled: false } };
    return {
      getStatus: (id: string) => api.get<{ barrierStatus?: TenantBarrierStatus }>(base(id)),
      init: (id: string, passphrase: string) => api.post(`${base(id)}/init`, { passphrase }, noRetry),
      // The unseal key is a proto bytes field: protojson wants base64, so the
      // operator's passphrase goes as the base64 of its UTF-8 bytes.
      unseal: (id: string, passphrase: string) =>
        api.post(`${base(id)}/unseal`, { key: textToBase64(passphrase) }, noRetry),
      seal: (id: string) => api.post(`${base(id)}/seal`, {}, noRetry),
    };
  }, [client]);
}
