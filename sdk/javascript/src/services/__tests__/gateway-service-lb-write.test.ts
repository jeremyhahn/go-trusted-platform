/**
 * Unit tests for the GatewayService datapath writes (#2052).
 *
 * The web service serves them under `/api/v1/sdn/gateway`, admin only:
 * `POST /lb/vips` (AddVIP), `DELETE /lb/vips/{protocol}/{address}/{port}`
 * (RemoveVIP), `PUT /lb/vips/{protocol}/{address}/{port}/backends`
 * (SetVIPBackends) and `POST /perf/flows` (GetPerfFlows). Each is sent once:
 * a lost response must not replay a switch reprogram (#2179 Codex).
 */

import { describe, it, expect, vi, beforeEach } from 'vitest';
import { GatewayService } from '../gateway-service.js';
import type { ApiClient } from '../../client/api-client.js';
import type { LBBackend, LBVIPKey } from '../../types/gateway.js';

const NO_RETRY = { retry: { enabled: false } };

function createMockApiClient(): ApiClient {
  return {
    get: vi.fn(),
    post: vi.fn(),
    put: vi.fn(),
    patch: vi.fn(),
    delete: vi.fn(),
    head: vi.fn(),
    options: vi.fn(),
    fetch: vi.fn(),
    baseUrl: 'https://api.example.com',
  } as unknown as ApiClient;
}

describe('GatewayService datapath writes are never retried', () => {
  let service: GatewayService;
  let mockClient: ApiClient;

  const backend: LBBackend = { address: '192.0.2.21', port: 8443 };
  const key: LBVIPKey = { address: '192.0.2.10', port: 443, protocol: 'tcp' };
  const failed = { success: false, error: { code: 'X', message: 'x' } };

  beforeEach(() => {
    mockClient = createMockApiClient();
    service = new GatewayService(mockClient);
  });

  it('addVIP posts once', async () => {
    vi.mocked(mockClient.post).mockResolvedValue(failed);
    await service.addVIP({ ...key, backends: [backend] });
    expect(mockClient.post).toHaveBeenCalledTimes(1);
    expect(mockClient.post).toHaveBeenCalledWith(
      '/v1/sdn/gateway/lb/vips',
      { ...key, backends: [backend] },
      NO_RETRY
    );
  });

  it('removeVIP deletes once', async () => {
    vi.mocked(mockClient.delete).mockResolvedValue(failed);
    await service.removeVIP(key);
    expect(mockClient.delete).toHaveBeenCalledTimes(1);
    expect(mockClient.delete).toHaveBeenCalledWith('/v1/sdn/gateway/lb/vips/tcp/192.0.2.10/443', NO_RETRY);
  });

  it('setVIPBackends puts once', async () => {
    vi.mocked(mockClient.put).mockResolvedValue(failed);
    await service.setVIPBackends(key, [backend]);
    expect(mockClient.put).toHaveBeenCalledTimes(1);
    expect(mockClient.put).toHaveBeenCalledWith(
      '/v1/sdn/gateway/lb/vips/tcp/192.0.2.10/443/backends',
      { backends: [backend] },
      NO_RETRY
    );
  });

  it('getPerfFlows posts once', async () => {
    vi.mocked(mockClient.post).mockResolvedValue(failed);
    await service.getPerfFlows({ count: 10, batch: true });
    expect(mockClient.post).toHaveBeenCalledTimes(1);
    expect(mockClient.post).toHaveBeenCalledWith('/v1/sdn/gateway/perf/flows', { count: 10, batch: true }, NO_RETRY);
  });
});
