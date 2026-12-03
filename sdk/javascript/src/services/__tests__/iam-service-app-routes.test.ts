/**
 * The app secret rotation call must post to the route the server registers
 * (pkg/webservice/v1/rest/iam/router.go: /tenants/{tenant}/apps/{id}/rotate);
 * a /rotate-secret path answers 404 on a real server.
 */
import { describe, it, expect, vi } from 'vitest';
import { IAMService } from '../iam-service.js';
import type { ApiClient } from '../../client/api-client.js';

function createMockApiClient(): ApiClient {
  return {
    get: vi.fn(),
    post: vi.fn().mockResolvedValue({ success: true, data: {} }),
    put: vi.fn(),
    patch: vi.fn(),
    delete: vi.fn(),
    head: vi.fn(),
    options: vi.fn(),
    fetch: vi.fn(),
    baseUrl: 'https://api.example.com',
  } as unknown as ApiClient;
}

describe('IAMService app routes', () => {
  it('rotateAppSecret posts to the server-registered /rotate route', async () => {
    const client = createMockApiClient();
    const service = new IAMService(client);
    await service.rotateAppSecret('tenant-1', 'app-1');
    expect(client.post).toHaveBeenCalledTimes(1);
    expect(client.post).toHaveBeenCalledWith(
      expect.stringMatching(/\/v1\/iam\/tenants\/tenant-1\/apps\/app-1\/rotate$/),
      {}
    );
    expect(client.post).not.toHaveBeenCalledWith(expect.stringContaining('rotate-secret'), expect.anything());
  });

  it('rotateAppSecret returns the server snake_case credential under the documented camelCase fields', async () => {
    const client = createMockApiClient();
    vi.mocked(client.post).mockResolvedValue({
      success: true,
      data: { client_id: 'app-1', name: 'svc', client_secret: 's3cr3t', timestamp: '2026-12-03T00:00:00Z' },
    });
    const service = new IAMService(client);
    const res = await service.rotateAppSecret('tenant-1', 'app-1');
    expect(res.success).toBe(true);
    expect(res.data).toEqual({
      clientId: 'app-1',
      name: 'svc',
      clientSecret: 's3cr3t',
      timestamp: '2026-12-03T00:00:00Z',
    });
  });

  it('rotateAppSecret passes a refusal through unchanged', async () => {
    const client = createMockApiClient();
    const refusal = { success: false, error: { code: 'forbidden', message: 'no' } };
    vi.mocked(client.post).mockResolvedValue(refusal);
    const service = new IAMService(client);
    expect(await service.rotateAppSecret('tenant-1', 'app-1')).toEqual(refusal);
  });
});
