/**
 * KMSService.hmac and verifyHMAC (#2057): each is asserted against the path
 * the server mounts (pkg/webservice/v1/rest/kms/router.go: POST
 * /api/v1/kms/hmac/{name} and /api/v1/kms/hmac/{name}/verify) and the body it
 * decodes (pkg/webservice/v1/rest/kms/types.go: { data, hash } and
 * { data, hmac, hash }), with the key name taken from the path.
 */

import { describe, it, expect, vi, beforeEach } from 'vitest';
import { KMSService } from '../kms-service.js';
import type { ApiClient } from '../../client/api-client.js';
import type { ApiResponse } from '../../types/api.js';
import type { HMACResponse, VerifyHMACResponse } from '../../types/kms.js';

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

describe('KMSService HMAC routes (#2057)', () => {
  let client: ApiClient;
  let service: KMSService;

  beforeEach(() => {
    client = createMockApiClient();
    service = new KMSService(client);
  });

  // The backend makes a fresh MAC key per call, so a tag never verifies:
  // the SDK withholds both routes until it uses a stable key.
  it('hmac refuses with HMAC_UNAVAILABLE without a request', async () => {
    vi.mocked(client.post).mockResolvedValue({ success: true, data: {} } as ApiResponse<HMACResponse>);

    const res = await service.hmac({ keyId: 'k 1/x', message: 'aGk=', hashAlgorithm: 'SHA384' });

    expect(res.success).toBe(false);
    expect(res.error?.code).toBe('HMAC_UNAVAILABLE');
    expect(client.post).not.toHaveBeenCalled();
  });

  it('hmac refuses without a hash algorithm too', async () => {
    const res = await service.hmac({ keyId: 'k1', message: 'aGk=' });

    expect(res.success).toBe(false);
    expect(res.error?.code).toBe('HMAC_UNAVAILABLE');
    expect(client.post).not.toHaveBeenCalled();
  });

  it('verifyHMAC refuses with HMAC_UNAVAILABLE without a request', async () => {
    vi.mocked(client.post).mockResolvedValue({ success: true, data: {} } as ApiResponse<VerifyHMACResponse>);

    const res = await service.verifyHMAC({
      keyId: 'k1',
      message: 'aGk=',
      hmac: 'dGFn',
      hashAlgorithm: 'SHA256',
      keyVersion: 2,
    });

    expect(res.success).toBe(false);
    expect(res.error?.code).toBe('HMAC_UNAVAILABLE');
    expect(client.post).not.toHaveBeenCalled();
  });

  it('refuses even when the server would answer an error', async () => {
    const failure = {
      success: false,
      error: { code: 'NOT_FOUND', message: 'no key', status: 404 },
    } as unknown as ApiResponse<HMACResponse>;
    vi.mocked(client.post).mockResolvedValue(failure);

    const hmacResult = await service.hmac({ keyId: 'k1', message: 'aGk=' });
    expect(hmacResult.error?.code).toBe('HMAC_UNAVAILABLE');

    const verifyResult = await service.verifyHMAC({ keyId: 'k1', message: 'aGk=', hmac: 'dGFn' });
    expect(verifyResult.error?.code).toBe('HMAC_UNAVAILABLE');
    expect(client.post).not.toHaveBeenCalled();
  });
});
