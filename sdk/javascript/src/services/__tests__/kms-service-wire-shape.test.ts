/**
 * The daemon answers encrypt and key-status updates in snake_case
 * ({ key_id, version, ... }); the SDK maps them onto its camelCase types.
 */
import { describe, it, expect, vi, beforeEach } from 'vitest';
import { KMSService } from '../kms-service.js';
import type { ApiClient } from '../../client/api-client.js';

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

describe('KMSService wire shapes', () => {
  let client: ApiClient;
  let service: KMSService;

  beforeEach(() => {
    client = createMockApiClient();
    service = new KMSService(client);
  });

  it('encrypt maps key_id and version onto keyId and keyVersion', async () => {
    vi.mocked(client.post).mockResolvedValue({
      success: true,
      data: { key_id: 'k1', version: 3, ciphertext: 'Y3Q=' },
    });
    const res = await service.encrypt({ keyId: 'k1', plaintext: 'cHQ=' });
    expect(res).toEqual({ success: true, data: { keyId: 'k1', keyVersion: 3, ciphertext: 'Y3Q=' } });
  });

  it('encrypt passes a failure through', async () => {
    const error = { code: 'NOT_FOUND', message: 'no key' };
    vi.mocked(client.post).mockResolvedValue({ success: false, error });
    const res = await service.encrypt({ keyId: 'k1', plaintext: 'cHQ=' });
    expect(res.success).toBe(false);
    expect(res.error).toEqual(error);
    expect(res.data).toBeUndefined();
  });

  it('encrypt sends only the fields the server takes (no keyId, no nonce)', async () => {
    vi.mocked(client.post).mockResolvedValue({ success: false });
    const request = { keyId: 'k1', plaintext: 'cHQ=', context: 'Y3R4', nonce: 'bm9u' };
    await service.encrypt(request as never);
    expect(client.post).toHaveBeenCalledWith('/v1/kms/encrypt/k1', { plaintext: 'cHQ=', context: 'Y3R4' });
  });

  it('decrypt sends no nonce', async () => {
    vi.mocked(client.post).mockResolvedValue({ success: false });
    const request = { keyId: 'k1', ciphertext: 'Y3Q=', nonce: 'bm9u' };
    await service.decrypt(request as never);
    expect(client.post).toHaveBeenCalledWith('/v1/kms/decrypt/k1', { ciphertext: 'Y3Q=' });
  });

  it('updateKeyStatus maps key_id and keeps the server status string', async () => {
    vi.mocked(client.put).mockResolvedValue({
      success: true,
      data: { key_id: 'k1', version: 2, status: 'disabled' },
    });
    const res = await service.updateKeyStatus({ keyId: 'k1', status: 'DISABLED' });
    expect(res).toEqual({ success: true, data: { keyId: 'k1', version: 2, status: 'disabled' } });
  });
});
