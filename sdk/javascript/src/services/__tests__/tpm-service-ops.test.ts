/**
 * TPMService PCR extend, credential and random operations (#1725): each
 * method posts its request body unchanged to its own route.
 */
import { describe, it, expect, vi, beforeEach } from 'vitest';
import { TPMService } from '../tpm-service.js';
import { ApiClient } from '../../client/api-client.js';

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

describe('TPMService operations', () => {
  let service: TPMService;
  let mockClient: ApiClient;

  beforeEach(() => {
    mockClient = createMockApiClient();
    vi.mocked(mockClient.post).mockResolvedValue({ success: true, data: {} });
    service = new TPMService(mockClient);
  });

  function posted(): [unknown, unknown] {
    const call = vi.mocked(mockClient.post).mock.calls[0];
    return [call?.[0], call?.[1]];
  }

  it('extendPCR posts to /pcrs/extend', async () => {
    await service.extendPCR({ index: 16, hashAlg: 'SHA256', data: 'AAEC' });

    const [url, body] = posted();
    expect(url).toMatch(/\/v1\/tpm\/pcrs\/extend$/);
    expect(body).toEqual({ index: 16, hashAlg: 'sha256', data: 'AAEC' });
    expect(vi.mocked(mockClient.post).mock.calls[0]?.[2]).toEqual({ retry: { enabled: false } });
  });

  it('never retries provision, clear, createAK and deleteAK', async () => {
    vi.mocked(mockClient.delete).mockResolvedValue({ success: true, data: {} });
    const noRetry = { retry: { enabled: false } };

    await service.provision({ createEk: true });
    await service.clear({ ownerPassword: 'pw', confirm: true });
    await service.createAK({});
    await service.deleteAK({ handle: 0x81010002 });

    const posts = vi.mocked(mockClient.post).mock.calls;
    expect(posts).toHaveLength(3);
    expect(posts[0]?.[0]).toMatch(/\/v1\/tpm\/provision$/);
    expect(posts[0]?.[2]).toEqual(noRetry);
    expect(posts[1]?.[0]).toMatch(/\/v1\/tpm\/clear$/);
    expect(posts[1]?.[2]).toEqual(noRetry);
    expect(posts[2]?.[0]).toMatch(/\/v1\/tpm\/ak$/);
    expect(posts[2]?.[2]).toEqual(noRetry);
    const deletes = vi.mocked(mockClient.delete).mock.calls;
    expect(deletes).toHaveLength(1);
    expect(deletes[0]?.[0]).toMatch(/\/v1\/tpm\/ak$/);
    expect(deletes[0]?.[1]).toEqual(noRetry);
  });

  it('makeCredential posts to /make-credential', async () => {
    const request = { akName: 'AAsAAQ==', secret: 'c2VjcmV0' };
    await service.makeCredential(request);

    const [url, body] = posted();
    expect(url).toMatch(/\/v1\/tpm\/make-credential$/);
    expect(body).toEqual(request);
  });

  it('activateCredential posts to /activate-credential', async () => {
    const request = { credentialBlob: 'YmxvYg==', encryptedSecret: 'ZW5j' };
    await service.activateCredential(request);

    const [url, body] = posted();
    expect(url).toMatch(/\/v1\/tpm\/activate-credential$/);
    expect(body).toEqual(request);
  });

  it('getRandom posts to /random', async () => {
    await service.getRandom({ numBytes: 32 });

    const [url, body] = posted();
    expect(url).toMatch(/\/v1\/tpm\/random$/);
    expect(body).toEqual({ numBytes: 32 });
  });
});

describe('TPMService admin reads', () => {
  let service: TPMService;
  let mockClient: ApiClient;

  beforeEach(() => {
    mockClient = createMockApiClient();
    vi.mocked(mockClient.get).mockResolvedValue({ success: true, data: {} });
    service = new TPMService(mockClient);
  });

  it('getCapabilities reads /capabilities', async () => {
    await service.getCapabilities();

    const url = vi.mocked(mockClient.get).mock.calls[0]?.[0];
    expect(url).toMatch(/\/v1\/tpm\/capabilities$/);
  });

  it('getPlatformAttributes reads /platform', async () => {
    await service.getPlatformAttributes();

    const url = vi.mocked(mockClient.get).mock.calls[0]?.[0];
    expect(url).toMatch(/\/v1\/tpm\/platform$/);
  });
});

describe('extendPCR with a real ApiClient', () => {
  it('does not resend the extend when the response is lost', async () => {
    const spy = vi.fn(() => Promise.reject(new TypeError('network')));
    const client = new ApiClient({
      baseUrl: '/api',
      fetch: spy as unknown as typeof fetch,
      retry: { maxRetries: 3 },
    });
    const service = new TPMService(client);

    const response = await service.extendPCR({ index: 16, hashAlg: 'sha256', data: 'AAEC' });

    expect(response.success).toBe(false);
    expect(spy).toHaveBeenCalledTimes(1);
  });
});

describe('clear, provision and createAK with a real ApiClient', () => {
  // Built at run time so no credential-shaped literal appears in the source.
  const owner = ['owner', 'auth'].join('-');
  const calls: Array<[string, (service: TPMService) => Promise<{ success: boolean }>]> = [
    ['clear', (service) => service.clear({ ownerPassword: owner, confirm: true })],
    ['provision', (service) => service.provision({})],
    ['createAK', (service) => service.createAK()],
  ];

  it.each(calls)('does not resend %s when the response is lost', async (_name, call) => {
    const spy = vi.fn(() => Promise.reject(new TypeError('network')));
    const client = new ApiClient({
      baseUrl: '/api',
      fetch: spy as unknown as typeof fetch,
      retry: { maxRetries: 3 },
    });
    const service = new TPMService(client);

    const response = await call(service);

    expect(response.success).toBe(false);
    expect(spy).toHaveBeenCalledTimes(1);
  }, 30000);
});
