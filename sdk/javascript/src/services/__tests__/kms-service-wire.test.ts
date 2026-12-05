/**
 * KMSService wire shapes (#2057): the crypto helpers post the server's
 * snake_case bodies (pkg/webservice/v1/rest/kms/types.go) to the routes the
 * KMS router serves (/hash, /random, /hmac/{name}, /hmac/{name}/verify,
 * /data-keys, /data-keys/wrapped, /backend/status), and map the server's
 * snake_case answers onto the SDK's camelCase response types. The API client
 * does no case conversion, so a mismatch here is a broken call.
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
  } as unknown as ApiClient;
}

/** The URL and body of the first POST the service sent. */
function posted(mockClient: ApiClient): { url: string; body: unknown } {
  const call = vi.mocked(mockClient.post).mock.calls[0];
  return { url: String(call?.[0]), body: call?.[1] };
}

function answer(mockClient: ApiClient, method: 'get' | 'post', data: unknown): void {
  vi.mocked(mockClient[method]).mockResolvedValue({ success: true, data } as never);
}

describe('KMSService crypto wire shapes', () => {
  let service: KMSService;
  let mockClient: ApiClient;

  beforeEach(() => {
    mockClient = createMockApiClient();
    answer(mockClient, 'get', {});
    answer(mockClient, 'post', {});
    service = new KMSService(mockClient);
  });

  it('hash posts { data, hash } to /v1/kms/hash and maps digest', async () => {
    answer(mockClient, 'post', { hash: 'SHA-256', digest: 'ZGlnZXN0' });
    const resp = await service.hash({ data: 'aGVsbG8=', algorithm: 'SHA256' as never });
    const { url, body } = posted(mockClient);
    expect(url.endsWith('/v1/kms/hash')).toBe(true);
    expect(body).toEqual({ data: 'aGVsbG8=', hash: 'SHA256' });
    expect(resp.data?.hash).toBe('ZGlnZXN0');
    expect(resp.data?.algorithm).toBe('SHA256');
  });

  it.each([
    ['SHA-384', 'SHA384'],
    ['SHA-512', 'SHA512'],
  ])('hash maps the server name %s to %s', async (wire, sdk) => {
    answer(mockClient, 'post', { hash: wire, digest: 'ZGlnZXN0' });
    const resp = await service.hash({ data: 'aGVsbG8=', algorithm: sdk as never });
    expect(resp.success).toBe(true);
    expect(resp.data?.algorithm).toBe(sdk);
  });

  it('hash refuses an answer naming an unknown hash algorithm', async () => {
    answer(mockClient, 'post', { hash: 'MD5', digest: 'ZGlnZXN0' });
    const resp = await service.hash({ data: 'aGVsbG8=', algorithm: 'SHA256' as never });
    expect(resp.success).toBe(false);
    expect(resp.data).toBeUndefined();
    expect(resp.error?.code).toBe('UNEXPECTED_HASH_ALGORITHM');
  });

  it.each(['SHA1', 'SHA3_256', 'SHA3_512'])(
    'hash refuses hash algorithm %s the server would replace and posts nothing',
    async (alg) => {
      const resp = await service.hash({ data: 'aGVsbG8=', algorithm: alg as never });
      expect(resp.success).toBe(false);
      expect(resp.error?.code).toBe('UNSUPPORTED_HASH_ALGORITHM');
      expect(mockClient.post).not.toHaveBeenCalled();
    },
  );

  it('hash refuses an answer naming another algorithm than the one asked', async () => {
    answer(mockClient, 'post', { hash: 'SHA-256', digest: 'ZGlnZXN0' });
    const resp = await service.hash({ data: 'aGVsbG8=', algorithm: 'SHA384' as never });
    expect(resp.success).toBe(false);
    expect(resp.data).toBeUndefined();
    expect(resp.error?.code).toBe('UNEXPECTED_HASH_ALGORITHM');
  });

  it.each(['SHA1', 'SHA3_256', 'SHA3_512'])(
    'hmac and verifyHMAC refuse hash algorithm %s the server would replace and post nothing',
    async (alg) => {
      const mac = await service.hmac({ keyId: 'k', message: 'bXNn', hashAlgorithm: alg as never });
      const ver = await service.verifyHMAC({ keyId: 'k', message: 'bXNn', hmac: 'bWFj', hashAlgorithm: alg as never });
      expect(mac.success).toBe(false);
      expect(mac.error?.code).toBe('UNSUPPORTED_HASH_ALGORITHM');
      expect(ver.success).toBe(false);
      expect(ver.error?.code).toBe('UNSUPPORTED_HASH_ALGORITHM');
      expect(mockClient.post).not.toHaveBeenCalled();
    },
  );

  it('hmac with no hash algorithm reports the server default SHA256', async () => {
    answer(mockClient, 'post', { key_id: 'k', hmac: 'bWFj' });
    const resp = await service.hmac({ keyId: 'k', message: 'bXNn' });
    expect(resp.data?.hashAlgorithm).toBe('SHA256');
  });

  it('verifyHMAC refuses an explicit key version and posts nothing', async () => {
    const resp = await service.verifyHMAC({ keyId: 'k1', message: 'bXNn', hmac: 'bWFj', keyVersion: 2 });
    expect(resp.success).toBe(false);
    expect(resp.error?.code).toBe('UNSUPPORTED_KEY_VERSION');
    expect(mockClient.post).not.toHaveBeenCalled();
  });

  it('verifyHMAC reports key version 0', async () => {
    answer(mockClient, 'post', { valid: true });
    const resp = await service.verifyHMAC({ keyId: 'k1', message: 'bXNn', hmac: 'bWFj' });
    expect(resp.data?.keyVersion).toBe(0);
  });

  it('hmac posts { data } to /v1/kms/hmac/<keyId> and maps key_id and hmac', async () => {
    answer(mockClient, 'post', { key_id: 'mac key', hmac: 'bWFj' });
    const resp = await service.hmac({ keyId: 'mac key', message: 'bXNn' });
    const { url, body } = posted(mockClient);
    expect(url.endsWith('/v1/kms/hmac/mac%20key')).toBe(true);
    expect(body).toEqual({ data: 'bXNn' });
    expect(resp.data?.keyId).toBe('mac key');
    expect(resp.data?.hmac).toBe('bWFj');
  });

  it('hmac sends the hash algorithm as hash', async () => {
    await service.hmac({ keyId: 'k', message: 'bXNn', hashAlgorithm: 'SHA512' as never });
    expect(posted(mockClient).body).toEqual({ data: 'bXNn', hash: 'SHA512' });
  });

  // The pinned go-quicbaas (v0.12.0-alpha) computes an HMAC only with SHA256
  // or SHA512, so SHA384 is refused before the wire.
  it('hmac and verifyHMAC refuse SHA384 before the wire', async () => {
    const mac = await service.hmac({ keyId: 'k', message: 'bXNn', hashAlgorithm: 'SHA384' as never });
    const ver = await service.verifyHMAC({ keyId: 'k', message: 'bXNn', hmac: 'bWFj', hashAlgorithm: 'SHA384' as never });
    expect(mac.success).toBe(false);
    expect(mac.error?.code).toBe('UNSUPPORTED_HASH_ALGORITHM');
    expect(ver.success).toBe(false);
    expect(ver.error?.code).toBe('UNSUPPORTED_HASH_ALGORITHM');
    expect(mockClient.post).not.toHaveBeenCalled();
  });

  it('verifyHMAC posts { data, hmac } to /v1/kms/hmac/<keyId>/verify and maps valid', async () => {
    answer(mockClient, 'post', { valid: true });
    const resp = await service.verifyHMAC({ keyId: 'k1', message: 'bXNn', hmac: 'bWFj' });
    const { url, body } = posted(mockClient);
    expect(url.endsWith('/v1/kms/hmac/k1/verify')).toBe(true);
    expect(body).toEqual({ data: 'bXNn', hmac: 'bWFj' });
    expect(resp.data?.valid).toBe(true);
    expect(resp.data?.keyId).toBe('k1');
  });

  it('generateRandom posts { num_bytes } to /v1/kms/random and maps bytes', async () => {
    answer(mockClient, 'post', { bytes: 'AAEC' });
    const resp = await service.generateRandom({ numBytes: 3 });
    const { url, body } = posted(mockClient);
    expect(url.endsWith('/v1/kms/random')).toBe(true);
    expect(body).toEqual({ num_bytes: 3 });
    expect(resp.data?.randomBytes).toBe('AAEC');
  });

  it('generateRandom maps the daemon listener random_bytes', async () => {
    answer(mockClient, 'post', { random_bytes: 'AAEC' });
    const resp = await service.generateRandom({ numBytes: 3 });
    expect(resp.success).toBe(true);
    expect(resp.data?.randomBytes).toBe('AAEC');
  });

  it('generateRandom refuses an answer with no random bytes', async () => {
    answer(mockClient, 'post', {});
    const resp = await service.generateRandom({ numBytes: 3 });
    expect(resp.success).toBe(false);
    expect(resp.data).toBeUndefined();
    expect(resp.error?.code).toBe('MISSING_RANDOM_BYTES');
  });

  it('generateDataKey posts { key_id } to /v1/kms/data-keys and maps both keys', async () => {
    answer(mockClient, 'post', { key_id: 'kek', plaintext_key: 'cGxhaW4=', encrypted_key: 'ZW5j' });
    const resp = await service.generateDataKey({ keyId: 'kek' });
    const { url, body } = posted(mockClient);
    expect(url.endsWith('/v1/kms/data-keys')).toBe(true);
    expect(body).toEqual({ key_id: 'kek' });
    expect(resp.data?.keyId).toBe('kek');
    expect(resp.data?.plaintextKey).toBe('cGxhaW4=');
    expect(resp.data?.encryptedKey).toBe('ZW5j');
  });

  it('generateDataKey sends algorithm and key_size when given', async () => {
    await service.generateDataKey({ keyId: 'kek', algorithm: 'AES256' as never, keySize: 256 });
    expect(posted(mockClient).body).toEqual({ key_id: 'kek', algorithm: 'AES256', key_size: 256 });
  });

  it('generateDataKey refuses a nonempty context and sends no request', async () => {
    const resp = await service.generateDataKey({ keyId: 'kek', context: 'Y3R4' });
    expect(resp.success).toBe(false);
    expect(resp.error?.code).toBe('UNSUPPORTED_CONTEXT');
    expect(mockClient.post).not.toHaveBeenCalled();
  });

  it('generateDataKey treats an empty context as unset', async () => {
    answer(mockClient, 'post', { key_id: 'kek', plaintext_key: 'cGxhaW4=', encrypted_key: 'ZW5j' });
    const resp = await service.generateDataKey({ keyId: 'kek', context: '' });
    expect(resp.success).toBe(true);
    expect(posted(mockClient).body).toEqual({ key_id: 'kek' });
  });

  it('generateWrappedDataKey refuses a nonempty context and sends no request', async () => {
    const resp = await service.generateWrappedDataKey({ wrappingKeyId: 'wk', context: 'Y3R4' });
    expect(resp.success).toBe(false);
    expect(resp.error?.code).toBe('UNSUPPORTED_CONTEXT');
    expect(mockClient.post).not.toHaveBeenCalled();
  });

  it('generateWrappedDataKey treats an empty context as unset', async () => {
    answer(mockClient, 'post', { wrapping_key_id: 'wk', wrapped_key: 'd3JhcA==' });
    const resp = await service.generateWrappedDataKey({ wrappingKeyId: 'wk', context: '' });
    expect(resp.success).toBe(true);
    expect(posted(mockClient).body).toEqual({ wrapping_key_id: 'wk' });
  });

  it('generateWrappedDataKey posts to /v1/kms/data-keys/wrapped and maps wrapped_key', async () => {
    answer(mockClient, 'post', { wrapping_key_id: 'wk', wrapped_key: 'd3JhcA==' });
    const resp = await service.generateWrappedDataKey({ wrappingKeyId: 'wk', keyAlgorithm: 'AES256' as never, keySize: 256 });
    const { url, body } = posted(mockClient);
    expect(url.endsWith('/v1/kms/data-keys/wrapped')).toBe(true);
    expect(body).toEqual({ wrapping_key_id: 'wk', key_algorithm: 'AES256', key_size: 256 });
    expect(resp.data?.wrappingKeyId).toBe('wk');
    expect(resp.data?.wrappedKey).toBe('d3JhcA==');
  });

  it('generateWrappedDataKey reports no wrapping algorithm the server did not return', async () => {
    answer(mockClient, 'post', { wrapping_key_id: 'wk', wrapped_key: 'd3JhcA==' });
    const resp = await service.generateWrappedDataKey({ wrappingKeyId: 'wk' });
    expect(resp.success).toBe(true);
    expect(resp.data !== undefined && 'wrappingAlgorithm' in resp.data).toBe(false);
  });

  it('generateWrappedDataKey refuses an explicit wrapping algorithm and sends no request', async () => {
    const resp = await service.generateWrappedDataKey({
      wrappingKeyId: 'wk',
      wrappingAlgorithm: 'RSA_OAEP_SHA256' as never,
    });
    expect(resp.success).toBe(false);
    expect(resp.error?.message).toMatch(/wrapping algorithm/i);
    expect(mockClient.post).not.toHaveBeenCalled();
  });

  it('getBackendStatus maps backend_type, status, device and capabilities', async () => {
    answer(mockClient, 'get', {
      backend_type: 'software',
      status: 'ready',
      device: '/dev/x',
      capabilities: { sign: true },
    });
    const resp = await service.getBackendStatus();
    expect(String(vi.mocked(mockClient.get).mock.calls[0]?.[0]).endsWith('/v1/kms/backend/status')).toBe(true);
    expect(resp.data?.backendType).toBe('software');
    expect(resp.data?.backendStatus).toBe('ready');
    expect(resp.data?.device).toBe('/dev/x');
    expect(resp.data?.capabilities).toEqual({ sign: true });
  });

  it('passes a refusal through unchanged', async () => {
    vi.mocked(mockClient.post).mockResolvedValue({ success: false, error: { code: 'x', message: 'no kms' } } as never);
    const resp = await service.hash({ data: 'aA==', algorithm: 'SHA256' as never });
    expect(resp.success).toBe(false);
    expect(resp.data).toBeUndefined();
  });

  it('getKeyVersions gets /v1/kms/keys/<keyId>/versions and maps the versions to epoch seconds', async () => {
    answer(mockClient, 'get', {
      versions: [
        {
          version: 2,
          status: 'DISABLED',
          algorithm: 'AES-256-GCM',
          created_at: '2026-01-02T03:04:05Z',
          disabled_at: '2026-01-02T03:04:05Z',
        },
        {
          version: 1,
          status: 'ENABLED',
          algorithm: 'AES-256-GCM',
          created_at: '2026-01-02T03:04:05Z',
          disabled_at: '0001-01-01T00:00:00Z',
        },
      ],
    });
    const resp = await service.getKeyVersions({ keyId: 'my key' });
    const url = String(vi.mocked(mockClient.get).mock.calls[0]?.[0]);
    expect(url.split('?')[0]?.endsWith('/v1/kms/keys/my%20key/versions')).toBe(true);
    expect(resp.data?.keyId).toBe('my key');
    expect(resp.data?.hasMore).toBe(false);
    expect(resp.data?.versions[0]).toEqual({
      version: 2,
      status: 'DISABLED',
      algorithm: 'AES_256',
      createdAt: 1767323045,
      disabledAt: 1767323045,
    });
    expect(resp.data?.versions[1]).toEqual({
      version: 1,
      status: 'ENABLED',
      algorithm: 'AES_256',
      createdAt: 1767323045,
    });
  });

  it('getKeyVersions maps the server algorithm and status spellings into the SDK types', async () => {
    const algorithms: Array<[string, string]> = [
      ['AES-256-GCM', 'AES_256'],
      ['RSA-2048', 'RSA_2048'],
      ['RSA-4096', 'RSA_4096'],
      ['ECDSA-P256', 'ECDSA_P256'],
      ['ECDSA-P384', 'ECDSA_P384'],
      ['ED25519', 'ED25519'],
      ['CHACHA20-POLY1305', 'CHACHA20_POLY1305'],
      ['UNKNOWN', 'UNSPECIFIED'],
      ['X448', 'UNSPECIFIED'],
    ];
    const statuses: Array<[string, string]> = [
      ['ENABLED', 'ENABLED'],
      ['DISABLED', 'DISABLED'],
      ['PENDING_DELETION', 'PENDING_DELETION'],
      ['DELETED', 'DELETED'],
      ['ROTATING', 'ROTATING'],
      ['COMPROMISED', 'COMPROMISED'],
      ['UNKNOWN', 'UNSPECIFIED'],
      ['SOMETHING_ELSE', 'UNSPECIFIED'],
    ];
    answer(mockClient, 'get', {
      versions: [
        ...algorithms.map(([algorithm], i) => ({ version: i + 1, status: 'ENABLED', algorithm })),
        ...statuses.map(([status], i) => ({ version: 100 + i, status, algorithm: 'AES-256-GCM' })),
      ],
    });
    const resp = await service.getKeyVersions({ keyId: 'k1' });
    const versions = resp.data?.versions ?? [];
    expect(versions.slice(0, algorithms.length).map((v) => v.algorithm)).toEqual(algorithms.map(([, want]) => want));
    expect(versions.slice(algorithms.length).map((v) => v.status)).toEqual(statuses.map(([, want]) => want));
  });

  it('getKeyVersions passes a refusal through unchanged', async () => {
    vi.mocked(mockClient.get).mockResolvedValue({ success: false, error: { code: 'x', message: 'no such key' } } as never);
    const resp = await service.getKeyVersions({ keyId: 'k1' });
    expect(resp.success).toBe(false);
    expect(resp.error?.message).toBe('no such key');
    expect(resp.data).toBeUndefined();
  });
});
