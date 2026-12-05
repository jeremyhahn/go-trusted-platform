/**
 * IAMService.listPolicies spec decoding (#2054).
 *
 * The list endpoint can deliver a policy's spec bytes base64-encoded
 * (spec_yaml or specYaml). IAMPolicy.specYaml is documented as plain YAML,
 * so listPolicies decodes it; a listed spec handed back to createPolicy
 * must post the same plain YAML.
 */

import { describe, it, expect, vi, beforeEach } from 'vitest';
import { IAMService } from '../iam-service.js';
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

const SPEC =
  'apiVersion: iam/v1\nkind: Policy\nspec:\n  rules:\n    - effect: allow\n      actions: ["read"]\n';
const b64 = (s: string): string => Buffer.from(s, 'utf8').toString('base64');

describe('IAMService.listPolicies spec decoding', () => {
  let mockClient: ApiClient;
  let service: IAMService;

  beforeEach(() => {
    mockClient = createMockApiClient();
    vi.mocked(mockClient.post).mockResolvedValue({ success: true, data: {} });
    service = new IAMService(mockClient);
  });

  function listing(policies: Record<string, unknown>[]) {
    vi.mocked(mockClient.get).mockResolvedValue({
      success: true,
      data: { policies, total: policies.length, timestamp: 'now' },
    });
  }

  it('decodes a base64 specYaml to plain YAML', async () => {
    listing([{ name: 'p1', tenantId: 't1', priority: 1, specYaml: b64(SPEC) }]);
    const res = await service.listPolicies({ tenantId: 't1' });
    expect(res.data?.policies[0]?.specYaml).toBe(SPEC);
  });

  it('decodes a base64 snake_case spec_yaml into specYaml', async () => {
    listing([{ name: 'p1', tenant_id: 't1', priority: 1, spec_yaml: b64(SPEC) }]);
    const res = await service.listPolicies({ tenantId: 't1' });
    expect(res.data?.policies[0]?.specYaml).toBe(SPEC);
  });

  it('leaves a plain YAML spec as it is', async () => {
    listing([
      { name: 'p1', tenantId: 't1', priority: 1, specYaml: SPEC },
      { name: 'p2', specYaml: 'a: b' },
    ]);
    const res = await service.listPolicies({ tenantId: 't1' });
    expect(res.data?.policies.map((p) => p.specYaml)).toEqual([SPEC, 'a: b']);
  });

  it('leaves base64-looking text that does not decode to text alone', async () => {
    const binary = Buffer.from([0xff, 0xfe, 0x00, 0x01]).toString('base64');
    listing([{ name: 'p1', specYaml: binary }]);
    const res = await service.listPolicies({ tenantId: 't1' });
    expect(res.data?.policies[0]?.specYaml).toBe(binary);
  });

  it('round-trips: a listed spec passed to createPolicy posts the plain YAML', async () => {
    listing([{ name: 'p1', tenantId: 't1', priority: 3, specYaml: b64(SPEC) }]);
    const res = await service.listPolicies({ tenantId: 't1' });
    const listed = res.data?.policies[0];
    if (!listed) {
      throw new Error('no policy listed');
    }
    await service.createPolicy({
      tenantId: 't1',
      name: 'p1-copy',
      priority: listed.priority,
      specYaml: listed.specYaml,
    });
    expect(mockClient.post).toHaveBeenCalledWith(
      '/v1/iam/tenants/t1/policies',
      expect.objectContaining({ spec_yaml: SPEC })
    );
  });

  it('passes a failed listing through untouched', async () => {
    vi.mocked(mockClient.get).mockResolvedValue({
      success: false,
      error: { code: 'X', message: 'boom' },
    });
    const res = await service.listPolicies({ tenantId: 't1' });
    expect(res.success).toBe(false);
  });
});
