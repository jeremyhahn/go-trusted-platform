/**
 * Wire tests for IAMService.validatePolicy and IAMService.testPolicy.
 *
 * The server decodes ValidatePolicyRequest as {tenant_id, spec_yaml} and
 * TestPolicyRequest as {tenant_id, subject_id, roles, groups, action,
 * resource, context, attributes} (pkg/webservice/v1/rest/iam/types.go). The
 * API client does no case conversion, so the SDK must send snake_case keys.
 */

import { describe, it, expect, vi, beforeEach } from 'vitest';
import {
  IAMService,
  MissingPolicyNameError,
  MISSING_POLICY_DECISION,
  MISSING_POLICY_NAME,
} from '../iam-service.js';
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

describe('IAMService policy validate/test wire', () => {
  let mockClient: ApiClient;
  let service: IAMService;

  beforeEach(() => {
    mockClient = createMockApiClient();
    vi.mocked(mockClient.post).mockResolvedValue({ success: true, data: {} });
    service = new IAMService(mockClient);
  });

  it('validatePolicy posts {tenant_id, spec_yaml}', async () => {
    await service.validatePolicy({ tenantId: 't1', specYaml: 'a: b' });
    expect(mockClient.post).toHaveBeenCalledTimes(1);
    expect(mockClient.post).toHaveBeenCalledWith('/v1/iam/tenants/t1/policies/validate', {
      tenant_id: 't1',
      spec_yaml: 'a: b',
    });
  });

  it('validatePolicy encodes the tenant in the path', async () => {
    await service.validatePolicy({ tenantId: 't/1', specYaml: 'a: b' });
    expect(mockClient.post).toHaveBeenCalledWith('/v1/iam/tenants/t%2F1/policies/validate', {
      tenant_id: 't/1',
      spec_yaml: 'a: b',
    });
  });

  it('testPolicy posts the snake_case test request', async () => {
    await service.testPolicy({
      tenantId: 't1',
      policyName: 'read-only',
      subjectId: 'u1',
      roles: ['r'],
      groups: ['g'],
      action: 'read',
      resource: '/x',
      context: { k: 'v' },
      attributes: { a: 'b' },
    });
    expect(mockClient.post).toHaveBeenCalledTimes(1);
    expect(mockClient.post).toHaveBeenCalledWith('/v1/iam/tenants/t1/policies/test', {
      tenant_id: 't1',
      policy_name: 'read-only',
      subject_id: 'u1',
      roles: ['r'],
      groups: ['g'],
      action: 'read',
      resource: '/x',
      context: { k: 'v' },
      attributes: { a: 'b' },
    });
  });

  it('testPolicy answers a request without a policy name with an ApiResponse error and posts nothing', async () => {
    for (const policyName of ['', '   ']) {
      const res = await service.testPolicy({ tenantId: 't1', policyName, subjectId: 'u1', action: 'read', resource: '/x' });
      expect(res.success).toBe(false);
      expect(res.data).toBeUndefined();
      expect(res.error?.code).toBe(MISSING_POLICY_NAME);
      expect(res.error?.message).toBe(new MissingPolicyNameError().message);
    }
    expect(mockClient.post).not.toHaveBeenCalled();
  });

  it('testPolicy answers a response without a decision with an ApiResponse error, never allowed:false', async () => {
    for (const data of [{}, { matched_policy: 'read-only' }, { allowed: 'yes' }, { allowed: null }]) {
      vi.mocked(mockClient.post).mockResolvedValue({ success: true, data });
      const res = await service.testPolicy({
        tenantId: 't1', policyName: 'read-only', subjectId: 'u1', action: 'read', resource: '/x',
      });
      expect(res.success).toBe(false);
      expect(res.data).toBeUndefined();
      expect(res.error?.code).toBe(MISSING_POLICY_DECISION);
    }
  });

  it('testPolicy keeps an explicit deny', async () => {
    vi.mocked(mockClient.post).mockResolvedValue({ success: true, data: { allowed: false } });
    const res = await service.testPolicy({
      tenantId: 't1', policyName: 'read-only', subjectId: 'u1', action: 'read', resource: '/x',
    });
    expect(res.success).toBe(true);
    expect(res.data).toEqual({ allowed: false, timestamp: '' });
  });

  it("testPolicy normalizes the server's snake_case decision", async () => {
    vi.mocked(mockClient.post).mockResolvedValue({
      success: true,
      data: { allowed: true, matched_policy: 'read-only', matched_rule: 'read', evaluation_time_ns: 42 },
    });
    const res = await service.testPolicy({
      tenantId: 't1', policyName: 'read-only', subjectId: 'u1', action: 'read', resource: '/x',
    });
    expect(res.data).toEqual({
      allowed: true, matchedPolicy: 'read-only', matchedRule: 'read', evaluationTimeNs: 42, timestamp: '',
    });
  });
});
