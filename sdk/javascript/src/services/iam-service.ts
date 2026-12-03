/**
 * IAM (Identity and Access Management) Service
 *
 * Provides operations for users, roles, groups, tenants, policies, and applications.
 */

import type { ApiClient } from '../client/api-client.js';
import type { Transport } from '../transport/transport.js';
import type { ApiResponse } from '../types/api.js';
import { BaseService } from './base-service.js';
import type {
  // User types
  CreateIAMUserRequest,
  ListIAMUsersRequest,
  UpdateIAMUserRequest,
  IAMUserResponse,
  ListIAMUsersResponse,
  DeleteIAMUserResponse,
  // Role types
  CreateIAMRoleRequest,
  ListIAMRolesRequest,
  UpdateIAMRoleRequest,
  AssignIAMRoleRequest,
  RevokeIAMRoleRequest,
  IAMRoleResponse,
  ListIAMRolesResponse,
  DeleteIAMRoleResponse,
  AssignIAMRoleResponse,
  RevokeIAMRoleResponse,
  // Group types
  CreateIAMGroupRequest,
  ListIAMGroupsRequest,
  UpdateIAMGroupRequest,
  AddGroupMemberRequest,
  RemoveGroupMemberRequest,
  IAMGroupResponse,
  ListIAMGroupsResponse,
  DeleteIAMGroupResponse,
  AddGroupMemberResponse,
  RemoveGroupMemberResponse,
  // Authentication types
  AuthenticateIAMRequest,
  AuthenticateIAMResponse,
  CheckIAMPermissionRequest,
  CheckIAMPermissionResponse,
  CreateIAMTokenRequest,
  CreateIAMTokenResponse,
  RevokeIAMTokenRequest,
  RevokeIAMTokenResponse,
  VerifyIAMTokenRequest,
  VerifyIAMTokenResponse,
  // Tenant types
  CreateIAMTenantRequest,
  ListIAMTenantsRequest,
  UpdateIAMTenantRequest,
  IAMTenantResponse,
  ListIAMTenantsResponse,
  DeleteIAMTenantResponse,
  // Policy types
  IAMPolicy,
  CreateIAMPolicyRequest,
  ListIAMPoliciesRequest,
  UpdateIAMPolicyRequest,
  ValidateIAMPolicyRequest,
  ValidateIAMPolicyResponse,
  TestIAMPolicyRequest,
  TestIAMPolicyResponse,
  IAMPolicyResponse,
  ListIAMPoliciesResponse,
  DeleteIAMPolicyResponse,
  // Application types
  RegisterIAMAppRequest,
  ListIAMAppsRequest,
  UpdateIAMAppRequest,
  RotateIAMAppSecretResponse,
  IAMAppResponse,
  ListIAMAppsResponse,
  DeleteIAMAppResponse,
} from '../types/iam.js';

const BASE64_RE = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;

/**
 * Returns the text a base64 policy spec encodes, or the value unchanged when
 * it is not base64 of UTF-8 text. Plain policy YAML always carries a ':' or
 * whitespace, which base64 cannot, so a plain spec is never mistaken for one.
 */
function decodePolicySpec(value: string): string {
  if (value === '' || !BASE64_RE.test(value)) {
    return value;
  }
  try {
    const binary = atob(value);
    const bytes = Uint8Array.from(binary, (c) => c.charCodeAt(0));
    const text = new TextDecoder('utf-8', { fatal: true }).decode(bytes);
    // eslint-disable-next-line no-control-regex
    return /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/.test(text) ? value : text;
  } catch {
    return value;
  }
}

/** Puts a listed policy's spec, from specYaml or spec_yaml, into specYaml as plain YAML. */
function normalizePolicySpec(policy: IAMPolicy): IAMPolicy {
  const raw = policy as IAMPolicy & { spec_yaml?: unknown };
  const spec = typeof raw.specYaml === 'string' ? raw.specYaml : raw.spec_yaml;
  if (typeof spec !== 'string') {
    return policy;
  }
  return { ...policy, specYaml: decodePolicySpec(spec) };
}

/**
 * IAM Service class
 *
 * @example
 * ```typescript
 * const client = new PlatformClient({ baseUrl: 'https://api.example.com' });
 *
 * // Create a user
 * const user = await client.iam.createUser({
 *   tenantId: 'tenant-1',
 *   email: 'user@example.com',
 *   name: 'John Doe',
 *   roles: ['admin'],
 * });
 *
 * // Check permission
 * const permission = await client.iam.checkPermission({
 *   tenantId: 'tenant-1',
 *   subjectId: user.data.user.id,
 *   action: 'read',
 *   resource: '/api/v1/secrets/*',
 * });
 * ```
 */
/**
 * Thrown by testPolicy when the request names no policy: the IAM service
 * evaluates a test case against one named policy, so the request is refused
 * before it is sent.
 */
/**
 * Thrown by rotateAppSecret when the server reports success but returns no
 * new secret. The rotation may have committed, so the old secret may no
 * longer work; the SDK does not retry, since a second POST rotates again.
 */
export class RotationSecretMissingError extends Error {
  readonly clientId: string;

  constructor(clientId: string) {
    super(
      `rotateAppSecret: the server returned no new secret for ${clientId}; the rotation may have committed, ` +
        'so the previous secret may no longer work. Not retried: check the app before rotating again.'
    );
    this.name = 'RotationSecretMissingError';
    this.clientId = clientId;
  }
}

export class MissingPolicyNameError extends Error {
  constructor() {
    super('testPolicy requires policyName: the IAM service evaluates a test case against one named policy');
    this.name = 'MissingPolicyNameError';
  }
}

export class IAMService extends BaseService {
  /**
   * Creates a new IAM service instance
   *
   * @param client - The API client to use for requests
   */
  constructor(client: Transport | ApiClient) {
    super(client, '/v1/iam');
  }

  // =========================================================================
  // User Operations
  // =========================================================================

  /**
   * Create a user
   *
   * Posts to the tenant-scoped endpoint `/iam/tenants/{tenantId}/users`
   * to match the platform's tenant-routed REST contract. The tenantId
   * field on the request body is preserved for backwards compatibility
   * with consumers that inspect the wire payload directly.
   */
  async createUser(request: CreateIAMUserRequest): Promise<ApiResponse<IAMUserResponse>> {
    return this.client.post<IAMUserResponse>(
      this.buildUrl(`/tenants/${this.encodePathSegment(request.tenantId)}/users`),
      request
    );
  }

  /**
   * Get user by ID
   */
  async getUser(tenantId: string, userId: string): Promise<ApiResponse<IAMUserResponse>> {
    return this.client.get<IAMUserResponse>(
      this.buildUrl(`/tenants/${this.encodePathSegment(tenantId)}/users/${this.encodePathSegment(userId)}`)
    );
  }

  /**
   * List users
   */
  async listUsers(request: ListIAMUsersRequest): Promise<ApiResponse<ListIAMUsersResponse>> {
    return this.client.get<ListIAMUsersResponse>(
      this.buildUrl(`/tenants/${this.encodePathSegment(request.tenantId)}/users`, {
        page: request.page,
        limit: request.pageSize,
        filters: {
          email: request.emailFilter,
          role: request.roleFilter,
          group: request.groupFilter,
        },
      })
    );
  }

  /**
   * Update a user
   */
  async updateUser(request: UpdateIAMUserRequest): Promise<ApiResponse<IAMUserResponse>> {
    return this.client.put<IAMUserResponse>(
      this.buildUrl(`/tenants/${this.encodePathSegment(request.tenantId)}/users/${this.encodePathSegment(request.userId)}`),
      request
    );
  }

  /**
   * Delete a user
   */
  async deleteUser(tenantId: string, userId: string): Promise<ApiResponse<DeleteIAMUserResponse>> {
    return this.client.delete<DeleteIAMUserResponse>(
      this.buildUrl(`/tenants/${this.encodePathSegment(tenantId)}/users/${this.encodePathSegment(userId)}`)
    );
  }

  // =========================================================================
  // Role Operations
  // =========================================================================

  /**
   * Create a role
   */
  async createRole(request: CreateIAMRoleRequest): Promise<ApiResponse<IAMRoleResponse>> {
    return this.client.post<IAMRoleResponse>(
      this.buildUrl(`/tenants/${this.encodePathSegment(request.tenantId)}/roles`),
      request
    );
  }

  /**
   * Get role by ID
   */
  async getRole(tenantId: string, roleId: string): Promise<ApiResponse<IAMRoleResponse>> {
    return this.client.get<IAMRoleResponse>(
      this.buildUrl(`/tenants/${this.encodePathSegment(tenantId)}/roles/${this.encodePathSegment(roleId)}`)
    );
  }

  /**
   * List roles
   */
  async listRoles(request: ListIAMRolesRequest): Promise<ApiResponse<ListIAMRolesResponse>> {
    return this.client.get<ListIAMRolesResponse>(
      this.buildUrl(`/tenants/${this.encodePathSegment(request.tenantId)}/roles`, {
        page: request.page,
        limit: request.pageSize,
      })
    );
  }

  /**
   * Update a role
   */
  async updateRole(request: UpdateIAMRoleRequest): Promise<ApiResponse<IAMRoleResponse>> {
    return this.client.put<IAMRoleResponse>(
      this.buildUrl(`/tenants/${this.encodePathSegment(request.tenantId)}/roles/${this.encodePathSegment(request.roleId)}`),
      request
    );
  }

  /**
   * Delete a role
   */
  async deleteRole(tenantId: string, roleId: string): Promise<ApiResponse<DeleteIAMRoleResponse>> {
    return this.client.delete<DeleteIAMRoleResponse>(
      this.buildUrl(`/tenants/${this.encodePathSegment(tenantId)}/roles/${this.encodePathSegment(roleId)}`)
    );
  }

  /**
   * Assign role to user
   */
  async assignRole(request: AssignIAMRoleRequest): Promise<ApiResponse<AssignIAMRoleResponse>> {
    return this.client.post<AssignIAMRoleResponse>(
      this.buildUrl(`/tenants/${this.encodePathSegment(request.tenantId)}/users/${this.encodePathSegment(request.userId)}/roles`),
      { roleId: request.roleId }
    );
  }

  /**
   * Revoke role from user
   */
  async revokeRole(request: RevokeIAMRoleRequest): Promise<ApiResponse<RevokeIAMRoleResponse>> {
    return this.client.delete<RevokeIAMRoleResponse>(
      this.buildUrl(`/tenants/${this.encodePathSegment(request.tenantId)}/users/${this.encodePathSegment(request.userId)}/roles/${this.encodePathSegment(request.roleId)}`)
    );
  }

  // =========================================================================
  // Group Operations
  // =========================================================================

  /**
   * Create a group
   */
  async createGroup(request: CreateIAMGroupRequest): Promise<ApiResponse<IAMGroupResponse>> {
    return this.client.post<IAMGroupResponse>(
      this.buildUrl(`/tenants/${this.encodePathSegment(request.tenantId)}/groups`),
      request
    );
  }

  /**
   * Get group by ID
   */
  async getGroup(tenantId: string, groupId: string): Promise<ApiResponse<IAMGroupResponse>> {
    return this.client.get<IAMGroupResponse>(
      this.buildUrl(`/tenants/${this.encodePathSegment(tenantId)}/groups/${this.encodePathSegment(groupId)}`)
    );
  }

  /**
   * List groups
   */
  async listGroups(request: ListIAMGroupsRequest): Promise<ApiResponse<ListIAMGroupsResponse>> {
    return this.client.get<ListIAMGroupsResponse>(
      this.buildUrl(`/tenants/${this.encodePathSegment(request.tenantId)}/groups`, {
        page: request.page,
        limit: request.pageSize,
      })
    );
  }

  /**
   * Update a group
   */
  async updateGroup(request: UpdateIAMGroupRequest): Promise<ApiResponse<IAMGroupResponse>> {
    return this.client.put<IAMGroupResponse>(
      this.buildUrl(`/tenants/${this.encodePathSegment(request.tenantId)}/groups/${this.encodePathSegment(request.groupId)}`),
      request
    );
  }

  /**
   * Delete a group
   */
  async deleteGroup(tenantId: string, groupId: string): Promise<ApiResponse<DeleteIAMGroupResponse>> {
    return this.client.delete<DeleteIAMGroupResponse>(
      this.buildUrl(`/tenants/${this.encodePathSegment(tenantId)}/groups/${this.encodePathSegment(groupId)}`)
    );
  }

  /**
   * Add member to group
   */
  async addGroupMember(request: AddGroupMemberRequest): Promise<ApiResponse<AddGroupMemberResponse>> {
    return this.client.post<AddGroupMemberResponse>(
      this.buildUrl(`/tenants/${this.encodePathSegment(request.tenantId)}/groups/${this.encodePathSegment(request.groupId)}/members`),
      { userId: request.userId }
    );
  }

  /**
   * Remove member from group
   */
  async removeGroupMember(request: RemoveGroupMemberRequest): Promise<ApiResponse<RemoveGroupMemberResponse>> {
    return this.client.delete<RemoveGroupMemberResponse>(
      this.buildUrl(`/tenants/${this.encodePathSegment(request.tenantId)}/groups/${this.encodePathSegment(request.groupId)}/members/${this.encodePathSegment(request.userId)}`)
    );
  }

  // =========================================================================
  // Authentication Operations
  // =========================================================================

  /**
   * Authenticate user
   */
  async authenticate(request: AuthenticateIAMRequest): Promise<ApiResponse<AuthenticateIAMResponse>> {
    return this.client.post<AuthenticateIAMResponse>(this.buildUrl('/auth'), request);
  }

  /**
   * Check permission
   */
  async checkPermission(request: CheckIAMPermissionRequest): Promise<ApiResponse<CheckIAMPermissionResponse>> {
    return this.client.post<CheckIAMPermissionResponse>(this.buildUrl('/auth/check'), request);
  }

  /**
   * Create token
   */
  async createToken(request: CreateIAMTokenRequest): Promise<ApiResponse<CreateIAMTokenResponse>> {
    return this.client.post<CreateIAMTokenResponse>(this.buildUrl('/auth/token'), request);
  }

  /**
   * Revoke token
   */
  async revokeToken(request: RevokeIAMTokenRequest): Promise<ApiResponse<RevokeIAMTokenResponse>> {
    return this.client.post<RevokeIAMTokenResponse>(this.buildUrl('/auth/token/revoke'), request);
  }

  /**
   * Verify token
   */
  async verifyToken(request: VerifyIAMTokenRequest): Promise<ApiResponse<VerifyIAMTokenResponse>> {
    return this.client.post<VerifyIAMTokenResponse>(this.buildUrl('/auth/token/verify'), request);
  }

  // =========================================================================
  // Tenant Operations
  // =========================================================================

  /**
   * Create a tenant
   */
  async createTenant(request: CreateIAMTenantRequest): Promise<ApiResponse<IAMTenantResponse>> {
    return this.client.post<IAMTenantResponse>(this.buildUrl('/tenants'), request);
  }

  /**
   * Get tenant by ID
   */
  async getTenant(tenantId: string): Promise<ApiResponse<IAMTenantResponse>> {
    return this.client.get<IAMTenantResponse>(
      this.buildUrl(`/tenants/${this.encodePathSegment(tenantId)}`)
    );
  }

  /**
   * List tenants
   */
  async listTenants(request?: ListIAMTenantsRequest): Promise<ApiResponse<ListIAMTenantsResponse>> {
    return this.client.get<ListIAMTenantsResponse>(this.buildUrl('/tenants', {
      page: request?.page,
      limit: request?.pageSize,
    }));
  }

  /**
   * Update a tenant
   */
  async updateTenant(request: UpdateIAMTenantRequest): Promise<ApiResponse<IAMTenantResponse>> {
    return this.client.put<IAMTenantResponse>(
      this.buildUrl(`/tenants/${this.encodePathSegment(request.tenantId)}`),
      request
    );
  }

  /**
   * Delete a tenant
   */
  async deleteTenant(tenantId: string): Promise<ApiResponse<DeleteIAMTenantResponse>> {
    return this.client.delete<DeleteIAMTenantResponse>(
      this.buildUrl(`/tenants/${this.encodePathSegment(tenantId)}`)
    );
  }

  // =========================================================================
  // Policy Operations
  // =========================================================================

  /**
   * Create a policy
   */
  async createPolicy(request: CreateIAMPolicyRequest): Promise<ApiResponse<IAMPolicyResponse>> {
    // POST /v1/iam/tenants/{tenantId}/policies: the body is the snake_case
    // CreatePolicyRequest the server decodes (spec_yaml is required).
    return this.client.post<IAMPolicyResponse>(
      this.buildUrl(`/tenants/${this.encodePathSegment(request.tenantId)}/policies`),
      {
        tenant_id: request.tenantId,
        name: request.name,
        description: request.description,
        priority: request.priority,
        spec_yaml: request.specYaml,
        labels: request.labels,
      }
    );
  }

  /**
   * Get policy by name
   */
  async getPolicy(tenantId: string, policyName: string): Promise<ApiResponse<IAMPolicyResponse>> {
    return this.client.get<IAMPolicyResponse>(
      this.buildUrl(`/tenants/${this.encodePathSegment(tenantId)}/policies/${this.encodePathSegment(policyName)}`)
    );
  }

  /**
   * List policies
   */
  async listPolicies(request: ListIAMPoliciesRequest): Promise<ApiResponse<ListIAMPoliciesResponse>> {
    const response = await this.client.get<ListIAMPoliciesResponse>(
      this.buildUrl(`/tenants/${this.encodePathSegment(request.tenantId)}/policies`, {
        page: request.page,
        limit: request.pageSize,
      })
    );
    // The list can carry each spec's bytes base64-encoded (spec_yaml or
    // specYaml); IAMPolicy.specYaml is plain YAML, so decode it here and a
    // listed spec can go straight back to createPolicy/updatePolicy.
    const data = response.data;
    if (!response.success || !data || !Array.isArray(data.policies)) {
      return response;
    }
    return { ...response, data: { ...data, policies: data.policies.map(normalizePolicySpec) } };
  }

  /**
   * Update a policy
   */
  async updatePolicy(request: UpdateIAMPolicyRequest): Promise<ApiResponse<IAMPolicyResponse>> {
    // PUT /v1/iam/tenants/{tenantId}/policies/{policyName}: the body is the
    // snake_case UpdatePolicyRequest the server decodes; the policy name
    // travels in the path only.
    return this.client.put<IAMPolicyResponse>(
      this.buildUrl(`/tenants/${this.encodePathSegment(request.tenantId)}/policies/${this.encodePathSegment(request.policyName)}`),
      {
        tenant_id: request.tenantId,
        description: request.description,
        priority: request.priority,
        spec_yaml: request.specYaml,
        labels: request.labels,
      }
    );
  }

  /**
   * Delete a policy
   */
  async deletePolicy(tenantId: string, policyName: string): Promise<ApiResponse<DeleteIAMPolicyResponse>> {
    return this.client.delete<DeleteIAMPolicyResponse>(
      this.buildUrl(`/tenants/${this.encodePathSegment(tenantId)}/policies/${this.encodePathSegment(policyName)}`)
    );
  }

  /**
   * Validate a policy: POST /v1/iam/tenants/{tenant}/policies/validate with
   * the snake_case body the server decodes ({tenant_id, spec_yaml}).
   */
  async validatePolicy(request: ValidateIAMPolicyRequest): Promise<ApiResponse<ValidateIAMPolicyResponse>> {
    return this.client.post<ValidateIAMPolicyResponse>(
      this.buildUrl(`/tenants/${this.encodePathSegment(request.tenantId)}/policies/validate`),
      { tenant_id: request.tenantId, spec_yaml: request.specYaml }
    );
  }

  /**
   * Test a policy: POST /v1/iam/tenants/{tenant}/policies/test with the
   * snake_case body the server decodes ({tenant_id, policy_name, subject_id, roles, groups,
   * action, resource, context, attributes}). Omitted optional fields stay
   * undefined and drop out of the JSON.
   */
  async testPolicy(request: TestIAMPolicyRequest): Promise<ApiResponse<TestIAMPolicyResponse>> {
    if (typeof request.policyName !== 'string' || request.policyName.trim() === '') {
      throw new MissingPolicyNameError();
    }
    const res = await this.client.post<TestIAMPolicyResponse>(
      this.buildUrl(`/tenants/${this.encodePathSegment(request.tenantId)}/policies/test`),
      {
        tenant_id: request.tenantId,
        policy_name: request.policyName,
        subject_id: request.subjectId,
        roles: request.roles,
        groups: request.groups,
        action: request.action,
        resource: request.resource,
        context: request.context,
        attributes: request.attributes,
      }
    );
    if (!res.success || !res.data) {
      return res;
    }
    // The server answers in snake_case (matched_policy, matched_rule,
    // evaluation_time_ns); callers read the camelCase fields.
    const raw = res.data as unknown as Record<string, unknown>;
    const opt = (camel: string, snake: string): string | undefined => {
      const v = raw[camel] ?? raw[snake];
      return typeof v === 'string' && v !== '' ? v : undefined;
    };
    const ns = raw.evaluationTimeNs ?? raw.evaluation_time_ns;
    const data: TestIAMPolicyResponse = {
      allowed: raw.allowed === true,
      timestamp: typeof raw.timestamp === 'string' ? raw.timestamp : '',
    };
    const matchedPolicy = opt('matchedPolicy', 'matched_policy');
    if (matchedPolicy !== undefined) {
      data.matchedPolicy = matchedPolicy;
    }
    const matchedRule = opt('matchedRule', 'matched_rule');
    if (matchedRule !== undefined) {
      data.matchedRule = matchedRule;
    }
    if (typeof ns === 'number') {
      data.evaluationTimeNs = ns;
    }
    return { ...res, data };
  }

  // =========================================================================
  // Application Operations
  // =========================================================================

  /**
   * Register an application
   */
  async registerApp(request: RegisterIAMAppRequest): Promise<ApiResponse<IAMAppResponse>> {
    return this.client.post<IAMAppResponse>(
      this.buildUrl(`/tenants/${this.encodePathSegment(request.tenantId)}/apps`),
      request
    );
  }

  /**
   * Get application by client ID
   */
  async getApp(tenantId: string, clientId: string): Promise<ApiResponse<IAMAppResponse>> {
    return this.client.get<IAMAppResponse>(
      this.buildUrl(`/tenants/${this.encodePathSegment(tenantId)}/apps/${this.encodePathSegment(clientId)}`)
    );
  }

  /**
   * List applications
   */
  async listApps(request: ListIAMAppsRequest): Promise<ApiResponse<ListIAMAppsResponse>> {
    return this.client.get<ListIAMAppsResponse>(
      this.buildUrl(`/tenants/${this.encodePathSegment(request.tenantId)}/apps`, {
        page: request.page,
        limit: request.pageSize,
      })
    );
  }

  /**
   * Update an application
   */
  async updateApp(request: UpdateIAMAppRequest): Promise<ApiResponse<IAMAppResponse>> {
    // PUT /v1/iam/tenants/{tenantId}/apps/{clientId} decodes the server's
    // snake_case UpdateAppRequest (tenant_id, name, redirect_uris, grant_types,
    // response_types, resource_prefix); the client ID travels in the path only.
    return this.client.put<IAMAppResponse>(
      this.buildUrl(`/tenants/${this.encodePathSegment(request.tenantId)}/apps/${this.encodePathSegment(request.clientId)}`),
      {
        tenant_id: request.tenantId,
        name: request.name,
        redirect_uris: request.redirectUris,
        grant_types: request.grantTypes,
        response_types: request.responseTypes,
        resource_prefix: request.resourcePrefix,
      }
    );
  }

  /**
   * Delete an application
   */
  async deleteApp(tenantId: string, clientId: string): Promise<ApiResponse<DeleteIAMAppResponse>> {
    return this.client.delete<DeleteIAMAppResponse>(
      this.buildUrl(`/tenants/${this.encodePathSegment(tenantId)}/apps/${this.encodePathSegment(clientId)}`)
    );
  }

  /**
   * Rotate application secret
   *
   * Posts to the served route `POST /v1/iam/tenants/{tenant}/apps/{id}/rotate`.
   */
  async rotateAppSecret(tenantId: string, clientId: string): Promise<ApiResponse<RotateIAMAppSecretResponse>> {
    // Rotation is not idempotent: a replayed POST would rotate again and
    // invalidate the secret the first attempt issued, so this request never
    // retries (not even on a network error after the server committed it).
    const res = await this.client.post<RotateIAMAppSecretResponse>(
      this.buildUrl(`/tenants/${this.encodePathSegment(tenantId)}/apps/${this.encodePathSegment(clientId)}/rotate`),
      {},
      { retry: { enabled: false } }
    );
    if (!res.success) {
      return res;
    }
    // The server answers in snake_case (client_id, client_secret); callers
    // read the camelCase RotateIAMAppSecretResponse fields.
    const raw = (res.data ?? {}) as unknown as Record<string, unknown>;
    const str = (camel: string, snake: string): string => {
      const v = raw[camel] ?? raw[snake];
      return typeof v === 'string' ? v : '';
    };
    // A success reply without the new secret leaves the caller with no
    // usable credential while the old one may already be revoked. Retrying
    // would rotate again, so surface it and let the caller decide.
    const clientSecret = str('clientSecret', 'client_secret');
    if (clientSecret === '') {
      throw new RotationSecretMissingError(clientId);
    }
    return {
      ...res,
      data: {
        clientId: str('clientId', 'client_id'),
        name: str('name', 'name'),
        clientSecret,
        timestamp: str('timestamp', 'timestamp'),
      },
    };
  }
}
