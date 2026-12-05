/**
 * SDN (Software-Defined Networking) Service
 *
 * Provides operations for bridges, ports, flows, and VLANs.
 */

import type { ApiClient } from '../client/api-client.js';
import type { Transport } from '../transport/transport.js';
import type { ApiResponse } from '../types/api.js';
import { BaseService } from './base-service.js';
import type {
  CreateBridgeRequest,
  CreateBridgeResponse,
  DeleteBridgeResponse,
  GetBridgeResponse,
  ListBridgesRequest,
  ListBridgesResponse,
  AddPortRequest,
  AddPortResponse,
  DeletePortResponse,
  GetPortResponse,
  ListPortsRequest,
  ListPortsResponse,
  AddFlowRequest,
  AddFlowResponse,
  DeleteFlowResponse,
  ListFlowsRequest,
  ListFlowsResponse,
  FlushFlowsRequest,
  FlushFlowsResponse,
  CreateVLANRequest,
  CreateVLANResponse,
  DeleteVLANResponse,
  ListVLANsRequest,
  ListVLANsResponse,
  AuthenticatePortRequest,
  AuthenticatePortResponse,
  RevokePortAuthResponse,
  GetPortStatsResponse,
  GetFlowStatsResponse,
  SDNLabelSelector,
} from '../types/sdn.js';
import type {
  CreateNetworkZoneRequest,
  ListNetworkZonesRequest,
  ListNetworkZonesResponse,
  NetworkZone,
  NetworkZoneDeleteResponse,
  UpdateNetworkZoneRequest,
} from '../types/sdn-zones.js';
import type {
  ApplyPolicyRequest,
  ApplyPolicyResponse,
  CreatePolicyRequest,
  CreatePolicyResponse,
  GetPolicyResponse,
  ListPoliciesRequest,
  ListPoliciesResponse,
  DeletePolicyResponse,
  PolicyConfig,
} from '../types/sdn-policies.js';
import type {
  ListSDNIPAMAllocationsRequest,
  ListSDNIPAMAllocationsResponse,
  ListSDNIPAMPoolsRequest,
  ListSDNIPAMPoolsResponse,
  SDNIPAMActionResponse,
  SDNIPAMPool,
  SDNIPAMPoolRequest,
} from '../types/sdn-ipam.js';
import { unenforcedPolicyMatchField } from '../types/sdn-policies.js';

/**
 * Thrown before any request when a policy rule names a match field the
 * daemon's policy flows do not enforce (direction, interface, DSCP or
 * application): the rule would match more traffic than asked.
 */
export class UnenforcedPolicyMatchError extends Error {
  constructor(readonly field: string) {
    super(`${field} is not enforced by SDN policy flows; leave it empty`);
    this.name = 'UnenforcedPolicyMatchError';
  }
}

function refuseUnenforcedMatch(config: PolicyConfig | undefined): void {
  const field = unenforcedPolicyMatchField(config);
  if (field) {
    throw new UnenforcedPolicyMatchError(field);
  }
}

/**
 * Builds the query parameters of an SDN list request under the proto field
 * names the REST routes bind: `pagination.page`, `pagination.pageSize` and
 * `selector.matchLabels.<key>`.
 */
function listQuery(
  selector: SDNLabelSelector | undefined,
  page: number | undefined,
  pageSize: number | undefined
): Record<string, string | number | undefined> {
  const query: Record<string, string | number | undefined> = {
    'pagination.page': page,
    'pagination.pageSize': pageSize,
  };
  Object.entries(selector?.matchLabels ?? {}).forEach(([key, value]) => {
    query[`selector.matchLabels.${key}`] = value;
  });
  return query;
}

/**
 * SDN Service class
 *
 * @example
 * ```typescript
 * const client = new PlatformClient({ baseUrl: 'https://api.example.com' });
 *
 * // Create a bridge
 * const bridge = await client.sdn.createBridge({
 *   config: { name: 'br0', type: 'BRIDGE_TYPE_OVS', stpEnabled: true }
 * });
 *
 * // Add a port
 * const port = await client.sdn.addPort({
 *   bridgeId: bridge.data.bridge.id,
 *   config: { name: 'eth0', type: 'PHYSICAL' }
 * });
 *
 * // Add a flow
 * await client.sdn.addFlow({
 *   config: {
 *     bridgeId: bridge.data.bridge.id,
 *     priority: 100,
 *     match: { inPort: port.data.port.id, vlanId: 100 },
 *     actions: [{ type: 'FLOW_ACTION_OUTPUT', port: 'CONTROLLER' }],
 *   }
 * });
 * ```
 */
export class SDNService extends BaseService {
  /**
   * Creates a new SDN service instance
   *
   * @param client - The API client to use for requests
   */
  constructor(client: Transport | ApiClient) {
    super(client, '/v1/sdn');
  }

  // =========================================================================
  // Bridge Operations
  // =========================================================================

  /**
   * Create a bridge
   *
   * @param request - Bridge creation request
   * @returns Created bridge
   */
  async createBridge(request: CreateBridgeRequest): Promise<ApiResponse<CreateBridgeResponse>> {
    return this.client.post<CreateBridgeResponse>(this.buildUrl('/bridges'), request);
  }

  /**
   * Get bridge by ID
   *
   * @param id - Bridge ID
   * @returns Bridge information
   */
  async getBridge(id: string): Promise<ApiResponse<GetBridgeResponse>> {
    return this.client.get<GetBridgeResponse>(
      this.buildUrl(`/bridges/${this.encodePathSegment(id)}`)
    );
  }

  /**
   * List bridges
   *
   * @param request - List request
   * @returns List of bridges
   */
  async listBridges(request?: ListBridgesRequest): Promise<ApiResponse<ListBridgesResponse>> {
    return this.client.get<ListBridgesResponse>(this.buildUrl('/bridges', {
      filters: listQuery(request?.selector, request?.page, request?.pageSize),
    }));
  }

  /**
   * Delete a bridge
   *
   * @param id - Bridge ID
   * @param force - Force deletion
   * @returns Deletion result
   */
  async deleteBridge(id: string, force?: boolean): Promise<ApiResponse<DeleteBridgeResponse>> {
    return this.client.delete<DeleteBridgeResponse>(
      this.buildUrl(`/bridges/${this.encodePathSegment(id)}`, {
        filters: { force: force?.toString() },
      })
    );
  }

  // =========================================================================
  // Port Operations
  // =========================================================================

  /**
   * Add a port to a bridge
   *
   * @param request - Port addition request
   * @returns Added port
   */
  async addPort(request: AddPortRequest): Promise<ApiResponse<AddPortResponse>> {
    return this.client.post<AddPortResponse>(
      this.buildUrl(`/bridges/${this.encodePathSegment(request.bridgeId)}/ports`),
      { config: request.config }
    );
  }

  /**
   * Get port by ID
   *
   * @param bridgeId - Bridge ID
   * @param portId - Port ID
   * @returns Port information
   */
  async getPort(bridgeId: string, portId: string): Promise<ApiResponse<GetPortResponse>> {
    return this.client.get<GetPortResponse>(
      this.buildUrl(`/bridges/${this.encodePathSegment(bridgeId)}/ports/${this.encodePathSegment(portId)}`)
    );
  }

  /**
   * List ports on a bridge
   *
   * @param request - List request
   * @returns List of ports
   */
  async listPorts(request: ListPortsRequest): Promise<ApiResponse<ListPortsResponse>> {
    return this.client.get<ListPortsResponse>(
      this.buildUrl(`/bridges/${this.encodePathSegment(request.bridgeId)}/ports`, {
        filters: listQuery(request.selector, request.page, request.pageSize),
      })
    );
  }

  /**
   * Delete a port
   *
   * @param bridgeId - Bridge ID
   * @param portId - Port ID
   * @returns Deletion result
   */
  async deletePort(bridgeId: string, portId: string): Promise<ApiResponse<DeletePortResponse>> {
    return this.client.delete<DeletePortResponse>(
      this.buildUrl(`/bridges/${this.encodePathSegment(bridgeId)}/ports/${this.encodePathSegment(portId)}`)
    );
  }

  /**
   * Get port statistics
   *
   * @param bridgeId - Bridge ID
   * @param portId - Port ID
   * @returns Port statistics
   */
  async getPortStats(bridgeId: string, portId: string): Promise<ApiResponse<GetPortStatsResponse>> {
    return this.client.get<GetPortStatsResponse>(
      this.buildUrl(`/bridges/${this.encodePathSegment(bridgeId)}/ports/${this.encodePathSegment(portId)}/stats`)
    );
  }

  // =========================================================================
  // Port Authentication Operations
  // =========================================================================

  /**
   * Authenticate a port with certificate
   *
   * @param request - Authentication request
   * @returns Authentication result
   */
  async authenticatePort(request: AuthenticatePortRequest): Promise<ApiResponse<AuthenticatePortResponse>> {
    return this.client.post<AuthenticatePortResponse>(
      this.buildUrl(`/bridges/${this.encodePathSegment(request.bridgeId)}/ports/${this.encodePathSegment(request.portId)}/auth`),
      { certificate: request.certificate, format: request.format }
    );
  }

  /**
   * Revoke port authentication
   *
   * @param bridgeId - Bridge ID
   * @param portId - Port ID
   * @returns Revocation result
   */
  async revokePortAuth(bridgeId: string, portId: string): Promise<ApiResponse<RevokePortAuthResponse>> {
    return this.client.delete<RevokePortAuthResponse>(
      this.buildUrl(`/bridges/${this.encodePathSegment(bridgeId)}/ports/${this.encodePathSegment(portId)}/auth`)
    );
  }

  // =========================================================================
  // Flow Operations
  // =========================================================================

  /**
   * Add a flow
   *
   * @param request - Flow addition request
   * @returns Added flow
   */
  async addFlow(request: AddFlowRequest): Promise<ApiResponse<AddFlowResponse>> {
    return this.client.post<AddFlowResponse>(
      this.buildUrl(`/bridges/${this.encodePathSegment(request.config.bridgeId)}/flows`),
      { config: request.config }
    );
  }

  /**
   * List flows on a bridge
   *
   * @param request - List request
   * @returns List of flows
   */
  async listFlows(request: ListFlowsRequest): Promise<ApiResponse<ListFlowsResponse>> {
    return this.client.get<ListFlowsResponse>(
      this.buildUrl(`/bridges/${this.encodePathSegment(request.bridgeId)}/flows`, {
        filters: {
          ...listQuery(undefined, request.page, request.pageSize),
          table: request.table,
        },
      })
    );
  }

  /**
   * Delete a flow
   *
   * @param bridgeId - Bridge ID
   * @param flowId - Flow ID
   * @returns Deletion result
   */
  async deleteFlow(bridgeId: string, flowId: string): Promise<ApiResponse<DeleteFlowResponse>> {
    // Both REST listeners serve DELETE /sdn/flows with the bridge and flow
    // IDs in the body (DeleteFlowRequest); there is no nested flow route.
    return this.client.delete<DeleteFlowResponse>(this.buildUrl('/flows'), undefined, {
      bridge_id: bridgeId,
      flow_id: flowId,
    });
  }

  /**
   * Flush flows from a bridge
   *
   * @param request - Flush request
   * @returns Flush result
   */
  async flushFlows(request: FlushFlowsRequest): Promise<ApiResponse<FlushFlowsResponse>> {
    return this.client.post<FlushFlowsResponse>(
      this.buildUrl(`/bridges/${this.encodePathSegment(request.bridgeId)}/flows/flush`),
      { table: request.table },
      // A flush is not idempotent: a retry after a lost response would
      // delete flows installed after the first flush.
      { retry: { enabled: false } }
    );
  }

  /**
   * Get flow statistics
   *
   * @param bridgeId - Bridge ID
   * @param flowId - Flow ID
   * @returns Flow statistics
   */
  async getFlowStats(bridgeId: string, flowId: string): Promise<ApiResponse<GetFlowStatsResponse>> {
    return this.client.get<GetFlowStatsResponse>(
      this.buildUrl(`/bridges/${this.encodePathSegment(bridgeId)}/flows/${this.encodePathSegment(flowId)}/stats`)
    );
  }

  // =========================================================================
  // VLAN Operations
  // =========================================================================

  /**
   * Create a VLAN
   *
   * @param request - VLAN creation request
   * @returns Created VLAN
   */
  async createVLAN(request: CreateVLANRequest): Promise<ApiResponse<CreateVLANResponse>> {
    return this.client.post<CreateVLANResponse>(
      this.buildUrl(`/bridges/${this.encodePathSegment(request.config.bridgeId)}/vlans`),
      { config: request.config }
    );
  }

  /**
   * List VLANs on a bridge
   *
   * @param request - List request
   * @returns List of VLANs
   */
  async listVLANs(request: ListVLANsRequest): Promise<ApiResponse<ListVLANsResponse>> {
    return this.client.get<ListVLANsResponse>(
      this.buildUrl(`/bridges/${this.encodePathSegment(request.bridgeId)}/vlans`, {
        filters: listQuery(request.selector, undefined, undefined),
      })
    );
  }

  /**
   * Delete a VLAN
   *
   * @param bridgeId - Bridge ID
   * @param vlanId - VLAN ID
   * @returns Deletion result
   */
  async deleteVLAN(bridgeId: string, vlanId: number): Promise<ApiResponse<DeleteVLANResponse>> {
    return this.client.delete<DeleteVLANResponse>(
      this.buildUrl(`/bridges/${this.encodePathSegment(bridgeId)}/vlans/${vlanId}`)
    );
  }

  // =========================================================================
  // Network Zone Operations
  // =========================================================================

  /**
   * List network zones: GET /api/v1/sdn/zones, optionally narrowed by
   * the `lifecycle_role` query parameter.
   */
  async listNetworkZones(
    request: ListNetworkZonesRequest = {}
  ): Promise<ApiResponse<ListNetworkZonesResponse>> {
    return this.client.get<ListNetworkZonesResponse>(
      this.buildUrl('/zones', { filters: { lifecycle_role: request.lifecycleRole } })
    );
  }

  /**
   * Create a network zone: POST /api/v1/sdn/zones.
   */
  async createNetworkZone(zone: CreateNetworkZoneRequest): Promise<ApiResponse<NetworkZone>> {
    return this.client.post<NetworkZone>(this.buildUrl('/zones'), zone);
  }

  /**
   * Update a network zone: PUT /api/v1/sdn/zones/{name}.
   */
  async updateNetworkZone(
    name: string,
    zone: UpdateNetworkZoneRequest
  ): Promise<ApiResponse<NetworkZone>> {
    return this.client.put<NetworkZone>(
      this.buildUrl(`/zones/${this.encodePathSegment(name)}`),
      zone
    );
  }

  /**
   * Delete a network zone: DELETE /api/v1/sdn/zones/{name}.
   */
  async deleteNetworkZone(name: string): Promise<ApiResponse<NetworkZoneDeleteResponse>> {
    return this.client.delete<NetworkZoneDeleteResponse>(
      this.buildUrl(`/zones/${this.encodePathSegment(name)}`)
    );
  }

  // =========================================================================
  // Policy Operations
  // =========================================================================

  /**
   * Apply a policy: POST /api/v1/sdn/policies.
   */
  async applyPolicy(request: ApplyPolicyRequest): Promise<ApiResponse<ApplyPolicyResponse>> {
    refuseUnenforcedMatch(request.config);
    return this.client.post<ApplyPolicyResponse>(this.buildUrl('/policies'), request);
  }

  /**
   * Create a policy: POST /api/v1/sdn/policies/create. The server refuses an
   * ID that is already taken with 409 instead of replacing that policy.
   */
  async createPolicy(request: CreatePolicyRequest): Promise<ApiResponse<CreatePolicyResponse>> {
    refuseUnenforcedMatch(request.config);
    return this.client.post<CreatePolicyResponse>(this.buildUrl('/policies/create'), request);
  }

  /**
   * List policies: GET /api/v1/sdn/policies, optionally narrowed by `type` and `target_id`.
   */
  async listPolicies(
    request: ListPoliciesRequest = {}
  ): Promise<ApiResponse<ListPoliciesResponse>> {
    return this.client.get<ListPoliciesResponse>(
      this.buildUrl('/policies', {
        filters: { type: request.type, target_id: request.targetId },
      })
    );
  }

  /**
   * Get one policy: GET /api/v1/sdn/policies/{id}.
   */
  async getPolicy(id: string): Promise<ApiResponse<GetPolicyResponse>> {
    return this.client.get<GetPolicyResponse>(
      this.buildUrl(`/policies/${this.encodePathSegment(id)}`)
    );
  }

  /**
   * Delete a policy: DELETE /api/v1/sdn/policies/{id}. The server takes the
   * segment as a policy ID or name; with `exactId` it sends `match=id`, so
   * only the policy whose ID is exactly `id` is removed (a console row
   * delete, which must never remove a policy named after a missing ID).
   */
  async deletePolicy(
    id: string,
    options?: { exactId?: boolean }
  ): Promise<ApiResponse<DeletePolicyResponse>> {
    const url = this.buildUrl(`/policies/${this.encodePathSegment(id)}`);
    return this.client.delete<DeletePolicyResponse>(options?.exactId ? `${url}?match=id` : url);
  }

  // ========================================================================
  // Gateway IPAM pools (/sdn/gateway/ipam/pools)
  // ========================================================================

  /** Create a gateway IPAM pool. */
  async createIPAMPool(request: SDNIPAMPoolRequest): Promise<ApiResponse<SDNIPAMPool>> {
    return this.client.post<SDNIPAMPool>(this.buildUrl('/gateway/ipam/pools'), request);
  }

  /** List the gateway IPAM pools, optionally of one zone. */
  async listIPAMPools(
    request: ListSDNIPAMPoolsRequest = {}
  ): Promise<ApiResponse<ListSDNIPAMPoolsResponse>> {
    return this.client.get<ListSDNIPAMPoolsResponse>(
      this.buildUrl('/gateway/ipam/pools', { filters: { zone: request.zone } })
    );
  }

  /** Get one gateway IPAM pool. */
  async getIPAMPool(id: string): Promise<ApiResponse<SDNIPAMPool>> {
    return this.client.get<SDNIPAMPool>(
      this.buildUrl(`/gateway/ipam/pools/${this.encodePathSegment(id)}`)
    );
  }

  /** Update a gateway IPAM pool. */
  async updateIPAMPool(
    id: string,
    request: SDNIPAMPoolRequest
  ): Promise<ApiResponse<SDNIPAMPool>> {
    return this.client.put<SDNIPAMPool>(
      this.buildUrl(`/gateway/ipam/pools/${this.encodePathSegment(id)}`),
      request
    );
  }

  /** Delete a gateway IPAM pool. */
  async deleteIPAMPool(id: string): Promise<ApiResponse<SDNIPAMActionResponse>> {
    return this.client.delete<SDNIPAMActionResponse>(
      this.buildUrl(`/gateway/ipam/pools/${this.encodePathSegment(id)}`)
    );
  }

  /** List the gateway IPAM allocations, optionally of one pool. */
  async listIPAMAllocations(
    request: ListSDNIPAMAllocationsRequest = {}
  ): Promise<ApiResponse<ListSDNIPAMAllocationsResponse>> {
    return this.client.get<ListSDNIPAMAllocationsResponse>(
      this.buildUrl('/gateway/ipam/allocations', { filters: { pool_id: request.poolId } })
    );
  }
}
