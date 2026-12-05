/**
 * Gateway Service
 *
 * Provides operations for multi-mode gateway management including BGP, IPAM
 * and load balancing.
 */

import type { ApiClient } from '../client/api-client.js';
import type { Transport } from '../transport/transport.js';
import type { ApiResponse } from '../types/api.js';
import { BaseService } from './base-service.js';
import type {
  GetGatewayStatusResponse,
  SetGatewayModeRequest,
  SetGatewayModeResponse,
  GetBGPStatusResponse,
  ListBGPPeersResponse,
  AnnouncePrefixRequest,
  AnnouncePrefixResponse,
  WithdrawPrefixRequest,
  WithdrawPrefixResponse,
  ListAnnouncedPrefixesResponse,
  ListIPAMPoolsResponse,
  AllocateIPRequest,
  AllocateIPResponse,
  ReleaseIPRequest,
  ReleaseIPResponse,
  ListAllocationsRequest,
  ListAllocationsResponse,
  GatewaySnapshot,
  ListGatewayStateResponse,
  GetNAT64StatusResponse,
  LBVIPKey,
  LBBackend,
  AddVIPRequest,
  LBVIP,
  ListVIPsResponse,
  GatewayActionResult,
  LBStatus,
  PerfFlowsRequest,
  PerfFlowsResult,
  PerfDatapath,
  PerfConntrack,
} from '../types/gateway.js';

/** Root of the daemon-transport gateway routes (see getNAT64Status). */
const SDN_GATEWAY = '/v1/sdn/gateway';

/**
 * Request options for datapath writes: never retried, since a lost response
 * would replay a switch reprogram (#2163, #2179 Codex).
 */
const NO_RETRY = { retry: { enabled: false } };

// Wire shapes the server writes (pkg/api/rest gateway_lb_handlers.go,
// gateway_perf_handlers.go, gateway_handlers.go). Snake_case on the wire;
// the SDK hands callers the camelCase types from ../types/gateway.
interface WireLBBackendStatus {
  backend: LBBackend;
  healthy: boolean;
}

interface WireLBVIP {
  address: string;
  port: number;
  protocol: string;
  algorithm: string;
  ct_zone: number;
  group_id: number;
  backends?: WireLBBackendStatus[] | null;
}

interface WireLBVIPList {
  vips?: WireLBVIP[] | null;
  count: number;
  timestamp: string;
}

interface WireGatewayAction {
  resource_id: string;
  resource_type: string;
  action: string;
  success: boolean;
  message?: string;
}

interface WireLBStatus {
  active: boolean;
  vip_count: number;
  healthy_backends: number;
  total_backends: number;
  last_reconcile?: string;
  timestamp: string;
}

interface WirePerfFlows {
  installed: number;
  duration_ns: number;
  flows_per_second: number;
  batched: boolean;
  bridge: string;
}

interface WirePerfDatapath {
  hits: number;
  misses: number;
  lost: number;
  offloaded_flow_count: number;
  hw_offload_enabled: boolean;
  datapath_type: string;
  bridge: string;
}

interface WirePerfConntrack {
  total_entries: number;
  per_zone?: Record<string, number> | null;
}

/**
 * Map a successful response's data with fn; an unsuccessful or empty
 * response is returned unchanged.
 */
function mapData<W, T>(response: ApiResponse<W>, fn: (wire: W) => T): ApiResponse<T> {
  if (!response.success || response.data === undefined || response.data === null) {
    return response as unknown as ApiResponse<T>;
  }
  return { ...response, data: fn(response.data) };
}

/** The wire form of a backend: weight only when set. */
function backendToWire(b: LBBackend): LBBackend {
  const out: LBBackend = { address: b.address, port: b.port };
  if (b.weight !== undefined) {
    out.weight = b.weight;
  }
  return out;
}

function vipFromWire(w: WireLBVIP): LBVIP {
  return {
    address: w.address,
    port: w.port,
    protocol: w.protocol,
    algorithm: w.algorithm,
    ctZone: w.ct_zone,
    groupId: w.group_id,
    backends: (w.backends ?? []).map((b) => ({ backend: backendToWire(b.backend), healthy: b.healthy })),
  };
}

/** Absolute path of one VIP; each segment encoded so an IPv6 address survives. */
function vipPath(key: LBVIPKey): string {
  return (
    `${SDN_GATEWAY}/lb/vips/${encodeURIComponent(key.protocol)}` +
    `/${encodeURIComponent(key.address)}/${encodeURIComponent(String(key.port))}`
  );
}

/**
 * Gateway Service class
 *
 * @example
 * ```typescript
 * const client = new PlatformClient({ baseUrl: 'https://api.example.com' });
 *
 * // Get gateway status
 * const status = await client.gateway.getStatus();
 *
 * // Announce a prefix via BGP
 * await client.gateway.announcePrefix({
 *   prefix: '198.51.100.0/24',
 *   nextHop: '192.0.2.1',
 * });
 *
 * // Allocate IP from pool
 * const ip = await client.gateway.allocateIP({
 *   poolId: 'default-pool',
 *   hostname: 'server-001',
 * });
 * ```
 */
export class GatewayService extends BaseService {
  /**
   * Creates a new Gateway service instance
   *
   * @param client - The API client to use for requests
   */
  constructor(client: Transport | ApiClient) {
    super(client, '/v1/gateway');
  }

  // =========================================================================
  // Gateway Status Operations
  // =========================================================================

  /**
   * Get gateway status
   *
   * @returns Gateway status
   */
  async getStatus(): Promise<ApiResponse<GetGatewayStatusResponse>> {
    return this.client.get<GetGatewayStatusResponse>(this.buildUrl('/status'));
  }

  /**
   * Set gateway mode
   *
   * @param request - Mode request
   * @returns Updated status
   */
  async setMode(request: SetGatewayModeRequest): Promise<ApiResponse<SetGatewayModeResponse>> {
    return this.client.post<SetGatewayModeResponse>(this.buildUrl('/mode'), request);
  }

  // =========================================================================
  // Telemetry snapshots (#594)
  // =========================================================================

  /**
   * List the telemetry snapshot of every gateway that has reported to this
   * control plane, newest report first.
   *
   * This is the control plane's fleet read: it returns what each gatewayd
   * reported, whether or not this node runs a gateway itself.
   *
   * @returns Every reported gateway's snapshot
   */
  async listState(): Promise<ApiResponse<ListGatewayStateResponse>> {
    return this.client.get<ListGatewayStateResponse>(this.buildUrl('/state'));
  }

  /**
   * Get one gateway's telemetry snapshot: BGP sessions with their BFD state
   * and prefix counters, tunnels, uplink policy routes, the host filter, NAT,
   * the base OVS pipeline and every service's active/healthy state.
   *
   * A section the gateway does not run is absent from the snapshot rather
   * than present and empty.
   *
   * @param gatewayId - The reporting gateway's id
   * @returns That gateway's snapshot
   */
  async getState(gatewayId: string): Promise<ApiResponse<GatewaySnapshot>> {
    return this.client.get<GatewaySnapshot>(this.buildUrl(`/state/${encodeURIComponent(gatewayId)}`));
  }

  /**
   * Forget a gateway's cached state. Used when a gateway is decommissioned;
   * a live gateway re-reports on its next telemetry tick.
   *
   * @param gatewayId - The reporting gateway's id
   */
  async deleteState(gatewayId: string): Promise<ApiResponse<void>> {
    return this.client.delete(this.buildUrl(`/state/${encodeURIComponent(gatewayId)}`));
  }

  // =========================================================================
  // NAT64 Operations
  // =========================================================================

  /**
   * Get the NAT64 translator health.
   *
   * The gateway owns a Jool kernel instance and hands it the frames
   * addressed to the RFC 6052 translation prefix. What comes back is what
   * the kernel said: a started service whose instance has gone reports
   * `instance_present` false.
   *
   * The path is absolute rather than built from this service's `/v1/gateway`
   * basePath: the gateway feature is served by two REST routers — the web
   * service at `/api/v1/gateway/...` (status, mode, BGP, IPAM, state) and the
   * daemon transport at `/api/v1/sdn/gateway/...` — and NAT64 is registered
   * only on the daemon one (`pkg/api/rest/gateway_nat64_handlers.go`, and
   * docs/gateway/api.md §5a). Building it from basePath would request a path
   * nothing routes and return a 404 indistinguishable from a gateway with no
   * translator configured.
   *
   * @returns NAT64 translator status
   */
  async getNAT64Status(): Promise<ApiResponse<GetNAT64StatusResponse>> {
    return this.client.get<GetNAT64StatusResponse>('/v1/sdn/gateway/nat64/status');
  }

  // =========================================================================
  // Load balancer Operations (/v1/sdn/gateway/lb, absolute like NAT64)
  // =========================================================================

  /**
   * Create a VIP with its backends.
   *
   * @param request - The VIP and its backends
   * @returns The created VIP
   */
  async addVIP(request: AddVIPRequest): Promise<ApiResponse<LBVIP>> {
    const body: AddVIPRequest = {
      address: request.address,
      port: request.port,
      protocol: request.protocol,
      backends: request.backends.map(backendToWire),
    };
    if (request.algorithm !== undefined) {
      body.algorithm = request.algorithm;
    }
    // Never retried: a lost response would replay a switch reprogram (#2179 Codex).
    const response = await this.client.post<WireLBVIP>(`${SDN_GATEWAY}/lb/vips`, body, NO_RETRY);
    return mapData(response, vipFromWire);
  }

  /**
   * List every configured VIP.
   *
   * @returns The VIPs with their backends' health
   */
  async listVIPs(): Promise<ApiResponse<ListVIPsResponse>> {
    const response = await this.client.get<WireLBVIPList>(`${SDN_GATEWAY}/lb/vips`);
    return mapData(response, (w) => ({
      vips: (w.vips ?? []).map(vipFromWire),
      count: w.count,
      timestamp: w.timestamp,
    }));
  }

  /**
   * Get one VIP.
   *
   * @param key - The VIP's protocol, address and port
   * @returns The VIP with its backends' health
   */
  async getVIP(key: LBVIPKey): Promise<ApiResponse<LBVIP>> {
    const response = await this.client.get<WireLBVIP>(vipPath(key));
    return mapData(response, vipFromWire);
  }

  /**
   * Remove one VIP.
   *
   * @param key - The VIP's protocol, address and port
   * @returns The action result
   */
  async removeVIP(key: LBVIPKey): Promise<ApiResponse<GatewayActionResult>> {
    const response = await this.client.delete<WireGatewayAction>(vipPath(key), NO_RETRY);
    return mapData(response, (w) => {
      const out: GatewayActionResult = {
        resourceId: w.resource_id,
        resourceType: w.resource_type,
        action: w.action,
        success: w.success,
      };
      if (w.message !== undefined) {
        out.message = w.message;
      }
      return out;
    });
  }

  /**
   * Replace a VIP's backends.
   *
   * @param key - The VIP's protocol, address and port
   * @param backends - The full new backend set
   * @returns The updated VIP
   */
  async setVIPBackends(key: LBVIPKey, backends: LBBackend[]): Promise<ApiResponse<LBVIP>> {
    const response = await this.client.put<WireLBVIP>(
      `${vipPath(key)}/backends`,
      { backends: backends.map(backendToWire) },
      NO_RETRY
    );
    return mapData(response, vipFromWire);
  }

  /**
   * Get the load balancer service status.
   *
   * @returns VIP and backend counters
   */
  async getLBStatus(): Promise<ApiResponse<LBStatus>> {
    const response = await this.client.get<WireLBStatus>(`${SDN_GATEWAY}/lb/status`);
    return mapData(response, (w) => {
      const out: LBStatus = {
        active: w.active,
        vipCount: w.vip_count,
        healthyBackends: w.healthy_backends,
        totalBackends: w.total_backends,
        timestamp: w.timestamp,
      };
      if (w.last_reconcile !== undefined) {
        out.lastReconcile = w.last_reconcile;
      }
      return out;
    });
  }

  // =========================================================================
  // Performance verification (/v1/sdn/gateway/perf, absolute like NAT64)
  // =========================================================================

  /**
   * Measure a real flow install/teardown cycle. POST because it installs
   * and then deletes ephemeral flows on the bridge.
   *
   * @param request - Flow count, batching and bridge
   * @returns The measurement
   */
  async getPerfFlows(request: PerfFlowsRequest): Promise<ApiResponse<PerfFlowsResult>> {
    const body: PerfFlowsRequest = { count: request.count, batch: request.batch };
    if (request.bridge !== undefined) {
      body.bridge = request.bridge;
    }
    // Never retried: a lost response would install and time the flows twice.
    const response = await this.client.post<WirePerfFlows>(`${SDN_GATEWAY}/perf/flows`, body, NO_RETRY);
    return mapData(response, (w) => ({
      installed: w.installed,
      durationNs: w.duration_ns,
      flowsPerSecond: w.flows_per_second,
      batched: w.batched,
      bridge: w.bridge,
    }));
  }

  /**
   * Read live datapath counters.
   *
   * @param bridge - Bridge whose datapath type is reported; absent means the daemon default
   * @returns The datapath counters
   */
  async getPerfDatapath(bridge?: string): Promise<ApiResponse<PerfDatapath>> {
    const path =
      bridge !== undefined && bridge !== ''
        ? `${SDN_GATEWAY}/perf/datapath?bridge=${encodeURIComponent(bridge)}`
        : `${SDN_GATEWAY}/perf/datapath`;
    const response = await this.client.get<WirePerfDatapath>(path);
    return mapData(response, (w) => ({
      hits: w.hits,
      misses: w.misses,
      lost: w.lost,
      offloadedFlowCount: w.offloaded_flow_count,
      hwOffloadEnabled: w.hw_offload_enabled,
      datapathType: w.datapath_type,
      bridge: w.bridge,
    }));
  }

  /**
   * Summarize the conntrack table.
   *
   * @param zone - Conntrack zone 0-65535; absent covers every zone
   * @returns Total and per-zone entry counts
   */
  async getPerfConntrack(zone?: number): Promise<ApiResponse<PerfConntrack>> {
    const path =
      zone !== undefined
        ? `${SDN_GATEWAY}/perf/conntrack?zone=${encodeURIComponent(String(zone))}`
        : `${SDN_GATEWAY}/perf/conntrack`;
    const response = await this.client.get<WirePerfConntrack>(path);
    return mapData(response, (w) => ({
      totalEntries: w.total_entries,
      perZone: w.per_zone ?? {},
    }));
  }

  // =========================================================================
  // BGP Operations
  // =========================================================================

  /**
   * Get BGP status
   *
   * @returns BGP status
   */
  async getBGPStatus(): Promise<ApiResponse<GetBGPStatusResponse>> {
    return this.client.get<GetBGPStatusResponse>(this.buildUrl('/bgp/status'));
  }

  /**
   * List BGP peers
   *
   * @returns List of peers
   */
  async listBGPPeers(): Promise<ApiResponse<ListBGPPeersResponse>> {
    return this.client.get<ListBGPPeersResponse>(this.buildUrl('/bgp/peers'));
  }

  /**
   * Announce a prefix via BGP
   *
   * @param request - Announcement request
   * @returns Announcement result
   */
  async announcePrefix(request: AnnouncePrefixRequest): Promise<ApiResponse<AnnouncePrefixResponse>> {
    return this.client.post<AnnouncePrefixResponse>(this.buildUrl('/bgp/prefixes'), request);
  }

  /**
   * Withdraw a prefix from BGP
   *
   * @param request - Withdrawal request
   * @returns Withdrawal result
   */
  async withdrawPrefix(request: WithdrawPrefixRequest): Promise<ApiResponse<WithdrawPrefixResponse>> {
    // DELETE /gateway/bgp/prefixes reads the CIDR from the `prefix` query
    // parameter (pkg/webservice/v1/rest/gateway/router.go withdrawPrefix).
    return this.client.delete<WithdrawPrefixResponse>(
      this.buildUrl(`/bgp/prefixes?prefix=${encodeURIComponent(request.prefix)}`)
    );
  }

  /**
   * List announced prefixes
   *
   * @returns List of announced prefixes
   */
  async listAnnouncedPrefixes(): Promise<ApiResponse<ListAnnouncedPrefixesResponse>> {
    return this.client.get<ListAnnouncedPrefixesResponse>(this.buildUrl('/bgp/prefixes'));
  }

  // =========================================================================
  // IPAM Operations
  // =========================================================================

  /**
   * List IPAM pools
   *
   * @returns List of pools
   */
  async listIPAMPools(): Promise<ApiResponse<ListIPAMPoolsResponse>> {
    return this.client.get<ListIPAMPoolsResponse>(this.buildUrl('/ipam/pools'));
  }

  /**
   * Allocate an IP from a pool
   *
   * @param request - Allocation request
   * @returns Allocated IP
   */
  async allocateIP(request: AllocateIPRequest): Promise<ApiResponse<AllocateIPResponse>> {
    // POST /gateway/ipam/allocations decodes an AllocateIPRequest, pool id
    // included, from the body (router.go allocateIP).
    const body: AllocateIPRequest = { poolId: request.poolId };
    if (request.deviceId !== undefined) {
      body.deviceId = request.deviceId;
    }
    if (request.hostname !== undefined) {
      body.hostname = request.hostname;
    }
    return this.client.post<AllocateIPResponse>(this.buildUrl('/ipam/allocations'), body);
  }

  /**
   * Release an allocated IP
   *
   * @param request - Release request
   * @returns Release result
   */
  async releaseIP(request: ReleaseIPRequest): Promise<ApiResponse<ReleaseIPResponse>> {
    // DELETE /gateway/ipam/allocations reads the address from the `ip` query
    // parameter (router.go releaseIP).
    return this.client.delete<ReleaseIPResponse>(
      this.buildUrl(`/ipam/allocations?ip=${encodeURIComponent(request.ip)}`)
    );
  }

  /**
   * List IP allocations
   *
   * @param request - List request
   * @returns List of allocations
   */
  async listAllocations(request?: ListAllocationsRequest): Promise<ApiResponse<ListAllocationsResponse>> {
    // An empty poolId means every pool (ListAllocationsRequest), not a
    // filter. The router serves only GET /gateway/ipam/allocations, so the
    // pool goes in the `poolId` query parameter, never a /pools/{id} path.
    if (request?.poolId !== undefined && request.poolId !== '') {
      return this.client.get<ListAllocationsResponse>(
        this.buildUrl(`/ipam/allocations?poolId=${encodeURIComponent(request.poolId)}`)
      );
    }
    return this.client.get<ListAllocationsResponse>(this.buildUrl('/ipam/allocations'));
  }
}
