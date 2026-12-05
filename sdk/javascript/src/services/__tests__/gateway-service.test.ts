/**
 * Unit tests for GatewayService (#1774).
 *
 * Every public method is driven against a mocked transport; each test
 * asserts the HTTP verb, the exact path (no Gateway method takes list
 * options, so no query string may appear) and the body, and a table at the
 * end checks that a transport rejection reaches the caller for every method.
 */

import { describe, it, expect, vi, beforeEach } from 'vitest';
import { GatewayService } from '../gateway-service.js';
import type { ApiClient } from '../../client/api-client.js';

// The LB and perf writes are never retried (gateway-service.ts NO_RETRY).
const NO_RETRY = { retry: { enabled: false } };

function createMockApiClient(): ApiClient {
  return {
    get: vi.fn().mockResolvedValue({ success: true, data: {} }),
    post: vi.fn().mockResolvedValue({ success: true, data: {} }),
    put: vi.fn().mockResolvedValue({ success: true, data: {} }),
    patch: vi.fn().mockResolvedValue({ success: true, data: {} }),
    delete: vi.fn().mockResolvedValue({ success: true, data: {} }),
    head: vi.fn(),
    options: vi.fn(),
    fetch: vi.fn(),
    baseUrl: 'http://localhost',
  } as unknown as ApiClient;
}

describe('GatewayService', () => {
  let service: GatewayService;
  let mockClient: ApiClient;

  beforeEach(() => {
    mockClient = createMockApiClient();
    service = new GatewayService(mockClient);
  });

  function expectOnly(verb: 'get' | 'post' | 'delete'): void {
    for (const other of ['get', 'post', 'put', 'patch', 'delete'] as const) {
      if (other !== verb) {
        expect(mockClient[other]).not.toHaveBeenCalled();
      }
    }
    expect(mockClient[verb]).toHaveBeenCalledTimes(1);
  }

  describe('status', () => {
    it('getStatus GETs /v1/gateway/status and returns the response', async () => {
      const response = { success: true, data: { modes: 3 } };
      vi.mocked(mockClient.get).mockResolvedValue(response);

      const result = await service.getStatus();

      expectOnly('get');
      expect(mockClient.get).toHaveBeenCalledWith('/v1/gateway/status');
      expect(result).toBe(response);
    });

    it('setMode POSTs the request as the body to /v1/gateway/mode', async () => {
      const response = { success: true, data: { modes: 5 } };
      vi.mocked(mockClient.post).mockResolvedValue(response);

      const result = await service.setMode({ modes: 5 });

      expectOnly('post');
      expect(mockClient.post).toHaveBeenCalledWith('/v1/gateway/mode', { modes: 5 });
      expect(result).toBe(response);
    });
  });

  describe('telemetry state', () => {
    it('listState GETs /v1/gateway/state', async () => {
      await service.listState();

      expectOnly('get');
      expect(mockClient.get).toHaveBeenCalledWith('/v1/gateway/state');
    });

    it('getState GETs /v1/gateway/state/{id} with the id encoded', async () => {
      await service.getState('gw/1 a?b');

      expectOnly('get');
      expect(mockClient.get).toHaveBeenCalledWith('/v1/gateway/state/gw%2F1%20a%3Fb');
    });

    it('deleteState DELETEs /v1/gateway/state/{id} with no body', async () => {
      await service.deleteState('example-gateway');

      expectOnly('delete');
      expect(mockClient.delete).toHaveBeenCalledWith('/v1/gateway/state/example-gateway');
    });

    it('deleteState encodes the id', async () => {
      await service.deleteState('a/b');

      expect(mockClient.delete).toHaveBeenCalledWith('/v1/gateway/state/a%2Fb');
    });
  });

  describe('NAT64', () => {
    it('getNAT64Status GETs the absolute daemon path, not one under basePath', async () => {
      await service.getNAT64Status();

      expectOnly('get');
      expect(mockClient.get).toHaveBeenCalledWith('/v1/sdn/gateway/nat64/status');
    });
  });

  // The load balancer and perf routes are served under /api/v1/sdn/gateway
  // (pkg/webservice/v1/testdata/routes.golden), not under this service's
  // /v1/gateway basePath, so every path below is absolute.
  describe('load balancer', () => {
    const vipKey = { protocol: 'tcp', address: '2001:db8::10', port: 443 };
    const vipPath = '/v1/sdn/gateway/lb/vips/tcp/2001%3Adb8%3A%3A10/443';
    const wireVIP = {
      address: '2001:db8::10',
      port: 443,
      protocol: 'tcp',
      algorithm: 'maglev',
      ct_zone: 7,
      group_id: 42,
      backends: [
        { backend: { address: '2001:db8::21', port: 8443, weight: 2 }, healthy: true },
        { backend: { address: '2001:db8::22', port: 8443 }, healthy: false },
      ],
    };
    const mappedVIP = {
      address: '2001:db8::10',
      port: 443,
      protocol: 'tcp',
      algorithm: 'maglev',
      ctZone: 7,
      groupId: 42,
      backends: [
        { backend: { address: '2001:db8::21', port: 8443, weight: 2 }, healthy: true },
        { backend: { address: '2001:db8::22', port: 8443 }, healthy: false },
      ],
    };

    it('addVIP POSTs /v1/sdn/gateway/lb/vips with the wire body and maps the created VIP', async () => {
      vi.mocked(mockClient.post).mockResolvedValue({ success: true, data: wireVIP });

      const result = await service.addVIP({
        address: '2001:db8::10',
        port: 443,
        protocol: 'tcp',
        algorithm: 'maglev',
        backends: [{ address: '2001:db8::21', port: 8443, weight: 2 }],
      }, NO_RETRY);

      expectOnly('post');
      expect(mockClient.post).toHaveBeenCalledWith('/v1/sdn/gateway/lb/vips', {
        address: '2001:db8::10',
        port: 443,
        protocol: 'tcp',
        algorithm: 'maglev',
        backends: [{ address: '2001:db8::21', port: 8443, weight: 2 }],
      }, NO_RETRY);
      expect(result).toEqual({ success: true, data: mappedVIP });
    });

    it('addVIP leaves out an unset algorithm and weight', async () => {
      await service.addVIP({
        address: '192.0.2.10',
        port: 80,
        protocol: 'udp',
        backends: [{ address: '192.0.2.21', port: 8080 }],
      }, NO_RETRY);

      expect(mockClient.post).toHaveBeenCalledWith('/v1/sdn/gateway/lb/vips', {
        address: '192.0.2.10',
        port: 80,
        protocol: 'udp',
        backends: [{ address: '192.0.2.21', port: 8080 }],
      }, NO_RETRY);
    });

    it('listVIPs GETs /v1/sdn/gateway/lb/vips and maps each VIP', async () => {
      vi.mocked(mockClient.get).mockResolvedValue({
        success: true,
        data: { vips: [wireVIP], count: 1, timestamp: '2026-12-05T00:00:00Z' },
      });

      const result = await service.listVIPs();

      expectOnly('get');
      expect(mockClient.get).toHaveBeenCalledWith('/v1/sdn/gateway/lb/vips');
      expect(result).toEqual({
        success: true,
        data: { vips: [mappedVIP], count: 1, timestamp: '2026-12-05T00:00:00Z' },
      });
    });

    it('getVIP GETs the VIP path with an IPv6 address encoded and maps the VIP', async () => {
      vi.mocked(mockClient.get).mockResolvedValue({ success: true, data: wireVIP });

      const result = await service.getVIP(vipKey);

      expectOnly('get');
      expect(mockClient.get).toHaveBeenCalledWith(vipPath);
      expect(result).toEqual({ success: true, data: mappedVIP });
    });

    it('removeVIP DELETEs the VIP path and maps the action result', async () => {
      vi.mocked(mockClient.delete).mockResolvedValue({
        success: true,
        data: { resource_id: 'tcp/[2001:db8::10]:443', resource_type: 'lb_vip', action: 'delete', success: true },
      });

      const result = await service.removeVIP(vipKey);

      expectOnly('delete');
      expect(mockClient.delete).toHaveBeenCalledWith(vipPath, NO_RETRY);
      expect(result).toEqual({
        success: true,
        data: { resourceId: 'tcp/[2001:db8::10]:443', resourceType: 'lb_vip', action: 'delete', success: true },
      });
    });

    it('setVIPBackends PUTs the backends to the VIP backends path and maps the VIP', async () => {
      vi.mocked(mockClient.put).mockResolvedValue({ success: true, data: wireVIP });

      const result = await service.setVIPBackends(vipKey, [
        { address: '2001:db8::21', port: 8443, weight: 2 },
        { address: '2001:db8::22', port: 8443 },
      ]);

      expect(mockClient.get).not.toHaveBeenCalled();
      expect(mockClient.post).not.toHaveBeenCalled();
      expect(mockClient.delete).not.toHaveBeenCalled();
      expect(mockClient.put).toHaveBeenCalledTimes(1);
      expect(mockClient.put).toHaveBeenCalledWith(`${vipPath}/backends`, {
        backends: [
          { address: '2001:db8::21', port: 8443, weight: 2 },
          { address: '2001:db8::22', port: 8443 },
        ],
      }, NO_RETRY);
      expect(result).toEqual({ success: true, data: mappedVIP });
    });

    it('getLBStatus GETs /v1/sdn/gateway/lb/status and maps the counters', async () => {
      vi.mocked(mockClient.get).mockResolvedValue({
        success: true,
        data: {
          active: true,
          vip_count: 2,
          healthy_backends: 3,
          total_backends: 4,
          last_reconcile: '2026-12-05T00:00:01Z',
          timestamp: '2026-12-05T00:00:02Z',
        },
      });

      const result = await service.getLBStatus();

      expectOnly('get');
      expect(mockClient.get).toHaveBeenCalledWith('/v1/sdn/gateway/lb/status');
      expect(result).toEqual({
        success: true,
        data: {
          active: true,
          vipCount: 2,
          healthyBackends: 3,
          totalBackends: 4,
          lastReconcile: '2026-12-05T00:00:01Z',
          timestamp: '2026-12-05T00:00:02Z',
        },
      });
    });
  });

  describe('perf', () => {
    it('getPerfFlows POSTs /v1/sdn/gateway/perf/flows with the wire body and maps the result', async () => {
      vi.mocked(mockClient.post).mockResolvedValue({
        success: true,
        data: { installed: 1000, duration_ns: 5000000, flows_per_second: 200000, batched: true, bridge: 'br-int' },
      });

      const result = await service.getPerfFlows({ count: 1000, batch: true, bridge: 'br-int' });

      expectOnly('post');
      expect(mockClient.post).toHaveBeenCalledWith('/v1/sdn/gateway/perf/flows', {
        count: 1000,
        batch: true,
        bridge: 'br-int',
      }, NO_RETRY);
      expect(result).toEqual({
        success: true,
        data: { installed: 1000, durationNs: 5000000, flowsPerSecond: 200000, batched: true, bridge: 'br-int' },
      });
    });

    it('getPerfFlows leaves out an unset bridge', async () => {
      await service.getPerfFlows({ count: 10, batch: false });

      expect(mockClient.post).toHaveBeenCalledWith('/v1/sdn/gateway/perf/flows', { count: 10, batch: false }, NO_RETRY);
    });

    it('getPerfDatapath GETs /v1/sdn/gateway/perf/datapath and maps the counters', async () => {
      vi.mocked(mockClient.get).mockResolvedValue({
        success: true,
        data: {
          hits: 10,
          misses: 2,
          lost: 1,
          offloaded_flow_count: 5,
          hw_offload_enabled: true,
          datapath_type: 'system',
          bridge: 'br-int',
        },
      });

      const result = await service.getPerfDatapath();

      expectOnly('get');
      expect(mockClient.get).toHaveBeenCalledWith('/v1/sdn/gateway/perf/datapath');
      expect(result).toEqual({
        success: true,
        data: {
          hits: 10,
          misses: 2,
          lost: 1,
          offloadedFlowCount: 5,
          hwOffloadEnabled: true,
          datapathType: 'system',
          bridge: 'br-int',
        },
      });
    });

    it('getPerfDatapath sends the bridge in the bridge query, encoded', async () => {
      await service.getPerfDatapath('br ext/1');

      expect(mockClient.get).toHaveBeenCalledWith('/v1/sdn/gateway/perf/datapath?bridge=br%20ext%2F1');
    });

    it('getPerfConntrack GETs /v1/sdn/gateway/perf/conntrack and maps the totals', async () => {
      vi.mocked(mockClient.get).mockResolvedValue({
        success: true,
        data: { total_entries: 9, per_zone: { '0': 4, '7': 5 } },
      });

      const result = await service.getPerfConntrack();

      expectOnly('get');
      expect(mockClient.get).toHaveBeenCalledWith('/v1/sdn/gateway/perf/conntrack');
      expect(result).toEqual({ success: true, data: { totalEntries: 9, perZone: { '0': 4, '7': 5 } } });
    });

    it('getPerfConntrack sends a zone, zero included, in the zone query', async () => {
      await service.getPerfConntrack(0);

      expect(mockClient.get).toHaveBeenCalledWith('/v1/sdn/gateway/perf/conntrack?zone=0');
    });
  });

  describe('BGP', () => {
    it('getBGPStatus GETs /v1/gateway/bgp/status', async () => {
      await service.getBGPStatus();

      expectOnly('get');
      expect(mockClient.get).toHaveBeenCalledWith('/v1/gateway/bgp/status');
    });

    it('listBGPPeers GETs /v1/gateway/bgp/peers', async () => {
      await service.listBGPPeers();

      expectOnly('get');
      expect(mockClient.get).toHaveBeenCalledWith('/v1/gateway/bgp/peers');
    });

    it('announcePrefix POSTs the request as the body to /v1/gateway/bgp/prefixes', async () => {
      const request = { prefix: '2001:db8::/48', nextHop: '2001:db8::1' };

      await service.announcePrefix(request);

      expectOnly('post');
      expect(mockClient.post).toHaveBeenCalledWith('/v1/gateway/bgp/prefixes', request);
    });

    // The router registers DELETE /gateway/bgp/prefixes and reads the CIDR
    // from the `prefix` query parameter (router.go withdrawPrefix).
    it('withdrawPrefix DELETEs /bgp/prefixes with the CIDR in the prefix query, encoded', async () => {
      await service.withdrawPrefix({ prefix: '198.51.100.0/24' });

      expectOnly('delete');
      expect(mockClient.delete).toHaveBeenCalledWith('/v1/gateway/bgp/prefixes?prefix=198.51.100.0%2F24');
    });

    it('withdrawPrefix encodes an IPv6 CIDR in the query', async () => {
      await service.withdrawPrefix({ prefix: '2001:db8::/48' });

      expect(mockClient.delete).toHaveBeenCalledWith(
        '/v1/gateway/bgp/prefixes?prefix=2001%3Adb8%3A%3A%2F48'
      );
    });

    it('listAnnouncedPrefixes GETs /v1/gateway/bgp/prefixes', async () => {
      await service.listAnnouncedPrefixes();

      expectOnly('get');
      expect(mockClient.get).toHaveBeenCalledWith('/v1/gateway/bgp/prefixes');
    });
  });

  describe('IPAM', () => {
    it('listIPAMPools GETs /v1/gateway/ipam/pools', async () => {
      await service.listIPAMPools();

      expectOnly('get');
      expect(mockClient.get).toHaveBeenCalledWith('/v1/gateway/ipam/pools');
    });

    // The router registers POST /gateway/ipam/allocations and decodes an
    // AllocateIPRequest (pool_id, device_id, hostname) from the body.
    it('allocateIP POSTs /ipam/allocations with poolId, deviceId and hostname in the body', async () => {
      const request = { poolId: 'pool a', deviceId: 'dev-1', hostname: 'node-1' };
      await service.allocateIP(request);

      expectOnly('post');
      expect(mockClient.post).toHaveBeenCalledWith('/v1/gateway/ipam/allocations', {
        poolId: 'pool a',
        deviceId: 'dev-1',
        hostname: 'node-1',
      });
    });

    it('allocateIP sends the poolId alone when the optional fields are not given', async () => {
      await service.allocateIP({ poolId: 'p1' });

      expect(mockClient.post).toHaveBeenCalledWith('/v1/gateway/ipam/allocations', { poolId: 'p1' });
    });

    // The router registers DELETE /gateway/ipam/allocations and reads the
    // address from the `ip` query parameter (router.go releaseIP).
    it('releaseIP DELETEs /ipam/allocations with the address in the ip query, encoded', async () => {
      await service.releaseIP({ ip: 'fd00::1' });

      expectOnly('delete');
      expect(mockClient.delete).toHaveBeenCalledWith('/v1/gateway/ipam/allocations?ip=fd00%3A%3A1');
    });

    it('listAllocations with no request GETs every allocation', async () => {
      await service.listAllocations();

      expectOnly('get');
      expect(mockClient.get).toHaveBeenCalledWith('/v1/gateway/ipam/allocations');
    });

    // The router registers only GET /gateway/ipam/allocations; the pool
    // filter goes in the poolId query parameter, never a /pools/{id} path.
    it('listAllocations with a pool id GETs /ipam/allocations with the poolId query, encoded', async () => {
      await service.listAllocations({ poolId: 'pool/1' });

      expectOnly('get');
      expect(mockClient.get).toHaveBeenCalledWith('/v1/gateway/ipam/allocations?poolId=pool%2F1');
    });

    it('listAllocations with an empty pool id GETs every allocation', async () => {
      await service.listAllocations({ poolId: '' });

      expectOnly('get');
      expect(mockClient.get).toHaveBeenCalledWith('/v1/gateway/ipam/allocations');
    });
  });

  describe('errors', () => {
    const key = { protocol: 'tcp', address: '2001:db8::10', port: 443 };
    const cases: Array<[string, 'get' | 'post' | 'put' | 'delete', (s: GatewayService) => Promise<unknown>]> = [
      ['addVIP', 'post', (s) => s.addVIP({ ...key, backends: [] })],
      ['listVIPs', 'get', (s) => s.listVIPs()],
      ['getVIP', 'get', (s) => s.getVIP(key)],
      ['removeVIP', 'delete', (s) => s.removeVIP(key)],
      ['setVIPBackends', 'put', (s) => s.setVIPBackends(key, [])],
      ['getLBStatus', 'get', (s) => s.getLBStatus()],
      ['getPerfFlows', 'post', (s) => s.getPerfFlows({ count: 1, batch: false })],
      ['getPerfDatapath', 'get', (s) => s.getPerfDatapath()],
      ['getPerfConntrack', 'get', (s) => s.getPerfConntrack(3)],
      ['getStatus', 'get', (s) => s.getStatus()],
      ['setMode', 'post', (s) => s.setMode({ modes: 1 })],
      ['listState', 'get', (s) => s.listState()],
      ['getState', 'get', (s) => s.getState('example-gateway')],
      ['deleteState', 'delete', (s) => s.deleteState('example-gateway')],
      ['getNAT64Status', 'get', (s) => s.getNAT64Status()],
      ['getBGPStatus', 'get', (s) => s.getBGPStatus()],
      ['listBGPPeers', 'get', (s) => s.listBGPPeers()],
      ['announcePrefix', 'post', (s) => s.announcePrefix({ prefix: '198.51.100.0/24' })],
      ['withdrawPrefix', 'delete', (s) => s.withdrawPrefix({ prefix: '198.51.100.0/24' })],
      ['listAnnouncedPrefixes', 'get', (s) => s.listAnnouncedPrefixes()],
      ['listIPAMPools', 'get', (s) => s.listIPAMPools()],
      ['allocateIP', 'post', (s) => s.allocateIP({ poolId: 'p1' })],
      ['releaseIP', 'delete', (s) => s.releaseIP({ ip: '198.51.100.5' })],
      ['listAllocations', 'get', (s) => s.listAllocations({ poolId: 'p1' })],
    ];

    it.each(cases)('%s propagates a transport rejection', async (_name, verb, call) => {
      const failure = new Error('transport down');
      vi.mocked(mockClient[verb]).mockRejectedValue(failure);

      await expect(call(service)).rejects.toBe(failure);
    });

    it.each(cases)('%s returns an unsuccessful response unchanged', async (_name, verb, call) => {
      const response = { success: false, error: { code: 'UNAVAILABLE', message: 'gateway not running' } };
      vi.mocked(mockClient[verb]).mockResolvedValue(response);

      await expect(call(service)).resolves.toBe(response);
    });
  });
});
