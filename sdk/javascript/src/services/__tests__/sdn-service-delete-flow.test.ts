/**
 * SDNService.deleteFlow sends the served route: both REST listeners
 * register DELETE /sdn/flows with the bridge and flow IDs in the body
 * (DeleteFlowRequest); there is no nested bridge/flow route.
 */
import { describe, it, expect, vi } from 'vitest';
import { SDNService } from '../sdn-service.js';
import type { ApiClient } from '../../client/api-client.js';

describe('SDNService.deleteFlow', () => {
  it('sends DELETE /sdn/flows with bridge_id and flow_id in the body', async () => {
    const del = vi.fn().mockResolvedValue({ success: true, data: {} });
    const service = new SDNService({ delete: del } as unknown as ApiClient);

    await service.deleteFlow('br/int', 'f 1');

    expect(del).toHaveBeenCalledWith('/v1/sdn/flows', undefined, {
      bridge_id: 'br/int',
      flow_id: 'f 1',
    });
  });
});
