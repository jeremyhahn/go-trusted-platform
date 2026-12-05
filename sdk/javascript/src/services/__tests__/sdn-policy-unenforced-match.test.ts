/**
 * Policy match fields no flow enforces (direction, interface, DSCP,
 * application) are refused before any request: the daemon installed a rule
 * naming one without it, so the rule matched more traffic than asked.
 */
import { describe, it, expect, vi } from 'vitest';
import { SDNService } from '../sdn-service.js';
import type { ApiClient } from '../../client/api-client.js';

function mockClient(): ApiClient {
  return {
    get: vi.fn(),
    post: vi.fn(),
    put: vi.fn(),
    patch: vi.fn(),
    delete: vi.fn(),
    head: vi.fn(),
    options: vi.fn(),
    fetch: vi.fn(),
  } as unknown as ApiClient;
}

const unenforced: Array<[string, Record<string, unknown>]> = [
  ['direction', { direction: 'ingress' }],
  ['interface', { interface: 'eth0' }],
  ['dscp', { dscp: 46 }],
  ['application', { application: 'ssh' }],
];

describe('SDNService policy match fields the daemon does not enforce', () => {
  for (const [field, match] of unenforced) {
    for (const op of ['createPolicy', 'applyPolicy'] as const) {
      it(`${op} refuses match.${field} without a request`, async () => {
        const client = mockClient();
        const service = new SDNService(client);
        const request = {
          policyId: 'p1',
          config: { name: 'p1', rules: [{ ruleId: 'r1', action: 'deny', match }] },
        } as unknown as Parameters<SDNService[typeof op]>[0];
        await expect(service[op](request)).rejects.toThrow(`match.${field}`);
        expect(client.post).not.toHaveBeenCalled();
      });
    }
  }

  it('createPolicy still sends a rule matching only enforced fields', async () => {
    const client = mockClient();
    const service = new SDNService(client);
    await service.createPolicy({
      policyId: 'p1',
      config: { name: 'p1', rules: [{ ruleId: 'r1', match: { protocol: 'tcp', destinationPort: 22 } }] },
    });
    expect(client.post).toHaveBeenCalledTimes(1);
  });
});
