/**
 * Unit tests for the device profile write bodies.
 *
 * `pkg/webservice/v1/device/rest_handlers.go` decodes a flat ProfileRequest
 * with encoding/json, which ignores fields it does not know, and
 * `profile_mapping.go` reads an auth method other than '802.1x' as no
 * authentication. These tests pin the flat body and every auth method.
 */

import { describe, it, expect, vi, beforeEach } from 'vitest';
import { DeviceService } from '../device-service.js';
import type { ApiClient } from '../../client/api-client.js';
import type { AuthMethod, DeviceProfile } from '../../types/device.js';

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

const authMethods: Array<[AuthMethod, Record<string, string>]> = [
  ['UNSPECIFIED', {}],
  ['NONE', { auth_method: 'none' }],
  ['802_1X', { auth_method: '802.1x' }],
];

describe('DeviceService profile write bodies', () => {
  let service: DeviceService;
  let mockClient: ApiClient;

  beforeEach(() => {
    mockClient = createMockApiClient();
    service = new DeviceService(mockClient);
    vi.mocked(mockClient.post).mockResolvedValue({ success: true, data: {} });
    vi.mocked(mockClient.put).mockResolvedValue({ success: true, data: {} });
  });

  it.each(authMethods)('createProfile sends auth method %s as %o', async (authMethod, wire) => {
    await service.createProfile({
      profile: { name: 'p1', networks: { trusted: { vlan: 20, auth_method: authMethod } } },
    });

    expect(mockClient.post).toHaveBeenCalledWith('/v1/device/profiles', {
      name: 'p1',
      networks: { trusted: { vlan: 20, ...wire } },
    });
  });

  it.each(authMethods)('updateProfile sends auth method %s as %o', async (authMethod, wire) => {
    const profile: DeviceProfile = {
      id: '7',
      name: 'p1',
      role: 'worker',
      networks: { provisioning: { vlan: 10, auth_method: authMethod } },
      created_at: '2026-01-01T00:00:00Z',
      updated_at: '2026-01-02T00:00:00Z',
    };
    await service.updateProfile({ profile });

    expect(mockClient.put).toHaveBeenCalledWith('/v1/device/profiles/7', {
      id: '7',
      name: 'p1',
      role: 'worker',
      networks: { provisioning: { vlan: 10, ...wire } },
      created_at: '2026-01-01T00:00:00Z',
      updated_at: '2026-01-02T00:00:00Z',
    });
  });

  it('sends the firewall zone under the zone name the server reads', async () => {
    await service.createProfile({
      profile: { name: 'p1', networks: { trusted: { vlan: 20, firewallZone: 'lan' } } },
    });

    expect(mockClient.post).toHaveBeenCalledWith('/v1/device/profiles', {
      name: 'p1',
      networks: { trusted: { vlan: 20, zone: 'lan' } },
    });
  });

  it('sends a profile without networks unchanged and unwrapped', async () => {
    await service.createProfile({ profile: { name: 'p1', model: 'm1', enrollment_network: 'provisioning' } });

    expect(mockClient.post).toHaveBeenCalledWith('/v1/device/profiles', {
      name: 'p1',
      model: 'm1',
      enrollment_network: 'provisioning',
    });
  });

  // pkg/webservice/v1/device/types.go FindMatchingProfileRequest reads
  // mac_address, serial and model (#2049).
  it('findMatchingProfile sends the MAC address as mac_address', async () => {
    await service.findMatchingProfile({ macAddress: 'aa:bb:cc:dd:ee:ff', serial: 'S1', model: 'm1' });

    expect(mockClient.post).toHaveBeenCalledWith('/v1/device/profiles/match', {
      mac_address: 'aa:bb:cc:dd:ee:ff',
      serial: 'S1',
      model: 'm1',
    });
  });

  it('findMatchingProfile leaves out the fields it is not given', async () => {
    await service.findMatchingProfile({ serial: 'S1' });

    expect(mockClient.post).toHaveBeenCalledWith('/v1/device/profiles/match', { serial: 'S1' });
  });

  // pkg/webservice/v1/device/template_types.go AssignProfileToDeviceRequest
  // reads ek_serial, mac_address and device_id; the profile id is the path
  // (#2049).
  it('assignProfileToDevice sends ek_serial, mac_address and device_id', async () => {
    await service.assignProfileToDevice({ profileId: '7', ekSerial: 'ek-1', macAddress: 'aa:bb', deviceId: 'd-1' });

    expect(mockClient.post).toHaveBeenCalledWith('/v1/device/profiles/7/assign', {
      ek_serial: 'ek-1',
      mac_address: 'aa:bb',
      device_id: 'd-1',
    });
    const body = vi.mocked(mockClient.post).mock.calls[0]?.[1] as Record<string, unknown>;
    for (const key of ['profileId', 'ekSerial', 'macAddress', 'deviceId']) {
      expect(body).not.toHaveProperty(key);
    }
  });

  it('assignProfileToDevice leaves out the fields it is not given', async () => {
    await service.assignProfileToDevice({ profileId: '7', ekSerial: 'ek-1' });

    expect(mockClient.post).toHaveBeenCalledWith('/v1/device/profiles/7/assign', { ek_serial: 'ek-1' });
  });

  // Config delivery refuses a profile with no prestaged EK certificate
  // (configdelivery verifyEKBinding); the assign route takes it as ek_cert (#2515).
  it('assignProfileToDevice sends ek_cert', async () => {
    const pem = '-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----';
    await service.assignProfileToDevice({ profileId: '7', ekSerial: 'ek-1', ekCert: pem });

    expect(mockClient.post).toHaveBeenCalledWith('/v1/device/profiles/7/assign', { ek_serial: 'ek-1', ek_cert: pem });
  });

  it('unassignProfileFromDevice posts to the unassign route', async () => {
    await service.unassignProfileFromDevice('7');

    expect(mockClient.post).toHaveBeenCalledWith('/v1/device/profiles/7/unassign');
  });

  // pkg/device/wire_id.go emits uint64 profile ids as decimal strings; a
  // JS number rounds an id above 2^53 to another profile (#2515).
  it('assign and unassign keep a profile id above 2^53 as its decimal string', async () => {
    await service.assignProfileToDevice({ profileId: '9007199254740993', ekSerial: 'ek-1' });
    await service.unassignProfileFromDevice('9007199254740993');

    expect(mockClient.post).toHaveBeenNthCalledWith(1, '/v1/device/profiles/9007199254740993/assign', {
      ek_serial: 'ek-1',
    });
    expect(mockClient.post).toHaveBeenNthCalledWith(2, '/v1/device/profiles/9007199254740993/unassign');
  });

  it('assign and unassign refuse a profile id that is not a decimal string', async () => {
    await expect(service.assignProfileToDevice({ profileId: '7/../x', ekSerial: 'ek-1' })).rejects.toThrow(
      'profileId must be a decimal string'
    );
    await expect(service.unassignProfileFromDevice('7/../x')).rejects.toThrow('profileId must be a decimal string');
    expect(mockClient.post).not.toHaveBeenCalled();
  });
});
