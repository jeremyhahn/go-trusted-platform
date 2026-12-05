import { cleanup, renderHook } from '@testing-library/react';
import type { ReactNode } from 'react';
import { afterEach, describe, expect, it, vi } from 'vitest';

import { ok, stubControlPlane, withControlPlane } from '@/test/control-plane-fetch';
import { BMC_PRIVILEGES, bmcPrivilegeName, useBMCUsers } from './use-bmc-users';

// #2039: useBMCUsers calls the SDK BMCService user routes for one profile.

const USERS_PATH = '/api/v1/bmc/42/users';

function wrapper({ children }: { children: ReactNode }) {
  return withControlPlane(children);
}

describe('useBMCUsers', () => {
  afterEach(() => {
    cleanup();
    vi.unstubAllGlobals();
  });

  it('names the numeric IPMI privileges', () => {
    expect(bmcPrivilegeName(1)).toBe('callback');
    expect(bmcPrivilegeName(2)).toBe('user');
    expect(bmcPrivilegeName(3)).toBe('operator');
    expect(bmcPrivilegeName(4)).toBe('administrator');
    expect(bmcPrivilegeName(15)).toBe('no-access');
    expect(bmcPrivilegeName(9)).toBe('0x09');
    expect(BMC_PRIVILEGES).toEqual(['no-access', 'callback', 'user', 'operator', 'administrator']);
  });

  it('sends each user op to its route', async () => {
    const sent = stubControlPlane({
      [`GET ${USERS_PATH}`]: ok([]),
      [`POST ${USERS_PATH}`]: ok({ slot: 4, username: 'u', enabled: false, privilege: 2, channel: 1 }),
      [`DELETE ${USERS_PATH}/4`]: ok({ status: 'ok' }),
      [`PUT ${USERS_PATH}/4/password`]: ok({ status: 'ok' }),
      [`PUT ${USERS_PATH}/4/privilege`]: ok({ status: 'ok' }),
    });
    const { result } = renderHook(() => useBMCUsers('42'), { wrapper });

    expect((await result.current.listUsers()).success).toBe(true);
    await result.current.createUser({
      slot: 4,
      username: ' u ',
      enabled: false,
      privilege: 'user',
      channel: 1,
      password: 'p',
    });
    await result.current.deleteUser(4);
    await result.current.setUserPassword(4, 'p2');
    await result.current.setUserPrivilege(4, 'operator', 1);

    expect(sent).toEqual([
      { method: 'GET', path: USERS_PATH, body: undefined },
      {
        method: 'POST',
        path: USERS_PATH,
        body: { slot: 4, username: 'u', enabled: false, privilege: 'user', channel: 1, password: 'p' },
      },
      { method: 'DELETE', path: `${USERS_PATH}/4`, body: undefined },
      { method: 'PUT', path: `${USERS_PATH}/4/password`, body: { password: 'p2' } },
      { method: 'PUT', path: `${USERS_PATH}/4/privilege`, body: { privilege: 'operator', channel: 1 } },
    ]);
  });
});
