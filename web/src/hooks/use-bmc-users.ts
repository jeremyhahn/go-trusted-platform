"use client";

/**
 * BMC users hook: ListUsers, CreateUser, DeleteUser, SetUserPassword and
 * SetUserPrivilege (`GET` / `POST /api/v1/bmc/{profileID}/users`, `DELETE
 * /api/v1/bmc/{profileID}/users/{slot}`, `PUT .../users/{slot}/password`,
 * `PUT .../users/{slot}/privilege`), served by
 * pkg/webservice/v1/bmc/handler.go.
 *
 * Goes through the SDK BMCService (`client.bmc`), which sends the writes once
 * with retries off. Passwords pass straight to the SDK; the hook keeps none.
 */

import { useMemo } from "react";
import { usePlatformClient } from "trusted-platform-sdk";

/** The privilege names the user routes accept, lowest first. */
export const BMC_PRIVILEGES = ["no-access", "callback", "user", "operator", "administrator"] as const;

export type BMCPrivilege = (typeof BMC_PRIVILEGES)[number];

/** pkg/bmc/user.go User; privilege is the numeric IPMI level. */
export interface BMCUserEntry {
  slot: number;
  username: string;
  enabled: boolean;
  privilege: number;
  channel: number;
}

export interface BMCNewUser {
  slot: number;
  username: string;
  enabled: boolean;
  privilege: BMCPrivilege;
  channel: number;
  password: string;
}

const PRIVILEGE_BY_LEVEL: Record<number, BMCPrivilege> = {
  0x01: "callback",
  0x02: "user",
  0x03: "operator",
  0x04: "administrator",
  0x0f: "no-access",
};

export function isBMCPrivilege(s: string): s is BMCPrivilege {
  return (BMC_PRIVILEGES as readonly string[]).includes(s);
}

/** The name of a numeric IPMI privilege level; an unknown level as hex (0x09). */
export function bmcPrivilegeName(level: number): string {
  return PRIVILEGE_BY_LEVEL[level] ?? `0x${level.toString(16).padStart(2, "0")}`;
}

export function useBMCUsers(profileID: string) {
  const client = usePlatformClient();
  return useMemo(() => {
    const bmc = client.bmc;
    return {
      listUsers: () => bmc.listUsers(profileID),
      createUser: (user: BMCNewUser) =>
        bmc.createUser(profileID, { ...user, username: user.username.trim() }),
      deleteUser: (slot: number) => bmc.deleteUser(profileID, slot),
      setUserPassword: (slot: number, password: string) => bmc.setUserPassword(profileID, slot, password),
      setUserPrivilege: (slot: number, privilege: BMCPrivilege, channel?: number) =>
        bmc.setUserPrivilege(profileID, slot, privilege, channel),
    };
  }, [client, profileID]);
}
