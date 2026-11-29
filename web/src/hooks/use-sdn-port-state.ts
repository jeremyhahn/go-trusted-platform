"use client";

/**
 * SDN port state hook: GetPort and SetPortState on
 * `GET|PUT /api/v1/sdn/bridges/{name}/ports/{port}/state`
 * (pkg/webservice/v1/rest/sdn/handlers.go lines 184-205).
 *
 * The hook calls the SDK SDNService from `useSDN()` (`getPort`,
 * `setPortState`), never a hand-written fetch.
 *
 * Setting a port down cuts its traffic, so a control that does it must ask
 * the operator to confirm first.
 */

import { useMemo } from "react";
import { useSDN, type ApiResponse, type Port } from "trusted-platform-sdk";

export type PortAdminState = "up" | "down";

export interface PortStateInput {
  adminState: PortAdminState;
  ingressRate?: number;
  ingressBurst?: number;
  egressRate?: number;
  egressBurst?: number;
}

export interface GetPortStateResult {
  port: Port;
}

export interface SetPortStateResult {
  status: { success: boolean; message: string };
  port?: Port;
}

export function portStatePath(bridgeId: string, portId: string): string {
  return `/v1/sdn/bridges/${encodeURIComponent(bridgeId)}/ports/${encodeURIComponent(portId)}/state`;
}

const RATE_FIELDS = ["ingressRate", "ingressBurst", "egressRate", "egressBurst"] as const;

/** The request body: adminState, plus each rate or burst only when it is a finite number > 0 (rounded down). */
export function portStateBody(input: PortStateInput): Record<string, unknown> {
  const body: Record<string, unknown> = { adminState: input.adminState };
  for (const field of RATE_FIELDS) {
    const value = input[field];
    if (typeof value === "number" && Number.isFinite(value) && value > 0) {
      const whole = Math.floor(value);
      if (whole > 0) body[field] = whole;
    }
  }
  return body;
}

export function useSDNPortState(bridgeId: string, portId: string) {
  const sdn = useSDN();
  return useMemo(
    () => ({
      getPort: (): Promise<ApiResponse<GetPortStateResult>> => sdn.getPort(bridgeId, portId),
      setPortState: (input: PortStateInput): Promise<ApiResponse<SetPortStateResult>> =>
        sdn.setPortState({
          bridgeId,
          portId,
          ...(portStateBody(input) as unknown as PortStateInput),
        }),
    }),
    [sdn, bridgeId, portId]
  );
}
