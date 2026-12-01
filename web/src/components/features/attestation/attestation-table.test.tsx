import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";

import { AttestationTable } from "./attestation-table";
import type { Attestation } from "@/types/security";

// #2038 (PR #2520, Codex round 2): a disabled DropdownMenuItem takes no
// pointer events and is skipped by keyboard navigation, so a reason carried
// only as its title is never seen. The reason must be visible text, and the
// action must hold on the disabled flag whatever the reason says.

// The row menu renders each action as a plain button carrying its label and
// disabled state, plus a second button that calls onClick even when the item
// is disabled, so the action's own early return is tested.
vi.mock("@/components/ui/data-table-row-actions", () => ({
  DataTableRowActions: ({
    row,
    actions = [],
  }: {
    row: unknown;
    actions?: { label: string; onClick: (row: unknown) => void; disabled?: boolean }[];
  }) => (
    <div>
      {actions.map((a) => (
        <div key={a.label}>
          <button
            type="button"
            data-testid={`row-action-${a.label}`}
            disabled={a.disabled}
            onClick={() => a.onClick(row)}
          >
            {a.label}
          </button>
          <button
            type="button"
            data-testid={`row-action-force-${a.label}`}
            onClick={() => a.onClick(row)}
          />
        </div>
      ))}
    </div>
  ),
}));

const FALLBACK = "Building manifests is not available on this server";

const attestations: Attestation[] = [
  {
    id: "m-1",
    deviceId: "lab-node-1",
    deviceName: "lab-node-1",
    tpmManufacturer: "unknown",
    status: "unsigned",
    attestedAt: "2026-08-31T00:00:00Z",
  },
];

describe("AttestationTable Request New Attestation gate", () => {
  afterEach(() => {
    cleanup();
  });

  it("shows the server's reason as visible text when the action is disabled", () => {
    const onRequest = vi.fn();
    render(
      <AttestationTable
        attestations={attestations}
        onRequestAttestation={onRequest}
        requestAttestationDisabled
        requestAttestationDisabledReason="not-configured: attestation"
      />
    );

    expect(screen.getByText("not-configured: attestation")).toBeTruthy();
    const item = screen.getByTestId("row-action-Request New Attestation") as HTMLButtonElement;
    expect(item.disabled).toBe(true);
    fireEvent.click(screen.getByTestId("row-action-force-Request New Attestation"));
    expect(onRequest).not.toHaveBeenCalled();
  });

  it.each([
    ["omitted", undefined],
    ["empty", ""],
  ])("shows the fallback text and holds the action when the reason is %s", (_name, reason) => {
    const onRequest = vi.fn();
    render(
      <AttestationTable
        attestations={attestations}
        onRequestAttestation={onRequest}
        requestAttestationDisabled
        requestAttestationDisabledReason={reason}
      />
    );

    expect(screen.getByText(FALLBACK)).toBeTruthy();
    const item = screen.getByTestId("row-action-Request New Attestation") as HTMLButtonElement;
    expect(item.disabled).toBe(true);
    fireEvent.click(screen.getByTestId("row-action-force-Request New Attestation"));
    expect(onRequest).not.toHaveBeenCalled();
  });

  it("offers the action and shows no reason when it is enabled", () => {
    const onRequest = vi.fn();
    render(<AttestationTable attestations={attestations} onRequestAttestation={onRequest} />);

    expect(screen.queryByText(FALLBACK)).toBeNull();
    const item = screen.getByTestId("row-action-Request New Attestation") as HTMLButtonElement;
    expect(item.disabled).toBe(false);
    fireEvent.click(item);
    expect(onRequest).toHaveBeenCalledWith(attestations[0]);
  });
});
