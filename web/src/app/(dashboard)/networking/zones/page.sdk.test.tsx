import { cleanup, render, screen } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi, type MockInstance } from "vitest";
import type { ReactNode } from "react";

// #2043 (folded from #2167): the zones page lists zones through the SDK SDN
// client (useSDN, the network boundary, mocked here) instead of a hand-built
// fetch(), and shows the SDK's error message when the list is refused.

const { sdn, toast } = vi.hoisted(() => ({
  sdn: {
    listNetworkZones: vi.fn(),
    createNetworkZone: vi.fn(),
    updateNetworkZone: vi.fn(),
    deleteNetworkZone: vi.fn(),
  },
  toast: vi.fn(),
}));

vi.mock("@/hooks", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/hooks")>()),
  useSDN: () => sdn,
}));

vi.mock("@/hooks/use-toast", () => ({ useToast: () => ({ toast }) }));

// #2065 gates the page on the caller's capabilities; this spec checks the
// SDK list path, so every zone route is granted.
vi.mock("@/hooks/use-capabilities", () => ({ useCapabilities: () => ({ loading: false, error: undefined, capability: () => ({ enabled: true }) }) }));

type Row = Record<string, unknown>;
type Column = { id?: string; accessorKey?: string; cell?: (ctx: { row: { getValue: (k: string) => unknown; original: Row } }) => ReactNode };

// The table renders each column's own cell renderer, so the page's
// formatting is what the test reads; selection and paging are the table's.
vi.mock("@/components/ui/data-table", () => ({
  createSelectColumn: () => ({ id: "select" }),
  DataTable: ({ columns, data }: { columns: Column[]; data: Row[] }) => (
    <div>
      {data.map((r, ri) => (
        <div key={ri} data-testid={`row-${String(r.name)}`}>
          {columns
            .filter((c) => c.cell)
            .map((c, i) => (
              <div key={i} data-col={c.accessorKey ?? c.id}>
                {c.cell!({ row: { getValue: (k) => r[k], original: r } })}
              </div>
            ))}
        </div>
      ))}
    </div>
  ),
}));

vi.mock("@/components/ui/data-table-row-actions", () => ({
  DataTableRowActions: ({ row, actions }: { row: Row; actions: { label: string; onClick: (r: Row) => void }[] }) => (
    <div>
      {actions.map((a) => (
        <button key={a.label} onClick={() => a.onClick(row)}>
          {a.label}
        </button>
      ))}
    </div>
  ),
}));

import ZonesPage from "./page";

describe("ZonesPage", () => {
  let fetchSpy: MockInstance<typeof fetch>;

  beforeEach(() => {
    vi.clearAllMocks();
    fetchSpy = vi.spyOn(globalThis, "fetch");
  });

  afterEach(() => {
    fetchSpy.mockRestore();
    cleanup();
  });

  it("lists the zones the SDK returns", async () => {
    sdn.listNetworkZones.mockResolvedValue({ success: true, data: { zones: [{ name: "lab", offset: 9 }] } });

    render(<ZonesPage />);

    const row = await screen.findByTestId("row-lab");
    expect(row.textContent).toContain("lab");
    expect(sdn.listNetworkZones).toHaveBeenCalled();
    expect(fetchSpy).not.toHaveBeenCalled();
  });

  it("shows the SDK error when the list fails", async () => {
    sdn.listNetworkZones.mockResolvedValue({ success: false, error: { code: "FORBIDDEN", message: "zone list refused" } });

    render(<ZonesPage />);

    expect(await screen.findByText("zone list refused")).toBeTruthy();
    expect(fetchSpy).not.toHaveBeenCalled();
  });
});
