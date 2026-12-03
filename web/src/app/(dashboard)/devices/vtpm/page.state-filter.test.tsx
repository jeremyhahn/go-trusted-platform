import * as React from "react";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

// The state filter keeps only the rows in the chosen state. The list route
// takes no state, so the page filters on its own: a Sealed filter used to
// re-read the list and still show every (active) bundle.

const { vtpm, toast } = vi.hoisted(() => ({
  vtpm: {
    listBundles: vi.fn(),
    createBundle: vi.fn(),
    deleteBundle: vi.fn(),
    sealData: vi.fn(),
  },
  toast: vi.fn(),
}));

vi.mock("@/hooks", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/hooks")>()),
  useVTPM: () => vtpm,
  useToast: () => ({ toast }),
}));

vi.mock("@/hooks/use-toast", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/hooks/use-toast")>()),
  useToast: () => ({ toast }),
}));

vi.mock("next/navigation", () => ({
  useRouter: () => ({ push: vi.fn(), replace: vi.fn(), back: vi.fn(), refresh: vi.fn(), prefetch: vi.fn() }),
  usePathname: () => "/devices/vtpm",
  useSearchParams: () => new URLSearchParams(),
}));

vi.mock("@/hooks/use-capabilities", () => ({
  useCapabilities: () => ({ loading: false, error: undefined, capability: () => ({ enabled: true }) }),
}));

// The Radix select does not open in jsdom: a native select stands in for it
// and keeps the page's value and onValueChange.
vi.mock("@/components/ui/select", () => {
  const Ctx = React.createContext<{ value?: string; onValueChange?: (v: string) => void }>({});
  const Select = ({
    value,
    onValueChange,
    children,
  }: {
    value?: string;
    onValueChange?: (v: string) => void;
    children?: React.ReactNode;
  }) => <Ctx.Provider value={{ value, onValueChange }}>{children}</Ctx.Provider>;
  const SelectContent = ({ children }: { children?: React.ReactNode }) => {
    const { value, onValueChange } = React.useContext(Ctx);
    return (
      <select aria-label="State" value={value} onChange={(e) => onValueChange?.(e.target.value)}>
        {children}
      </select>
    );
  };
  const SelectItem = ({ value, children }: { value: string; children?: React.ReactNode }) => (
    <option value={value}>{children}</option>
  );
  const Pass = () => null;
  return { Select, SelectContent, SelectItem, SelectTrigger: Pass, SelectValue: Pass };
});

import VTPMPage from "./page";

const bundles = [{ id: "b-1", manifest: { hostname: "vm-alpha" }, createdAt: new Date().toISOString() }];

beforeEach(() => {
  for (const fn of Object.values(vtpm)) fn.mockReset();
  vtpm.listBundles.mockResolvedValue({ data: { bundles } });
  toast.mockReset();
});

afterEach(() => {
  cleanup();
});

describe("vTPM state filter", () => {
  it("Sealed drops the active bundle and Active restores it", async () => {
    render(<VTPMPage />);
    await screen.findAllByText("vm-alpha");

    fireEvent.change(screen.getByRole("combobox", { name: "State" }), { target: { value: "sealed" } });
    await waitFor(() => expect(vtpm.listBundles).toHaveBeenCalledTimes(2));
    await waitFor(() =>
      expect(screen.queryAllByText("vm-alpha").filter((el) => el.closest("tr"))).toHaveLength(0),
    );

    fireEvent.change(screen.getByRole("combobox", { name: "State" }), { target: { value: "active" } });
    expect((await screen.findAllByText("vm-alpha")).some((el) => el.closest("tr"))).toBe(true);

    fireEvent.change(screen.getByRole("combobox", { name: "State" }), { target: { value: "all" } });
    expect((await screen.findAllByText("vm-alpha")).some((el) => el.closest("tr"))).toBe(true);
  });
});
