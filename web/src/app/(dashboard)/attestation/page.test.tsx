import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import AttestationPage from "./page";

// #643: the page reported "Total 2, Verified 0, Failed 0, Pending 2" for two
// manifests with no host section and no verifier verdict at all, and showed
// it as a clean dashboard. The summary now counts the verifier's verdicts and
// names the states nobody is acting on.

const service = {
  listManifests: vi.fn(),
  listDeviceReports: vi.fn(),
  buildManifest: vi.fn(),
};

vi.mock("next/navigation", () => ({
  useRouter: () => ({ push: vi.fn() }),
}));

vi.mock("@/hooks", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/hooks")>()),
  useAttestation: () => service,
  useToast: () => ({ toast: vi.fn() }),
  // The server's capabilities listing: every op enabled except those in capsOff.
  useCapabilities: () => ({
    loading: false,
    error: undefined,
    capability: (op: string) =>
      capsOff.includes(op)
        ? offReason === undefined
          ? { enabled: false }
          : { enabled: false, reason: offReason }
        : { enabled: true },
    reload: () => {},
  }),
}));

// The row menu renders each action as a plain button carrying its disabled
// state and title: opening the Radix dropdown under jsdom takes longer than
// the test timeout on this page. DataTableRowActions passes both to its item.
vi.mock("@/components/ui/data-table-row-actions", () => ({
  DataTableRowActions: ({
    row,
    actions = [],
  }: {
    row: unknown;
    actions?: { label: string; onClick: (row: unknown) => void; disabled?: boolean; title?: string }[];
  }) => (
    <div>
      {actions.map((a) => (
        <button
          key={a.label}
          type="button"
          data-testid={`row-action-${a.label}`}
          disabled={a.disabled}
          title={a.title}
          onClick={() => a.onClick(row)}
        >
          {a.label}
        </button>
      ))}
    </div>
  ),
}));

const BUILD_OP = "POST /api/v1/attestation/manifests/build";
const OFF_REASON = "not-configured: attestation";
let capsOff: string[] = [];
// The reason an off op carries; undefined leaves Capability.reason out.
let offReason: string | undefined = OFF_REASON;

// The two manifests the issue measured: no host section, no signature.
const unsignedManifests = {
  data: {
    manifests: [
      { id: "m-1", hostId: "lab-node-1", timestamp: "2026-08-31T00:00:00Z" },
      { id: "m-2", hostId: "lab-node-2", timestamp: "2026-08-31T00:00:00Z" },
    ],
  },
  success: true,
};

function report(deviceId: string, verified: boolean, cryptographicFailure: boolean, fresh: boolean) {
  return {
    device_id: deviceId,
    verified,
    cryptographic_failure: cryptographicFailure,
    fresh,
    age_seconds: fresh ? 42 : 7200,
  };
}

function reports(...items: ReturnType<typeof report>[]) {
  return { data: { reports: items, count: items.length }, success: true };
}

describe("AttestationPage verdict summary", () => {
  beforeEach(() => {
    service.listManifests.mockResolvedValue(unsignedManifests);
  });

  afterEach(() => {
    cleanup();
    vi.clearAllMocks();
  });

  it("flags a fleet with manifests but no verdict instead of calling it pending", async () => {
    service.listDeviceReports.mockResolvedValue(reports());
    render(<AttestationPage />);

    const problems = await screen.findByTestId("attestation-fleet-problems");
    expect(problems.textContent).toContain("No device has an attestation verdict");
    expect(screen.getByTestId("attestation-stat-total").textContent).toBe("0");
    expect(screen.getByTestId("attestation-stat-verified").textContent).toBe("0");
    expect(screen.queryByText("Pending")).toBeNull();
    expect(await screen.findAllByText("Unsigned")).toHaveLength(2);
  });

  it("counts verdicts from the verifier and names stale and unverdicted devices", async () => {
    service.listDeviceReports.mockResolvedValue(
      reports(report("1", true, false, true), report("2", false, false, false))
    );
    render(<AttestationPage />);

    const problems = await screen.findByTestId("attestation-fleet-problems");
    expect(screen.getByTestId("attestation-stat-total").textContent).toBe("2");
    expect(screen.getByTestId("attestation-stat-verified").textContent).toBe("1");
    expect(screen.getByTestId("attestation-stat-failed").textContent).toBe("0");
    expect(screen.getByTestId("attestation-stat-not-verified").textContent).toBe("1");
    expect(screen.getByTestId("attestation-stat-stale").textContent).toContain("1 stale");
    expect(problems.textContent).toContain("1 device reached no verdict");
    expect(problems.textContent).toContain("1 device past the collector TTL");
  });

  it("shows no problem when every device is verified on fresh evidence", async () => {
    service.listDeviceReports.mockResolvedValue(
      reports(report("1", true, false, true), report("2", true, false, true))
    );
    render(<AttestationPage />);

    await vi.waitFor(() =>
      expect(screen.getByTestId("attestation-stat-verified").textContent).toBe("2")
    );
    expect(screen.queryByTestId("attestation-fleet-problems")).toBeNull();
  });

  it("says so when the reporting service is not configured", async () => {
    service.listDeviceReports.mockResolvedValue({
      error: { status: 503, message: "attestation reporting is not configured" },
      success: false,
    });
    render(<AttestationPage />);

    const problems = await screen.findByTestId("attestation-fleet-problems");
    expect(problems.textContent).toContain("Attestation reporting is not configured on this node");
  });
});

describe("AttestationPage links", () => {
  beforeEach(() => {
    service.listManifests.mockResolvedValue(unsignedManifests);
    service.listDeviceReports.mockResolvedValue(reports());
  });

  afterEach(() => {
    cleanup();
    vi.clearAllMocks();
  });

  it("links to the caller policy and device verdicts pages", async () => {
    render(<AttestationPage />);

    expect(screen.getByRole("link", { name: "Caller policy" }).getAttribute("href")).toBe(
      "/attestation/callers"
    );
    expect(screen.getByRole("link", { name: "Device verdicts" }).getAttribute("href")).toBe(
      "/attestation/verdicts"
    );
    expect(screen.getByTestId("attestation-link-callers")).toBeTruthy();
    expect(screen.getByTestId("attestation-link-verdicts")).toBeTruthy();
    await screen.findAllByText("Unsigned");
  });

  it("links to the collect attestation page", async () => {
    render(<AttestationPage />);

    expect(screen.getByRole("link", { name: "Collect attestation" }).getAttribute("href")).toBe(
      "/attestation/collect"
    );
    expect(screen.getByTestId("attestation-link-collect")).toBeTruthy();
    await screen.findAllByText("Unsigned");
  });
});

// #2038: the "Request New Attestation" row action builds a manifest through
// BuildManifest, so it waits for the server to offer the op and still asks
// for a confirm before it sends anything.
describe("AttestationPage Request New Attestation gate", () => {
  beforeEach(() => {
    service.listManifests.mockResolvedValue(unsignedManifests);
    service.listDeviceReports.mockResolvedValue(reports());
    service.buildManifest.mockResolvedValue({ data: {}, success: true });
  });

  afterEach(() => {
    cleanup();
    vi.clearAllMocks();
    vi.unstubAllGlobals();
    capsOff = [];
    offReason = OFF_REASON;
  });

  async function openRequestItem() {
    await screen.findAllByText("Unsigned");
    return screen.getAllByTestId("row-action-Request New Attestation")[0] as HTMLButtonElement;
  }

  it("disables the action with the server's reason when BuildManifest is off", async () => {
    capsOff = [BUILD_OP];
    const confirm = vi.fn(() => true);
    vi.stubGlobal("confirm", confirm);
    render(<AttestationPage />);

    const item = await openRequestItem();
    expect(item.disabled).toBe(true);
    expect(item.getAttribute("title")).toBe(OFF_REASON);

    fireEvent.click(item);
    expect(confirm).not.toHaveBeenCalled();
    expect(service.buildManifest).not.toHaveBeenCalled();
  });

  // Capability.reason is optional: an op that is off with no reason, or an
  // empty one, must still hold the action and send no build POST.
  it.each([
    ["omitted", undefined],
    ["empty", ""],
  ])("disables the action when BuildManifest is off with the reason %s", async (_name, reason) => {
    capsOff = [BUILD_OP];
    offReason = reason;
    const confirm = vi.fn(() => true);
    vi.stubGlobal("confirm", confirm);
    render(<AttestationPage />);

    const item = await openRequestItem();
    expect(item.disabled).toBe(true);
    expect(item.getAttribute("title")).toBe("Building manifests is not available on this server");

    fireEvent.click(item);
    expect(confirm).not.toHaveBeenCalled();
    expect(service.buildManifest).not.toHaveBeenCalled();
  });

  it("sends nothing when the confirm is cancelled", async () => {
    const confirm = vi.fn(() => false);
    vi.stubGlobal("confirm", confirm);
    render(<AttestationPage />);

    const item = await openRequestItem();
    expect(item.disabled).toBe(false);
    fireEvent.click(item);

    expect(confirm).toHaveBeenCalledTimes(1);
    expect(service.buildManifest).not.toHaveBeenCalled();
  });

  it("builds a manifest after the confirm when BuildManifest is on", async () => {
    const confirm = vi.fn(() => true);
    vi.stubGlobal("confirm", confirm);
    render(<AttestationPage />);

    const item = await openRequestItem();
    fireEvent.click(item);

    expect(confirm).toHaveBeenCalledTimes(1);
    await vi.waitFor(() =>
      expect(service.buildManifest).toHaveBeenCalledWith(
        expect.objectContaining({ config: { hostId: "lab-node-1" } })
      )
    );
  });
});

// #2038: the overview lists host manifests through ListManifests only when
// the server offers the op; when it is off the list is not read, the
// server's reason stands in for the table and no row action is offered.
describe("AttestationPage ListManifests gate", () => {
  beforeEach(() => {
    service.listManifests.mockResolvedValue(unsignedManifests);
    service.listDeviceReports.mockResolvedValue(reports());
  });

  afterEach(() => {
    cleanup();
    vi.clearAllMocks();
    capsOff = [];
  });

  it("does not read the list and shows the server's reason when ListManifests is off", async () => {
    capsOff = ["GET /api/v1/attestation/manifests"];
    render(<AttestationPage />);

    const card = await screen.findByTestId("attestation-manifests-not-enabled");
    expect(card.textContent).toContain(OFF_REASON);
    expect(service.listManifests).not.toHaveBeenCalled();
    expect(screen.queryByTestId("row-action-Request New Attestation")).toBeNull();
  });

  it("reads the list when ListManifests is on", async () => {
    render(<AttestationPage />);

    expect(await screen.findAllByText("Unsigned")).toHaveLength(2);
    expect(service.listManifests).toHaveBeenCalled();
    expect(screen.queryByTestId("attestation-manifests-not-enabled")).toBeNull();
  });
});
