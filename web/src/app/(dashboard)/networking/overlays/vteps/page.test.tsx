import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { PlatformClient, PlatformProvider } from "trusted-platform-sdk";

import { ToastProbe } from "@/test/control-plane-fetch";

import OverlayVtepsPage from "./page";
const auth: { current: { user: { roles: string[] } } | null } = { current: { user: { roles: ["admin"] } } };
vi.mock("@/contexts/AuthContext", async (importOriginal) => ({ ...(await importOriginal<typeof import("@/contexts/AuthContext")>()), useOptionalAuth: () => auth.current }));

// #2059: the VTEPs page drives the overlay through client.overlay (the SDK's
// REST routes under /api/v1/overlay). These tests stub fetch, the boundary
// the browser crosses, with the protojson envelopes the webservice writes.

function jsonResponse(status: number, body: unknown): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  });
}

function ok(payload: unknown): Response {
  return jsonResponse(200, { code: 200, error: "", success: true, payload });
}

function failure(status: number, error: string): Response {
  return jsonResponse(status, { code: status, error, success: false });
}

const status = {
  nodeId: "node-a",
  vtepIp: "192.0.2.1",
  vtepCount: 2,
  vniCount: 1,
  tunnelCount: 1,
  remoteMacCount: 1,
  healthy: true,
  vxlanPort: 4789,
  underlayMtu: 1500,
};
const vtepA = { nodeId: "node-a", ip: "192.0.2.1", healthy: true, lastSeen: "2026-11-21T10:00:00Z" };
const vtepB = { nodeId: "node-b", ip: "192.0.2.2", healthy: false, lastSeen: "2026-11-21T09:59:00Z" };
const vni = {
  id: "vni-5001",
  config: { vni: 5001, name: "tenant-blue" },
  createdAt: "2026-11-21T09:00:00Z",
  macCount: 1,
};
const tunnel = {
  localVtep: "node-a",
  remoteVtep: "node-b",
  vni: 5001,
  state: "up",
  bytesTx: "4096",
  bytesRx: "8192",
};
const mac = {
  mac: "aa:bb:cc:dd:ee:ff",
  vni: 5001,
  remoteVtep: "node-b",
  learnedAt: "2026-11-21T09:30:00Z",
};

type Route = (method: string, url: URL) => Response | undefined;

const base = "/api/v1/overlay";

/** Answers every overlay read and the two deletes, consulting `extra` first. */
function routes(extra: Route = () => undefined) {
  return (input: RequestInfo | URL, init?: RequestInit) => {
    const url = new URL(String(input));
    const method = init?.method ?? "GET";
    const answer = extra(method, url);
    if (answer) {
      return Promise.resolve(answer);
    }
    const key = `${method} ${url.pathname}`;
    switch (key) {
      case `GET /api/v1/capabilities`:
        // #2059: the destructive controls sit in the capability gate, which
        // fails closed; this server offers every overlay op.
        return Promise.resolve(
          ok({
            capabilities: [
              `DELETE ${base}/vnis/{vni:[0-9]+}`,
              `DELETE ${base}/macs`,
              `GET ${base}/vteps/{nodeId}`,
              `GET ${base}/tunnels/stats`,
            ].map((op) => ({ op, kind: "route", enabled: true })),
            total: 4,
            enabled: 4,
          })
        );
      case `GET ${base}/status`:
        return Promise.resolve(ok({ status }));
      case `GET ${base}/vteps`:
        return Promise.resolve(ok({ vteps: [vtepA, vtepB] }));
      case `GET ${base}/vteps/node-a`:
        return Promise.resolve(ok({ vtep: vtepA }));
      case `GET ${base}/vnis`:
        return Promise.resolve(ok({ vnis: [vni] }));
      case `GET ${base}/tunnels`:
        return Promise.resolve(ok({ tunnels: [tunnel] }));
      case `GET ${base}/tunnels/stats`:
        return Promise.resolve(ok({ tunnel }));
      case `GET ${base}/macs`:
        return Promise.resolve(ok({ macs: [mac] }));
      case `DELETE ${base}/vnis/5001`:
      case `DELETE ${base}/macs`:
        return Promise.resolve(ok({ status: { success: true, message: "" } }));
      default:
        return Promise.resolve(failure(404, `no route ${key}`));
    }
  };
}

/** Answers the status reads in order: the first read gets bodies[0], each later read the next body, the last one repeating. */
function statusReads(...bodies: Array<typeof status>): Route {
  let n = 0;
  return (method, url) =>
    method === "GET" && url.pathname === `${base}/status`
      ? ok({ status: bodies[Math.min(n++, bodies.length - 1)] })
      : undefined;
}

describe("OverlayVtepsPage", () => {
  const fetchMock = vi.fn<typeof fetch>();

  function renderPage() {
    const client = new PlatformClient({
      baseUrl: "https://platform.test/api",
      fetch: fetchMock,
      retry: { maxRetries: 0 },
    });
    return render(
      <PlatformProvider client={client}>
        <OverlayVtepsPage />
      </PlatformProvider>
    );
  }

  /** The calls fetch saw for one method and path. */
  function callsTo(method: string, path: string) {
    return fetchMock.mock.calls.filter(([input, init]) => {
      return (init?.method ?? "GET") === method && new URL(String(input)).pathname === path;
    });
  }

  /** The named control once the capability gate has opened it (#2059). */
  async function openControl(name: string) {
    const control = await screen.findByRole("button", { name });
    await waitFor(() => expect((control as HTMLButtonElement).disabled).toBe(false));
    return control;
  }

  beforeEach(() => {
    fetchMock.mockReset();
    auth.current = { user: { roles: ["admin"] } };
  });

  afterEach(() => {
    cleanup();
  });

  it("lists the VTEPs, VNIs, tunnels and remote MACs", async () => {
    fetchMock.mockImplementation(routes());
    renderPage();

    const table = screen.getByTestId("vteps-table");
    expect(await within(table).findByText("node-b")).toBeTruthy();
    expect(await screen.findByText("tenant-blue")).toBeTruthy();
    expect(await screen.findByText("aa:bb:cc:dd:ee:ff")).toBeTruthy();
  });

  it("shows the overlay status card", async () => {
    fetchMock.mockImplementation(routes());
    renderPage();

    const card = await screen.findByTestId("overlay-status");
    await waitFor(() => expect(card.textContent).toContain("192.0.2.1"));
    expect(card.textContent).toContain("4789");
    expect(card.textContent).toContain("1500");
    expect(card.textContent).toContain("healthy");
  });

  it("shows the status error and still lists VTEPs", async () => {
    fetchMock.mockImplementation(
      routes((method, url) =>
        method === "GET" && url.pathname === `${base}/status`
          ? failure(503, "overlay controller not configured")
          : undefined
      )
    );
    renderPage();

    const err = await screen.findByTestId("overlay-status-error");
    expect(err.textContent).toContain("overlay controller not configured");
    expect(await within(screen.getByTestId("vteps-table")).findByText("node-a")).toBeTruthy();
  });

  /** Refuses only the GET of one overlay list with a 403; every other read answers. */
  function refuseList(path: string): Route {
    return (method, url) => (method === "GET" && url.pathname === path ? failure(403, "forbidden") : undefined);
  }

  // Ported from the deleted mocked overlay.spec.ts: one refused list must not
  // clear or disable the others (the real-server harness has no overlay
  // controller, so every list answers 503 there).
  it("a refused tunnels list leaves the VTEPs and VNIs usable", async () => {
    fetchMock.mockImplementation(routes(refuseList(`${base}/tunnels`)));
    renderPage();

    expect(await screen.findByTestId("tunnels-list-error")).toBeTruthy();
    expect(await within(screen.getByTestId("vteps-table")).findByText("node-a")).toBeTruthy();
    expect(await within(screen.getByTestId("vnis-table")).findByText("tenant-blue")).toBeTruthy();
    await openControl("Delete VNI 5001");
  });

  it("a refused MAC list leaves the VTEPs and VNIs usable", async () => {
    fetchMock.mockImplementation(routes(refuseList(`${base}/macs`)));
    renderPage();

    expect(await screen.findByTestId("macs-list-error")).toBeTruthy();
    expect(await within(screen.getByTestId("vteps-table")).findByText("node-a")).toBeTruthy();
    expect(await within(screen.getByTestId("vnis-table")).findByText("tenant-blue")).toBeTruthy();
    await openControl("Delete VNI 5001");
  });

  it("a refused VTEP list leaves the VNIs usable", async () => {
    fetchMock.mockImplementation(routes(refuseList(`${base}/vteps`)));
    renderPage();

    expect(await screen.findByTestId("vteps-list-error")).toBeTruthy();
    expect(await within(screen.getByTestId("vnis-table")).findByText("tenant-blue")).toBeTruthy();
    await openControl("Delete VNI 5001");
  });

  it("Details opens the VTEP dialog", async () => {
    fetchMock.mockImplementation(routes());
    renderPage();

    fireEvent.click(await openControl("Details node-a"));
    expect(await screen.findByText("VTEP node-a")).toBeTruthy();
  });

  it("Stats opens the tunnel statistics dialog", async () => {
    fetchMock.mockImplementation(routes());
    renderPage();

    fireEvent.click(await openControl("Stats node-b 5001"));
    expect(await screen.findByText("Tunnel statistics")).toBeTruthy();
    expect(await screen.findByText("8192")).toBeTruthy();
  });

  it("Delete VNI confirms then deletes", async () => {
    fetchMock.mockImplementation(routes());
    renderPage();

    fireEvent.click(await openControl("Delete VNI 5001"));
    fireEvent.click(await screen.findByRole("button", { name: "Delete" }));

    await waitFor(() => expect(callsTo("DELETE", `${base}/vnis/5001`)).toHaveLength(1));
  });

  it("Forget on a MAC row confirms then forgets", async () => {
    fetchMock.mockImplementation(routes());
    renderPage();

    fireEvent.click(await openControl("Forget aa:bb:cc:dd:ee:ff on VNI 5001"));
    fireEvent.click(await screen.findByRole("button", { name: "Forget" }));

    await waitFor(() => expect(callsTo("DELETE", `${base}/macs`)).toHaveLength(1));
    const [call] = callsTo("DELETE", `${base}/macs`);
    const params = new URL(String(call?.[0])).searchParams;
    expect(params.get("mac")).toBe("aa:bb:cc:dd:ee:ff");
    expect(params.get("vni")).toBe("5001");
  });

  it("Delete VNI shows the re-read status counts", async () => {
    fetchMock.mockImplementation(routes(statusReads(status, { ...status, vniCount: 0, remoteMacCount: 0 })));
    renderPage();

    await waitFor(() => expect(screen.getByTestId("overlay-status").textContent).toContain("VNI count1"));
    fireEvent.click(await openControl("Delete VNI 5001"));
    fireEvent.click(await screen.findByRole("button", { name: "Delete" }));

    await waitFor(() => {
      const text = screen.getByTestId("overlay-status").textContent;
      expect(text).toContain("VNI count0");
      expect(text).toContain("Remote MAC count0");
    });
    expect(callsTo("GET", `${base}/status`)).toHaveLength(2);
  });

  it("Refresh re-reads the status", async () => {
    fetchMock.mockImplementation(routes(statusReads(status, { ...status, vtepCount: 3 })));
    renderPage();

    await waitFor(() => expect(screen.getByTestId("overlay-status").textContent).toContain("VTEP count2"));
    const refresh = screen.getByRole("button", { name: "Refresh" });
    await waitFor(() => expect((refresh as HTMLButtonElement).disabled).toBe(false));
    fireEvent.click(refresh);

    await waitFor(() => expect(screen.getByTestId("overlay-status").textContent).toContain("VTEP count3"));
    expect(callsTo("GET", `${base}/status`)).toHaveLength(2);
  });

  // #2036: the mocked e2e/overlay.spec.ts cases moved here; the real-server
  // harness has no overlay controller, so its overlay-vteps.spec.ts sees the
  // reads refused and never reaches these controls.

  /** renderPage with the live toasts rendered as data-testid="toast". */
  function renderWithToasts() {
    const client = new PlatformClient({
      baseUrl: "https://platform.test/api",
      fetch: fetchMock,
      retry: { maxRetries: 0 },
    });
    return render(
      <PlatformProvider client={client}>
        <OverlayVtepsPage />
        <ToastProbe />
      </PlatformProvider>
    );
  }

  /** Fills the Forget MAC form and presses Forget MAC. */
  async function submitForgetForm(macAddress: string, vniText: string) {
    fireEvent.change(screen.getByLabelText("MAC address"), { target: { value: macAddress } });
    fireEvent.change(screen.getByLabelText("VNI"), { target: { value: vniText } });
    fireEvent.click(await openControl("Forget MAC"));
  }

  it("Delete VNI then Cancel sends no DELETE and keeps the VNI", async () => {
    fetchMock.mockImplementation(routes());
    renderPage();

    expect(await screen.findByText("tenant-blue")).toBeTruthy();
    fireEvent.click(await openControl("Delete VNI 5001"));
    const dialog = await screen.findByRole("dialog");
    fireEvent.click(within(dialog).getByRole("button", { name: "Cancel" }));

    await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
    expect(callsTo("DELETE", `${base}/vnis/5001`)).toHaveLength(0);
    expect(screen.getByText("tenant-blue")).toBeTruthy();
  });

  it("a denied Delete VNI shows Delete VNI failed and keeps the VNI", async () => {
    fetchMock.mockImplementation(
      routes((method, url) =>
        method === "DELETE" && url.pathname === `${base}/vnis/5001` ? failure(403, "forbidden") : undefined
      )
    );
    renderWithToasts();

    expect(await screen.findByText("tenant-blue")).toBeTruthy();
    fireEvent.click(await openControl("Delete VNI 5001"));
    fireEvent.click(await screen.findByRole("button", { name: "Delete" }));

    await waitFor(() => expect(callsTo("DELETE", `${base}/vnis/5001`)).toHaveLength(1));
    await waitFor(() =>
      expect(screen.getAllByTestId("toast").some((t) => t.textContent?.includes("Delete VNI failed"))).toBe(true)
    );
    expect(screen.getByText("tenant-blue")).toBeTruthy();
  });

  it("after a Delete VNI its MAC rows are gone", async () => {
    let deleted = false;
    fetchMock.mockImplementation(
      routes((method, url) => {
        if (method === "DELETE" && url.pathname === `${base}/vnis/5001`) {
          deleted = true;
          return undefined;
        }
        if (method === "GET" && url.pathname === `${base}/macs`) {
          return ok({ macs: deleted ? [] : [mac] });
        }
        if (method === "GET" && url.pathname === `${base}/vnis` && deleted) {
          return ok({ vnis: [] });
        }
        return undefined;
      })
    );
    renderPage();

    expect(await screen.findByText("aa:bb:cc:dd:ee:ff")).toBeTruthy();
    fireEvent.click(await openControl("Delete VNI 5001"));
    fireEvent.click(await screen.findByRole("button", { name: "Delete" }));

    await waitFor(() => expect(callsTo("DELETE", `${base}/vnis/5001`)).toHaveLength(1));
    await waitFor(() => expect(screen.queryByText("aa:bb:cc:dd:ee:ff")).toBeNull());
  });

  it("a denied Forget MAC from the form shows Forget MAC failed and keeps the inputs", async () => {
    fetchMock.mockImplementation(
      routes((method, url) =>
        method === "DELETE" && url.pathname === `${base}/macs` ? failure(403, "forbidden") : undefined
      )
    );
    renderWithToasts();

    expect(await screen.findByText("tenant-blue")).toBeTruthy();
    await submitForgetForm("aa:bb:cc:dd:ee:ff", "5001");
    fireEvent.click(await screen.findByRole("button", { name: "Forget" }));

    await waitFor(() => expect(callsTo("DELETE", `${base}/macs`)).toHaveLength(1));
    await waitFor(() =>
      expect(screen.getAllByTestId("toast").some((t) => t.textContent?.includes("Forget MAC failed"))).toBe(true)
    );
    expect((screen.getByLabelText("MAC address") as HTMLInputElement).value).toBe("aa:bb:cc:dd:ee:ff");
    expect((screen.getByLabelText("VNI") as HTMLInputElement).value).toBe("5001");
  });

  it("an exponential VNI 1e4 confirms and forgets on VNI 10000", async () => {
    fetchMock.mockImplementation(routes());
    renderPage();

    expect(await screen.findByText("tenant-blue")).toBeTruthy();
    await submitForgetForm("aa:bb:cc:dd:ee:ff", "1e4");
    expect(await screen.findByText("Forget MAC aa:bb:cc:dd:ee:ff on VNI 10000?")).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Forget" }));

    await waitFor(() => expect(callsTo("DELETE", `${base}/macs`)).toHaveLength(1));
    const [call] = callsTo("DELETE", `${base}/macs`);
    const params = new URL(String(call?.[0])).searchParams;
    expect(params.get("mac")).toBe("aa:bb:cc:dd:ee:ff");
    expect(params.get("vni")).toBe("10000");
  });

  it("a fractional VNI 5001.9 is refused with a toast, no dialog and no DELETE", async () => {
    fetchMock.mockImplementation(routes());
    renderWithToasts();

    expect(await screen.findByText("tenant-blue")).toBeTruthy();
    await submitForgetForm("aa:bb:cc:dd:ee:ff", "5001.9");

    await waitFor(() =>
      expect(
        screen
          .getAllByTestId("toast")
          .some((t) => t.textContent?.includes("Enter a MAC address and a whole VNI from 1 to 16777215"))
      ).toBe(true)
    );
    expect(screen.queryByRole("dialog")).toBeNull();
    expect(callsTo("DELETE", `${base}/macs`)).toHaveLength(0);
  });
});
