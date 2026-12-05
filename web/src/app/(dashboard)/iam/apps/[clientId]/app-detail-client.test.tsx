import * as React from "react";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";

import AppDetailClient from "./app-detail-client";

// The real-server E2E (iam-policies-apps.spec.ts) renames an app on
// /iam/apps/<clientId> and waits for the new name as page text. The page
// must show the name UpdateApp returned, even when a later GetApp read
// still answers the old name.
const iam = {
  getApp: vi.fn(async () => ({
    success: true,
    data: { app: { client_id: "app-1", name: "old-name" } },
  })),
  updateApp: vi.fn(async () => ({
    success: true,
    data: { app: { client_id: "app-1", name: "new-name" }, timestamp: "" },
  })),
  deleteApp: vi.fn(async () => ({ success: true, data: {} })),
};
const routerResult = { push: vi.fn() };
const authResult = { tenantId: "t1" };
const toastResult = { toast: vi.fn() };

vi.mock("next/navigation", () => ({
  useRouter: () => routerResult,
  useParams: () => ({ clientId: "app-1" }),
  usePathname: () => "/iam/apps/app-1",
}));

vi.mock("@/contexts/AuthContext", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/contexts/AuthContext")>()),
  useAuth: () => authResult,
}));

vi.mock("@/hooks", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/hooks")>()),
  useIAM: () => iam,
  useToast: () => toastResult,
}));

vi.mock("@/hooks/use-capabilities", () => ({
  useCapabilities: () => ({
    loading: false,
    error: undefined,
    capability: () => ({ enabled: true }),
  }),
}));

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
});

describe("AppDetailClient Save", () => {
  it("shows the name UpdateApp returned after Save", async () => {
    render(<AppDetailClient />);
    await screen.findByText("old-name");

    fireEvent.change(screen.getByLabelText("Application name"), {
      target: { value: "new-name" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Save" }));

    await waitFor(() =>
      expect(iam.updateApp).toHaveBeenCalledWith({
        tenantId: "t1",
        clientId: "app-1",
        name: "new-name",
      }),
    );
    expect(await screen.findByText("new-name")).toBeTruthy();
    await waitFor(() => expect(screen.queryByText("old-name")).toBeNull());
  });

  // PUT /apps/{clientId} treats absent redirect URIs and grant types as
  // unchanged, so a rename sends the name alone.
  it("sends a name-only PUT and leaves redirect URIs and grant types out", async () => {
    iam.getApp.mockResolvedValueOnce({
      success: true,
      data: {
        app: {
          client_id: "app-1",
          name: "old-name",
          redirect_uris: ["https://example.com/callback"],
          grant_types: ["client_credentials"],
        },
      },
    } as Awaited<ReturnType<typeof iam.getApp>>);
    render(<AppDetailClient />);
    await screen.findByText("old-name");

    fireEvent.change(screen.getByLabelText("Application name"), {
      target: { value: "new-name" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Save" }));

    await waitFor(() =>
      expect(iam.updateApp).toHaveBeenCalledWith({
        tenantId: "t1",
        clientId: "app-1",
        name: "new-name",
      }),
    );
    const calls = iam.updateApp.mock.calls as unknown as Array<[Record<string, unknown>]>;
    const sent = calls[0]?.[0];
    expect(sent).not.toHaveProperty("redirectUris");
    expect(sent).not.toHaveProperty("grantTypes");
    const shown = await screen.findByText("new-name");
    expect(shown.textContent).toBe("new-name");
  });

  // The server may answer the PUT with an empty body: the rename still
  // succeeded, so the page shows the submitted name, not the old one.
  it("shows the submitted name when UpdateApp answers with no body", async () => {
    iam.updateApp.mockResolvedValueOnce({
      success: true,
    } as unknown as Awaited<ReturnType<typeof iam.updateApp>>);
    render(<AppDetailClient />);
    await screen.findByText("old-name");

    fireEvent.change(screen.getByLabelText("Application name"), {
      target: { value: "new-name" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Save" }));

    expect(await screen.findByText("new-name")).toBeTruthy();
    await waitFor(() => expect(screen.queryByText("old-name")).toBeNull());
    expect(toastResult.toast).toHaveBeenCalledWith(
      expect.objectContaining({ title: "Application updated" }),
    );
  });

  // The real-server E2E requires UpdateApp to persist; a server that refuses
  // the operation is covered here: the page shows the refusal and keeps the
  // old name.
  it("shows the refusal and keeps the old name when UpdateApp is refused", async () => {
    iam.updateApp.mockResolvedValueOnce({
      success: false,
      error: { code: "UNIMPLEMENTED", message: "app update not supported", status: 501 },
    } as unknown as Awaited<ReturnType<typeof iam.updateApp>>);
    render(<AppDetailClient />);
    await screen.findByText("old-name");

    fireEvent.change(screen.getByLabelText("Application name"), {
      target: { value: "new-name" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Save" }));

    await waitFor(() =>
      expect(toastResult.toast).toHaveBeenCalledWith(
        expect.objectContaining({
          title: "Failed to update application",
          variant: "destructive",
        }),
      ),
    );
    expect(toastResult.toast).not.toHaveBeenCalledWith(
      expect.objectContaining({ title: "Application updated" }),
    );
    expect(screen.getByText("old-name")).toBeTruthy();
  });
});
