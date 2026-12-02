import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { PlatformClient, PlatformProvider } from "trusted-platform-sdk";
import type { Invitation } from "trusted-platform-sdk";

import { InitialAdminInvitationForm } from "./initial-admin-invitation-form";

// #301: the console mints a tenant's first owner invitation through
// POST /api/v1/tenants/{id}/initial-admin-invitation. The server decides who
// may call it; the form only follows the capability gate and shows refusals.

const OP = "POST /api/v1/tenants/{id}/initial-admin-invitation";

function ok(payload: unknown): Response {
  return new Response(JSON.stringify({ code: 200, error: "", success: true, payload }), {
    status: 200,
    headers: { "Content-Type": "application/json" },
  });
}

function invitation(overrides: Partial<Invitation>): Invitation {
  return {
    id: "inv-1",
    token: "tok-" + Date.now(),
    tenantId: "tenant-b",
    email: "owner@example.com",
    role: "owner",
    status: "pending" as Invitation["status"],
    expiresAt: "2026-12-31T00:00:00Z",
    createdAt: "2026-12-01T00:00:00Z",
    invitedById: "user-1",
    ...overrides,
  };
}

describe("InitialAdminInvitationForm", () => {
  const fetchMock = vi.fn<typeof fetch>();

  function renderForm(
    onSubmit: (tenantId: string, email: string) => Promise<Invitation>,
    enabled = true,
  ) {
    fetchMock.mockImplementation(() =>
      Promise.resolve(
        ok({
          capabilities: [
            enabled
              ? { op: OP, kind: "route", enabled: true }
              : { op: OP, kind: "route", enabled: false, reason: "system tenant only" },
          ],
        }),
      ),
    );
    const client = new PlatformClient({
      baseUrl: "https://platform.test/api",
      fetch: fetchMock,
      retry: { maxRetries: 0 },
    });
    return render(
      <PlatformProvider client={client}>
        <InitialAdminInvitationForm onSubmit={onSubmit} />
      </PlatformProvider>,
    );
  }

  const submitButton = () =>
    screen.getByRole("button", { name: /create owner invitation/i }) as HTMLButtonElement;
  const tenantInput = () => screen.getByLabelText(/tenant id/i) as HTMLInputElement;
  const emailInput = () => screen.getByLabelText(/owner email/i) as HTMLInputElement;

  async function waitEnabled() {
    await waitFor(() =>
      expect(submitButton().getAttribute("data-capability-enabled")).toBe("true"),
    );
  }

  beforeEach(() => {
    fetchMock.mockReset();
  });

  afterEach(() => {
    cleanup();
  });

  it("gates the submit button on the initial-admin-invitation route", async () => {
    renderForm(vi.fn(), false);

    expect(submitButton().getAttribute("data-capability-op")).toBe(OP);
    await waitFor(() => expect(fetchMock).toHaveBeenCalled());
    await waitFor(() =>
      expect(submitButton().getAttribute("data-capability-enabled")).toBe("false"),
    );
    expect(submitButton().disabled).toBe(true);
  });

  it("submits the tenant id and email once and shows the invite link", async () => {
    const inviteUrl = "https://console.example.com/invite/" + Date.now();
    const onSubmit = vi.fn().mockResolvedValue(invitation({ inviteUrl }));
    renderForm(onSubmit);
    await waitEnabled();

    fireEvent.change(tenantInput(), { target: { value: "tenant-b" } });
    fireEvent.change(emailInput(), { target: { value: "owner@example.com" } });
    fireEvent.click(submitButton());

    await waitFor(() => expect(screen.getByText(inviteUrl)).toBeTruthy());
    expect(onSubmit).toHaveBeenCalledTimes(1);
    expect(onSubmit).toHaveBeenCalledWith("tenant-b", "owner@example.com");
  });

  it("shows the token when the invitation has no invite link", async () => {
    const token = "tok-" + Date.now();
    const onSubmit = vi.fn().mockResolvedValue(invitation({ token, inviteUrl: "" }));
    renderForm(onSubmit);
    await waitEnabled();

    fireEvent.change(tenantInput(), { target: { value: "tenant-b" } });
    fireEvent.change(emailInput(), { target: { value: "owner@example.com" } });
    fireEvent.click(submitButton());

    await waitFor(() => expect(screen.getByText(token)).toBeTruthy());
    expect(onSubmit).toHaveBeenCalledTimes(1);
  });

  it("never calls onSubmit with an empty tenant id or email", async () => {
    const onSubmit = vi.fn().mockResolvedValue(invitation({}));
    renderForm(onSubmit);
    await waitEnabled();

    fireEvent.change(emailInput(), { target: { value: "owner@example.com" } });
    fireEvent.submit(submitButton().closest("form")!);
    expect(onSubmit).not.toHaveBeenCalled();

    fireEvent.change(emailInput(), { target: { value: "" } });
    fireEvent.change(tenantInput(), { target: { value: "tenant-b" } });
    fireEvent.submit(submitButton().closest("form")!);
    expect(onSubmit).not.toHaveBeenCalled();
  });

  it("shows a server refusal and keeps the inputs", async () => {
    const onSubmit = vi
      .fn()
      .mockRejectedValue(new Error("only the system tenant may invite a tenant owner"));
    renderForm(onSubmit);
    await waitEnabled();

    fireEvent.change(tenantInput(), { target: { value: "tenant-b" } });
    fireEvent.change(emailInput(), { target: { value: "owner@example.com" } });
    fireEvent.click(submitButton());

    await waitFor(() =>
      expect(screen.getByRole("alert").textContent).toContain(
        "only the system tenant may invite a tenant owner",
      ),
    );
    expect(tenantInput().value).toBe("tenant-b");
    expect(emailInput().value).toBe("owner@example.com");
  });
});
