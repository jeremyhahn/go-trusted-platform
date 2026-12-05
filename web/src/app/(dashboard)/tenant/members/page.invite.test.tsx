import * as React from "react";
import { act, cleanup, render, screen } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";

import MembersPage from "./page";

const toastResult = { toast: vi.fn() };
const authResult = { tenantId: "tenant-1", isLoading: false };
const apiResult = {
  data: { users: [] },
  isLoading: false,
  error: null,
  refetch: vi.fn(),
};
const mutationResult = { mutate: vi.fn(), isLoading: false };
const iamResult = {};
const invitationHooks = {
  create: { mutateAsync: vi.fn(), isLoading: false },
};

// The promise the page's onSubmit returned on the last "Invite" click.
let submitted: Promise<void> | undefined;

vi.mock("@/contexts/AuthContext", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/contexts/AuthContext")>()),
  useAuth: () => authResult,
}));

vi.mock("@/hooks", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/hooks")>()),
  useIAM: () => iamResult,
  useApi: () => apiResult,
  useMutation: () => mutationResult,
  useToast: () => toastResult,
  useInvitation: () => invitationHooks,
}));

vi.mock("@/components/features/tenant/invitation-form", () => ({
  InvitationForm: ({
    onSubmit,
  }: {
    onSubmit: (data: { email: string; role: string }) => Promise<void>;
  }) => (
    <button
      type="button"
      onClick={() => {
        submitted = onSubmit({ email: "new-member", role: "admin" });
        // The test awaits the promise itself; mark it handled so a
        // rejection is not reported as unhandled before it does.
        submitted.catch(() => undefined);
      }}
    >
      Invite
    </button>
  ),
}));

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
  submitted = undefined;
});

describe("MembersPage Invite Member", () => {
  it("creates the invitation through the SDK hook and shows a copyable link, claiming no delivery", async () => {
    invitationHooks.create.mutateAsync.mockResolvedValue({
      invitation: { id: "9", token: "tok-abc", email: "new-member", role: "admin" },
    });
    const writeText = vi.fn().mockResolvedValue(undefined);
    Object.defineProperty(navigator, "clipboard", { value: { writeText }, configurable: true });
    render(<MembersPage />);

    await act(async () => {
      screen.getByRole("button", { name: "Invite" }).click();
      await submitted;
    });

    expect(invitationHooks.create.mutateAsync).toHaveBeenCalledTimes(1);
    expect(invitationHooks.create.mutateAsync).toHaveBeenCalledWith({
      email: "new-member",
      role: "admin",
      expiresIn: 72,
    });
    // The server sends no email: the page says so and never claims "sent".
    expect(toastResult.toast).toHaveBeenCalledWith(
      expect.objectContaining({ title: "Invitation created", variant: "success" }),
    );
    expect(toastResult.toast).not.toHaveBeenCalledWith(
      expect.objectContaining({ title: "Invitation sent" }),
    );
    const link = `${window.location.origin}/auth/webauthn?invitation=tok-abc`;
    const panel = screen.getByTestId("invitation-link");
    expect(panel.textContent).toContain(link);
    expect(panel.textContent).toContain("No email is sent");

    await act(async () => {
      screen.getByRole("button", { name: "Copy link" }).click();
    });
    expect(writeText).toHaveBeenCalledWith(link);
  });

  it("shows the server's invite URL when the reply carries one", async () => {
    invitationHooks.create.mutateAsync.mockResolvedValue({
      invitation: { id: "9", token: "tok-abc", inviteUrl: "https://tp.example/join/tok-abc" },
    });
    render(<MembersPage />);

    await act(async () => {
      screen.getByRole("button", { name: "Invite" }).click();
      await submitted;
    });

    expect(screen.getByTestId("invitation-link").textContent).toContain("https://tp.example/join/tok-abc");
  });

  it("toasts the create failure and rejects so the form stays open", async () => {
    const failure = new Error("quota reached");
    invitationHooks.create.mutateAsync.mockRejectedValue(failure);
    render(<MembersPage />);

    await act(async () => {
      screen.getByRole("button", { name: "Invite" }).click();
      await submitted?.catch(() => undefined);
    });

    await expect(submitted).rejects.toThrow("quota reached");
    expect(toastResult.toast).toHaveBeenCalledWith({
      title: "Failed to send invitation",
      description: "quota reached",
      variant: "destructive",
    });
  });
});
