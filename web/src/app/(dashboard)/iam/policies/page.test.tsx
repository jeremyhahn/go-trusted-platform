import * as React from "react";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";

import PoliciesPage from "./page";

const iam = {
  listPolicies: vi.fn(async () => ({ success: true, data: { policies: [] } })),
  deletePolicy: vi.fn(async () => ({ success: true, data: {} })),
  testPolicy: vi.fn(async () => ({ success: true, data: {} })),
};
const toastResult = { toast: vi.fn() };
const routerResult = { push: vi.fn() };
const authResult = { tenantId: "t1", isLoading: false };
const apiResult = {
  data: { policies: [] },
  isLoading: false,
  error: null,
  refetch: vi.fn(),
};
const mutationResult = { mutate: vi.fn(), isLoading: false };

vi.mock("next/navigation", () => ({
  useRouter: () => routerResult,
}));

vi.mock("@/contexts/AuthContext", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/contexts/AuthContext")>()),
  useAuth: () => authResult,
}));

vi.mock("@/hooks", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/hooks")>()),
  useIAM: () => iam,
  useApi: () => apiResult,
  useMutation: () => mutationResult,
  useToast: () => toastResult,
}));

const { off } = vi.hoisted(() => ({ off: new Set<string>() }));

vi.mock("@/hooks/use-capabilities", () => ({
  useCapabilities: () => ({
    loading: false,
    error: undefined,
    capability: (op: string) =>
      off.has(op) ? { enabled: false, reason: "not-configured: iam" } : { enabled: true },
  }),
}));

const TEST_POLICY_OP = "POST /api/v1/iam/tenants/{tenant}/policies/test";

function fill() {
  fireEvent.change(screen.getByLabelText("Subject"), { target: { value: "user-1" } });
  fireEvent.change(screen.getByLabelText("Action"), { target: { value: "read" } });
  fireEvent.change(screen.getByLabelText("Resource"), { target: { value: "kv://a" } });
}

afterEach(() => {
  cleanup();
  vi.clearAllMocks();
  off.clear();
});

describe("PoliciesPage", () => {
  // #2054: the page mounts the policy test card; its Run test button is
  // gated on the server's TestPolicy op and calls iam.testPolicy.
  it("runs a policy test through the SDK when the server offers TestPolicy", async () => {
    iam.testPolicy.mockResolvedValueOnce({
      success: true,
      data: { allowed: true, matchedPolicy: "p1", timestamp: "t" },
    } as never);
    render(<PoliciesPage />);

    expect(screen.getByRole("heading", { name: "Policies" })).toBeTruthy();
    fill();
    const button = screen.getByRole("button", { name: "Run test" }) as HTMLButtonElement;
    expect(button.disabled).toBe(false);
    fireEvent.click(button);

    await waitFor(() => expect(screen.getByText("Allowed")).toBeTruthy());
    expect(screen.getByText("Policy: p1")).toBeTruthy();
    expect(iam.testPolicy).toHaveBeenCalledTimes(1);
    expect(iam.testPolicy).toHaveBeenCalledWith({
      tenantId: "t1",
      subjectId: "user-1",
      action: "read",
      resource: "kv://a",
      roles: [],
    });
  });

  it("disables Run test with the reason and calls no TestPolicy when the op is off", async () => {
    off.add(TEST_POLICY_OP);
    render(<PoliciesPage />);

    fill();
    const button = screen.getByRole("button", { name: "Run test" }) as HTMLButtonElement;
    expect(button.disabled).toBe(true);
    expect(button.getAttribute("title")).toBe("not-configured: iam");
    fireEvent.click(button);
    await Promise.resolve();
    expect(iam.testPolicy).not.toHaveBeenCalled();
  });
});
