import * as React from "react";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";

import PolicyDetailClient from "./policy-detail-client";

// QuicBaaSIAMAdapter.UpdatePolicy answers 400 to any non-empty spec_yaml, so
// the detail page saves a policy's description and priority only (#1965).
const iam = {
  getPolicy: vi.fn(),
  deletePolicy: vi.fn(async () => ({ success: true, data: {} })),
  updatePolicy: vi.fn(async (_req: Record<string, unknown>) => ({ success: true, data: {} })),
  validatePolicy: vi.fn(async () => ({ success: true, data: { valid: true } })),
  testPolicy: vi.fn(async (_req: Record<string, unknown>) => ({ success: true, data: { allowed: true } })),
};

describe("PolicyDetailClient test card", () => {
  it("sends the page's policy name with the case and shows the decision", async () => {
    render(<PolicyDetailClient />);
    fireEvent.change(screen.getByLabelText("Subject"), { target: { value: "alice" } });
    fireEvent.change(screen.getByLabelText("Action"), { target: { value: "read" } });
    fireEvent.change(screen.getByLabelText("Resource"), { target: { value: "doc/1" } });
    fireEvent.click(screen.getByRole("button", { name: "Run test" }));

    await waitFor(() => expect(iam.testPolicy).toHaveBeenCalledTimes(1));
    expect(iam.testPolicy.mock.calls[0]?.[0]).toEqual({
      tenantId: "t1", policyName: "p1", subjectId: "alice", action: "read", resource: "doc/1", roles: [],
    });
    expect(await screen.findByText("Allowed")).toBeTruthy();
  });
});
const toastResult = { toast: vi.fn() };
const routerResult = { push: vi.fn() };
const authResult = { tenantId: "t1", isLoading: false };
const apiResult = {
  data: { policy: { description: "old desc", priority: 3, spec_yaml: "spec:\n  rules: []\n" } },
  isLoading: false,
  error: null,
  refetch: vi.fn(),
};
const mutationResult = { mutate: vi.fn(), isLoading: false };
const nav: { params: Record<string, string>; pathname: string } = {
  params: { name: "p1" },
  pathname: "/iam/policies/p1",
};

vi.mock("next/navigation", () => ({
  useRouter: () => routerResult,
  useParams: () => nav.params,
  usePathname: () => nav.pathname,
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
  nav.params = { name: "p1" };
  nav.pathname = "/iam/policies/p1";
});

describe("PolicyDetailClient view", () => {
  // The real server serves the static export's placeholder page for every
  // /iam/policies/<name>: the route param is the build-time placeholder and
  // the name comes from the URL. The real-server E2E waits for the name as
  // exact page text, so it must be an element of its own.
  it("shows the policy name from the URL and its description", () => {
    nav.params = { name: "__placeholder__" };
    nav.pathname = "/iam/policies/e2e-policy-abc";
    render(<PolicyDetailClient />);
    // Playwright's exact getByText compares an element's whole text, children
    // included; testing-library's matches its own text nodes only.
    const name = screen.getByText("e2e-policy-abc", { exact: true });
    expect(name.textContent).toBe("e2e-policy-abc");
    expect(screen.getByText("old desc").textContent).toBe("old desc");
  });

  // resolveDynamicId already decodes the URL segment; a second decode throws
  // on a bare "%" and turns an encoded "%2F" in the name into "/".
  it.each([
    ["/iam/policies/100%25-off", "100%-off"],
    ["/iam/policies/a%252Fb", "a%2Fb"],
  ])("decodes the policy name in %s once", async (pathname, policyName) => {
    nav.params = { name: "__placeholder__" };
    nav.pathname = pathname;
    render(<PolicyDetailClient />);
    expect(screen.getByText(policyName, { exact: true }).textContent).toBe(policyName);

    fireEvent.change(screen.getByLabelText("Subject"), { target: { value: "alice" } });
    fireEvent.change(screen.getByLabelText("Action"), { target: { value: "read" } });
    fireEvent.change(screen.getByLabelText("Resource"), { target: { value: "doc/1" } });
    fireEvent.click(screen.getByRole("button", { name: "Run test" }));
    await waitFor(() => expect(iam.testPolicy).toHaveBeenCalledTimes(1));
    expect(iam.testPolicy.mock.calls[0]?.[0]).toMatchObject({ policyName });
  });
});

describe("PolicyDetailClient edit", () => {
  it("saves a description-only change with no spec_yaml in the update", async () => {
    render(<PolicyDetailClient />);
    fireEvent.click(screen.getByRole("button", { name: "Edit" }));
    fireEvent.change(screen.getByLabelText("Description"), { target: { value: "new desc" } });
    const save = screen.getByRole("button", { name: "Save" }) as HTMLButtonElement;
    expect(save.disabled).toBe(false);
    fireEvent.click(save);

    await waitFor(() => expect(iam.updatePolicy).toHaveBeenCalledTimes(1));
    const req = iam.updatePolicy.mock.calls[0][0];
    expect(req).toEqual({ tenantId: "t1", policyName: "p1", description: "new desc", priority: 3 });
    expect(req).not.toHaveProperty("spec_yaml");
    expect(req).not.toHaveProperty("specYaml");
    expect(req).not.toHaveProperty("spec");
  });
});
