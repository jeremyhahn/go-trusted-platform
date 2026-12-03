import * as React from "react";
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

// #2041 (CAService slice 4): the CA info page reads GET /api/v1/ca/info,
// and verifies a pasted certificate through useCA (network boundary, mocked
// here), each control behind its capability op. It has no Sign CSR control:
// sign-csr needs a scoped ca:sign-csr token a browser session does not hold.

const { ca, toast, capability, caps } = vi.hoisted(() => ({
  ca: { getInfo: vi.fn(), verifyCertificate: vi.fn() },
  toast: vi.fn(),
  capability: vi.fn(),
  caps: { loading: false },
}));

vi.mock("@/hooks", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/hooks")>()),
  useCA: () => ca,
  useToast: () => ({ toast }),
}));

vi.mock("@/hooks/use-capabilities", () => ({
  useCapabilities: () => ({ loading: caps.loading, error: undefined, capability }),
}));

import CAInfoPage from "./page";

const INFO_OP = "GET /api/v1/ca/info";
const VERIFY_OP = "POST /api/v1/ca/certificates/verify";
const SIGN_OP = "POST /api/v1/ca/sign-csr";
const REASON = "blocked: integration";
const CERT_PEM = "-----BEGIN CERTIFICATE-----\nMIIBcert\n-----END CERTIFICATE-----\n";

const INFO = {
  caInfo: {
    commonName: "Test Root CA",
    isInitialized: true,
    isIntermediate: false,
    intermediates: [],
    keyStores: [],
    defaultAlgorithm: "ECDSA_P256",
    defaultValidityDays: 365,
    rootCert: {
      serial: "01",
      commonName: "Test Root CA",
      issuer: "Test Root CA",
      notBefore: "2026-01-01T00:00:00Z",
      notAfter: "2036-01-01T00:00:00Z",
      status: "ACTIVE",
      keyAlgorithm: "ECDSA_P256",
    },
  },
  timestamp: "2026-11-29T00:00:00Z",
};

function offExcept(off: string[]) {
  capability.mockImplementation((op: string) => (off.includes(op) ? { enabled: false, reason: REASON } : { enabled: true }));
}

function button(name: string): HTMLButtonElement {
  return screen.getByRole("button", { name }) as HTMLButtonElement;
}

function expectWithheld(el: HTMLElement, op: string) {
  expect((el as HTMLButtonElement).disabled).toBe(true);
  expect(el.getAttribute("title")).toBe(REASON);
  expect(el.getAttribute("data-capability-op")).toBe(op);
  expect(el.getAttribute("data-capability-enabled")).toBe("false");
}

beforeEach(() => {
  ca.getInfo.mockReset();
  ca.getInfo.mockResolvedValue({ success: true, data: INFO });
  ca.verifyCertificate.mockReset();
  ca.verifyCertificate.mockResolvedValue({
    success: true,
    data: { valid: true, chain: ["01"], errors: [], warnings: [], timestamp: "" },
  });
  toast.mockReset();
  caps.loading = false;
  capability.mockReset();
  capability.mockImplementation(() => ({ enabled: true }));
});

afterEach(() => {
  cleanup();
});

describe("CAInfoPage", () => {
  it("shows the CA name, default algorithm and validity from GET /api/v1/ca/info", async () => {
    render(<CAInfoPage />);

    expect((await screen.findAllByText("Test Root CA")).length).toBeGreaterThan(0);
    expect(screen.getAllByText("ECDSA_P256").length).toBeGreaterThan(0);
    expect(screen.getByText("365 days")).toBeTruthy();
    expect(screen.getByText(/2036-01-01/)).toBeTruthy();
    expect(capability).toHaveBeenCalledWith(INFO_OP);
    expect(ca.getInfo).toHaveBeenCalled();
  });

  it("shows the CA info from the daemon's flat REST answer", async () => {
    // The daemon's handleGetCAInfo answers flat snake_case JSON with unix-second times.
    ca.getInfo.mockResolvedValue({
      success: true,
      data: {
        common_name: "Daemon Root CA",
        is_initialized: true,
        is_intermediate: false,
        default_algorithm: "ECDSA_P256",
        default_validity_days: 730,
        root_cert: {
          serial: "0a",
          common_name: "Daemon Root CA",
          issuer: "Daemon Root CA",
          not_before: 1767225600,
          not_after: 2082758400,
          status: "ACTIVE",
          key_algorithm: "ECDSA_P256",
        },
        timestamp: 1790000000,
      },
    });
    render(<CAInfoPage />);

    expect((await screen.findAllByText("Daemon Root CA")).length).toBeGreaterThan(0);
    expect(screen.getByText("730 days")).toBeTruthy();
    expect(screen.getByText("0a")).toBeTruthy();
    expect(screen.getByText(/2026-01-01.*2036-01-01/)).toBeTruthy();
    expect(screen.queryByText("No CA info available.")).toBeNull();
  });

  it("verifies the pasted PEM through ca.verifyCertificate and shows the verdict", async () => {
    render(<CAInfoPage />);

    fireEvent.change(screen.getByLabelText("Certificate (PEM)"), { target: { value: CERT_PEM } });
    fireEvent.click(button("Verify"));

    await waitFor(() => expect(ca.verifyCertificate).toHaveBeenCalledWith({ certificatePem: btoa(CERT_PEM), verifyRevocation: true }));
    expect((await screen.findByTestId("ca-verify-verdict")).textContent).toContain("Valid");
  });

  it("drops the verdict when the PEM is edited after a successful verify", async () => {
    render(<CAInfoPage />);

    const pem = screen.getByLabelText("Certificate (PEM)");
    fireEvent.change(pem, { target: { value: CERT_PEM } });
    fireEvent.click(button("Verify"));
    expect((await screen.findByTestId("ca-verify-verdict")).textContent).toContain("Valid");

    fireEvent.change(pem, { target: { value: `${CERT_PEM}x` } });

    expect(screen.queryByTestId("ca-verify-verdict")).toBeNull();
    expect(screen.queryByTestId("ca-verify-error")).toBeNull();
  });

  it("discards a verdict that arrives after the PEM was edited mid-request", async () => {
    let answer: (value: unknown) => void = () => {};
    ca.verifyCertificate.mockReturnValue(new Promise((resolve) => (answer = resolve)));
    render(<CAInfoPage />);

    const pem = screen.getByLabelText("Certificate (PEM)");
    fireEvent.change(pem, { target: { value: CERT_PEM } });
    fireEvent.click(button("Verify"));
    await waitFor(() => expect(ca.verifyCertificate).toHaveBeenCalledTimes(1));

    fireEvent.change(pem, { target: { value: `${CERT_PEM}x` } });
    await React.act(async () => {
      answer({ success: true, data: { valid: true, chain: ["01"], errors: [], warnings: [], timestamp: "" } });
    });

    expect(screen.queryByTestId("ca-verify-verdict")).toBeNull();
    expect(screen.queryByTestId("ca-verify-error")).toBeNull();
    expect((button("Verify") as HTMLButtonElement).disabled).toBe(false);
  });

  it("shows an invalid verdict with the server's errors", async () => {
    ca.verifyCertificate.mockResolvedValue({
      success: true,
      data: { valid: false, chain: [], errors: ["unknown authority"], warnings: [], timestamp: "" },
    });
    render(<CAInfoPage />);

    fireEvent.change(screen.getByLabelText("Certificate (PEM)"), { target: { value: CERT_PEM } });
    fireEvent.click(button("Verify"));

    const verdict = await screen.findByTestId("ca-verify-verdict");
    expect(verdict.textContent).toContain("Invalid");
    expect(verdict.textContent).toContain("unknown authority");
  });

  it("renders no Sign CSR control: browser signing waits on a scoped-token design", async () => {
    render(<CAInfoPage />);

    await screen.findByTestId("ca-info");
    expect(screen.queryByText("Sign CSR")).toBeNull();
    expect(screen.queryByLabelText("CSR (PEM)")).toBeNull();
    expect(screen.queryByLabelText("Valid days")).toBeNull();
    expect(screen.queryByRole("button", { name: "Sign" })).toBeNull();
    expect(capability).not.toHaveBeenCalledWith(SIGN_OP);
  });

  it("does not read and withholds Refresh when GET /api/v1/ca/info is off", async () => {
    offExcept([INFO_OP]);
    render(<CAInfoPage />);

    const card = await screen.findByTestId("ca-info-not-enabled");
    expect(card.textContent).toContain(REASON);
    expect(ca.getInfo).not.toHaveBeenCalled();
    expectWithheld(button("Refresh"), INFO_OP);
  });

  it("withholds Verify with the reason when its op is off", async () => {
    offExcept([VERIFY_OP]);
    render(<CAInfoPage />);

    expectWithheld(button("Verify"), VERIFY_OP);
    await screen.findByTestId("ca-info");
    expect(button("Refresh").disabled).toBe(false);
  });
});
