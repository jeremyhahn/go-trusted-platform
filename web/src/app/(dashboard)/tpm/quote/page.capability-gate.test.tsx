import { cleanup, fireEvent, render, screen } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import TPMQuotePage from "./page";

// #2033 item 5: the TPM Quote page follows the server capabilities. Generate
// Quote follows POST /api/v1/tpm/quote and Verify Quote follows
// POST /api/v1/tpm/quote/verify; an op the server does not offer leaves its
// button disabled with the server reason, shown under it as well.

const caps = vi.hoisted(() => ({ capability: vi.fn() }));
vi.mock("@/hooks/use-capabilities", () => ({
  useCapabilities: () => ({
    loading: false,
    error: undefined,
    capability: caps.capability,
    reload: () => {},
  }),
}));

const tpm = vi.hoisted(() => ({
  quote: vi.fn(),
  verifyQuote: vi.fn(),
}));
vi.mock("@/hooks", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/hooks")>()),
  useTPM: () => tpm,
  useToast: () => ({ toast: vi.fn() }),
}));

const quoteOp = "POST /api/v1/tpm/quote";
const verifyOp = "POST /api/v1/tpm/quote/verify";
const reason = "not-configured: tpm";

function offOnly(off: string) {
  caps.capability.mockImplementation((op: string) =>
    op === off ? { enabled: false, reason } : { enabled: true },
  );
}

function allOn() {
  caps.capability.mockImplementation(() => ({ enabled: true }));
}

function generateButton(): HTMLButtonElement {
  return screen.getByRole("button", { name: /Generate Quote/ }) as HTMLButtonElement;
}

function verifyButton(): HTMLButtonElement {
  return screen.getByRole("button", { name: /Verify Quote/ }) as HTMLButtonElement;
}

function fillVerifyPanel() {
  fireEvent.change(screen.getByLabelText("Attestation"), { target: { value: "cXVvdGU=" } });
  fireEvent.change(screen.getByLabelText("Signature"), { target: { value: "c2ln" } });
}

describe("TPMQuotePage capability gate", () => {
  beforeEach(() => {
    tpm.quote.mockResolvedValue({ success: false, error: { message: "refused" } });
    tpm.verifyQuote.mockResolvedValue({ success: true, data: { verified: true } });
  });

  afterEach(() => {
    cleanup();
    vi.clearAllMocks();
  });

  it("withholds Generate Quote with the server reason when the quote op is off", () => {
    offOnly(quoteOp);
    render(<TPMQuotePage />);

    const generate = generateButton();
    expect(generate.disabled).toBe(true);
    expect(generate.getAttribute("title")).toBe(reason);
    expect(screen.getByTestId("quote-not-enabled").textContent).toContain(reason);
    expect(screen.queryByTestId("verify-not-enabled")).toBeNull();

    fireEvent.click(generate);
    expect(tpm.quote).not.toHaveBeenCalled();
  });

  it("withholds Verify Quote with the server reason when the verify op is off", () => {
    offOnly(verifyOp);
    render(<TPMQuotePage />);
    fillVerifyPanel();

    const verify = verifyButton();
    expect(verify.disabled).toBe(true);
    expect(verify.getAttribute("title")).toBe(reason);
    expect(screen.getByTestId("verify-not-enabled").textContent).toContain(reason);
    expect(screen.queryByTestId("quote-not-enabled")).toBeNull();
    expect(generateButton().disabled).toBe(false);

    fireEvent.click(verify);
    expect(tpm.verifyQuote).not.toHaveBeenCalled();
  });

  it("keeps the existing enabled conditions when every op is on", () => {
    allOn();
    render(<TPMQuotePage />);

    const generate = generateButton();
    expect(generate.disabled).toBe(false);
    expect(generate.hasAttribute("title")).toBe(false);
    // Verify needs an attestation and a signature before it is enabled.
    expect(verifyButton().disabled).toBe(true);
    expect(verifyButton().hasAttribute("title")).toBe(false);
    expect(screen.queryByTestId("quote-not-enabled")).toBeNull();
    expect(screen.queryByTestId("verify-not-enabled")).toBeNull();

    fillVerifyPanel();
    expect(verifyButton().disabled).toBe(false);
    fireEvent.click(verifyButton());
    expect(tpm.verifyQuote).toHaveBeenCalledTimes(1);
  });
});
