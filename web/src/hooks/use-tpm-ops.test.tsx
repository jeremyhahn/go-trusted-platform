import { act, cleanup, renderHook, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { ReactNode } from "react";

import {
  ok,
  refused,
  stubControlPlane,
  withControlPlane,
} from "@/test/control-plane-fetch";
import { base64ToHex, textToBase64, useTPMOps } from "./use-tpm-ops";

// #2069: useTPMOps drives PCR extend, MakeCredential, ActivateCredential and
// GetRandom through the SDK client, and its helpers convert text and bytes.

const EXTEND = "POST /api/v1/tpm/pcrs/extend";
const MAKE = "POST /api/v1/tpm/make-credential";
const ACTIVATE = "POST /api/v1/tpm/activate-credential";
const RANDOM = "POST /api/v1/tpm/random";

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

function renderTPMOps() {
  return renderHook(() => useTPMOps(), {
    wrapper: ({ children }: { children: ReactNode }) =>
      withControlPlane(children),
  });
}

describe("useTPMOps", () => {
  it("extends a PCR through POST /tpm/pcrs/extend with the bank lowercased", async () => {
    const sent = stubControlPlane({ [EXTEND]: ok({}) });
    const { result } = renderTPMOps();
    const data = textToBase64("measure");

    await act(() =>
      result.current.extendPCR.mutateAsync({
        index: 7,
        hashAlg: "SHA256",
        data,
      }),
    );

    expect(sent).toContainEqual({
      method: "POST",
      path: "/api/v1/tpm/pcrs/extend",
      body: { index: 7, hashAlg: "sha256", data },
    });
    expect(result.current.extendPCR.isSuccess).toBe(true);
  });

  it("makes a credential through POST /tpm/make-credential and answers the blob", async () => {
    const answer = {
      credentialBlob: "YmxvYg==",
      encryptedSecret: "c2VjcmV0",
      secret: "czM=",
    };
    const sent = stubControlPlane({ [MAKE]: ok(answer) });
    const { result } = renderTPMOps();

    let got: unknown;
    await act(async () => {
      got = await result.current.makeCredential.mutateAsync({
        akName: "YWtuYW1l",
        secret: "czM=",
      });
    });

    expect(sent).toContainEqual({
      method: "POST",
      path: "/api/v1/tpm/make-credential",
      body: { akName: "YWtuYW1l", secret: "czM=" },
    });
    expect((got as { credentialBlob: string }).credentialBlob).toBe("YmxvYg==");
    await waitFor(() =>
      expect(result.current.makeCredential.data?.credentialBlob).toBe(
        "YmxvYg==",
      ),
    );
  });

  it("activates a credential through POST /tpm/activate-credential and answers the secret", async () => {
    const sent = stubControlPlane({ [ACTIVATE]: ok({ secret: "czM=" }) });
    const { result } = renderTPMOps();

    let got: unknown;
    await act(async () => {
      got = await result.current.activateCredential.mutateAsync({
        credentialBlob: "YmxvYg==",
        encryptedSecret: "c2VjcmV0",
      });
    });

    expect(sent).toContainEqual({
      method: "POST",
      path: "/api/v1/tpm/activate-credential",
      body: { credentialBlob: "YmxvYg==", encryptedSecret: "c2VjcmV0" },
    });
    expect((got as { secret: string }).secret).toBe("czM=");
    await waitFor(() =>
      expect(result.current.activateCredential.data?.secret).toBe("czM="),
    );
  });

  it("draws random bytes through POST /tpm/random", async () => {
    const sent = stubControlPlane({
      [RANDOM]: ok({ randomBytes: "AAECAwQFBgcICQoLDA0ODw==" }),
    });
    const { result } = renderTPMOps();

    await act(() => result.current.getRandom.mutateAsync({ numBytes: 16 }));

    expect(sent).toContainEqual({
      method: "POST",
      path: "/api/v1/tpm/random",
      body: { numBytes: 16 },
    });
    await waitFor(() =>
      expect(result.current.getRandom.data?.randomBytes).toBe(
        "AAECAwQFBgcICQoLDA0ODw==",
      ),
    );
  });

  it("reads the TPM capabilities and platform attributes (#2068)", async () => {
    const sent = stubControlPlane({
      "GET /api/v1/tpm/capabilities": ok({
        algorithms: ["TPM_ALG_RSA"],
        commands: [],
        eccCurves: [],
      }),
      "GET /api/v1/tpm/platform": ok({ device: "/dev/tpmrm0", isFips: true }),
    });
    const { result } = renderTPMOps();

    await act(() => result.current.getCapabilities.mutateAsync(undefined));
    await act(() =>
      result.current.getPlatformAttributes.mutateAsync(undefined),
    );

    expect(
      sent.some(
        (r) => r.method === "GET" && r.path === "/api/v1/tpm/capabilities",
      ),
    ).toBe(true);
    expect(
      sent.some((r) => r.method === "GET" && r.path === "/api/v1/tpm/platform"),
    ).toBe(true);
    await waitFor(() =>
      expect(result.current.getCapabilities.data?.algorithms).toEqual([
        "TPM_ALG_RSA",
      ]),
    );
    await waitFor(() =>
      expect(result.current.getPlatformAttributes.data?.device).toBe(
        "/dev/tpmrm0",
      ),
    );
  });

  it("provisions, clears, creates and deletes the AK (#2068)", async () => {
    const sent = stubControlPlane({
      "POST /api/v1/tpm/provision": ok({ status: "TPM_STATUS_SUCCESS" }),
      "POST /api/v1/tpm/clear": ok({ status: "TPM_STATUS_SUCCESS" }),
      "POST /api/v1/tpm/ak": ok({ status: "TPM_STATUS_SUCCESS", handle: 7 }),
      "DELETE /api/v1/tpm/ak": ok({ status: "TPM_STATUS_SUCCESS" }),
    });
    const { result } = renderTPMOps();

    await act(() =>
      result.current.provision.mutateAsync({
        createEk: true,
        createSrk: true,
        createAk: false,
      }),
    );
    await act(() =>
      result.current.clear.mutateAsync({ ownerPassword: "pw", confirm: true }),
    );
    await act(() => result.current.createAK.mutateAsync({ persistent: true }));
    await act(() => result.current.deleteAK.mutateAsync({ handle: 7 }));

    expect(sent).toContainEqual({
      method: "POST",
      path: "/api/v1/tpm/provision",
      body: { createEk: true, createSrk: true, createAk: false },
    });
    expect(sent).toContainEqual({
      method: "POST",
      path: "/api/v1/tpm/clear",
      body: { ownerPassword: "pw", confirm: true },
    });
    expect(sent).toContainEqual(
      expect.objectContaining({
        method: "POST",
        path: "/api/v1/tpm/ak",
        body: expect.objectContaining({ persistent: true }),
      }),
    );
    expect(sent).toContainEqual({
      method: "DELETE",
      path: "/api/v1/tpm/ak",
      body: { handle: 7 },
    });
  });

  it("leaves a refused mutation with its error set and no data", async () => {
    stubControlPlane({ [RANDOM]: refused(503, "tpm unavailable") });
    const { result } = renderTPMOps();

    await act(async () => {
      await expect(
        result.current.getRandom.mutateAsync({ numBytes: 16 }),
      ).rejects.toBeTruthy();
    });

    await waitFor(() => expect(result.current.getRandom.isError).toBe(true));
    expect(result.current.getRandom.error).toBeDefined();
    expect(result.current.getRandom.data).toBeUndefined();
  });

  // A lost response leaves a destructive TPM admin request's outcome unknown: it must be
  // sent once and never replayed by the SDK's network retries (Codex P1, #2524).
  it.each([
    ["provision", "/api/v1/tpm/provision"],
    ["clear", "/api/v1/tpm/clear"],
    ["createAK", "/api/v1/tpm/ak"],
  ] as const)("sends %s once when its response is lost", async (op, path) => {
    const sent: string[] = [];
    vi.stubGlobal(
      "fetch",
      vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
        const url = new URL(
          input instanceof Request ? input.url : String(input),
        );
        const method = (init?.method ?? "GET").toUpperCase();
        sent.push(`${method} ${url.pathname}`);
        if (method === "POST" && url.pathname === path) {
          throw new TypeError("network error");
        }
        return new Response("{}", {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      }),
    );
    const { result } = renderTPMOps();

    await act(async () => {
      if (op === "provision") {
        await expect(
          result.current.provision.mutateAsync({ createEk: true }),
        ).rejects.toBeTruthy();
      } else if (op === "clear") {
        await expect(
          result.current.clear.mutateAsync({
            ownerPassword: "pw",
            confirm: true,
          }),
        ).rejects.toBeTruthy();
      } else {
        await expect(
          result.current.createAK.mutateAsync({ persistent: true }),
        ).rejects.toBeTruthy();
      }
    });

    expect(sent.filter((s) => s === `POST ${path}`)).toHaveLength(1);
  });
});

describe("use-tpm-ops helpers", () => {
  it("textToBase64 encodes UTF-8 text", () => {
    expect(textToBase64("hello")).toBe("aGVsbG8=");
  });

  it("base64ToHex answers lower-case hex, and empty for an invalid input", () => {
    expect(base64ToHex("AAEC")).toBe("000102");
    expect(base64ToHex("!!")).toBe("");
  });
});
