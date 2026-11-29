// #2033: the object storage page reads the capability gate. The buckets are
// not fetched when their GET op is off, the objects follow their GET op,
// Create Bucket follows the buckets POST, each bucket's delete follows the
// bucket DELETE, Upload Object follows the objects POST and object Delete
// and Delete selected follow the object DELETE.
import * as React from "react";
import { act, cleanup, fireEvent, render, screen, within } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import ObjectStoragePage from "./page";

const buckets = [
  { name: "alpha", region: "eu-1", objectCount: 1, totalSizeBytes: 1024, createdAt: "2026-11-01T00:00:00Z" },
];
const objects = [
  { bucket: "alpha", key: "docs/readme.txt", size: 1024, contentType: "text/plain", storageClass: "standard", lastModified: "2026-11-01T00:00:00Z" },
];

const admin = { listBuckets: vi.fn(), createBucket: vi.fn(), deleteBucket: vi.fn() };
const store = { listObjects: vi.fn(), putObject: vi.fn(), getObject: vi.fn(), deleteObject: vi.fn() };
const client = { quicBaaSObjectStorageAdmin: admin, quicBaaSObjectStorage: store };
const toastResult = { toast: vi.fn() };

const ok = (data: unknown) => ({ data });

vi.mock("@/hooks", async (importOriginal) => ({
  ...(await importOriginal<typeof import("@/hooks")>()),
  usePlatformClient: () => client,
  useToast: () => toastResult,
}));

const caps = vi.hoisted(() => ({ capability: vi.fn() }));
vi.mock("@/hooks/use-capabilities", () => ({
  useCapabilities: () => ({
    loading: false,
    error: undefined,
    capability: caps.capability,
    reload: () => {},
  }),
}));

// The Radix menu's portal does not settle in jsdom, so row menus render inline.
vi.mock("@/components/ui/dropdown-menu", async (importOriginal) => {
  const Pass = ({ children }: { children?: React.ReactNode }) => <>{children}</>;
  const Item = ({
    children,
    onClick,
    disabled,
    title,
  }: {
    children?: React.ReactNode;
    onClick?: () => void;
    disabled?: boolean;
    title?: string;
  }) => (
    <button type="button" role="menuitem" onClick={onClick} disabled={disabled} title={title}>
      {children}
    </button>
  );
  return {
    ...(await importOriginal<typeof import("@/components/ui/dropdown-menu")>()),
    DropdownMenu: Pass,
    DropdownMenuTrigger: Pass,
    DropdownMenuContent: Pass,
    DropdownMenuItem: Item,
  };
});

const bucketsListOp = "GET /api/v1/quicbaas/storage/buckets";
const bucketCreateOp = "POST /api/v1/quicbaas/storage/buckets";
const bucketDeleteOp = "DELETE /api/v1/quicbaas/storage/buckets/{name}";
const objectsListOp = "GET /api/v1/quicbaas/storage/buckets/{name}/objects";
const objectDeleteOp = "DELETE /api/v1/quicbaas/storage/buckets/{name}/objects/{object:.*}";
const reason = "blocked: integration";

function offOnly(off: string) {
  caps.capability.mockImplementation((op: string) =>
    op === off ? { enabled: false, reason } : { enabled: true },
  );
}

function button(name: RegExp): HTMLButtonElement {
  return screen.getByRole("button", { name }) as HTMLButtonElement;
}

function chipFor(bucket: string): HTMLElement {
  const chip = screen.getByText(bucket, { selector: "span.font-medium" }).parentElement;
  if (!chip) throw new Error(`no bucket chip for ${bucket}`);
  return chip;
}

function rowFor(key: string): HTMLElement {
  const row = screen.getByText(key).closest("tr");
  if (!row) throw new Error(`no table row for ${key}`);
  return row;
}

/** The big number on the statistics card with this title. */
function statValue(title: string): string | null | undefined {
  const header = screen.getByText(title).parentElement;
  return header?.nextElementSibling?.querySelector(".text-2xl")?.textContent;
}

async function renderPage() {
  await act(async () => {
    render(<ObjectStoragePage />);
  });
  for (let step = 0; step < 20; step++) {
    await act(async () => {
      await admin.listBuckets.mock.results.at(-1)?.value;
      await store.listObjects.mock.results.at(-1)?.value;
    });
    if (screen.queryByText("docs/readme.txt")) break;
  }
}

describe("ObjectStoragePage capability gate", () => {
  beforeEach(() => {
    vi.clearAllMocks();
    caps.capability.mockReset();
    caps.capability.mockImplementation(() => ({ enabled: true }));
    admin.listBuckets.mockResolvedValue(ok({ buckets }));
    admin.deleteBucket.mockResolvedValue(ok({}));
    store.listObjects.mockResolvedValue(ok({ objects }));
    store.deleteObject.mockResolvedValue(ok({}));
    vi.spyOn(window, "confirm").mockReturnValue(true);
  });

  afterEach(() => {
    cleanup();
    vi.restoreAllMocks();
  });

  it("does not list buckets and shows the reason when the buckets op is off", async () => {
    offOnly(bucketsListOp);
    await renderPage();

    expect(admin.listBuckets).not.toHaveBeenCalled();
    expect(screen.getByTestId("buckets-not-enabled").textContent).toContain(reason);
    const refresh = button(/Refresh/);
    expect(refresh.disabled).toBe(true);
    expect(refresh.getAttribute("title")).toBe(reason);
  });

  it("shows the objects reason and no empty-bucket text when the objects op is off", async () => {
    offOnly(objectsListOp);
    await renderPage();

    expect(admin.listBuckets).toHaveBeenCalled();
    expect(store.listObjects).not.toHaveBeenCalled();
    expect(screen.getByTestId("objects-not-enabled").textContent).toContain(reason);
    expect(screen.queryByText("No objects found in this bucket")).toBeNull();
    expect(screen.queryByTestId("buckets-not-enabled")).toBeNull();
    expect(statValue("Total Objects")).toBe("—");
    expect(statValue("Total Size")).toBe("—");
  });

  it("withholds Create Bucket with the server reason", async () => {
    offOnly(bucketCreateOp);
    await renderPage();

    const create = button(/Create Bucket/);
    expect(create.disabled).toBe(true);
    expect(create.getAttribute("title")).toBe(reason);
  });

  it("withholds each bucket's delete while the bucket delete op is off", async () => {
    offOnly(bucketDeleteOp);
    await renderPage();

    const trash = within(chipFor("alpha")).getByRole("button") as HTMLButtonElement;
    expect(trash.disabled).toBe(true);
    expect(trash.getAttribute("title")).toBe(reason);

    fireEvent.click(trash);
    expect(window.confirm).not.toHaveBeenCalled();
    expect(admin.deleteBucket).not.toHaveBeenCalled();
  });

  it("withholds object Delete while the object delete op is off", async () => {
    offOnly(objectDeleteOp);
    await renderPage();

    const row = rowFor("docs/readme.txt");
    const del = within(row).getByRole("menuitem", { name: /Delete/ }) as HTMLButtonElement;
    expect(del.disabled).toBe(true);
    expect(del.getAttribute("title")).toBe(reason);
    const download = within(row).getByRole("menuitem", { name: /Download/ }) as HTMLButtonElement;
    expect(download.disabled).toBe(false);

    fireEvent.click(del);
    expect(store.deleteObject).not.toHaveBeenCalled();
  });

  it("offers every control when the server does", async () => {
    await renderPage();

    expect(admin.listBuckets).toHaveBeenCalledTimes(1);
    expect(store.listObjects).toHaveBeenCalled();
    expect(screen.queryByTestId("buckets-not-enabled")).toBeNull();
    for (const name of [/Refresh/, /Create Bucket/, /Upload Object/]) {
      const b = button(name);
      expect(b.disabled).toBe(false);
      expect(b.hasAttribute("title")).toBe(false);
    }
    const trash = within(chipFor("alpha")).getByRole("button") as HTMLButtonElement;
    expect(trash.disabled).toBe(false);
    const del = within(rowFor("docs/readme.txt")).getByRole("menuitem", { name: /Delete/ }) as HTMLButtonElement;
    expect(del.disabled).toBe(false);
    expect(del.hasAttribute("title")).toBe(false);
  });
});
