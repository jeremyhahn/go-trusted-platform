'use client';

// #2071: vTPM templates. The list reads ListTemplates only when the server
// lists it on; New template (CreateTemplate) and each row's Delete
// (DeleteTemplate) are wrapped in the capability gate. Every call goes
// through the SDK's VTPMService.

import { useMemo, useState, type FormEvent } from 'react';
import { Copy, Eye, Plus, Trash2 } from 'lucide-react';
import { Button } from '@/components/ui/button';
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogHeader,
  DialogTitle,
  DialogTrigger,
} from '@/components/ui/dialog';
import { Input } from '@/components/ui/input';
import { useVTPM, useApi, useToast } from '@/hooks';
import { Gated } from '@/components/features/capabilities/gated';
import { useCapabilities } from '@/hooks/use-capabilities';

// One DNS name, the rule pkg/vtpm checkBundleHostname applies: labels of
// letters, digits and hyphens (1-63 each, no leading or trailing hyphen)
// joined by dots, at most 253 in all.
const BUNDLE_HOSTNAME =
  /^(?=.{1,253}$)[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$/;

function isBundleHostname(s: string): boolean {
  return BUNDLE_HOSTNAME.test(s);
}

const LIST_OP = 'GET /api/v1/vtpm/templates';
const CREATE_OP = 'POST /api/v1/vtpm/templates';
const DELETE_OP = 'DELETE /api/v1/vtpm/templates/{id}';
const GET_OP = 'GET /api/v1/vtpm/templates/{id}';
const CLONE_OP = 'POST /api/v1/vtpm/templates/{id}/clone';

// The server writes TemplateResponse in snake_case (pkg/webservice/v1/rest/vtpm/types.go);
// the SDK's VTPMTemplate type is camelCase, so the page reads the wire fields itself.
interface WireTemplate {
  id: string;
  description?: string;
  tpm_state_dir?: string;
  nvram_path?: string;
  ek_algorithm?: string;
  secure_boot_enabled?: boolean;
  created_at?: string;
}

interface WireTemplateList {
  templates?: WireTemplate[];
}

type EKChoice = 'RSA' | 'ECC';

function refusalText(answer: unknown): string | undefined {
  if (!answer || typeof answer !== 'object') return undefined;
  const a = answer as { success?: boolean; error?: unknown; message?: unknown };
  if (a.success !== false) return undefined;
  if (typeof a.error === 'string') return a.error;
  if (a.error && typeof a.error === 'object' && typeof (a.error as { message?: unknown }).message === 'string') {
    return (a.error as { message: string }).message;
  }
  if (typeof a.message === 'string') return a.message;
  return 'the server refused the request';
}

export default function VTPMTemplatesPage() {
  const { toast } = useToast();
  const vtpm = useVTPM();
  const { loading: capsLoading, capability } = useCapabilities();
  const listCap = capability(LIST_OP);

  const [isDialogOpen, setIsDialogOpen] = useState(false);
  const [busy, setBusy] = useState(false);
  const [id, setId] = useState('');
  const [description, setDescription] = useState('');
  const [ekAlgorithm, setEkAlgorithm] = useState<EKChoice>('RSA');
  // Secure Boot is on at generation by default (docs/vtpm/architecture.md).
  const [secureBoot, setSecureBoot] = useState(true);
  const [detail, setDetail] = useState<WireTemplate | null>(null);

  const fail = (message: string) => {
    toast({ title: 'Error', description: message, variant: 'destructive' });
  };

  const {
    data: listData,
    error: listError,
    isLoading,
    refetch,
  } = useApi(() => vtpm.listTemplates(), [], {
    enabled: !capsLoading && listCap.enabled,
    onError: (err) => fail(err.message),
  });

  const templates: WireTemplate[] = useMemo(
    () => (listData as unknown as WireTemplateList | undefined)?.templates ?? [],
    [listData],
  );

  const resetForm = () => {
    setId('');
    setDescription('');
    setEkAlgorithm('RSA');
    setSecureBoot(true);
  };

  const handleCreate = async (e: FormEvent) => {
    e.preventDefault();
    setBusy(true);
    try {
      const answer = await vtpm.createTemplate({
        options: {
          id: id.trim(),
          description: description || undefined,
          ekAlgorithm,
          secureBootEnabled: secureBoot,
        },
      });
      const refused = refusalText(answer);
      if (refused) {
        fail(refused);
        return;
      }
      toast({ title: 'Template created', description: id.trim() });
      setIsDialogOpen(false);
      resetForm();
      refetch();
    } catch (err) {
      fail(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  };

  const handleDelete = async (templateId: string) => {
    if (!window.confirm(`Delete vTPM template ${templateId}?`)) return;
    try {
      const answer = await vtpm.deleteTemplate(templateId);
      const refused = refusalText(answer);
      if (refused) {
        fail(refused);
        return;
      }
      toast({ title: 'Template deleted', description: templateId });
      refetch();
    } catch (err) {
      fail(err instanceof Error ? err.message : String(err));
    }
  };

  const handleDetail = async (templateId: string) => {
    try {
      const answer = await vtpm.getTemplate(templateId);
      const refused = refusalText(answer);
      if (refused) {
        fail(refused);
        return;
      }
      const template = (answer as unknown as { data?: WireTemplate }).data;
      if (!template) {
        fail(`no detail for vTPM template ${templateId}`);
        return;
      }
      setDetail(template);
    } catch (err) {
      fail(err instanceof Error ? err.message : String(err));
    }
  };

  const handleClone = async (templateId: string) => {
    const hostname = window.prompt('Hostname for the new vTPM bundle');
    if (hostname === null || hostname.trim() === '') return;
    const name = hostname.trim();
    if (!isBundleHostname(name)) {
      fail(`${name} is not a DNS hostname: labels of letters, digits and hyphens joined by dots`);
      return;
    }
    try {
      const answer = await vtpm.cloneTemplate({ options: { templateId, hostname: name } });
      const refused = refusalText(answer);
      if (refused) {
        fail(refused);
        return;
      }
      // The server answers the snake_case BundleResponse; the bundle id is its id.
      const bundleId = (answer as unknown as { data?: { id?: string } }).data?.id;
      toast({ title: 'Bundle cloned', description: bundleId || '-' });
    } catch (err) {
      fail(err instanceof Error ? err.message : String(err));
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-3xl font-bold tracking-tight">vTPM Templates</h1>
          <p className="text-muted-foreground">
            Golden vTPM state that new bundles are cloned from
          </p>
        </div>
        <Dialog open={isDialogOpen} onOpenChange={setIsDialogOpen}>
          <Gated op={CREATE_OP}>
            <DialogTrigger asChild>
              <Button>
                <Plus className="mr-2 h-4 w-4" />
                New template
              </Button>
            </DialogTrigger>
          </Gated>
          <DialogContent className="max-w-lg">
            <DialogHeader>
              <DialogTitle>New vTPM template</DialogTitle>
              <DialogDescription>
                The server provisions the template&apos;s TPM state and NVRAM
              </DialogDescription>
            </DialogHeader>
            <form onSubmit={handleCreate} className="space-y-4">
              <div className="space-y-1">
                <label htmlFor="vtpm-template-id" className="text-sm font-medium">Template ID</label>
                <Input
                  id="vtpm-template-id"
                  required
                  value={id}
                  onChange={(e) => setId(e.target.value)}
                />
              </div>
              <div className="space-y-1">
                <label htmlFor="vtpm-template-description" className="text-sm font-medium">Description</label>
                <Input
                  id="vtpm-template-description"
                  value={description}
                  onChange={(e) => setDescription(e.target.value)}
                />
              </div>
              <div className="space-y-1">
                <label htmlFor="vtpm-template-ek" className="text-sm font-medium">EK algorithm</label>
                <select
                  id="vtpm-template-ek"
                  className="block w-full rounded-md border border-input bg-background px-3 py-2 text-sm"
                  value={ekAlgorithm}
                  onChange={(e) => setEkAlgorithm(e.target.value as EKChoice)}
                >
                  <option value="RSA">RSA</option>
                  <option value="ECC">ECC</option>
                </select>
              </div>
              <div className="flex items-center gap-2">
                <input
                  id="vtpm-template-secure-boot"
                  type="checkbox"
                  checked={secureBoot}
                  onChange={(e) => setSecureBoot(e.target.checked)}
                />
                <label htmlFor="vtpm-template-secure-boot" className="text-sm font-medium">Secure Boot</label>
              </div>
              <div className="flex justify-end gap-2">
                <Button type="button" variant="outline" onClick={() => setIsDialogOpen(false)}>
                  Cancel
                </Button>
                <Button type="submit" disabled={busy || id.trim() === ''}>
                  Create
                </Button>
              </div>
            </form>
          </DialogContent>
        </Dialog>
      </div>

      {capsLoading || isLoading ? (
        <p className="text-sm text-muted-foreground">Loading vTPM templates...</p>
      ) : !listCap.enabled ? (
        <div data-testid="vtpm-templates-not-enabled" className="rounded-lg border border-border bg-card p-6">
          <div className="font-medium">vTPM templates are not enabled on this server</div>
          <p className="text-sm text-muted-foreground mt-1">{listCap.reason}</p>
        </div>
      ) : listError ? (
        <div data-testid="vtpm-templates-error" className="rounded-lg border border-destructive bg-card p-6">
          <div className="font-medium">vTPM templates could not be listed</div>
          <p className="text-sm text-muted-foreground mt-1">{listError.message}</p>
          <Button variant="outline" size="sm" className="mt-3" onClick={() => refetch()}>
            Retry
          </Button>
        </div>
      ) : templates.length === 0 ? (
        <p data-testid="vtpm-templates-empty" className="text-sm text-muted-foreground">
          No vTPM templates yet.
        </p>
      ) : (
        <table className="w-full text-sm">
          <thead>
            <tr className="border-b text-left text-muted-foreground">
              <th className="py-2">ID</th>
              <th className="py-2">Description</th>
              <th className="py-2">EK algorithm</th>
              <th className="py-2">Secure Boot</th>
              <th className="py-2">Created</th>
              <th className="py-2" />
            </tr>
          </thead>
          <tbody>
            {templates.map((t) => (
              <tr key={t.id} data-testid={`vtpm-template-${t.id}`} className="border-b">
                <td className="py-2 font-mono">{t.id}</td>
                <td className="py-2">{t.description || '-'}</td>
                <td className="py-2">{t.ek_algorithm || '-'}</td>
                <td className="py-2">{t.secure_boot_enabled ? 'Secure Boot on' : 'Secure Boot off'}</td>
                <td className="py-2">{t.created_at ? new Date(t.created_at).toLocaleString() : '-'}</td>
                <td className="py-2 text-right">
                  <Gated op={DELETE_OP}>
                    <Button variant="ghost" size="sm" onClick={() => handleDelete(t.id)}>
                      <Trash2 className="mr-1 h-4 w-4" />
                      Delete
                    </Button>
                  </Gated>
                  <Gated op={GET_OP}>
                    <Button variant="ghost" size="sm" onClick={() => handleDetail(t.id)}>
                      <Eye className="mr-1 h-4 w-4" />
                      Details
                    </Button>
                  </Gated>
                  <Gated op={CLONE_OP}>
                    <Button variant="ghost" size="sm" onClick={() => handleClone(t.id)}>
                      <Copy className="mr-1 h-4 w-4" />
                      Clone
                    </Button>
                  </Gated>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}

      {detail && (
        <div data-testid="vtpm-template-detail" className="rounded-lg border border-border bg-card p-6 text-sm">
          <div className="mb-2 font-medium">Template {detail.id}</div>
          <dl className="grid grid-cols-[max-content_1fr] gap-x-4 gap-y-1">
            <dt className="text-muted-foreground">ID</dt>
            <dd className="font-mono">{detail.id}</dd>
            <dt className="text-muted-foreground">Description</dt>
            <dd>{detail.description || '-'}</dd>
            <dt className="text-muted-foreground">TPM state dir</dt>
            <dd className="font-mono">{detail.tpm_state_dir || '-'}</dd>
            <dt className="text-muted-foreground">NVRAM path</dt>
            <dd className="font-mono">{detail.nvram_path || '-'}</dd>
            <dt className="text-muted-foreground">EK algorithm</dt>
            <dd>{detail.ek_algorithm || '-'}</dd>
            <dt className="text-muted-foreground">Secure Boot</dt>
            <dd>{detail.secure_boot_enabled ? 'Secure Boot on' : 'Secure Boot off'}</dd>
            <dt className="text-muted-foreground">Created</dt>
            <dd>{detail.created_at ? new Date(detail.created_at).toLocaleString() : '-'}</dd>
          </dl>
        </div>
      )}
    </div>
  );
}
