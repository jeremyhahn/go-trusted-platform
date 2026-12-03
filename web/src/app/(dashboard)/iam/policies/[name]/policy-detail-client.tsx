'use client';

/**
 * Policy detail page — view and (eventually) edit a single IAM policy.
 *
 * The static export for /iam/policies/[name]/ pre-renders only the
 * `__placeholder__` segment, so we read the real policy name from the
 * URL pathname instead of `useParams()`.
 */

import { useParams, usePathname, useRouter } from 'next/navigation';
import { ArrowLeft, Loader2, Pencil, Trash2 } from 'lucide-react';
import { resolveDynamicId } from '@/utils/dynamic-route';
import { useAuth } from '@/contexts/AuthContext';
import { useIAM, useApi, useMutation, useToast } from '@/hooks';
import { useState } from 'react';
import { PolicyEditCard } from '@/components/features/iam/policy-edit-card';
import { Button } from '@/components/ui/button';
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from '@/components/ui/card';
import { Badge } from '@/components/ui/badge';
import { PolicyValidateCard } from '@/components/features/iam';

// Policy record as the REST API sends it: camelCase or snake_case keys (#445).
interface PolicyWire {
  description?: string;
  priority?: number;
  spec_yaml?: string;
  specYaml?: string;
  spec?: string;
}

/**
 * A starter spec in the shape the create page sends, for the Validate box
 * when GetPolicy returns no spec_yaml (the pinned IAM service keeps only
 * flat rules, so a policy made in the console comes back without one).
 */
export function starterPolicyYaml(name: string, tenantId: string, description: string): string {
  const q = (s: string) => JSON.stringify(s);
  return [
    'apiVersion: v1',
    'kind: Policy',
    'metadata:',
    `  name: ${q(name)}`,
    `  tenant: ${q(tenantId)}`,
    `  description: ${q(description)}`,
    'spec:',
    '  rules:',
    '    - name: rule-1',
    '      effect: allow',
    `      actions: [${q('read')}]`,
    `      resources: [${q('*')}]`,
  ].join('\n');
}

export default function PolicyDetailClient() {
  const params = useParams();
  const pathname = usePathname();
  const router = useRouter();
  const { tenantId } = useAuth();
  const iam = useIAM();
  const { toast } = useToast();

  const policyName = decodeURIComponent(
    resolveDynamicId(params, pathname, 'policies', 'name'),
  );

  const [editing, setEditing] = useState(false);

  const { data: policy, isLoading, error, refetch } = useApi(
    () => {
      if (!tenantId) return Promise.reject(new Error('No tenant ID'));
      return iam.getPolicy(tenantId, policyName);
    },
    [tenantId, policyName],
  );

  const deleteMutation = useMutation(
    async () => {
      if (!tenantId) throw new Error('No tenant ID');
      return iam.deletePolicy(tenantId, policyName);
    },
    {
      onSuccess: () => {
        toast({ title: 'Policy deleted', variant: 'success' });
        router.push('/iam/policies');
      },
      onError: (err) => {
        toast({
          title: 'Failed to delete policy',
          description: err instanceof Error ? err.message : 'Unknown error',
          variant: 'destructive',
        });
      },
    },
  );

  if (isLoading) {
    return (
      <div className="container mx-auto py-6 flex items-center gap-2">
        <Loader2 className="h-5 w-5 animate-spin" />
        <span>Loading policy…</span>
      </div>
    );
  }

  if (error) {
    return (
      <div className="container mx-auto py-6 space-y-4">
        <Button variant="ghost" size="sm" onClick={() => router.push('/iam/policies')}>
          <ArrowLeft className="h-4 w-4 mr-2" /> Back to Policies
        </Button>
        <Card>
          <CardContent className="py-6">
            <p className="text-destructive">
              Error loading policy: {error.message}
            </p>
          </CardContent>
        </Card>
      </div>
    );
  }

  // Reads the REST wire shape, which differs from the SDK/proto declaration — #445; typed once that contract is decided.
  const rawPolicy = policy as unknown as (PolicyWire & { policy?: PolicyWire }) | null | undefined;
  const p: PolicyWire | null = rawPolicy?.policy ?? rawPolicy ?? null;
  const yaml: string = p?.spec_yaml ?? p?.specYaml ?? p?.spec ?? '';

  return (
    <div className="container mx-auto py-6 space-y-6">
      <div className="flex items-center justify-between">
        <Button variant="ghost" size="sm" onClick={() => router.push('/iam/policies')}>
          <ArrowLeft className="h-4 w-4 mr-2" /> Back to Policies
        </Button>
        <div className="flex gap-2">
          <Button variant="outline" disabled={editing} onClick={() => setEditing(true)}>
            <Pencil className="h-4 w-4 mr-2" /> Edit
          </Button>
          <Button
            variant="destructive"
            disabled={deleteMutation.isLoading}
            onClick={() => {
              if (window.confirm(`Delete policy "${policyName}"?`)) {
                deleteMutation.mutate(undefined);
              }
            }}
          >
            <Trash2 className="h-4 w-4 mr-2" />
            Delete
          </Button>
        </div>
      </div>

      {editing && (
        <PolicyEditCard
          initialDescription={p?.description ?? ''}
          initialPriority={p?.priority ?? 0}
          initialSpecYaml={yaml}
          save={async ({ description, priority }) => {
            if (!tenantId) throw new Error('No tenant ID');
            // The server refuses a spec on update: description and priority only.
            const r = await iam.updatePolicy({ tenantId, policyName, description, priority });
            if (!r.success) throw new Error(r.error?.message ?? 'Failed to update policy');
          }}
          onSaved={() => {
            toast({ title: 'Policy updated', variant: 'success' });
            setEditing(false);
            refetch();
          }}
          onCancel={() => setEditing(false)}
        />
      )}

      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <span>{policyName}</span>
            <Badge variant="outline">priority {p?.priority ?? 0}</Badge>
          </CardTitle>
          <CardDescription>{p?.description || 'No description'}</CardDescription>
        </CardHeader>
        <CardContent className="space-y-4">
          <div>
            <h3 className="text-sm font-medium mb-2">Spec (YAML)</h3>
            <pre className="rounded-md border bg-muted p-4 text-xs overflow-auto max-h-[500px]">
              {yaml || '(no spec returned)'}
            </pre>
          </div>
        </CardContent>
      </Card>

      <PolicyValidateCard
        specYaml={yaml}
        starterYaml={starterPolicyYaml(policyName, tenantId ?? '', p?.description ?? '')}
        validate={async (y) => {
          if (!tenantId) throw new Error('No tenant ID');
          const r = await iam.validatePolicy({ tenantId, specYaml: y });
          if (!r.data) throw new Error('Empty validation response');
          return r.data;
        }}
      />
    </div>
  );
}
