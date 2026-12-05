'use client';

import { useState } from 'react';
import { useParams, usePathname, useRouter } from 'next/navigation';
import { ArrowLeft, Loader2, Trash2 } from 'lucide-react';
import { resolveDynamicId } from '@/utils/dynamic-route';
import { backendUnavailableReason, errorMessage } from '@/lib/backend-unavailable';
import { useAuth } from '@/contexts/AuthContext';
import { useIAM, useApi, useMutation, useToast } from '@/hooks';
import { useCapabilities } from '@/hooks/use-capabilities';
import { Gated } from '@/components/features/capabilities/gated';
import { Button } from '@/components/ui/button';
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from '@/components/ui/card';
import { Badge } from '@/components/ui/badge';
import { Input } from '@/components/ui/input';

// Group record as the REST API sends it: camelCase or snake_case keys (#445).
interface GroupWire {
  name?: string;
  description?: string;
  member_ids?: string[];
  members?: string[];
  memberIds?: string[];
  role_ids?: string[];
  roles?: string[];
  roleIds?: string[];
  // Set when the server could not list the group's members: the listing is
  // unknown, not empty.
  members_unavailable?: string;
  membersUnavailable?: string;
}


export default function GroupDetailClient() {
  const params = useParams();
  const pathname = usePathname();
  const router = useRouter();
  const { tenantId } = useAuth();
  const iam = useIAM();
  const { toast } = useToast();

  const groupId = resolveDynamicId(params, pathname, 'groups');
  const { loading: capsLoading, capability } = useCapabilities();
  const getCap = capability('GET /api/v1/iam/tenants/{tenant}/groups/{id}');

  // Read the group once the server says it offers the read
  const { data: group, isLoading, error, refetch } = useApi(
    () => {
      if (!tenantId) return Promise.reject(new Error('No tenant ID'));
      return iam.getGroup(tenantId, groupId);
    },
    [tenantId, groupId],
    { enabled: !capsLoading && getCap.enabled },
  );

  const deleteMutation = useMutation(
    async () => {
      if (!tenantId) throw new Error('No tenant ID');
      return iam.deleteGroup(tenantId, groupId);
    },
    {
      onSuccess: () => {
        toast({ title: 'Group deleted', variant: 'success' });
        router.push('/iam/groups');
      },
      onError: (err) => {
        toast({
          title: 'Failed to delete group',
          description: err instanceof Error ? err.message : 'Unknown error',
          variant: 'destructive',
        });
      },
    },
  );

  const [newMember, setNewMember] = useState('');
  // Set only when the server answers 501/503 to that membership change: the
  // backend lacks Group AddMember or RemoveMember on this deployment (#949).
  // Each op is held off on its own answer; one missing op leaves the other.
  const [addUnavailable, setAddUnavailable] = useState<string | undefined>(undefined);
  const [removeUnavailable, setRemoveUnavailable] = useState<string | undefined>(undefined);
  // The member of the last successful add. When the server cannot list
  // members (members_unavailable) the page names it, so an add has a
  // visible outcome there too.
  const [lastAdded, setLastAdded] = useState<string | undefined>(undefined);
  const memberError = (title: string, setUnavailable: (r: string) => void) => (err: unknown) => {
    const reason = backendUnavailableReason(err);
    if (reason) {
      setUnavailable(reason);
      return;
    }
    toast({
      title,
      description: errorMessage(err),
      variant: 'destructive',
    });
  };

  const addMemberMutation = useMutation(
    async (userId: string) => {
      if (!tenantId) throw new Error('No tenant ID');
      const res = await iam.addGroupMember({ tenantId, groupId, userId });
      if (res && res.success === false) throw res.error;
      setLastAdded(userId);
      return res;
    },
    {
      onSuccess: () => {
        toast({ title: 'Member added', variant: 'success' });
        setNewMember('');
        void refetch();
      },
      onError: memberError('Failed to add member', setAddUnavailable),
    },
  );

  const removeMemberMutation = useMutation(
    async (userId: string) => {
      if (!tenantId) throw new Error('No tenant ID');
      const res = await iam.removeGroupMember({ tenantId, groupId, userId });
      if (res && res.success === false) throw res.error;
      return res;
    },
    {
      onSuccess: () => {
        toast({ title: 'Member removed', variant: 'success' });
        void refetch();
      },
      onError: memberError('Failed to remove member', setRemoveUnavailable),
    },
  );

  if (capsLoading || isLoading) {
    return (
      <div className="container mx-auto py-6 flex items-center gap-2">
        <Loader2 className="h-5 w-5 animate-spin" />
        <span>Loading group…</span>
      </div>
    );
  }

  if (!getCap.enabled) {
    return (
      <div className="container mx-auto py-6 space-y-4">
        <Button variant="ghost" size="sm" onClick={() => router.push('/iam/groups')}>
          <ArrowLeft className="h-4 w-4 mr-2" /> Back to Groups
        </Button>
        <Card data-testid="iam-group-not-enabled">
          <CardHeader>
            <CardTitle>Groups are not enabled on this server</CardTitle>
          </CardHeader>
          <CardContent>
            <p className="text-sm text-muted-foreground">{getCap.reason}</p>
          </CardContent>
        </Card>
      </div>
    );
  }

  if (error) {
    return (
      <div className="container mx-auto py-6 space-y-4">
        <Button variant="ghost" size="sm" onClick={() => router.push('/iam/groups')}>
          <ArrowLeft className="h-4 w-4 mr-2" /> Back to Groups
        </Button>
        <Card>
          <CardContent className="py-6">
            <p className="text-destructive">
              Error loading group: {error.message}
            </p>
          </CardContent>
        </Card>
      </div>
    );
  }

  // Reads the REST wire shape, which differs from the SDK/proto declaration — #445; typed once that contract is decided.
  const rawGroup = group as unknown as (GroupWire & { group?: GroupWire }) | null | undefined;
  const g: GroupWire | null = rawGroup?.group ?? rawGroup ?? null;
  const members: string[] = g?.member_ids ?? g?.members ?? g?.memberIds ?? [];
  const roles: string[] = g?.role_ids ?? g?.roles ?? g?.roleIds ?? [];
  // The member listing failed on the server; distinct from the mutation
  // 501/503 state, so Add member stays available.
  const listingUnavailable = g?.members_unavailable ?? g?.membersUnavailable;

  return (
    <div className="container mx-auto py-6 space-y-6">
      <div className="flex items-center justify-between">
        <Button variant="ghost" size="sm" onClick={() => router.push('/iam/groups')}>
          <ArrowLeft className="h-4 w-4 mr-2" /> Back to Groups
        </Button>
        <Gated op="DELETE /api/v1/iam/tenants/{tenant}/groups/{id}">
          <Button
            variant="destructive"
            disabled={deleteMutation.isLoading}
            onClick={() => {
              if (window.confirm(`Delete group "${g?.name || groupId}"?`)) {
                deleteMutation.mutate(undefined);
              }
            }}
          >
            <Trash2 className="h-4 w-4 mr-2" /> Delete
          </Button>
        </Gated>
      </div>

      <Card>
        <CardHeader>
          <CardTitle>{g?.name || groupId}</CardTitle>
          <CardDescription>{g?.description || 'No description'}</CardDescription>
        </CardHeader>
        <CardContent className="space-y-4">
          <div className="flex items-center gap-4">
            <Badge variant="outline">
              {listingUnavailable ? 'members unavailable' : `${members.length} members`}
            </Badge>
            <Badge variant="outline">{roles.length} roles</Badge>
          </div>
          <div>
            <h3 className="text-sm font-medium mb-2">Members</h3>
            {members.length > 0 ? (
              <ul className="text-sm space-y-1">
                {members.map((m) => (
                  <li key={m} className="flex items-center gap-2">
                    <span className="font-mono text-xs">{m}</span>
                    <Gated
                      op="DELETE /api/v1/iam/tenants/{tenant}/groups/{id}/members/{user}"
                      unavailableReason={removeUnavailable}
                    >
                      <Button
                        variant="ghost"
                        size="sm"
                        disabled={removeMemberMutation.isLoading}
                        onClick={() => removeMemberMutation.mutate(m)}
                      >
                        Remove
                      </Button>
                    </Gated>
                  </li>
                ))}
              </ul>
            ) : listingUnavailable ? (
              <p data-testid="iam-group-members-listing-unavailable" className="text-sm text-muted-foreground">
                {listingUnavailable}
              </p>
            ) : (
              <p className="text-sm text-muted-foreground">No members</p>
            )}
            {listingUnavailable && members.length === 0 && lastAdded && (
              // One text node: the ID is not a member row (no exact-text match, no Remove).
              <p data-testid="iam-group-member-added" className="text-sm mt-2">
                {`Added ${lastAdded}; the server does not list members, so it is not shown here.`}
              </p>
            )}
            {removeUnavailable && (
              <p data-testid="iam-group-remove-unavailable" className="text-sm text-muted-foreground mt-2">
                {removeUnavailable}
              </p>
            )}
            {addUnavailable && (
              <p data-testid="iam-group-add-unavailable" className="text-sm text-muted-foreground mt-2">
                {addUnavailable}
              </p>
            )}
            <form
              className="flex items-center gap-2 mt-2"
              onSubmit={(e) => {
                e.preventDefault();
                const userId = newMember.trim();
                if (!userId || addUnavailable) return;
                addMemberMutation.mutate(userId);
              }}
            >
              <Input
                aria-label="User ID"
                placeholder="User ID"
                value={newMember}
                onChange={(e) => setNewMember(e.target.value)}
                className="max-w-xs"
                disabled={!!addUnavailable}
              />
              <Gated
                op="POST /api/v1/iam/tenants/{tenant}/groups/{id}/members/{user}"
                unavailableReason={addUnavailable}
              >
                <Button
                  type="submit"
                  size="sm"
                  disabled={addMemberMutation.isLoading}
                >
                  Add member
                </Button>
              </Gated>
            </form>
          </div>
          {roles.length > 0 && (
            <div>
              <h3 className="text-sm font-medium mb-2">Roles</h3>
              <ul className="text-sm space-y-1">
                {roles.map((r) => (
                  <li key={r} className="font-mono text-xs">
                    {r}
                  </li>
                ))}
              </ul>
            </div>
          )}
        </CardContent>
      </Card>
    </div>
  );
}
