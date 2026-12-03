"use client";

import * as React from "react";
import { UserPlus, Users, AlertCircle, RefreshCw } from "lucide-react";
import { PageHeader } from "@/components/layout/page-header";
import {
  Card,
  CardContent,
  CardDescription,
  CardHeader,
  CardTitle,
} from "@/components/ui/card";
import { Alert, AlertDescription, AlertTitle } from "@/components/ui/alert";
import { Button } from "@/components/ui/button";
import { Skeleton } from "@/components/ui/skeleton";
import { MemberTable } from "@/components/features/tenant/member-table";
import { InvitationForm } from "@/components/features/tenant/invitation-form";
import { useAuth } from "@/contexts/AuthContext";
import { useIAM, useApi, useMutation, useToast, useInvitation } from "@/hooks";
import type { IAMUser } from "trusted-platform-sdk";
import type { Member, TenantRole, SendInvitationInput } from "@/types/tenant";

/**
 * The link an invitee opens to accept invitation: the server's invite URL
 * when it returns one, else the WebAuthn sign-up page with the token, as the
 * admin invitations page builds it. Empty when the reply carries neither.
 */
function invitationLinkFrom(created: unknown): string {
  const inv = (created as { invitation?: Record<string, unknown> } | undefined)?.invitation;
  if (!inv) return "";
  const url = inv.inviteUrl ?? inv.invite_url;
  if (typeof url === "string" && url !== "") return url;
  const token = inv.token;
  if (typeof token === "string" && token !== "") {
    return `${window.location.origin}/auth/webauthn?invitation=${encodeURIComponent(token)}`;
  }
  return "";
}

export default function MembersPage() {
  const { tenantId, isLoading: authLoading } = useAuth();
  const { toast } = useToast();
  const iam = useIAM();
  const { create } = useInvitation();
  // The invitation just created, shown with its link until dismissed.
  const [createdInvitation, setCreatedInvitation] = React.useState<{ email: string; link: string } | null>(null);
  const [linkCopied, setLinkCopied] = React.useState(false);

  const copyInvitationLink = async (link: string) => {
    try {
      await navigator.clipboard.writeText(link);
      setLinkCopied(true);
    } catch {
      toast({
        title: "Copy failed",
        description: "Select the link and copy it by hand.",
        variant: "destructive",
      });
    }
  };

  // #1992: invitations take one of the tenant's IAM roles.
  const { data: rolesData } = useApi(
    () => (tenantId ? iam.listRoles({ tenantId }) : Promise.resolve({ success: true, data: null })),
    [tenantId],
  );
  const roleNames = React.useMemo(
    () => (rolesData?.roles ?? []).map((r) => r.name).filter((name): name is string => !!name),
    [rolesData],
  );

  // Fetch members (users) for the current tenant
  const {
    data: usersResponse,
    isLoading,
    error: apiError,
    refetch,
  } = useApi(
    () => iam.listUsers({ tenantId: tenantId || "", page: 1, pageSize: 100 }),
    [tenantId],
    { enabled: !!tenantId && !authLoading }
  );

  // Transform IAM users to Member format for UI compatibility
  const members: Member[] = React.useMemo(() => {
    if (!usersResponse?.users) return [];
    return usersResponse.users.map((user: IAMUser): Member => ({
      id: user.id,
      userId: user.id,
      user: {
        id: user.id,
        email: user.email,
        name: user.name || user.email,
      },
      role: (user.roles?.[0] || "viewer") as TenantRole,
      joinedAt: user.createdAt || new Date().toISOString(),
    }));
  }, [usersResponse]);

  const error = apiError ? apiError.message : null;

  // Update member role mutation
  const updateRoleMutation = useMutation(
    ({ userId, role }: { userId: string; role: TenantRole }) =>
      iam.assignRole({ tenantId: tenantId || "", userId, roleId: role }),
    {
      onSuccess: () => {
        toast({
          title: "Role updated",
          description: "Member role has been updated successfully",
          variant: "success",
        });
        void refetch();
      },
      onError: (error: { message: string }) => {
        toast({
          title: "Failed to update role",
          description: error.message,
          variant: "destructive",
        });
      },
    }
  );

  // Remove member mutation
  const removeMemberMutation = useMutation(
    (userId: string) => iam.deleteUser(tenantId || "", userId),
    {
      onSuccess: () => {
        toast({
          title: "Member removed",
          description: "Member has been removed from the tenant",
          variant: "success",
        });
        void refetch();
      },
      onError: (error: { message: string }) => {
        toast({
          title: "Failed to remove member",
          description: error.message,
          variant: "destructive",
        });
      },
    }
  );

  const handleRoleChange = async (memberId: string, role: TenantRole) => {
    if (!tenantId) {
      throw new Error("No tenant context");
    }
    updateRoleMutation.mutate({ userId: memberId, role });
  };

  const handleRemove = async (memberId: string) => {
    if (!tenantId) {
      throw new Error("No tenant context");
    }
    removeMemberMutation.mutate(memberId);
  };

  const handleSendInvitation = async (data: SendInvitationInput) => {
    try {
      const created = await create.mutateAsync({
        email: data.email,
        role: data.role,
        expiresIn: 72, // 72 hours expiration
      });
      // The server only stores the invitation and returns its token: it
      // sends no email. The administrator shares the link shown below.
      const link = invitationLinkFrom(created);
      setCreatedInvitation(link ? { email: data.email, link } : null);
      setLinkCopied(false);
      toast({
        title: "Invitation created",
        description: link
          ? `No email is sent: copy the invitation link below and share it with ${data.email}.`
          : `No email is sent, and the server returned no invitation link for ${data.email}.`,
        variant: "success",
      });
    } catch (err) {
      const errorMessage = err instanceof Error ? err.message : "Failed to send invitation";
      toast({
        title: "Failed to send invitation",
        description: errorMessage,
        variant: "destructive",
      });
      throw err;
    }
  };

  if (error) {
    return (
      <div className="space-y-6">
        <PageHeader title="Members" description="Manage team members" />
        <Card>
          <CardContent className="pt-6">
            <div className="flex flex-col items-center justify-center text-center space-y-4">
              <AlertCircle className="h-12 w-12 text-destructive" />
              <div>
                <p className="font-medium text-destructive">Error loading members</p>
                <p className="text-sm text-muted-foreground mt-1">{error}</p>
              </div>
              <Button onClick={() => refetch()} variant="outline">
                <RefreshCw className="h-4 w-4 mr-2" />
                Retry
              </Button>
            </div>
          </CardContent>
        </Card>
      </div>
    );
  }

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <PageHeader
          title="Members"
          description="Manage team members and their roles"
        />
        <InvitationForm
          onSubmit={handleSendInvitation}
          roles={roleNames}
          trigger={
            <Button>
              <UserPlus className="h-4 w-4 mr-2" />
              Invite Member
            </Button>
          }
        />
      </div>

      {createdInvitation && (
        <Alert data-testid="invitation-link">
          <AlertCircle className="h-4 w-4" />
          <AlertTitle>Invitation link for {createdInvitation.email}</AlertTitle>
          <AlertDescription>
            <p>No email is sent. Copy this link and share it with the invitee.</p>
            <code className="mt-2 block break-all rounded bg-muted px-2 py-1 text-xs">
              {createdInvitation.link}
            </code>
            <div className="mt-2 flex gap-2">
              <Button
                variant="outline"
                size="sm"
                onClick={() => copyInvitationLink(createdInvitation.link)}
              >
                {linkCopied ? "Copied" : "Copy link"}
              </Button>
              <Button
                variant="ghost"
                size="sm"
                onClick={() => {
                  setCreatedInvitation(null);
                  setLinkCopied(false);
                }}
              >
                Dismiss
              </Button>
            </div>
          </AlertDescription>
        </Alert>
      )}

      <Card>
        <CardHeader>
          <CardTitle className="flex items-center gap-2">
            <Users className="h-5 w-5" />
            Team Members
          </CardTitle>
          <CardDescription>
            {isLoading || authLoading ? (
              <Skeleton className="h-4 w-48" />
            ) : (
              `${members.length} member${members.length !== 1 ? "s" : ""} in your tenant`
            )}
          </CardDescription>
        </CardHeader>
        <CardContent>
          {isLoading || authLoading ? (
            <div className="space-y-4">
              <Skeleton className="h-10 w-full" />
              <Skeleton className="h-12 w-full" />
              <Skeleton className="h-12 w-full" />
              <Skeleton className="h-12 w-full" />
            </div>
          ) : members.length === 0 ? (
            <div className="text-center py-12">
              <Users className="h-12 w-12 mx-auto text-muted-foreground mb-4" />
              <p className="text-lg font-medium">No members yet</p>
              <p className="text-sm text-muted-foreground mt-1">
                Invite team members to collaborate
              </p>
            </div>
          ) : (
            <MemberTable
              members={members}
              onRoleChange={handleRoleChange}
              onRemove={handleRemove}
              isLoading={isLoading}
            />
          )}
        </CardContent>
      </Card>
    </div>
  );
}
