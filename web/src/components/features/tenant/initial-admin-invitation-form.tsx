"use client";

import * as React from "react";
import { Send } from "lucide-react";
import type { Invitation } from "trusted-platform-sdk";
import { Gated } from "@/components/features/capabilities/gated";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";

/** The capability op of the owner-invitation route (#301). */
export const INITIAL_ADMIN_INVITATION_OP =
  "POST /api/v1/tenants/{id}/initial-admin-invitation";

export interface InitialAdminInvitationFormProps {
  /** Mints the invitation; rejects with the server's refusal. */
  onSubmit: (tenantId: string, email: string) => Promise<Invitation>;
}

/**
 * Invites a tenant's first owner. The server decides who may do so (the
 * system tenant only): the form follows the capability gate and shows any
 * refusal the server returns.
 */
export function InitialAdminInvitationForm({ onSubmit }: InitialAdminInvitationFormProps) {
  const [tenantId, setTenantId] = React.useState("");
  const [email, setEmail] = React.useState("");
  const [isLoading, setIsLoading] = React.useState(false);
  const [error, setError] = React.useState<string | null>(null);
  const [result, setResult] = React.useState<Invitation | null>(null);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    const tenant = tenantId.trim();
    const owner = email.trim();
    if (!tenant || !owner || isLoading) return;

    setIsLoading(true);
    setError(null);
    setResult(null);
    try {
      setResult(await onSubmit(tenant, owner));
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setIsLoading(false);
    }
  };

  const link = result ? result.inviteUrl || result.token : "";

  return (
    <form onSubmit={handleSubmit} className="space-y-4">
      <div className="grid gap-4 sm:grid-cols-2">
        <div className="grid gap-2">
          <Label htmlFor="initial-admin-tenant-id">Tenant ID</Label>
          <Input
            id="initial-admin-tenant-id"
            value={tenantId}
            onChange={(e) => setTenantId(e.target.value)}
            disabled={isLoading}
            required
          />
        </div>
        <div className="grid gap-2">
          <Label htmlFor="initial-admin-email">Owner email</Label>
          <Input
            id="initial-admin-email"
            type="email"
            placeholder="owner@example.com"
            value={email}
            onChange={(e) => setEmail(e.target.value)}
            disabled={isLoading}
            required
            autoComplete="email"
          />
        </div>
      </div>
      <Gated op={INITIAL_ADMIN_INVITATION_OP}>
        <Button type="submit" disabled={isLoading || !tenantId.trim() || !email.trim()}>
          <Send className="h-4 w-4 mr-2" />
          {isLoading ? "Creating..." : "Create owner invitation"}
        </Button>
      </Gated>
      {error && (
        <p role="alert" className="text-sm text-destructive">
          {error}
        </p>
      )}
      {result && (
        <div role="status" className="space-y-1">
          <p className="text-sm text-muted-foreground">
            {result.inviteUrl ? "Send this link to the owner:" : "Send this token to the owner:"}
          </p>
          <code className="block break-all rounded bg-muted px-2 py-1 text-sm">{link}</code>
        </div>
      )}
    </form>
  );
}
