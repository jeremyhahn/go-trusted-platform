/**
 * The ID of a user sdk.iam.createUser created (#2053).
 *
 * CreateUser answers the bare user inside the response envelope, and the SDK
 * ApiClient unwraps the envelope, so the result is `{ id, ... }`. The SDK's
 * IAMUserResponse type still wraps it under `user`, so that shape is read too,
 * and either one under a `payload` envelope. The bare resource wins.
 */
export function createdUserId(data: unknown): string | undefined {
  const nonEmpty = (v: unknown): string | undefined => (typeof v === 'string' && v !== '' ? v : undefined);
  const read = (body: unknown): string | undefined => {
    if (!body || typeof body !== 'object') return undefined;
    const b = body as { id?: unknown; user?: { id?: unknown } | null };
    return nonEmpty(b.id) ?? nonEmpty(b.user?.id);
  };
  const payload = data && typeof data === 'object' ? (data as { payload?: unknown }).payload : undefined;
  return read(data) ?? read(payload);
}
