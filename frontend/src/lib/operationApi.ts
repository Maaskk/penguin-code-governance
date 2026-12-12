import { ApiError, post, useResource } from "./api";
import type { OpId } from "./contracts";

export function useContract<T>(
  id: OpId,
  input?: Record<string, string>,
  enabled = true,
) {
  const query = new URLSearchParams(input).toString();
  return useResource<T>(
    enabled ? "/api/operations/" + id + (query ? "?" + query : "") : null,
  );
}

export async function runContract<T>(
  id: OpId,
  input: unknown,
  idempotencyKey?: string,
): Promise<T> {
  return post<T>(
    "/api/operations/" + id,
    input,
    idempotencyKey ? { "Idempotency-Key": idempotencyKey } : {},
  );
}

export function contractError(error: unknown): string {
  return error instanceof ApiError && typeof error.detail === "string"
    ? error.detail
    : "The request failed. Try again.";
}
