import { useEffect, useRef, type ReactNode } from "react";
import type { Resource } from "../lib/api";
import { Loading, Problem } from "./kit";
import { humanize } from "../lib/format";

export function Contract<T>({
  res,
  children,
}: {
  res: Resource<T>;
  children: (data: T) => ReactNode;
  compact?: boolean;
}) {
  if (res.loading) return <Loading rows={2} />;
  if (res.error) return <Problem error={res.error} context="this operation" />;
  return res.data === undefined ? null : children(res.data);
}

const TONE: Record<string, string> = {
  available: "ok",
  complete: "ok",
  active: "ok",
  eligible: "ok",
  blocked: "error",
  failed: "error",
  permission_denied: "error",
  not_configured: "warn",
  incomplete: "warn",
  uncertain: "warn",
  interrupted: "warn",
  invited: "warn",
  pending: "warn",
  queued: "accent",
  running: "accent",
};
export function StatusPill({
  value,
  label,
}: {
  value: string | null | undefined;
  label?: string;
}) {
  const v = value || "unknown";
  return (
    <span className={"status-pill tone-" + (TONE[v] || "muted")}>
      <span className="dot" aria-hidden="true" />
      {label ?? humanize(v)}
    </span>
  );
}

/** Confirmation before an external write: states scope and effect first. */
export function ConfirmDialog({
  open,
  title,
  scope,
  effect,
  confirmLabel,
  onConfirm,
  onClose,
  busy,
}: {
  open: boolean;
  title: string;
  scope: ReactNode;
  effect: ReactNode;
  confirmLabel: string;
  onConfirm: () => void;
  onClose: () => void;
  busy?: boolean;
}) {
  const ref = useRef<HTMLDialogElement>(null);
  useEffect(() => {
    const d = ref.current;
    if (!d) return;
    if (open && !d.open) d.showModal();
    if (!open && d.open) d.close();
  }, [open]);
  return (
    <dialog
      ref={ref}
      className="confirm-dialog"
      onClose={onClose}
      aria-labelledby="confirm-title"
    >
      <h2 id="confirm-title">{title}</h2>
      <dl className="contract-dl">
        <dt>Scope</dt>
        <dd>{scope}</dd>
        <dt>Effect</dt>
        <dd>{effect}</dd>
      </dl>
      <div className="confirm-actions">
        <button type="button" onClick={onClose}>
          Cancel
        </button>
        <button
          type="button"
          className="primary"
          onClick={onConfirm}
          disabled={busy}
        >
          {busy ? "Submitting…" : confirmLabel}
        </button>
      </div>
    </dialog>
  );
}
