import { useState, type FormEvent, type ReactNode } from "react";
import type React from "react";
import { ApiError, post } from "../lib/api";
import { explain } from "../lib/errors";
import { formatTime, humanize } from "../lib/format";
import { enc } from "../lib/query";
import type { HistoryEntry, Investigation } from "../lib/types";
import { Notice } from "./kit";

/** Initials and a stable hue derived from the account name the server recorded. */
export function Avatar({
  name,
  size = 28,
}: {
  name?: string | null;
  size?: number;
}) {
  const text = name || "?";
  const parts = text.split(/[-_.\s@]+/).filter(Boolean);
  const initials = (
    (parts[0]?.[0] || "?") + (parts[1]?.[0] || parts[0]?.[1] || "")
  ).toUpperCase();
  let hash = 0;
  for (const c of text) hash = (hash * 31 + c.charCodeAt(0)) >>> 0;
  const hue = name ? 230 + (hash % 120) : 220;
  return (
    <span
      className={"avatar" + (name ? "" : " avatar-empty")}
      style={
        {
          "--av-h": hue,
          width: size,
          height: size,
          fontSize: Math.round(size * 0.38),
        } as React.CSSProperties
      }
      aria-hidden="true"
    >
      {name ? initials : "–"}
    </span>
  );
}

/** Small inline glyphs for decision states (no extra icon dependency). */
export function DecisionGlyph({ kind }: { kind: string }) {
  const d =
    kind === "confirmed"
      ? "M5 12.5l4.5 4.5L19 7.5"
      : kind === "dismissed"
        ? "M6.5 6.5l11 11 M17.5 6.5l-11 11"
        : kind === "deferred"
          ? "M12 4a8 8 0 1 0 0 16 8 8 0 0 0 0-16z M12 8v4.5l3 2"
          : "M6 12h12";
  return (
    <svg
      width="16"
      height="16"
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="2.2"
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
    >
      <path d={d} />
    </svg>
  );
}

/** Drafts survive navigation and 409 conflicts for this page session only (never persisted). */
const drafts = new Map<string, Record<string, string>>();
function useDraft(key: string, initial: Record<string, string>) {
  const [value, set] = useState<Record<string, string>>(
    () => drafts.get(key) || initial,
  );
  const update = (patch: Record<string, string>) => {
    const next = { ...value, ...patch };
    drafts.set(key, next);
    set(next);
  };
  const clear = () => {
    drafts.delete(key);
    set(initial);
  };
  return [value, update, clear] as const;
}

type Result =
  | { tone: "ok" | "warn" | "error"; text: string; conflict?: number }
  | undefined;

function useSubmit(
  item: Investigation,
  onSaved: () => void,
  onConflict: () => void,
) {
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState<Result>();
  async function run(
    path: string,
    body: Record<string, unknown>,
    done: () => void,
  ) {
    setBusy(true);
    setResult(undefined);
    try {
      await post(path, { ...body, expected_version: item.version });
      done();
      setResult({ tone: "ok", text: "Saved to the review history." });
      onSaved();
    } catch (e) {
      const err = e instanceof ApiError ? e : new ApiError(0, String(e));
      const x = explain(err.status, err.detail, "this investigation");
      setResult({
        tone: err.status === 409 ? "warn" : "error",
        text: `${x.title}. ${x.body}`,
        conflict: err.currentVersion,
      });
      if (err.status === 409) onConflict();
    } finally {
      setBusy(false);
    }
  }
  return { busy, result, run };
}

function Outcome({ result }: { result: Result }) {
  if (!result) return <p className="sr-only" role="status" />;
  return (
    <p className={"outcome outcome-" + result.tone} role="status">
      {result.text}
      {result.conflict !== undefined &&
        ` Server version is now v${result.conflict}.`}
    </p>
  );
}

function Fieldset({
  legend,
  children,
  hint,
}: {
  legend: string;
  children: ReactNode;
  hint?: ReactNode;
}) {
  return (
    <fieldset className="form-block">
      <legend>{legend}</legend>
      {hint && <p className="hint">{hint}</p>}
      {children}
    </fieldset>
  );
}

export function ReviewForms({
  run,
  item,
  user,
  reviewers,
  refresh,
}: {
  run: string;
  item: Investigation;
  user: string;
  reviewers: string[];
  refresh: () => void;
}) {
  const base = `/api/workspace/${enc(run)}/${enc(item.id)}`;
  const k = `${run}/${item.id}`;
  const [decision, setDecision, clearDecision] = useDraft(k + "/decision", {
    status: item.decision?.status || "",
    priority:
      item.decision?.priority ||
      (["error", "warning", "note"].includes(item.priority || "")
        ? item.priority!
        : item.proposed_severity || "warning"),
    reason: "",
  });
  const [note, setNote, clearNote] = useDraft(k + "/note", {
    kind: "comment",
    text: "",
  });
  const [owner, setOwner, clearOwner] = useDraft(k + "/owner", {
    owner: item.owner || "",
  });
  const [response, setResponse, clearResponse] = useDraft(k + "/response", {
    request: "",
    text: "",
  });
  const submit = useSubmit(item, refresh, refresh);
  const open = item.evidence_requests?.filter((r) => !r.resolved) || [];

  function onDecision(e: FormEvent) {
    e.preventDefault();
    submit.run(
      `/api/runs/${enc(run)}/findings/${enc(item.id)}/decision`,
      {
        status: decision.status,
        priority: decision.priority,
        reason: decision.reason,
      },
      clearDecision,
    );
  }
  return (
    <div className="review-forms">
      <Outcome result={submit.result} />
      <form onSubmit={onDecision} aria-label="Record a human decision">
        <Fieldset
          legend="Human decision"
          hint="Your verdict is recorded separately from scanner evidence and machine proposals."
        >
          <div
            className="decision-tiles"
            role="radiogroup"
            aria-label="Decision"
          >
            {(
              [
                ["confirmed", "Real issue in this code"],
                ["dismissed", "Not applicable here"],
                ["deferred", "Revisit later"],
              ] as const
            ).map(([s, sub]) => (
              <label
                key={s}
                className={
                  "dtile dtile-" + s + (decision.status === s ? " on" : "")
                }
              >
                <input
                  type="radio"
                  name="status"
                  value={s}
                  checked={decision.status === s}
                  onChange={() => setDecision({ status: s })}
                  required
                />
                <span className="dtile-icon">
                  <DecisionGlyph kind={s} />
                </span>
                <span className="dtile-name">{humanize(s)}</span>
                <span className="dtile-sub">{sub}</span>
              </label>
            ))}
          </div>
          <div
            className="prio-chips"
            role="radiogroup"
            aria-label="Adjudicated priority"
          >
            <span className="prio-label">Adjudicated priority</span>
            {(["error", "warning", "note"] as const).map((v) => (
              <label
                key={v}
                className={
                  "prio prio-" + v + (decision.priority === v ? " on" : "")
                }
              >
                <input
                  type="radio"
                  name="priority"
                  value={v}
                  checked={decision.priority === v}
                  onChange={() => setDecision({ priority: v })}
                />
                <b aria-hidden="true">{v[0].toUpperCase()}</b>
                {humanize(v)}
              </label>
            ))}
          </div>
          <label>
            Reason
            <textarea
              value={decision.reason}
              minLength={3}
              maxLength={2000}
              required
              rows={3}
              placeholder="What evidence supports this decision?"
              onChange={(e) => setDecision({ reason: e.target.value })}
            />
          </label>
          <button
            className="primary"
            disabled={submit.busy || !decision.status}
          >
            Record decision
          </button>
        </Fieldset>
      </form>

      <form
        aria-label="Assign owner"
        onSubmit={(e) => {
          e.preventDefault();
          submit.run(
            base + "/assignment",
            { owner: owner.owner.trim() || null },
            clearOwner,
          );
        }}
      >
        <Fieldset
          legend="Owner"
          hint="Must be a reviewer with access to this repository; the server validates it."
        >
          <div className="inline-form owner-row">
            <Avatar name={owner.owner.trim() || null} size={32} />
            <label className="grow">
              <span className="sr-only">Reviewer account</span>
              <input
                list={"reviewers-" + item.id}
                value={owner.owner}
                maxLength={80}
                placeholder="Unassigned"
                onChange={(e) => setOwner({ owner: e.target.value })}
              />
              <datalist id={"reviewers-" + item.id}>
                {reviewers.map((r) => (
                  <option key={r} value={r} />
                ))}
              </datalist>
            </label>
            <button
              disabled={
                submit.busy || (owner.owner.trim() || null) === item.owner
              }
            >
              Assign
            </button>
          </div>
          {item.owner !== user && (
            <button
              type="button"
              className="link-button"
              disabled={submit.busy}
              onClick={() =>
                submit.run(base + "/assignment", { owner: user }, clearOwner)
              }
            >
              Assign to me
            </button>
          )}
        </Fieldset>
      </form>

      <Fieldset legend="Lifecycle">
        <div
          className="life-tiles"
          role="group"
          aria-label="Set lifecycle status"
        >
          {(
            ["open", "investigating", "awaiting_evidence", "reviewed"] as const
          ).map((s) => (
            <button
              key={s}
              type="button"
              aria-pressed={item.status === s}
              disabled={
                submit.busy ||
                item.status === s ||
                (s === "reviewed" && !item.decision)
              }
              title={
                s === "reviewed" && !item.decision
                  ? "Record a decision before marking reviewed"
                  : undefined
              }
              className={"ltile ltile-" + s}
              onClick={() =>
                submit.run(base + "/status", { status: s }, () => undefined)
              }
            >
              <i aria-hidden="true" />
              {humanize(s)}
            </button>
          ))}
        </div>
        {!item.decision && (
          <p className="hint">“Reviewed” requires a recorded decision.</p>
        )}
      </Fieldset>

      <form
        aria-label="Add a note or evidence request"
        onSubmit={(e) => {
          e.preventDefault();
          submit.run(
            base + "/notes",
            { kind: note.kind, text: note.text },
            clearNote,
          );
        }}
      >
        <Fieldset legend="Note">
          <div className="note-kinds" role="radiogroup" aria-label="Note type">
            {[
              ["comment", "Comment"],
              ["evidence_request", "Request evidence"],
            ].map(([v, l]) => (
              <label
                key={v}
                className={"nkind" + (note.kind === v ? " on" : "")}
              >
                <input
                  type="radio"
                  name="note-kind"
                  checked={note.kind === v}
                  onChange={() => setNote({ kind: v })}
                />
                {l}
              </label>
            ))}
          </div>
          <label>
            <span className="sr-only">Note text</span>
            <textarea
              value={note.text}
              minLength={3}
              maxLength={2000}
              required
              rows={2}
              onChange={(e) => setNote({ text: e.target.value })}
            />
          </label>
          <button disabled={submit.busy}>
            {note.kind === "comment" ? "Add comment" : "Request evidence"}
          </button>
        </Fieldset>
      </form>

      {open.length > 0 && (
        <form
          aria-label="Answer an evidence request"
          onSubmit={(e) => {
            e.preventDefault();
            submit.run(
              base + "/evidence-response",
              {
                request_version: Number(response.request || open[0].version),
                text: response.text,
              },
              clearResponse,
            );
          }}
        >
          <Fieldset legend="Answer evidence request">
            <label>
              Request
              <select
                value={response.request || String(open[0].version)}
                onChange={(e) => setResponse({ request: e.target.value })}
              >
                {open.map((r) => (
                  <option key={r.version} value={r.version}>
                    v{r.version}: {r.text.slice(0, 80)}
                  </option>
                ))}
              </select>
            </label>
            <label>
              Response
              <textarea
                value={response.text}
                minLength={3}
                maxLength={2000}
                required
                rows={2}
                onChange={(e) => setResponse({ text: e.target.value })}
              />
            </label>
            <button disabled={submit.busy}>Send response</button>
          </Fieldset>
        </form>
      )}
    </div>
  );
}

const KIND_LABEL: Record<string, string> = {
  decision: "Decision",
  assignment: "Assignment",
  status: "Lifecycle",
  comment: "Comment",
  evidence_request: "Evidence request",
  evidence_response: "Evidence response",
  submitted: "Report submitted",
};

function describe(h: HistoryEntry): ReactNode {
  const v = h.value;
  switch (h.kind) {
    case "decision":
      return (
        <>
          <strong>{humanize(v.status)}</strong> at {humanize(v.priority)}{" "}
          priority — {v.reason}
        </>
      );
    case "assignment":
      return v.owner ? (
        <>
          Assigned to <strong>{v.owner}</strong>
        </>
      ) : (
        "Unassigned"
      );
    case "status":
      return (
        <>
          Moved to <strong>{humanize(v.status)}</strong>
        </>
      );
    case "evidence_response":
      return (
        <>
          Answered request v{v.request_version}: {v.text}
        </>
      );
    case "submitted":
      return (
        <>
          <strong>{v.title}</strong> — {v.description}
        </>
      );
    default:
      return v.text || humanize(h.kind);
  }
}

export function History({ item }: { item: Investigation }) {
  if (!item.history.length)
    return <Notice title="No human review recorded yet." />;
  return (
    <ol className="timeline">
      {[...item.history].reverse().map((h) => (
        <li key={h.version} className={"timeline-item kind-" + h.kind}>
          <span className="tl-avatar">
            <Avatar name={h.value.reviewer} size={32} />
            <span className={"tl-kind tk-" + h.kind} aria-hidden="true">
              <DecisionGlyph
                kind={
                  h.kind === "decision"
                    ? String(h.value.status)
                    : h.kind === "evidence_request"
                      ? "deferred"
                      : "none"
                }
              />
            </span>
          </span>
          <div className="tl-body">
            <div className="timeline-meta">
              <strong>{KIND_LABEL[h.kind] || humanize(h.kind)}</strong>
              <span className="tl-who">
                {h.value.reviewer || "Unknown account"}
              </span>
              <time dateTime={h.value.recorded_at}>
                {formatTime(h.value.recorded_at)}
              </time>
              <span className="tl-ver">v{h.version}</span>
            </div>
            <p>{describe(h)}</p>
          </div>
        </li>
      ))}
    </ol>
  );
}
