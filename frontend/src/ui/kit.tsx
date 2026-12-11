import { useState, type ReactNode } from "react";
import { Link } from "react-router-dom";
import { ApiError, type Resource } from "../lib/api";
import { explain } from "../lib/errors";
import {
  humanize,
  levelLabel,
  STATE_NOTES,
  statusTone,
  type Tone,
} from "../lib/format";
import { Icon, LevelGlyph, type IconName } from "./icons";

export function Badge({
  tone = "neutral",
  children,
  title,
}: {
  tone?: Tone;
  children: ReactNode;
  title?: string;
}) {
  return (
    <span className={"badge tone-" + tone} title={title}>
      {children}
    </span>
  );
}

/** Lifecycle / job / receipt state, always rendered as text. */
export function State({
  value,
  note,
}: {
  value: string | null | undefined;
  note?: boolean;
}) {
  const text = humanize(value);
  const explanation = value ? STATE_NOTES[value] : undefined;
  return (
    <Badge tone={statusTone(value)} title={explanation}>
      <span className="dot" aria-hidden="true" />
      {text}
      {note && explanation && <span className="sr-only"> — {explanation}</span>}
    </Badge>
  );
}

/** Scanner-assigned level. The "source" label keeps machine and human severity apart. */
export function Level({
  level,
  source = "scanner",
}: {
  level: string | null | undefined;
  source?: "scanner" | "human" | "proposed";
}) {
  const value = level || "unknown";
  return (
    <span
      className={"level level-" + value}
      title={`${levelLabel(value)} (${source})`}
    >
      <LevelGlyph level={value} />
      {levelLabel(value)}
      <span className="sr-only"> ({source})</span>
    </span>
  );
}

export function Mono({
  children,
  title,
}: {
  children: ReactNode;
  title?: string;
}) {
  return (
    <code className="mono" title={title}>
      {children}
    </code>
  );
}

export function Sha({
  value,
  n = 12,
}: {
  value: string | null | undefined;
  n?: number;
}) {
  if (!value) return <span className="muted">Not recorded</span>;
  return (
    <span className="sha">
      <code className="mono" title={value}>
        {value.slice(0, n)}
      </code>
      <CopyButton value={value} />
    </span>
  );
}

export function CopyButton({
  value,
  label = "Copy",
}: {
  value: string;
  label?: string;
}) {
  const [done, setDone] = useState(false);
  return (
    <button
      type="button"
      className="icon-button"
      aria-label={
        done ? "Copied" : `${label} ${value.length > 24 ? "value" : value}`
      }
      onClick={() =>
        navigator.clipboard?.writeText(value).then(
          () => {
            setDone(true);
            setTimeout(() => setDone(false), 1200);
          },
          () => undefined,
        )
      }
    >
      <Icon name={done ? "check" : "copy"} size={13} />
    </button>
  );
}

export function PageHeader({
  eyebrow,
  title,
  description,
  actions,
  meta,
}: {
  eyebrow?: ReactNode;
  title: ReactNode;
  description?: ReactNode;
  actions?: ReactNode;
  meta?: ReactNode;
}) {
  return (
    <header className="page-header">
      <div className="page-heading">
        {eyebrow && <div className="eyebrow">{eyebrow}</div>}
        <h1>{title}</h1>
        {description && <p className="lede">{description}</p>}
        {meta && <div className="page-meta">{meta}</div>}
      </div>
      {actions && <div className="page-actions">{actions}</div>}
    </header>
  );
}

export function Section({
  title,
  aside,
  children,
  id,
  className = "",
}: {
  title: ReactNode;
  aside?: ReactNode;
  children: ReactNode;
  id?: string;
  className?: string;
}) {
  return (
    <section className={"section " + className} aria-labelledby={id}>
      <div className="section-head">
        <h2 id={id}>{title}</h2>
        {aside && <div className="section-aside">{aside}</div>}
      </div>
      {children}
    </section>
  );
}

export function KV({
  items,
  columns,
}: {
  items: [ReactNode, ReactNode][];
  columns?: number;
}) {
  return (
    <dl
      className="kv"
      style={
        columns
          ? { gridTemplateColumns: `repeat(${columns}, minmax(0, 1fr))` }
          : undefined
      }
    >
      {items.map(([k, v], i) => (
        <div key={i}>
          <dt>{k}</dt>
          <dd>{v}</dd>
        </div>
      ))}
    </dl>
  );
}

export function Empty({
  title,
  children,
  icon = "info",
}: {
  title: string;
  children?: ReactNode;
  icon?: IconName;
}) {
  return (
    <div className="empty" role="status">
      <Icon name={icon} size={18} />
      <div>
        <strong>{title}</strong>
        {children && <div className="empty-body">{children}</div>}
      </div>
    </div>
  );
}

export function Notice({
  tone = "neutral",
  title,
  children,
  icon,
}: {
  tone?: "neutral" | "warn" | "error" | "accent";
  title: ReactNode;
  children?: ReactNode;
  icon?: IconName;
}) {
  return (
    <div
      className={"notice notice-" + tone}
      role={tone === "error" ? "alert" : undefined}
    >
      <Icon
        name={
          icon || (tone === "neutral" || tone === "accent" ? "info" : "alert")
        }
        size={16}
      />
      <div>
        <strong>{title}</strong>
        {children && <div className="notice-body">{children}</div>}
      </div>
    </div>
  );
}

export function Problem({
  error,
  context,
  retry,
}: {
  error: ApiError;
  context?: string;
  retry?: () => void;
}) {
  const e = explain(error.status, error.detail, context);
  return (
    <Notice tone={e.tone === "neutral" ? "neutral" : e.tone} title={e.title}>
      <p>{e.body}</p>
      <div className="row-actions">
        {error.status === 401 ? (
          <button type="button" onClick={() => window.location.reload()}>
            Reload to sign in
          </button>
        ) : (
          retry &&
          error.status !== 404 &&
          error.status !== 403 && (
            <button type="button" onClick={retry}>
              Retry
            </button>
          )
        )}
        <span className="muted small">HTTP {error.status || "—"}</span>
      </div>
    </Notice>
  );
}

export function Loading({
  label = "Loading",
  rows = 4,
}: {
  label?: string;
  rows?: number;
}) {
  return (
    <div className="skeleton" role="status" aria-live="polite">
      <span className="sr-only">{label}…</span>
      {Array.from({ length: rows }, (_, i) => (
        <span
          key={i}
          className="skeleton-line"
          style={{ width: `${92 - ((i * 17) % 40)}%` }}
        />
      ))}
    </div>
  );
}

/** Render loading / error / data for a resource in one place. */
export function Load<T>({
  res,
  context,
  label,
  children,
  rows,
}: {
  res: Resource<T>;
  context?: string;
  label?: string;
  rows?: number;
  children: (data: T) => ReactNode;
}) {
  if (res.error)
    return <Problem error={res.error} context={context} retry={res.reload} />;
  if (res.data === undefined) return <Loading label={label} rows={rows} />;
  return <>{children(res.data)}</>;
}

/** Explicit pending-contract state for a capability the RC does not serve. */
export function Pending({
  title,
  children,
  contract,
}: {
  title: string;
  children?: ReactNode;
  contract?: string;
}) {
  return (
    <div className="pending" role="status">
      <div className="pending-head">
        <Icon name="lock" size={16} />
        <strong>{title}</strong>
        <Badge tone="muted">Not available in this release</Badge>
      </div>
      {children && <div className="pending-body">{children}</div>}
      {contract && (
        <p className="small muted">
          Required contract: <Mono>{contract}</Mono>. Documented in{" "}
          <Mono>docs/frontend/HANDOFF.md</Mono>.
        </p>
      )}
    </div>
  );
}

export interface TabSpec {
  id: string;
  label: string;
  count?: number;
  hidden?: boolean;
}
export function Tabs({
  tabs,
  current,
  hrefFor,
  label,
}: {
  tabs: TabSpec[];
  current: string;
  hrefFor: (id: string) => string;
  label: string;
}) {
  return (
    <nav className="tabs" aria-label={label}>
      {tabs
        .filter((t) => !t.hidden)
        .map((t) => (
          <Link
            key={t.id}
            to={hrefFor(t.id)}
            aria-current={t.id === current ? "page" : undefined}
            replace
          >
            {t.label}
            {t.count !== undefined && <span className="count">{t.count}</span>}
          </Link>
        ))}
    </nav>
  );
}

export function Pager({
  offset,
  limit,
  shown,
  total,
  onPage,
  label = "results",
}: {
  offset: number;
  limit: number;
  shown: number;
  total?: number;
  onPage: (offset: number) => void;
  label?: string;
}) {
  const hasMore =
    total === undefined ? shown === limit : offset + shown < total;
  return (
    <div className="pager">
      <span className="muted small">
        {shown ? `${offset + 1}–${offset + shown}` : "0"}
        {total !== undefined ? ` of ${total.toLocaleString("en")}` : ""} {label}
      </span>
      <div className="row-actions">
        <button
          type="button"
          disabled={!offset}
          onClick={() => onPage(Math.max(0, offset - limit))}
        >
          Previous
        </button>
        <button
          type="button"
          disabled={!hasMore}
          onClick={() => onPage(offset + limit)}
        >
          Next
        </button>
      </div>
    </div>
  );
}

export function Json({
  value,
  summary = "Original record",
}: {
  value: unknown;
  summary?: string;
}) {
  return (
    <details className="json">
      <summary>{summary}</summary>
      <pre>{JSON.stringify(value, null, 2)}</pre>
    </details>
  );
}

export function ExternalLink({
  href,
  children,
}: {
  href: string;
  children: ReactNode;
}) {
  return (
    <a
      href={href}
      target="_blank"
      rel="noreferrer noopener"
      className="external"
    >
      {children}
      <Icon name="external" size={12} />
      <span className="sr-only"> (opens in a new tab)</span>
    </a>
  );
}
