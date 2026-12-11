import type { ReactNode } from "react";
import { useSearchParams } from "react-router-dom";
import { useAllRuns } from "../lib/api";
import { humanize, shortSha, statusTone, STATE_NOTES } from "../lib/format";
import type { RunSummary } from "../lib/types";
import { Icon, type IconName } from "./icons";
import { Empty, Load } from "./kit";
import "../pages/analysis.css";

/** URL-backed scan selector (?run=). Defaults to the newest authorized scan, optionally filtered. */
export function useRunParam(filter?: (r: RunSummary) => boolean) {
  const [params, setParams] = useSearchParams();
  const all = useAllRuns();
  const runs = (all.data?.runs || []).filter((r) => !filter || filter(r));
  const chosen = params.get("run") || runs[0]?.id || "";
  const set = (id: string) => {
    const next = new URLSearchParams(params);
    next.set("run", id);
    setParams(next, { replace: true });
  };
  return { all, runs, run: chosen, set };
}

export function RunPicker({
  picker,
  label = "Scan",
}: {
  picker: ReturnType<typeof useRunParam>;
  label?: string;
}) {
  return (
    <Load res={picker.all} context="authorized scans" rows={1}>
      {() =>
        picker.runs.length ? (
          <label className="run-pick">
            <Icon name="scan" size={15} />
            {label}
            <select
              aria-label={label}
              value={picker.run}
              onChange={(e) => picker.set(e.target.value)}
            >
              {!picker.runs.some((r) => r.id === picker.run) && (
                <option value={picker.run}>Run {picker.run.slice(0, 8)}</option>
              )}
              {picker.runs.map((r) => (
                <option key={r.id} value={r.id}>
                  {r.repo} @ {shortSha(r.commit)} · {r.title} ·{" "}
                  {r.id.slice(0, 8)}
                </option>
              ))}
            </select>
          </label>
        ) : (
          <Empty title="No authorized scans">
            Nothing has been published to repositories you can access.
          </Empty>
        )
      }
    </Load>
  );
}

/* Shared presentational primitives for the analysis and governance pages. */

/** Status pill. Text always carries the state; color is a secondary cue. */
export function Pill({
  value,
  label,
  tone,
}: {
  value?: string | null;
  label?: ReactNode;
  tone?: string;
}) {
  return (
    <span
      className={"an-pill t-" + (tone || statusTone(value))}
      title={value ? STATE_NOTES[value] : undefined}
    >
      <i aria-hidden="true" />
      {label ?? humanize(value)}
    </span>
  );
}

export function IconChip({
  name,
  tint = "",
  large,
}: {
  name: IconName;
  tint?: "" | "blue" | "amber" | "teal" | "red";
  large?: boolean;
}) {
  return (
    <span
      className={
        "an-icon" + (tint ? " tint-" + tint : "") + (large ? " lg" : "")
      }
      aria-hidden="true"
    >
      <Icon name={name} size={large ? 24 : 18} />
    </span>
  );
}

export function Avatar({ text, xl }: { text: string; xl?: boolean }) {
  return (
    <span className={"an-avatar" + (xl ? " xl" : "")} aria-hidden="true">
      {text.replace(/[^A-Za-z0-9]/g, "").slice(0, xl ? 2 : 1) || "?"}
    </span>
  );
}

/** Illustrated empty or pending state; never shows figures it does not have. */
export function Illustration({
  icon,
  title,
  children,
  ghosts,
  contract,
}: {
  icon: IconName;
  title: string;
  children?: ReactNode;
  ghosts?: string[];
  contract?: string;
}) {
  return (
    <div className="an-illus" role="status">
      <div className="an-illus-art" aria-hidden="true">
        <span className="an-illus-dot d1" />
        <span className="an-illus-dot d2" />
        <span className="an-illus-core">
          <Icon name={icon} size={22} />
        </span>
      </div>
      <h3>{title}</h3>
      {children && <p>{children}</p>}
      {ghosts && (
        <div className="an-ghosts" aria-label="Fields that will appear">
          {ghosts.map((g) => (
            <span key={g} className="an-ghost">
              {g}
            </span>
          ))}
        </div>
      )}
      {contract && (
        <span className="an-contract">
          Required contract <code>{contract}</code>
        </span>
      )}
    </div>
  );
}

/** Upcoming capability card (explicitly not available yet). */
export function Soon({
  icon,
  title,
  children,
  contract,
}: {
  icon: IconName;
  title: string;
  children: ReactNode;
  contract?: string;
}) {
  return (
    <div className="an-soon" role="status">
      <IconChip name={icon} />
      <div>
        <h3>
          {title}
          <Pill tone="muted" label="Not available in this release" />
        </h3>
        <p>{children}</p>
        {contract && (
          <span className="an-contract">
            Required contract <code>{contract}</code>
          </span>
        )}
      </div>
    </div>
  );
}

/** Card wrapper matching the Overview cards. */
export function Card({
  title,
  aside,
  children,
  className = "",
  id,
}: {
  title?: ReactNode;
  aside?: ReactNode;
  children: ReactNode;
  className?: string;
  id?: string;
}) {
  return (
    <section className={"ov-card " + className} aria-labelledby={id}>
      {title && (
        <header className="ov-head">
          <h2 id={id}>{title}</h2>
          {aside && <div className="ov-aside">{aside}</div>}
        </header>
      )}
      {children}
    </section>
  );
}
