import { Link, useSearchParams } from "react-router-dom";
import { useResource } from "../lib/api";
import { formatTime, humanize, parseTime, relativeTime } from "../lib/format";
import { enc, roomPath } from "../lib/query";
import type { ActivityEvent } from "../lib/types";
import { useTitle } from "../Shell";
import { Icon, type IconName } from "../ui/icons";
import { Empty, Load, PageHeader } from "../ui/kit";
import { Avatar } from "./Inbox";
import "./inbox.css";

const PAGE = 30;

export function eventSummary(e: ActivityEvent): string {
  const v = e.value;
  switch (e.kind) {
    case "decision":
      return `${humanize(v.status)} at ${humanize(v.priority)} priority`;
    case "assignment":
      return v.owner ? `Assigned to ${v.owner}` : "Unassigned";
    case "status":
      return `Moved to ${humanize(v.status)}`;
    case "submitted":
      return `Reported “${v.title}”`;
    case "advice":
      return "Local model question recorded";
    default:
      return v.text ? String(v.text) : humanize(e.kind);
  }
}

const KIND: Record<string, { icon: IconName; label: string }> = {
  decision: { icon: "check", label: "Decision" },
  assignment: { icon: "user", label: "Assignment" },
  status: { icon: "activity", label: "Lifecycle" },
  comment: { icon: "info", label: "Comment" },
  evidence_request: { icon: "alert", label: "Evidence request" },
  evidence_response: { icon: "file", label: "Evidence response" },
  submitted: { icon: "report", label: "Report submitted" },
  advice: { icon: "agent", label: "Model question" },
};

function dayLabel(value: string | undefined): string {
  const d = parseTime(value);
  if (!d) return "Time not recorded";
  const today = new Date();
  today.setUTCHours(0, 0, 0, 0);
  const day = new Date(d);
  day.setUTCHours(0, 0, 0, 0);
  const diff = Math.round((today.getTime() - day.getTime()) / 86400000);
  if (diff === 0) return "Today";
  if (diff === 1) return "Yesterday";
  return day.toISOString().slice(0, 10);
}

/** Review events grouped by UTC day, newest first. */
export function ActivityList({ events }: { events: ActivityEvent[] }) {
  const groups: { day: string; events: ActivityEvent[] }[] = [];
  for (const e of events) {
    const day = dayLabel(e.value.recorded_at);
    const last = groups[groups.length - 1];
    if (last && last.day === day) last.events.push(e);
    else groups.push({ day, events: [e] });
  }
  return (
    <div className="tl">
      {groups.map((g) => (
        <section key={g.day} className="tl-day" aria-label={g.day}>
          <h2 className="tl-day-head">
            <span>{g.day}</span>
            <span className="tl-day-n">
              {g.events.length} event{g.events.length === 1 ? "" : "s"}
            </span>
          </h2>
          <ol className="tl-list">
            {g.events.map((e) => {
              const k = KIND[e.kind] || {
                icon: "info",
                label: humanize(e.kind),
              };
              return (
                <li key={e.seq} className={"tl-item tl-" + e.kind}>
                  <span className="tl-icon" aria-hidden="true">
                    <Icon name={k.icon} size={15} />
                  </span>
                  <div className="tl-card">
                    <div className="tl-top">
                      <span className="tl-kind">{k.label}</span>
                      <span className="tl-seq mono">#{e.seq}</span>
                    </div>
                    <Link
                      className="tl-summary"
                      to={roomPath(e.run, e.case_id)}
                    >
                      {eventSummary(e)}
                    </Link>
                    {e.kind === "decision" && e.value.reason && (
                      <p className="tl-quote">{String(e.value.reason)}</p>
                    )}
                    <div className="tl-meta">
                      <span className="tl-actor">
                        <Avatar name={e.value.reviewer || "?"} size={20} />
                        {e.value.reviewer || "Unknown account"}
                      </span>
                      <span className="tl-repo">
                        <Icon name="repo" size={12} />
                        {e.repo}
                      </span>
                      <time
                        dateTime={e.value.recorded_at}
                        title={formatTime(e.value.recorded_at)}
                      >
                        {relativeTime(e.value.recorded_at)}
                      </time>
                    </div>
                  </div>
                </li>
              );
            })}
          </ol>
        </section>
      ))}
    </div>
  );
}

function KindSummary({ events }: { events: ActivityEvent[] }) {
  const counts = new Map<string, number>();
  for (const e of events) counts.set(e.kind, (counts.get(e.kind) || 0) + 1);
  const actors = new Set(events.map((e) => e.value.reviewer).filter(Boolean));
  return (
    <div className="tl-summary-band" aria-label="Events on this page">
      <div className="tl-stat">
        <b>{events.length}</b>
        <span>events on this page</span>
      </div>
      <div className="tl-stat">
        <b>{actors.size}</b>
        <span>reviewer{actors.size === 1 ? "" : "s"}</span>
      </div>
      <div className="tl-kinds">
        {[...counts].map(([kind, n]) => (
          <span key={kind} className={"tl-kind-pill tl-" + kind}>
            <i aria-hidden="true" />
            {(KIND[kind] || { label: humanize(kind) }).label}
            <b>{n}</b>
          </span>
        ))}
      </div>
    </div>
  );
}

export function Activity() {
  useTitle("Activity");
  const [params, setParams] = useSearchParams();
  const before = params.get("before");
  const res = useResource<ActivityEvent[]>(
    `/api/workspace/activity/all?limit=${PAGE}${before ? "&before=" + enc(before) : ""}`,
  );
  return (
    <div className="page activity-page">
      <PageHeader
        eyebrow="Work"
        title="Activity"
        description="Every human review event in repositories you can access, newest first. Events are append-only."
      />
      <Load res={res} context="team activity" rows={8}>
        {(events) => (
          <>
            {events.length ? (
              <>
                <KindSummary events={events} />
                <ActivityList events={events} />
              </>
            ) : (
              <Empty title="No recorded activity">
                No review event exists in your scope yet.
              </Empty>
            )}
            <div className="pager">
              {before && (
                <button
                  type="button"
                  onClick={() => setParams({}, { replace: true })}
                >
                  Newest
                </button>
              )}
              {events.length === PAGE && (
                <button
                  type="button"
                  onClick={() =>
                    setParams({ before: String(events[events.length - 1].seq) })
                  }
                >
                  Older events
                </button>
              )}
            </div>
          </>
        )}
      </Load>
    </div>
  );
}
