import { Link } from "react-router-dom";
import { room, type Workspace } from "./api";
export function Compliance({ run, data }: { run: string; data: Workspace }) {
  const mapped = data.investigations.filter((i) => i.asvs_topic);
  return (
    <>
      <h2>ASVS evidence mappings</h2>
      {mapped.length ? (
        <section className="rows">
          {mapped.map((i) => (
            <div className="row" key={i.id}>
              <span>
                <small>{i.asvs_topic}</small>
                <Link to={room(run, i.id)}>{i.title}</Link>
                <p>{i.asvs_assessment?.question}</p>
                <small>{i.asvs_assessment?.evidence_refs?.join(" · ")}</small>
              </span>
              <span className="chip">
                {i.asvs_assessment?.status || "Unassessed"}
              </span>
            </div>
          ))}
        </section>
      ) : (
        <p>No requirement mappings recorded for this revision.</p>
      )}
    </>
  );
}
export function Overview({ run, data }: { run: string; data: Workspace }) {
  const reviewed = data.investigations.filter((i) => i.decision);
  const pending = data.investigations.filter((i) =>
    i.evidence_requests?.some((r) => !r.resolved),
  );
  return (
    <>
      <h2>Revision overview</h2>
      <div className="stats">
        <div>
          <strong>{data.investigations.length}</strong>
          <small>Investigations in this scan</small>
        </div>
        <div>
          <strong>{reviewed.length}</strong>
          <small>Cases with a human decision</small>
        </div>
        <div>
          <strong>{pending.length}</strong>
          <small>Cases awaiting a response</small>
        </div>
      </div>
      <h2>Outstanding evidence requests</h2>
      {pending.map((i) => (
        <Link className="row" key={i.id} to={room(run, i.id)}>
          {i.title}
        </Link>
      ))}
      {!pending.length && <p>No outstanding requests.</p>}
    </>
  );
}
