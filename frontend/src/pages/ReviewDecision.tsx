import { reviewRecord, type Decision, type Group } from "../lib/evidence";

export function ReviewDecision({
  group,
  value,
  incomplete,
  onChange,
}: {
  group: Group;
  value: Decision;
  incomplete: boolean;
  onChange: (next: Decision) => void;
}) {
  const { recommendation, missing, archivedAssessment } = reviewRecord(
    group,
    value,
    incomplete,
  );
  const deferredOnly =
    incomplete || (group.items.length > 1 && value.identity !== "same");
  function edit(change: Partial<Decision>) {
    onChange({ ...value, ...change });
  }
  return (
    <section className="case-decision">
      <h3>Suggested priority · {recommendation.priority}</h3>
      <p>
        {recommendation.explanation} Priority sets the review order. The
        reviewer decides which rating to keep.
      </p>
      {group.items.length > 1 && (
        <label>
          Do these observations describe one issue?
          <select
            value={value.identity}
            onChange={(e) =>
              edit({
                identity: e.target.value as Decision["identity"],
                outcome: "pending",
              })
            }
          >
            <option value="unresolved">Still checking</option>
            <option value="same">Yes, one issue</option>
            <option value="separate">Different issues · keep separate</option>
          </select>
        </label>
      )}
      {archivedAssessment && (
        <aside>
          <strong>
            Course evidence · ASVS{" "}
            <a
              href={archivedAssessment.source}
              target="_blank"
              rel="noreferrer"
            >
              {archivedAssessment.reference}
            </a>
          </strong>
          <p>
            Applicability remains unresolved. The two ratings establish a
            disagreement. {archivedAssessment.question}
          </p>
          <small>Receipt SHA-256 · {archivedAssessment.receipt}</small>
        </aside>
      )}
      <div className="case-fields">
        <label>
          Reviewer decision
          <select
            value={value.outcome}
            onChange={(e) =>
              edit({ outcome: e.target.value as Decision["outcome"] })
            }
          >
            <option value="pending">Awaiting review</option>
            <option value="deferred">Defer for evidence</option>
            <option disabled={deferredOnly} value="accepted">
              Accept finding
            </option>
            <option disabled={deferredOnly} value="dismissed">
              Dismiss finding
            </option>
          </select>
        </label>
        <label>
          Reviewed priority
          <select
            value={value.priority}
            onChange={(e) => edit({ priority: e.target.value })}
          >
            <option value="">Undecided</option>
            <option value="error">Error</option>
            <option value="warning">Warning</option>
            <option value="note">Note</option>
          </select>
        </label>
        <label>
          Reviewer name
          <input
            maxLength={100}
            value={value.reviewer}
            onChange={(e) => edit({ reviewer: e.target.value })}
          />
        </label>
        <label>
          ASVS applicability
          <select
            value={value.applicability}
            onChange={(e) =>
              edit({
                applicability: e.target.value as Decision["applicability"],
                requirement: "",
                citation: "",
              })
            }
          >
            <option value="unknown">Insufficient evidence</option>
            <option value="candidate">Propose a requirement</option>
            <option value="out-of-scope">Outside ASVS scope</option>
          </select>
        </label>
      </div>
      {value.applicability === "candidate" && (
        <>
          <label>
            Versioned ASVS requirement
            <input
              maxLength={60}
              value={value.requirement}
              onChange={(e) => edit({ requirement: e.target.value })}
            />
          </label>
          <label>
            Source citation and reason it applies
            <textarea
              maxLength={1500}
              value={value.citation}
              onChange={(e) => edit({ citation: e.target.value })}
            />
          </label>
          <p>
            The reviewer supplies this proposal. Penguin checks the reference
            format only.
          </p>
        </>
      )}
      <label>
        Decision and supporting evidence
        <textarea
          maxLength={2000}
          value={value.reason}
          onChange={(e) => edit({ reason: e.target.value })}
        />
      </label>
      {missing.map((message) => (
        <p key={message} role="alert">
          {message}
        </p>
      ))}
    </section>
  );
}
