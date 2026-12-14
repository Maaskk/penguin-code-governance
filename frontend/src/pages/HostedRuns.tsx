import {
  useCallback,
  useEffect,
  useRef,
  useState,
  type FormEvent,
} from "react";
import { Link, useSearchParams } from "react-router-dom";
import { post } from "../lib/api";
import { relativeTime } from "../lib/format";
import { contractError, runContract, useContract } from "../lib/operationApi";
import { toolById } from "../lib/tools";
import { useTitle } from "../Shell";
import { Empty, ExternalLink, Notice, PageHeader, Section } from "../ui/kit";
import { Contract, StatusPill } from "../ui/ops";
import "./hosted-runs.css";

interface Receipt {
  tool: string;
  status: string;
  metrics: Record<string, string | number | boolean>;
  artifact_sha256: string;
  archive_sha256: string;
}

interface Run {
  id: string;
  actor: string;
  tool: string;
  revision: string;
  status: string;
  queued_at: string;
  github_run: number | null;
  reason: string | null;
  results: Receipt[];
}

interface Runs {
  configured: boolean;
  tools: Record<string, string>;
  runs: Run[];
}

const ACTIVE = new Set([
  "submitting",
  "dispatch_uncertain",
  "queued",
  "in_progress",
]);
const REFRESH_MS = 15_000;

function toolName(id: string) {
  if (id === "all") return "All public tools";
  return toolById(id)?.name ?? id;
}

function metricLabel(metric: string) {
  if (metric === "score_out_of_10") return "Score out of 10";
  const label = metric.replaceAll("_", " ");
  return label[0].toUpperCase() + label.slice(1);
}

function RunSummary({ run }: { run: Run }) {
  return (
    <article className="hosted-run">
      <header>
        <div>
          <h3>{toolName(run.tool)}</h3>
          <p className="muted small">
            {relativeTime(run.queued_at)} ·{" "}
            <code>{run.revision.slice(0, 10)}</code>
            {run.actor === "release-verification" && " · Release verification"}
          </p>
        </div>
        <StatusPill value={run.status} />
        {run.github_run && (
          <ExternalLink
            href={`https://github.com/Maaskk/penguin-code-governance/actions/runs/${run.github_run}`}
          >
            GitHub run #{run.github_run}
          </ExternalLink>
        )}
      </header>
      {run.reason && <p className="small muted">{run.reason}</p>}
      {run.results.length > 0 && (
        <div className="hosted-receipts">
          {run.results.map((receipt) => (
            <section className="hosted-receipt" key={receipt.tool}>
              <header>
                <h4>{toolName(receipt.tool)}</h4>
                <StatusPill value={receipt.status} />
              </header>
              <dl>
                {Object.entries(receipt.metrics).map(([key, value]) => (
                  <div key={key}>
                    <dt>{metricLabel(key)}</dt>
                    <dd>
                      {typeof value === "boolean"
                        ? value
                          ? "Yes"
                          : "No"
                        : value}
                    </dd>
                  </div>
                ))}
              </dl>
              <details>
                <summary>Receipt digests</summary>
                <dl className="hosted-digests">
                  <dt>Tool result SHA-256</dt>
                  <dd>
                    <code>{receipt.artifact_sha256}</code>
                  </dd>
                  <dt>GitHub archive SHA-256</dt>
                  <dd>
                    <code>{receipt.archive_sha256}</code>
                  </dd>
                </dl>
              </details>
            </section>
          ))}
        </div>
      )}
    </article>
  );
}

export function HostedRuns() {
  useTitle("Public tool executions");
  const [params] = useSearchParams();
  const data = useContract<Runs>("hosted.runs");
  const [chosen, setChosen] = useState(params.get("tool") || "all");
  const [consent, setConsent] = useState(false);
  const [executions, setExecutions] = useState<Record<string, Run>>({});
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const pending = useRef<{ tool: string; key: string } | undefined>(undefined);
  const selection =
    chosen === "all" || data.data?.tools[chosen] ? chosen : "all";
  const runs = Object.values({
    ...Object.fromEntries((data.data?.runs ?? []).map((run) => [run.id, run])),
    ...executions,
  }).sort((a, b) => b.queued_at.localeCompare(a.queued_at));
  const active = runs.find((run) => ACTIVE.has(run.status))?.id;
  const refresh = useCallback(async (id: string) => {
    try {
      const result = await post<Run>(
        `/api/operations/hosted.runs/${encodeURIComponent(id)}/refresh`,
        {},
      );
      setExecutions((previous) => ({ ...previous, [id]: result }));
      setError("");
    } catch (problem) {
      setError(contractError(problem));
    }
  }, []);
  useEffect(() => {
    if (!active) return;
    const timer = window.setInterval(() => {
      void refresh(active);
    }, REFRESH_MS);
    return () => window.clearInterval(timer);
  }, [active, refresh]);

  async function launch(event: FormEvent) {
    event.preventDefault();
    if (!consent || active || busy || !data.data?.configured) return;
    setBusy(true);
    setError("");
    try {
      if (pending.current?.tool !== selection) {
        pending.current = {
          tool: selection,
          key: crypto.randomUUID().replaceAll("-", ""),
        };
      }
      const key = pending.current.key;
      const run = await runContract<Run>(
        "hosted.start",
        { tool: selection, consent },
        key,
      );
      setExecutions((previous) => ({ ...previous, [run.id]: run }));
      pending.current = undefined;
      setConsent(false);
    } catch (problem) {
      setError(contractError(problem));
      data.reload();
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="page">
      <PageHeader
        title="Public tool executions"
        description="Run the pinned public checks and inspect verified GitHub Actions receipts."
        actions={
          <Link className="button" to="/integrations">
            Integration catalog
          </Link>
        }
      />
      <Contract res={data}>
        {(listed) => (
          <>
            <Section title="New execution" id="hosted-run-launch">
              {!listed.configured && (
                <Notice tone="warn" title="GitHub Actions connection required">
                  An operator must configure a repository-scoped Actions
                  credential to launch from this workspace.
                </Notice>
              )}
              <form className="hosted-launch" onSubmit={launch}>
                <label>
                  <span>Tool</span>
                  <select
                    value={selection}
                    onChange={(event) => setChosen(event.target.value)}
                  >
                    <option value="all">
                      All {Object.keys(listed.tools).length} public tools
                    </option>
                    {Object.keys(listed.tools).map((id) => (
                      <option key={id} value={id}>
                        {toolName(id)}
                      </option>
                    ))}
                  </select>
                </label>
                <p className="small muted">
                  {selection === "all"
                    ? "Each tool uses its own approved public input and publishes a separate receipt."
                    : listed.tools[selection]}
                </p>
                <label className="hosted-consent">
                  <input
                    type="checkbox"
                    checked={consent}
                    onChange={(event) => setConsent(event.target.checked)}
                    required
                  />
                  Run the selected public checks on GitHub Actions.
                </label>
                <button
                  className="primary button"
                  disabled={
                    !listed.configured || !consent || busy || Boolean(active)
                  }
                  type="submit"
                >
                  {busy ? "Submitting workflow…" : "Run selected tools"}
                </button>
                {error && (
                  <p className="field-error" role="alert">
                    {error}
                  </p>
                )}
              </form>
            </Section>
            <Section title="Execution history" id="hosted-run-history">
              {active && (
                <button className="button" onClick={() => void refresh(active)}>
                  Refresh execution status
                </button>
              )}
              {runs.length ? (
                runs.map((run) => <RunSummary key={run.id} run={run} />)
              ) : (
                <Empty title="No executions launched yet" />
              )}
            </Section>
          </>
        )}
      </Contract>
    </div>
  );
}
