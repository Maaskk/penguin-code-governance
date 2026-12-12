import { useRef, useState, type FormEvent } from "react";
import { Link, useNavigate, useSearchParams } from "react-router-dom";
import { useIdentity } from "../lib/api";
import { contractError, runContract, useContract } from "../lib/operationApi";
import { jobPath } from "../lib/query";
import type { AuditJob } from "../lib/types";
import { useTitle } from "../Shell";
import { Empty, Notice, PageHeader, Section } from "../ui/kit";
import { Contract, StatusPill } from "../ui/ops";

interface Pair {
  id: string;
  repo_id: number;
  repo: string;
  run: string;
  base: string;
  head: string;
  version: string;
  ready: boolean;
  tools?: string[];
}
interface Preflight {
  id: string;
  repo: string;
  base: string;
  head: string;
  worker: string;
  profile: string;
  expires_at: string;
  time_budget_seconds: number;
  tools: { tool: keyof typeof AUDIT_SCANNERS; version: string }[];
}

const AUDIT_SCANNERS = {
  pmd: { label: "PMD", profile: "fresh_pmd" },
  semgrep: { label: "Semgrep", profile: "fresh_semgrep" },
  java_pair: { label: "PMD + Semgrep", profile: "fresh_java_pair" },
  bandit: { label: "Bandit", profile: "fresh_bandit" },
} as const;

export function NewAudit() {
  useTitle("New audit");
  const identity = useIdentity();
  const [params, setParams] = useSearchParams();
  const navigate = useNavigate();
  const pairs = useContract<Pair[]>("enrollments.list");
  const [pending, setPending] = useState(false);
  const selection = params.get("tool");
  const tool =
    selection === "semgrep" ||
    selection === "java_pair" ||
    selection === "bandit"
      ? selection
      : "pmd";
  const scanner = AUDIT_SCANNERS[tool];
  const [error, setError] = useState("");
  const [consent, setConsent] = useState(false);
  const [preflight, setPreflight] = useState<Preflight>();
  const key = useRef("");
  const selected =
    pairs.data?.find(
      (pair) =>
        pair.id === params.get("pair") ||
        (!params.get("pair") && pair.run === params.get("run")),
    ) ?? (pairs.data?.length === 1 ? pairs.data[0] : undefined);
  const confirmed =
    preflight &&
    selected &&
    preflight.base === selected.base &&
    preflight.head === selected.head &&
    preflight.repo === selected.repo &&
    preflight.profile === scanner.profile
      ? preflight
      : undefined;

  async function check() {
    if (!selected || pending) return;
    setPending(true);
    setConsent(false);
    setPreflight(undefined);
    setError("");
    try {
      setPreflight(
        await runContract<Preflight>("audit.preflight", {
          pair: selected.id,
          tool,
        }),
      );
      key.current = crypto.randomUUID();
    } catch (e) {
      setError(contractError(e));
    } finally {
      setPending(false);
    }
  }

  async function start(event: FormEvent) {
    event.preventDefault();
    if (!confirmed || !consent || pending) return;
    setPending(true);
    setError("");
    try {
      const job =
        params.has("tool") && tool !== "java_pair"
          ? await runContract<AuditJob>(
              "tools.operation",
              { preflight: confirmed.id, consent, tool, op: "scan" },
              key.current,
            )
          : await runContract<AuditJob>(
              "audit.startFresh",
              { preflight: confirmed.id, consent },
              key.current,
            );
      navigate(jobPath(job.run, job.id));
    } catch (e) {
      setError(contractError(e));
    } finally {
      setPending(false);
    }
  }

  return (
    <div className="page wizard-page">
      <PageHeader
        eyebrow="Projects"
        title="New audit"
        description="Scan an approved revision pair. The resulting observations and four agent stages are saved in the workspace."
      />
      {identity.value && !identity.value.canReview && (
        <Notice tone="warn" title="Reviewer access required">
          A viewer can inspect saved results. A reviewer can start a fresh
          audit.
        </Notice>
      )}
      <div className="wizard-grid">
        <Section title="Approved revision pair">
          <Contract res={pairs}>
            {(rows) =>
              !rows.length ? (
                <Empty title="No approved revision pair in your scope">
                  <Link to="/audits/new?enrollment=request">
                    Request enrollment
                  </Link>
                </Empty>
              ) : (
                <fieldset className="profile-pick">
                  <legend>Select base and head</legend>
                  {rows.map((p) => (
                    <label
                      className={
                        "profile-opt" + (selected?.id === p.id ? " on" : "")
                      }
                      key={p.id}
                    >
                      <input
                        type="radio"
                        name="pair"
                        checked={selected?.id === p.id}
                        disabled={pending}
                        onChange={() => {
                          setPreflight(undefined);
                          setError("");
                          setParams((previous) => {
                            const next = new URLSearchParams(previous);
                            next.set("pair", p.id);
                            return next;
                          });
                        }}
                      />
                      <span className="profile-body">
                        <strong>{p.repo}</strong>
                        <StatusPill
                          value={p.ready ? "available" : "blocked"}
                          label={p.ready ? "Worker ready" : "Worker offline"}
                        />
                        <span className="small mono">Base {p.base}</span>
                        <span className="small mono">Head {p.head}</span>
                      </span>
                    </label>
                  ))}
                </fieldset>
              )
            }
          </Contract>
          {selected && (
            <label>
              Scanner{" "}
              <select
                value={tool}
                disabled={pending}
                onChange={(event) => {
                  setPreflight(undefined);
                  setConsent(false);
                  setError("");
                  const next = new URLSearchParams(params);
                  next.set("tool", event.target.value);
                  setParams(next);
                }}
              >
                {Object.entries(AUDIT_SCANNERS)
                  .filter(
                    ([id]) =>
                      id === tool || (selected.tools ?? ["pmd"]).includes(id),
                  )
                  .map(([id, entry]) => (
                    <option key={id} value={id}>
                      {entry.label}
                    </option>
                  ))}
              </select>
            </label>
          )}
          {selected?.tools && !selected.tools.includes(tool) && (
            <p className="small muted">
              {scanner.label} is unavailable for this pair.
            </p>
          )}
          <div className="agent-strip" aria-label="Agent pipeline">
            {["A1 Collect", "A2 Correlate", "A3 Investigate", "A4 Report"].map(
              (label) => (
                <span key={label}>{label}</span>
              ),
            )}
          </div>
          <button
            type="button"
            disabled={
              !selected?.ready ||
              !(selected.tools ?? ["pmd"]).includes(tool) ||
              pending ||
              !identity.value?.canReview
            }
            onClick={check}
          >
            Check scope and worker
          </button>
          <p className="small">
            <Link to="/audits/new?enrollment=request">
              Request repository enrollment
            </Link>{" "}
            · <Link to="/scans">View saved scans</Link>
          </p>
        </Section>
        <aside className="wizard-side" aria-label="Preflight">
          <h2>Preflight</h2>
          {confirmed ? (
            <form onSubmit={start}>
              <p className="small">
                {confirmed.tools
                  .map(
                    (tool) =>
                      AUDIT_SCANNERS[tool.tool].label + " " + tool.version,
                  )
                  .join(", ")}{" "}
                · Offline · No external cost
              </p>
              <p className="small">
                Time limit {confirmed.time_budget_seconds / 60} min.
                Confirmation valid until{" "}
                {new Date(confirmed.expires_at).toLocaleTimeString()}.
              </p>
              <label className="consent">
                <input
                  type="checkbox"
                  checked={consent}
                  onChange={(e) => setConsent(e.target.checked)}
                />{" "}
                I authorize scanning the displayed revisions.
              </label>
              <button
                type="submit"
                className="primary"
                disabled={!consent || pending}
              >
                {pending ? "Queuing…" : "Start fresh audit"}
              </button>
            </form>
          ) : (
            <p className="small muted">
              Check a revision pair to see eligibility and execution limits.
            </p>
          )}
          {error && (
            <p role="alert" className="field-error">
              {error}
            </p>
          )}
        </aside>
      </div>
      {params.get("enrollment") === "request" && identity.value?.canReview && (
        <EnrollmentRequest />
      )}
    </div>
  );
}

function EnrollmentRequest() {
  const [id, setId] = useState("");
  const [note, setNote] = useState("");
  const [busy, setBusy] = useState(false);
  const [result, setResult] = useState("");
  const [error, setError] = useState("");
  const numeric =
    /^[0-9]+$/.test(id) && Number.isSafeInteger(Number(id)) && Number(id) > 0;
  async function submit(event: FormEvent) {
    event.preventDefault();
    if (!numeric || busy) return;
    setBusy(true);
    setError("");
    setResult("");
    try {
      const request = await runContract<{ id: string }>("enrollments.request", {
        repository_id: Number(id),
        note,
      });
      setResult(request.id);
    } catch (e) {
      setError(contractError(e));
    } finally {
      setBusy(false);
    }
  }
  return (
    <Section title="Request repository enrollment">
      <p className="small">
        Enter the numeric ID issued by your source-control platform. An operator
        must approve the repository and revision pair before it can run.
      </p>
      <form onSubmit={submit}>
        <label>
          Repository ID{" "}
          <input
            inputMode="numeric"
            value={id}
            onChange={(e) => setId(e.target.value)}
            required
          />
        </label>
        <label>
          Context{" "}
          <input
            maxLength={500}
            value={note}
            onChange={(e) => setNote(e.target.value)}
          />
        </label>
        <button type="submit" disabled={!numeric || busy}>
          Submit for approval
        </button>
      </form>
      {result && (
        <p role="status">
          Pending approval · <code>{result}</code>
        </p>
      )}
      {error && (
        <p role="alert" className="field-error">
          {error}
        </p>
      )}
    </Section>
  );
}
