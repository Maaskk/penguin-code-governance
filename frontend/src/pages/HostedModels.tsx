import { useRef, useState } from "react";
import { Link } from "react-router-dom";
import { humanize, relativeTime } from "../lib/format";
import { runPath } from "../lib/query";
import { contractError, runContract, useContract } from "../lib/operationApi";
import { Icon } from "../ui/icons";
import { Empty, Notice, PageHeader } from "../ui/kit";
import { ConfirmDialog, Contract, StatusPill } from "../ui/ops";

type Provider = "Groq" | "OpenRouter" | "Gemini" | "Alibaba";
type Action = "verify" | "dispatch";

type Attempt = {
  id: string;
  started_at: string;
  status: string;
  receipt: {
    http_status?: number;
    action?: string;
    total_tokens?: number;
    request_sha256?: string;
    reason?: string;
    diagnostic?: { category: string };
  } | null;
};

type Connection = {
  provider: Provider;
  model: string;
  credential_present: boolean;
  can_verify: boolean;
  dispatch_status: string;
  remaining_today: number;
  verification: Attempt | null;
  suggestion: Attempt | null;
};

type Catalog = {
  run: string | null;
  can_review: boolean;
  providers: Connection[];
};

const statusText: Record<string, string> = {
  ready: "Inference available",
  free_only_account_control_unconfirmed: "Free-only billing needs confirmation",
  hosted_not_enabled: "Public inference needs operator approval",
  key_missing_or_invalid: "Credential required",
  configuration_missing: "Server configuration required",
};

const choices: Record<string, string> = {
  t1: "Review public package advisories",
  t2: "Review CERT-FR publications",
  t3: "Review public weakness categories",
  stop: "No follow-up suggested",
};

export function HostedModels({ optional }: { optional: boolean }) {
  const catalog = useContract<Catalog>("model.providers");
  const [confirm, setConfirm] = useState<{
    provider: Provider;
    action: Action;
  }>();
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState("");
  const key = useRef("");

  async function perform() {
    if (!confirm || !catalog.data?.run || busy) return;
    setBusy(true);
    setMessage("");
    try {
      await runContract<Attempt>(
        confirm.action === "verify" ? "model.verify" : "model.dispatch",
        { provider: confirm.provider, run: catalog.data.run, consent: true },
        key.current,
      );
      await catalog.reload();
      setConfirm(undefined);
    } catch (error) {
      setMessage(contractError(error));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="page page-wide">
      <nav className="crumbs small" aria-label="Breadcrumb">
        <Link to="/integrations">Integrations</Link>
      </nav>
      <PageHeader
        title={optional ? "OpenRouter and Alibaba" : "Groq and Gemini"}
        description="Verify provider credentials and request a follow-up suggestion for the approved public report."
        actions={
          <Link
            className="button"
            to={optional ? "../hosted-models" : "../optional-models"}
            relative="path"
          >
            {optional ? "Groq and Gemini" : "OpenRouter and Alibaba"}
          </Link>
        }
      />
      <Contract res={catalog}>
        {(data) =>
          data.run ? (
            <div className="outcome-providers">
              {data.providers
                .filter(
                  (provider) =>
                    optional ===
                    ["OpenRouter", "Alibaba"].includes(provider.provider),
                )
                .map((p) => (
                  <section key={p.provider} className="outcome-provider">
                    <header>
                      <span className="outcome-provider-icon">
                        <Icon name="agent" size={19} />
                      </span>
                      <div>
                        <h2>{p.provider}</h2>
                        <p className="mono small muted">{p.model}</p>
                      </div>
                    </header>
                    <p className="outcome-provider-status">
                      {statusText[p.dispatch_status] ||
                        humanize(p.dispatch_status)}
                    </p>
                    <div className="outcome-provider-budget">
                      <span>
                        {p.credential_present
                          ? "Credential loaded"
                          : "Credential missing"}
                      </span>
                      <span>{p.remaining_today} requests left today</span>
                    </div>
                    <Receipt
                      attempt={p.verification}
                      title="Connection check"
                    />
                    <Receipt attempt={p.suggestion} title="Latest suggestion" />
                    <div className="outcome-provider-actions">
                      <button
                        type="button"
                        disabled={!data.can_review || !p.can_verify}
                        onClick={() => {
                          key.current = crypto.randomUUID();
                          setConfirm({
                            provider: p.provider,
                            action: "verify",
                          });
                        }}
                      >
                        Verify key
                      </button>
                      <button
                        className="primary"
                        type="button"
                        disabled={
                          !data.can_review ||
                          p.dispatch_status !== "ready" ||
                          p.remaining_today === 0
                        }
                        onClick={() => {
                          key.current = crypto.randomUUID();
                          setConfirm({
                            provider: p.provider,
                            action: "dispatch",
                          });
                        }}
                      >
                        Ask for suggestion
                      </button>
                    </div>
                  </section>
                ))}
              <p className="small muted outcome-provider-scope">
                Suggestions apply to the{" "}
                <Link to={runPath(data.run)}>approved public report</Link>. The
                provider receives a menu of public evidence categories.
                Reviewers record decisions in Penguin.
              </p>
            </div>
          ) : (
            <Empty title="No approved public report in your scope" />
          )
        }
      </Contract>
      {message && (
        <Notice tone="error" title="Provider request failed">
          {message}
        </Notice>
      )}
      <ConfirmDialog
        open={!!confirm}
        title={
          confirm?.action === "verify"
            ? "Verify provider credential"
            : "Request a model suggestion"
        }
        scope={confirm?.provider || ""}
        effect={
          confirm?.action === "verify"
            ? "Send one authenticated metadata request. No evidence is sent."
            : "Send one fixed public evidence menu. Penguin saves the suggestion for human review."
        }
        confirmLabel={
          confirm?.action === "verify"
            ? "Verify connection"
            : "Send public menu"
        }
        busy={busy}
        onClose={() => {
          if (!busy) setConfirm(undefined);
        }}
        onConfirm={perform}
      />
    </div>
  );
}

function Receipt({
  attempt,
  title,
}: {
  attempt: Attempt | null;
  title: string;
}) {
  const r = attempt?.receipt;
  return (
    <div className="outcome-provider-receipt">
      <strong>{title}</strong>
      {attempt ? (
        <>
          <StatusPill value={attempt.status} />
          <p className="small muted">
            {r?.http_status ? `HTTP ${r.http_status} · ` : ""}
            {relativeTime(attempt.started_at)}
          </p>
          {r?.action && <p>{choices[r.action]}</p>}
          {r?.total_tokens !== undefined && (
            <small>{r.total_tokens} tokens</small>
          )}
          {r?.diagnostic?.category && (
            <p className="small muted">{humanize(r.diagnostic.category)}</p>
          )}
          {r?.reason && !r.diagnostic?.category && (
            <p className="small muted">{humanize(r.reason)}</p>
          )}
          {r?.request_sha256 && (
            <details className="small">
              <summary>Request receipt</summary>
              <code>{r.request_sha256}</code>
            </details>
          )}
        </>
      ) : (
        <p className="small muted">Awaiting first execution</p>
      )}
    </div>
  );
}
