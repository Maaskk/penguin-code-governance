import { useState, type ReactNode } from "react";
import { contractError, runContract, useContract } from "../lib/operationApi";
import { relativeTime } from "../lib/format";
import { Empty, KV, Notice, Section } from "../ui/kit";
import { ConfirmDialog, Contract, StatusPill } from "../ui/ops";

export type ServiceKind = "defectdojo" | "dependency-track";

export interface ServiceConnection {
  mappings: { id: string; repo: string }[];
  publishable_mappings?: string[];
  credential_present: boolean;
}

interface Report {
  id: string;
  title: string;
  revision: string;
  observations: number;
}

interface Receipt {
  id: string;
  state: string;
  repo?: string;
  created_at?: string;
  artifact_sha256?: string;
  bom_sha256?: string;
  test?: number;
  test_import_id?: number;
  project?: string;
  components?: number;
  findings?: number;
  action_counts?: {
    created: number;
    untouched: number;
    closed: number;
    reactivated: number;
  };
}

interface Preview extends Receipt {
  preview_sha256: string;
  version?: string;
}

const ongoing = new Set(["dispatching", "acknowledged", "processing"]);

export function Publication({
  kind,
  mapping,
}: {
  kind: ServiceKind;
  mapping: string;
}) {
  const dojo = kind === "defectdojo";
  const reports = useContract<Report[]>("dojo.reports", { mapping }, dojo);
  const [report, setReport] = useState("");
  const [preview, setPreview] = useState<Preview>();
  const [receipt, setReceipt] = useState<Receipt>();
  const [dialogOpen, setDialogOpen] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const reportId = report || reports.data?.[0]?.id;
  const endpoint = dojo ? "dojo.publish" : "dtrack.sync";
  const effect = dojo
    ? "Reimport the selected PMD report into its mapped test. Existing findings are preserved."
    : "Upload the approved SBOM to this mapped project version and verify its components.";
  const label = dojo ? "Reimport PMD report" : "Sync approved SBOM";

  async function submit(confirmed: boolean) {
    if (busy || (dojo && !reportId) || (confirmed && !preview)) return;
    setBusy(true);
    setError("");
    const payload = { mapping, ...(dojo ? { report: reportId } : {}) };
    try {
      if (confirmed && preview) {
        const result = await runContract<Receipt>(endpoint, {
          ...payload,
          preview_sha256: preview.preview_sha256,
        });
        setReceipt(result);
        setDialogOpen(false);
      } else {
        setPreview(await runContract<Preview>(endpoint, payload));
        setDialogOpen(true);
      }
    } catch (e) {
      setError(contractError(e));
      if (confirmed) setDialogOpen(false);
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="flow">
      {dojo && (
        <Contract res={reports}>
          {(rows) =>
            rows.length ? (
              <label>
                PMD report{" "}
                <select
                  value={reportId}
                  disabled={busy || !!receipt}
                  onChange={(event) => {
                    setReport(event.target.value);
                    setPreview(undefined);
                    setError("");
                  }}
                >
                  {rows.map((item) => (
                    <option key={item.id} value={item.id}>
                      {item.title} · {item.id.slice(0, 10)} ·{" "}
                      {item.observations} observations
                    </option>
                  ))}
                </select>
              </label>
            ) : (
              <Empty title="No completed PMD reports for this mapping" />
            )
          }
        </Contract>
      )}
      {receipt ? (
        <>
          <ReceiptData receipt={receipt} />
          {ongoing.has(receipt.state) && (
            <button
              type="button"
              disabled={busy}
              onClick={() => void submit(true)}
            >
              Check result
            </button>
          )}
          {receipt.state === "uncertain" && (
            <Notice tone="warn" title="Operator readback required">
              Verify the upstream operation before starting another write.
            </Notice>
          )}
          {!ongoing.has(receipt.state) && receipt.state !== "uncertain" && (
            <button
              type="button"
              onClick={() => {
                setPreview(undefined);
                setReceipt(undefined);
                setError("");
                if (dojo) reports.reload();
              }}
            >
              Return to selection
            </button>
          )}
        </>
      ) : (
        <button
          type="button"
          disabled={busy || (dojo && !reportId)}
          onClick={() => void submit(false)}
        >
          Preview {dojo ? "reimport" : "SBOM sync"}
        </button>
      )}
      {error && <p role="alert">{error}</p>}
      <ConfirmDialog
        open={dialogOpen}
        title={label}
        scope={
          preview && (
            <div>
              <p>{preview.repo}</p>
              <p>
                {dojo
                  ? `Test #${preview.test}`
                  : `Project version ${preview.version}`}
              </p>
              <p className="mono small">
                {preview.artifact_sha256 ?? preview.bom_sha256}
              </p>
            </div>
          )
        }
        effect={effect}
        confirmLabel={label}
        onConfirm={() => void submit(true)}
        onClose={() => setDialogOpen(false)}
        busy={busy}
      />
    </div>
  );
}

function ReceiptData({ receipt }: { receipt: Receipt }) {
  const counts = receipt.action_counts;
  const items: [ReactNode, ReactNode][] = [
    ["Operation ID", <code>{receipt.id}</code>],
    ["State", <StatusPill value={receipt.state} />],
  ];
  if (receipt.created_at)
    items.push(["Recorded", relativeTime(receipt.created_at)]);
  if (receipt.test_import_id !== undefined) {
    items.push(["DefectDojo import", `#${receipt.test_import_id}`]);
  }
  if (receipt.project) items.push(["Project", receipt.project]);
  if (receipt.components !== undefined) {
    items.push(["Verified components", receipt.components]);
  }
  if (receipt.findings !== undefined) {
    items.push(["Findings in import", receipt.findings]);
  }
  if (counts) {
    items.push([
      "Actions",
      `${counts.created} created, ${counts.untouched} untouched, ${counts.closed} closed, ${counts.reactivated} reactivated`,
    ]);
  }
  return <KV items={items} columns={2} />;
}

export function ServiceHistory({ kind }: { kind: ServiceKind }) {
  const history = useContract<Receipt[]>("service.operations", { kind });
  return (
    <Section title="Operation history">
      <Contract res={history}>
        {(rows) =>
          rows.length ? (
            <div className="flow">
              {rows.map((row) => (
                <details key={row.id}>
                  <summary>
                    {row.repo} · <StatusPill value={row.state} /> ·{" "}
                    {row.created_at && relativeTime(row.created_at)}
                  </summary>
                  <ReceiptData receipt={row} />
                </details>
              ))}
            </div>
          ) : (
            <Empty title="No operations in your repository scope" />
          )
        }
      </Contract>
    </Section>
  );
}
