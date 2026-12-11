import { useState } from "react";
import { Link, useParams } from "react-router-dom";
import { useResource } from "../lib/api";
import { formatTime, humanize } from "../lib/format";
import { enc, runPath } from "../lib/query";
import type { Paged, PullRequestReview } from "../lib/types";
import { useTitle } from "../Shell";
import { Icon } from "../ui/icons";
import { Json, KV, Load, Mono, PageHeader, Pager, Sha } from "../ui/kit";
import { Avatar, Card, Illustration, Pill } from "../ui/RunPicker";

type Pr = PullRequestReview & {
  pr?: {
    repo?: string;
    number?: number;
    head?: string;
    base?: string;
    title?: string;
  };
  run_ids?: { ordinary?: string; restricted?: string };
  admission?: string;
  remote_attestation?: boolean;
};

export function PrTable({ items }: { items: Pr[] }) {
  return (
    <div className="table-wrap">
      <table className="grid">
        <thead>
          <tr>
            <th scope="col">Pull request</th>
            <th scope="col">Head revision</th>
            <th scope="col">Admission</th>
            <th scope="col">Recorded</th>
          </tr>
        </thead>
        <tbody>
          {items.map((p) => (
            <tr key={String(p.id)}>
              <td className="cell-title">
                <Link
                  to={"/pull-requests/" + enc(String(p.id))}
                  className="rb-name"
                >
                  <span className="pr-num">#{p.pr?.number}</span>
                  <span>{p.pr?.repo}</span>
                </Link>
              </td>
              <td>
                <Sha value={p.pr?.head} n={10} />
              </td>
              <td>
                <Pill tone="neutral" label={humanize(p.admission)} />
              </td>
              <td className="small">{formatTime(p.recorded_at)}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function HistoricalBanner() {
  return (
    <div className="pr-banner" role="note">
      <Icon name="clock" size={16} />
      <span>
        <strong>Historical, not live.</strong> These are local admissions. Their
        status is not fetched from the code host and carries no remote
        attestation.
      </span>
    </div>
  );
}

export function PullRequests() {
  useTitle("Pull requests");
  const [offset, setOffset] = useState(0);
  const res = useResource<Paged<Pr>>(
    `/api/workspace/pr-reviews/list?limit=25&offset=${offset}`,
  );
  return (
    <div className="page an-page">
      <PageHeader
        eyebrow="Work"
        title="Pull request reviews"
        description="Sealed pull-request dossiers admitted by a trusted local operator. Each pairs an ordinary scan with a separate restricted secret scan of the same head."
      />
      <HistoricalBanner />
      <Load res={res} context="pull request reviews" rows={4}>
        {(p) =>
          p.items.length ? (
            <Card
              title="Admitted dossiers"
              id="prs-h"
              aside={
                <span className="an-count">
                  <b>{p.total}</b> admissions
                </span>
              }
            >
              <PrTable items={p.items} />
              <Pager
                offset={offset}
                limit={25}
                shown={p.items.length}
                total={p.total}
                onPage={setOffset}
                label="admissions"
              />
            </Card>
          ) : (
            <Card title="Admitted dossiers" id="prs-empty-h">
              <Illustration
                icon="pr"
                title="No pull request admissions"
                ghosts={[
                  "PR number",
                  "Head revision",
                  "Ordinary scan",
                  "Restricted secret scan",
                  "Currentness checks",
                ]}
              >
                The operator has not admitted any PR dossier in your repository
                scope. Admitted dossiers will list these fields.
              </Illustration>
            </Card>
          )
        }
      </Load>
    </div>
  );
}

export function PullRequestDetail() {
  const { ident = "" } = useParams();
  const res = useResource<Pr>(`/api/workspace/pr-reviews/${enc(ident)}`);
  const checks = useResource<
    Paged<{
      digest: string;
      receipt: Record<string, unknown>;
      recorded_at: string;
    }>
  >(`/api/workspace/pr-reviews/${enc(ident)}/currentness?limit=25`);
  useTitle("Pull request review");
  return (
    <div className="page an-page">
      <Load res={res} context="this pull request review" rows={6}>
        {(p) => (
          <>
            <PageHeader
              eyebrow={<Link to="/pull-requests">Pull requests</Link>}
              title={
                <>
                  {p.pr?.repo} <span className="muted">#{p.pr?.number}</span>
                </>
              }
              meta={
                <>
                  <span>
                    Head <Sha value={p.pr?.head} />
                  </span>
                  <Pill tone="neutral" label={humanize(p.admission)} />
                  <Pill
                    tone="muted"
                    label={`Remote attestation: ${p.remote_attestation ? "yes" : "no"}`}
                  />
                </>
              }
            />
            <HistoricalBanner />
            <div className="an-grid">
              <Card className="an-span-7" title="Paired scans" id="pair-h">
                <KV
                  items={[
                    [
                      "Ordinary scan",
                      p.run_ids?.ordinary ? (
                        <Link to={runPath(p.run_ids.ordinary)}>
                          {p.run_ids.ordinary}
                        </Link>
                      ) : (
                        "Not recorded"
                      ),
                    ],
                    [
                      "Restricted secret scan",
                      p.run_ids?.restricted ? (
                        <Link to={runPath(p.run_ids.restricted)}>
                          {p.run_ids.restricted}
                        </Link>
                      ) : (
                        "Not recorded"
                      ),
                    ],
                    [
                      "Production approved",
                      "No — admissions never approve production",
                    ],
                    ["Recorded", formatTime(p.recorded_at)],
                  ]}
                />
              </Card>
              <Card
                className="an-span-5"
                title="Currentness checks"
                id="cur-h"
                aside={
                  <span className="an-count">Historical operator checks</span>
                }
              >
                <Load res={checks} context="currentness checks" rows={2}>
                  {(c) =>
                    c.items.length ? (
                      <ul className="receipt-list">
                        {c.items.map((x) => (
                          <li key={x.digest}>
                            <Json
                              value={x.receipt}
                              summary={`${formatTime(x.recorded_at)} · ${x.digest.slice(0, 12)}`}
                            />
                          </li>
                        ))}
                      </ul>
                    ) : (
                      <Illustration
                        icon="clock"
                        title="No currentness check recorded"
                      />
                    )
                  }
                </Load>
              </Card>
            </div>
            <Card title="Sealed dossier" id="dossier-h">
              <span className="rb-name" style={{ marginBottom: 8 }}>
                <Avatar text={p.pr?.repo?.split("/")[1] || "PR"} />
                <Mono>{ident}</Mono>
              </span>
              <Json value={p} summary="Original dossier JSON" />
            </Card>
          </>
        )}
      </Load>
    </div>
  );
}
