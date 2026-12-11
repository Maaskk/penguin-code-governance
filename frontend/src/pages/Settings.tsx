import type { ReactNode } from "react";
import { Link } from "react-router-dom";
import { useAllRuns, useIdentity } from "../lib/api";
import { plural } from "../lib/format";
import { setPrefs, usePrefs } from "../lib/prefs";
import { groupByRepo, repoPath } from "../lib/query";
import { useTitle } from "../Shell";
import { Load, Notice, PageHeader } from "../ui/kit";
import { Avatar, Card, Illustration, Pill, Soon } from "../ui/RunPicker";

function Switch({
  checked,
  onChange,
  title,
  hint,
}: {
  checked: boolean;
  onChange: (v: boolean) => void;
  title: string;
  hint: ReactNode;
}) {
  return (
    <label className="switch-row">
      <span>
        {title}
        <small>{hint}</small>
      </span>
      <span className="switch">
        <input
          type="checkbox"
          checked={checked}
          onChange={(e) => onChange(e.target.checked)}
        />
        <span aria-hidden="true" />
      </span>
    </label>
  );
}

export function Settings() {
  useTitle("Settings");
  const me = useIdentity();
  const runs = useAllRuns();
  const prefs = usePrefs();
  return (
    <div className="page an-page">
      <PageHeader
        eyebrow="Governance"
        title="Settings"
        description="Your account as the server reports it, and display preferences stored only in this browser."
      />
      <div className="an-grid">
        <div className="an-span-7">
          {!me.done ? (
            <Card>
              <p className="muted small">Checking…</p>
            </Card>
          ) : me.value ? (
            <Card>
              <div className="account-card">
                <Avatar text={me.value.user} xl />
                <div>
                  <h2>{me.value.user}</h2>
                  <p>Named account · HTTP Basic over the protected channel</p>
                </div>
                <span style={{ marginLeft: "auto" }}>
                  <Pill
                    tone="accent"
                    label={
                      me.value.canReview ? "Reviewer" : "Viewer (read-only)"
                    }
                  />
                </span>
              </div>
              <dl className="account-facts">
                <div>
                  <dt>Can record decisions</dt>
                  <dd>{me.value.canReview ? "Yes" : "No"}</dd>
                </div>
                <div>
                  <dt>Role enforced by</dt>
                  <dd>The server, on every request</dd>
                </div>
              </dl>
              <p className="an-sub" style={{ marginTop: 12 }}>
                To sign out of HTTP Basic authentication, close the browser
                session. Passwords are never stored by this application.
              </p>
            </Card>
          ) : (
            <Card>
              <Notice title="Account not confirmed">
                The release candidate has no identity endpoint; the account is
                read from a scan you can access, and you have none. Your role is
                still enforced by the server.
              </Notice>
            </Card>
          )}
        </div>
        <Card className="an-span-5" title="Repository scope" id="scope-h">
          <Load res={runs} context="repository scope" rows={3}>
            {(d) => {
              const groups = groupByRepo(d.runs);
              return groups.length ? (
                <>
                  <ul className="scope-list">
                    {groups.map((g) => (
                      <li key={g.repo}>
                        <Link to={repoPath(g.repo)}>
                          <Avatar text={g.repo.split("/")[1] || g.repo} />
                          <span>
                            {g.repo}
                            <small>
                              {plural(g.runs.length, "scan")} ·{" "}
                              {plural(g.revisions, "revision")}
                            </small>
                          </span>
                        </Link>
                      </li>
                    ))}
                  </ul>
                  <p className="an-sub" style={{ marginTop: 12 }}>
                    Repositories with at least one visible scan. Your full scope
                    may include repositories with no scans yet.
                  </p>
                </>
              ) : (
                <Illustration
                  icon="repo"
                  title="No repository with visible scans"
                />
              );
            }}
          </Load>
        </Card>
        <Card className="an-span-6" title="Display" id="display-h">
          <Switch
            title="Dark theme"
            hint="Deep indigo canvas for low-light review"
            checked={prefs.theme === "dark"}
            onChange={(v) => setPrefs({ theme: v ? "dark" : "light" })}
          />
          <Switch
            title="Compact tables"
            hint="Tighter rows for long inboxes"
            checked={prefs.density === "compact"}
            onChange={(v) =>
              setPrefs({ density: v ? "compact" : "comfortable" })
            }
          />
          <Switch
            title="Wrap long source lines"
            hint="Cited bytes stay unchanged; only the view wraps"
            checked={prefs.wrapSource}
            onChange={(v) => setPrefs({ wrapSource: v })}
          />
          <Switch
            title="Reduce motion"
            hint="Also follows your system setting"
            checked={prefs.reduceMotion}
            onChange={(v) => setPrefs({ reduceMotion: v })}
          />
        </Card>
        <Card className="an-span-6" title="Keyboard" id="keys-h">
          <dl className="keys">
            {[
              ["⌘K", "Go to a page, repository or run"],
              ["/", "Focus the page search"],
              ["j k", "Move through the inbox"],
              ["Enter", "Open the selected investigation"],
              ["↑ ↓", "Switch scanner observation"],
            ].map(([k, v]) => (
              <div key={k}>
                <dt>
                  <kbd>{k}</kbd>
                </dt>
                <dd>{v}</dd>
              </div>
            ))}
          </dl>
        </Card>
      </div>
      <Soon
        icon="user"
        title="Team administration"
        contract="GET /api/workspace/context/me and GET /api/workspace/reviewers"
      >
        Accounts, roles and repository scopes are provisioned by the operator on
        the server. This interface does not grant or change privileges.
      </Soon>
    </div>
  );
}
