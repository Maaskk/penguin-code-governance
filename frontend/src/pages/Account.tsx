import { useState, type FormEvent } from "react";
import { Link } from "react-router-dom";
import { post, useAllRuns, useIdentity } from "../lib/api";
import { contractError, runContract, useContract } from "../lib/operationApi";
import { relativeTime } from "../lib/format";
import { useTitle, initials } from "../Shell";
import { KV, PageHeader, Section, Problem, Loading } from "../ui/kit";
import { Contract, StatusPill } from "../ui/ops";

interface SessionRow {
  id: string;
  label: string;
  created: string;
  last_seen: string;
  current: boolean;
}
interface Member {
  user: string;
  role: string;
  scope: string;
  state: string;
}

export function Account() {
  useTitle("Account");
  const identity = useIdentity();
  const sessions = useContract<SessionRow[]>("auth.sessions");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  async function mutate(id?: string) {
    setBusy(true);
    setError("");
    try {
      if (id) {
        await runContract("auth.sessions", { id });
        sessions.reload();
      } else {
        await post("/api/operations/logout", {});
        window.location.replace(import.meta.env.BASE_URL + "login");
      }
    } catch (e) {
      setError(contractError(e));
    } finally {
      setBusy(false);
    }
  }
  const current = sessions.data?.some((session) => session.current);
  return (
    <div className="page">
      <PageHeader
        eyebrow="Settings"
        title="Account"
        actions={
          <Link className="button" to="/settings/team">
            Team & roles
          </Link>
        }
      />
      <Section title="Identity">
        {!identity.done ? (
          <Loading rows={2} />
        ) : identity.value ? (
          <div className="acct-card">
            <span className="avatar avatar-lg" aria-hidden="true">
              {initials(identity.value.user)}
            </span>
            <KV
              items={[
                ["Account", identity.value.user],
                ["Role", identity.value.canReview ? "Reviewer" : "Viewer"],
                [
                  "Sign-in method",
                  current ? "Browser session" : "Browser-managed HTTP Basic",
                ],
              ]}
            />
          </div>
        ) : identity.error ? (
          <Problem error={identity.error} context="your account" />
        ) : null}
      </Section>
      <Section title="Sessions">
        {current && (
          <button type="button" disabled={busy} onClick={() => mutate()}>
            Sign out
          </button>
        )}
        {error && (
          <p role="alert" className="field-error">
            {error}
          </p>
        )}
        <Contract res={sessions}>
          {(rows) =>
            !rows.length ? (
              <p>No active browser sessions.</p>
            ) : (
              <div className="table-wrap">
                <table className="grid">
                  <thead>
                    <tr>
                      <th>Device</th>
                      <th>Created</th>
                      <th>Last seen</th>
                      <th>
                        <span className="sr-only">Actions</span>
                      </th>
                    </tr>
                  </thead>
                  <tbody>
                    {rows.map((s) => (
                      <tr key={s.id}>
                        <td>
                          {s.label}{" "}
                          {s.current && (
                            <StatusPill value="active" label="This session" />
                          )}
                        </td>
                        <td>{relativeTime(s.created)}</td>
                        <td>{relativeTime(s.last_seen)}</td>
                        <td>
                          {!s.current && (
                            <button
                              type="button"
                              disabled={busy}
                              onClick={() => mutate(s.id)}
                            >
                              Revoke
                            </button>
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )
          }
        </Contract>
      </Section>
    </div>
  );
}

export function Team() {
  useTitle("Team");
  const members = useContract<Member[]>("team.members");
  const runs = useAllRuns();
  const repos = Array.from(
    new Set(runs.data?.runs.map((run) => run.repo) ?? []),
  ).sort();
  const [user, setUser] = useState("");
  const [role, setRole] = useState("viewer");
  const [repo, setRepo] = useState("");
  const [action, setAction] = useState("invite");
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
  const [link, setLink] = useState("");
  async function issue(e: FormEvent) {
    e.preventDefault();
    if (busy || !user || (action === "invite" && !repo)) return;
    setBusy(true);
    setLink("");
    setError("");
    try {
      const body =
        action === "invite"
          ? { action, user, role, repos: [repo] }
          : { action, user };
      const result = await runContract<{ token: string }>("team.members", body);
      const path = action === "invite" ? "accept-invite" : "reset-password";
      setLink(
        location.origin +
          import.meta.env.BASE_URL +
          path +
          "#code=" +
          encodeURIComponent(result.token),
      );
      members.reload();
    } catch (e) {
      setError(contractError(e));
    } finally {
      setBusy(false);
    }
  }
  return (
    <div className="page">
      <PageHeader eyebrow="Settings" title="Team & roles" />
      <Section title="Members">
        <Contract res={members}>
          {(rows) => (
            <div className="table-wrap">
              <table className="grid">
                <thead>
                  <tr>
                    <th>Member</th>
                    <th>Role</th>
                    <th>Scope</th>
                    <th>State</th>
                  </tr>
                </thead>
                <tbody>
                  {rows.map((m) => (
                    <tr key={m.user}>
                      <td>{m.user}</td>
                      <td>{m.role}</td>
                      <td>{m.scope}</td>
                      <td>
                        <StatusPill value={m.state} />
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </Contract>
      </Section>
      {members.data && (
        <Section title="Issue a private account link">
          <form className="inline-form" onSubmit={issue}>
            <label>
              Purpose{" "}
              <select
                value={action}
                onChange={(e) => {
                  setAction(e.target.value);
                  setLink("");
                }}
              >
                <option value="invite">Invite a member</option>
                <option value="reset">Recover an account</option>
              </select>
            </label>
            <label>
              Username{" "}
              <input
                value={user}
                onChange={(e) => setUser(e.target.value)}
                maxLength={80}
                required
              />
            </label>
            {action === "invite" && (
              <>
                <label>
                  Role{" "}
                  <select
                    value={role}
                    onChange={(e) => setRole(e.target.value)}
                  >
                    <option value="viewer">Viewer</option>
                    <option value="reviewer">Reviewer</option>
                  </select>
                </label>
                <label>
                  Repository{" "}
                  <select
                    value={repo}
                    onChange={(e) => setRepo(e.target.value)}
                    required
                  >
                    <option value="">Select scope</option>
                    {repos.map((name) => (
                      <option key={name}>{name}</option>
                    ))}
                  </select>
                </label>
              </>
            )}
            <button
              type="submit"
              className="primary"
              disabled={busy || !user || (action === "invite" && !repo)}
            >
              Create private link
            </button>
          </form>
          {link && (
            <label>
              Share privately. This link expires after 30 minutes.{" "}
              <input readOnly value={link} onFocus={(e) => e.target.select()} />
            </label>
          )}
          {error && (
            <p role="alert" className="field-error">
              {error}
            </p>
          )}
        </Section>
      )}
    </div>
  );
}
