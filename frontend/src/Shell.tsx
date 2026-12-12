import {
  useEffect,
  useMemo,
  useRef,
  useState,
  type KeyboardEvent as ReactKeyboardEvent,
} from "react";
import {
  Link,
  NavLink,
  Outlet,
  useLocation,
  useMatch,
  useNavigate,
} from "react-router-dom";
import { loadWorkspace, useAllRuns, useIdentity, useResource } from "./lib/api";
import { shortSha } from "./lib/format";
import { enc, runPath } from "./lib/query";
import type { InboxPage, Workspace } from "./lib/types";
import { Icon, type IconName } from "./ui/icons";
import { setPrefs, usePrefs } from "./lib/prefs";

export const NAV: {
  group: string;
  items: { to: string; label: string; icon: IconName; end?: boolean }[];
}[] = [
  {
    group: "Work",
    items: [
      { to: "/", label: "Overview", icon: "home", end: true },
      { to: "/inbox", label: "Inbox", icon: "inbox" },
      { to: "/repositories", label: "Repositories", icon: "repo" },
      { to: "/scans", label: "Scans", icon: "scan" },
      { to: "/pull-requests", label: "Pull requests", icon: "pr" },
      { to: "/activity", label: "Activity", icon: "activity" },
    ],
  },
  {
    group: "Analysis",
    items: [
      { to: "/agents", label: "Agent Studio", icon: "agent" },
      { to: "/intelligence", label: "Intelligence", icon: "intel" },
      { to: "/dependencies", label: "Dependencies", icon: "deps" },
      { to: "/research", label: "Research", icon: "research" },
    ],
  },
  {
    group: "Governance",
    items: [
      { to: "/reports", label: "Reports & ASVS", icon: "report" },
      { to: "/integrations", label: "Integrations", icon: "plug" },
      { to: "/policy", label: "Release & policy", icon: "policy" },
      { to: "/settings", label: "Settings", icon: "settings", end: true },
      { to: "/account", label: "Account", icon: "user" },
    ],
  },
];

export function useTitle(title: string | undefined) {
  useEffect(() => {
    if (title) document.title = `${title} · Security workspace`;
  }, [title]);
}

function RunContext({ run }: { run: string }) {
  const [ws, setWs] = useState<Workspace>();
  useEffect(() => {
    let live = true;
    setWs(undefined);
    loadWorkspace(run).then(
      (w) => live && setWs(w),
      () => undefined,
    );
    return () => {
      live = false;
    };
  }, [run]);
  return (
    <div className="context-chips" aria-label="Current context">
      <span className="chip-ctx">
        <Icon name="repo" size={13} />
        {ws ? ws.repo : "Repository"}
      </span>
      <span className="chip-ctx mono">
        <Icon name="commit" size={13} />
        {ws ? shortSha(ws.commit, 10) : "revision"}
      </span>
      <Link className="chip-ctx mono" to={runPath(run)} title={`Run ${run}`}>
        <Icon name="scan" size={13} />
        run {run.slice(0, 8)}
      </Link>
    </div>
  );
}

export function initials(name: string): string {
  const parts = name.split(/[^A-Za-z0-9]+/).filter(Boolean);
  return ((parts[0]?.[0] || "?") + (parts[1]?.[0] || "")).toUpperCase();
}

function Account() {
  const { done, value } = useIdentity();
  if (!done)
    return <span className="account muted small">Checking account…</span>;
  if (!value)
    return (
      <Link
        className="account"
        to="/settings"
        title="The server did not confirm the account"
      >
        <Icon name="user" size={14} /> Account unconfirmed
      </Link>
    );
  return (
    <Link className="account" to="/settings">
      <span className="avatar" aria-hidden="true">
        {initials(value.user)}
      </span>
      <span>{value.user}</span>
      <span className="role">{value.canReview ? "Reviewer" : "Viewer"}</span>
    </Link>
  );
}

function Palette({ open, onClose }: { open: boolean; onClose: () => void }) {
  const dialog = useRef<HTMLDialogElement>(null);
  const navigate = useNavigate();
  const [q, setQ] = useState("");
  const runs = useAllRuns();
  useEffect(() => {
    const d = dialog.current;
    if (!d) return;
    if (open && !d.open) d.showModal();
    if (!open && d.open) d.close();
  }, [open]);
  const entries = useMemo(() => {
    const term = q.trim().toLowerCase();
    const pages = NAV.flatMap((g) =>
      g.items.map((i) => ({ to: i.to, label: i.label, hint: g.group })),
    );
    const scans = (runs.data?.runs || []).slice(0, 50).map((r) => ({
      to: runPath(r.id),
      label: `${r.repo} · ${r.title}`,
      hint: `run ${r.id.slice(0, 8)} · ${shortSha(r.commit)}`,
    }));
    const all = [...pages, ...scans].filter(
      (e) => !term || (e.label + " " + e.hint).toLowerCase().includes(term),
    );
    if (/^[0-9a-f]{24}$/.test(term) && !all.some((e) => e.to === runPath(term)))
      all.unshift({
        to: runPath(term),
        label: `Open run ${term}`,
        hint: "Run ID",
      });
    return all.slice(0, 12);
  }, [q, runs.data]);
  function go(to: string) {
    onClose();
    setQ("");
    navigate(to);
  }
  function keys(e: ReactKeyboardEvent<HTMLDivElement>) {
    if (!["ArrowDown", "ArrowUp"].includes(e.key)) return;
    e.preventDefault();
    const items = Array.from(
      e.currentTarget.querySelectorAll<HTMLElement>("input, [data-entry]"),
    );
    const i = items.indexOf(document.activeElement as HTMLElement);
    items[
      Math.max(
        0,
        Math.min(items.length - 1, i + (e.key === "ArrowDown" ? 1 : -1)),
      )
    ]?.focus();
  }
  return (
    <dialog
      ref={dialog}
      className="palette"
      onClose={onClose}
      aria-label="Go to"
    >
      <div onKeyDown={keys}>
        <label className="palette-input">
          <Icon name="search" />
          <span className="sr-only">Find a page or scan</span>
          <input
            autoFocus
            value={q}
            onChange={(e) => setQ(e.target.value)}
            placeholder="Find a page, repository or run ID"
            onKeyDown={(e) =>
              e.key === "Enter" && entries[0] && go(entries[0].to)
            }
          />
        </label>
        <ul className="palette-list">
          {entries.map((e) => (
            <li key={e.to + e.label}>
              <button type="button" data-entry onClick={() => go(e.to)}>
                <span>{e.label}</span>
                <small>{e.hint}</small>
              </button>
            </li>
          ))}
          {!entries.length && (
            <li className="muted small palette-empty">
              No page or loaded scan matches.
            </li>
          )}
        </ul>
        <p className="palette-foot small muted">
          Navigation only. <kbd>↑</kbd> <kbd>↓</kbd> move, <kbd>Enter</kbd>{" "}
          opens, <kbd>Esc</kbd> closes.
        </p>
      </div>
    </dialog>
  );
}

/** Live count of open investigations (inbox total with status=open). */
function OpenCount() {
  const location = useLocation();
  const res = useResource<InboxPage>(
    "/api/workspace/inbox/all?limit=1&status=open#" + location.key,
  );
  if (!res.data?.total) return null;
  return (
    <span className="nav-count" title="Open investigations">
      {res.data.total}
      <span className="sr-only"> open</span>
    </span>
  );
}

function ThemeToggle() {
  const { theme } = usePrefs();
  const next = theme === "dark" ? "light" : "dark";
  return (
    <button
      type="button"
      className="theme-toggle"
      aria-label={`Switch to ${next} theme`}
      title={`Switch to ${next} theme`}
      onClick={() => setPrefs({ theme: next })}
    >
      <Icon name={theme === "dark" ? "sun" : "moon"} size={15} />
    </button>
  );
}

export function Shell() {
  const location = useLocation();
  const [palette, setPalette] = useState(false);
  const [menu, setMenu] = useState(false);
  const runMatch = useMatch("/runs/:run/*");
  const run = runMatch?.params.run;
  useEffect(() => setMenu(false), [location.pathname]);
  useEffect(() => {
    function onKey(e: KeyboardEvent) {
      const target = e.target as HTMLElement;
      const typing = target.closest(
        "input, textarea, select, [contenteditable]",
      );
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setPalette(true);
      } else if (e.key === "/" && !typing) {
        const search =
          document.querySelector<HTMLInputElement>("[data-page-search]");
        if (search) {
          e.preventDefault();
          search.focus();
        }
      }
    }
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);
  return (
    <div className={"shell" + (menu ? " menu-open" : "")}>
      <a className="skip" href="#content">
        Skip to content
      </a>
      <aside className="sidebar" aria-label="Workspace">
        <div className="brand">
          <span className="brand-mark" aria-hidden="true">
            §
          </span>
          <span className="brand-text">
            Security workspace
            <small>Evidence-first review</small>
          </span>
        </div>
        <nav aria-label="Primary">
          {NAV.map((g) => (
            <div className="nav-group" key={g.group}>
              <span className="nav-label">{g.group}</span>
              {g.items.map((i) => (
                <NavLink key={i.to} to={i.to} end={i.end}>
                  <Icon name={i.icon} />
                  <span>{i.label}</span>
                  {i.to === "/inbox" && <OpenCount />}
                </NavLink>
              ))}
            </div>
          ))}
        </nav>
        <div className="sidebar-foot">
          <a href="/workspace" className="classic">
            Classic workspace
          </a>
          <span className="small muted">Fallback interface, same data</span>
        </div>
      </aside>
      <div className="main">
        <header className="topbar">
          <button
            type="button"
            className="menu-button"
            aria-expanded={menu}
            aria-label={menu ? "Close navigation" : "Open navigation"}
            onClick={() => setMenu((m) => !m)}
          >
            <Icon name="layers" />
          </button>
          {run ? (
            <RunContext run={run} />
          ) : (
            <span className="context-empty small muted">
              All authorized repositories
            </span>
          )}
          <div className="topbar-end">
            <NavLink
              to="/audits/new"
              className="button primary new-audit"
              aria-label="New audit"
            >
              <Icon name="scan" size={14} />
              <span>New audit</span>
            </NavLink>
            <button
              type="button"
              className="goto"
              onClick={() => setPalette(true)}
            >
              <Icon name="search" size={14} />
              <span>Go to…</span>
              <kbd>⌘K</kbd>
            </button>
            <ThemeToggle />
            <Account />
          </div>
        </header>
        <main id="content" tabIndex={-1}>
          <Outlet />
        </main>
      </div>
      <button
        type="button"
        className="scrim"
        aria-hidden="true"
        tabIndex={-1}
        onClick={() => setMenu(false)}
      />
      <Palette open={palette} onClose={() => setPalette(false)} />
    </div>
  );
}

export function NotFound() {
  useTitle("Page unavailable");
  return (
    <div className="page">
      <h1>Page unavailable</h1>
      <p className="lede">
        This address does not match a workspace page.{" "}
        <Link to="/inbox">Open the inbox</Link> or use <kbd>⌘K</kbd>.
      </p>
    </div>
  );
}

export const runLink = (run: string) => "/runs/" + enc(run);
