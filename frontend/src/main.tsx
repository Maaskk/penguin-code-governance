import { createRoot } from "react-dom/client";
import { useEffect, useRef, useState } from "react";
import {
  BrowserRouter,
  Routes,
  Route,
  NavLink,
  Link,
  useLocation,
  Navigate,
  useNavigate,
} from "react-router-dom";
import { Queue } from "./Queue";
import { Room } from "./Room";
import { Catalog, RunView, Activity } from "./Runs";
import { classicDestination } from "./links";
import { Repositories, Settings } from "./Repositories";
import { ContextSelector } from "./ContextSelector";
import "./style.css";
const nav = [
  ["/", "Investigations", "work"],
  ["/activity", "Review activity", "activity"],
  ["/repositories", "Repositories", "repo"],
  ["/scans", "Scan history", "scan"],
  ["/settings", "Workspace access", "settings"],
] as const;

function NavIcon({ kind }: { kind: string }) {
  const paths: Record<string, string> = {
    work: "M3 6h18v14H3z M3 6l4-3h10l4 3 M8 13h8 M12 9v8",
    activity: "M3 12h4l3-7 4 14 3-7h4",
    repo: "M5 4h14v16H5z M8 4v16 M11 8h5 M11 12h5",
    scan: "M4 4h6 M4 4v6 M20 4h-6 M20 4v6 M4 20h6 M4 20v-6 M20 20h-6 M20 20v-6 M7 12h10",
    settings: "M12 3l2 3 4 1 2 4-2 4-4 1-2 5-2-5-4-1-2-4 2-4 4-1z M10 11a2 2 0 1 0 4 0 2 2 0 1 0-4 0",
  };
  return (
    <svg aria-hidden="true" viewBox="0 0 24 24" fill="none" stroke="currentColor"
      strokeWidth="1.5" strokeLinecap="round" strokeLinejoin="round">
      <path d={paths[kind] || paths.work} />
    </svg>
  );
}
function Shell() {
  const [search, setSearch] = useState("");
  const dialog = useRef<HTMLDialogElement>(null);
  const location = useLocation(),
    navigate = useNavigate();
  useEffect(() => {
    function shortcut(e: KeyboardEvent) {
      if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        dialog.current?.showModal();
      }
    }
    window.addEventListener("keydown", shortcut);
    return () => window.removeEventListener("keydown", shortcut);
  }, []);
  useEffect(() => {
    document.title =
      (document.querySelector("h1")?.textContent || "Investigations") +
      " · Engineering workspace";
  }, [location]);
  const destination =
    location.pathname === "/"
      ? classicDestination(location.search, location.hash)
      : undefined;
  if (destination && (destination !== "/" || location.hash))
    return <Navigate replace to={destination} />;
  return (
    <div className="shell">
      <a className="skip" href="#content">
        Skip to content
      </a>
      <aside>
        <div className="brand">
          <span className="brand-mark" aria-hidden="true">
            <svg viewBox="0 0 32 32" fill="none">
              <path d="M16 3 28 10v12l-12 7L4 22V10z" stroke="currentColor" strokeWidth="1.8"/>
              <path d="m10 16 4 4 8-9" stroke="currentColor" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round"/>
            </svg>
          </span>
          <span>Security workspace<small>Code &amp; evidence</small></span>
        </div>
        <nav aria-label="Workspace navigation">
          <small className="nav-section">Review</small>
          {nav.slice(0, 2).map(([to, text, kind]) => (
            <NavLink key={to} end to={to}><NavIcon kind={kind}/><span>{text}</span></NavLink>
          ))}
          <small className="nav-section">Engineering</small>
          {nav.slice(2, 4).map(([to, text, kind]) => (
            <NavLink key={to} end to={to}><NavIcon kind={kind}/><span>{text}</span></NavLink>
          ))}
          <small className="nav-section">Administration</small>
          {nav.slice(4).map(([to, text, kind]) => (
            <NavLink key={to} end to={to}><NavIcon kind={kind}/><span>{text}</span></NavLink>
          ))}
        </nav>
        <a className="legacy" href="/workspace/classic">
          Classic workspace ↗
        </a>
      </aside>
      <main id="content">
        <div className="bar">
          <Link className="workspace-home" to="/">Security operations</Link>
          <ContextSelector />
          <button onClick={() => dialog.current?.showModal()}>
            Go to… <kbd>Ctrl K</kbd>
          </button>
        </div>
        <div className="body">
          <Routes>
            <Route path="/" element={<Queue />} />
            <Route path="/repositories" element={<Repositories />} />
            <Route path="/scans" element={<Catalog />} />
            <Route path="/settings" element={<Settings />} />
            <Route path="/activity" element={<Activity />} />
            <Route path="/runs/:run" element={<RunView />} />
            <Route path="/runs/:run/cases/:id" element={<Room />} />
            <Route
              path="*"
              element={
                <p>
                  Page unavailable. <Link to="/">Open inbox</Link>
                </p>
              }
            />
          </Routes>
        </div>
      </main>
      <dialog
        ref={dialog}
        onClose={() => setSearch("")}
        aria-label="Go to workspace page"
      >
        <h2>Go to workspace page</h2>
        <label>
          Find a page
          <input
            autoFocus
            type="search"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
          />
        </label>
        {nav
          .filter(([, name]) =>
            name.toLowerCase().includes(search.toLowerCase()),
          )
          .map(([to, name]) => (
            <button
              key={to}
              onClick={() => {
                dialog.current?.close();
                navigate(to);
              }}
            >
              {name}
            </button>
          ))}
        <button onClick={() => dialog.current?.close()}>Close</button>
      </dialog>
    </div>
  );
}
createRoot(document.getElementById("root")!).render(
  <BrowserRouter basename="/workspace/app">
    <Shell />
  </BrowserRouter>,
);
