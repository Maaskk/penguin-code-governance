import { Arbitration } from "./pages/Arbitration";
import { StrictMode } from "react";
import { createRoot } from "react-dom/client";
import {
  BrowserRouter,
  Navigate,
  Route,
  Routes,
  useLocation,
} from "react-router-dom";
import { classicDestination } from "./links";
import { applyPrefs } from "./lib/prefs";
import { NotFound, Shell } from "./Shell";
import { Home } from "./pages/Home";
import { PublicHome } from "./pages/PublicHome";
import { Inbox } from "./pages/Inbox";
import { Investigation } from "./pages/Investigation";
import { Repositories, RepositoryDetail } from "./pages/Repositories";
import { Scans } from "./pages/Scans";
import { Run } from "./pages/Run";
import { Job } from "./pages/Job";
import { Activity } from "./pages/Activity";
import { PullRequests, PullRequestDetail } from "./pages/PullRequests";
import { Agents } from "./pages/Agents";
import { Intelligence } from "./pages/Intelligence";
import { Dependencies } from "./pages/Dependencies";
import { Policy, Reports, Research } from "./pages/Governance";
import { IntegrationCenter, ToolDetail } from "./pages/IntegrationCenter";
import { HostedRuns } from "./pages/HostedRuns";
import { NewAudit } from "./pages/NewAudit";
import { Account, Team } from "./pages/Account";
import {
  AcceptInvite,
  ForgotPassword,
  Login,
  ResetPassword,
  SignUp,
} from "./pages/Auth";
import "./ui/ops.css";
import { Settings } from "./pages/Settings";
import "@fontsource/ibm-plex-sans/400.css";
import "@fontsource/ibm-plex-sans/500.css";
import "@fontsource/ibm-plex-sans/600.css";
import "@fontsource/ibm-plex-mono/400.css";
import "@fontsource/ibm-plex-mono/500.css";
import "./style.css";
import "./ui/showcase.css";
import "./ui/review-refresh.css";
import "./pages/public-home.css";
import "./pages/access.css";
import "./pages/polar.css";

/** Classic-workspace bookmarks (/?run=…&case=…#observation-2) keep working. */
function Entry() {
  const location = useLocation();
  const destination = classicDestination(location.search, location.hash);
  if (destination) return <Navigate replace to={destination} />;
  return <Navigate replace to="/overview" />;
}

function WorkspaceApp() {
  return (
    <BrowserRouter basename="/workspace/app">
      <Routes>
        <Route path="login" element={<Login />} />
        <Route path="sign-up" element={<SignUp />} />
        <Route path="accept-invite" element={<AcceptInvite />} />
        <Route path="forgot-password" element={<ForgotPassword />} />
        <Route path="reset-password" element={<ResetPassword />} />
        <Route index element={<Entry />} />
        <Route element={<Shell />}>
          <Route path="overview" element={<Home />} />
          <Route path="inbox" element={<Inbox />} />
          <Route path="repositories" element={<Repositories />} />
          <Route
            path="repositories/:owner/:name"
            element={<RepositoryDetail />}
          />
          <Route path="scans" element={<Scans />} />
          <Route path="runs/:run" element={<Run />} />
          <Route path="runs/:run/cases/:id" element={<Investigation />} />
          <Route path="runs/:run/jobs/:job" element={<Job />} />
          <Route path="activity" element={<Activity />} />
          <Route path="pull-requests" element={<PullRequests />} />
          <Route path="pull-requests/:ident" element={<PullRequestDetail />} />

          <Route path="agents" element={<AgentPage />} />
          <Route path="intelligence" element={<Intelligence />} />
          <Route path="dependencies" element={<Dependencies />} />
          <Route path="research" element={<Research />} />
          <Route path="reports" element={<Reports />} />
          <Route path="integrations" element={<IntegrationCenter />} />
          <Route path="integrations/hosted-runs" element={<HostedRuns />} />
          <Route path="integrations/tools/:tool" element={<ToolDetail />} />
          <Route path="audits/new" element={<NewAudit />} />
          <Route path="account" element={<Account />} />
          <Route path="settings/team" element={<Team />} />
          <Route path="policy" element={<Policy />} />
          <Route path="settings" element={<Settings />} />
          <Route path="*" element={<NotFound />} />
        </Route>
      </Routes>
    </BrowserRouter>
  );
}

function AgentPage() {
  return new URLSearchParams(useLocation().search).has("audit") ? (
    <Arbitration />
  ) : (
    <Agents />
  );
}
applyPrefs();
createRoot(document.getElementById("root")!).render(
  <StrictMode>
    {window.location.pathname === "/" ? <PublicHome /> : <WorkspaceApp />}
  </StrictMode>,
);
