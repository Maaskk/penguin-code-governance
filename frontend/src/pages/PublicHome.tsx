import { Evidence } from "./Evidence";
import { useRef, useState, type KeyboardEvent } from "react";
import { Icon, type IconName } from "../ui/icons";
import { useTitle } from "../Shell";

const SIGN_IN = "/workspace/app/overview";
const SIGN_UP = "/workspace/app/sign-up";

const stages: {
  name: string;
  icon: IconName;
  headline: string;
  description: string;
  rows: [string, string][];
}[] = [
  {
    name: "Collect",
    icon: "scan",
    headline: "Scan an approved revision pair.",
    description:
      "Preview which scanners can run, confirm scope, and save their receipts.",
    rows: [
      ["Scope", "Approved repository revisions"],
      ["Scanners", "PMD + Semgrep"],
      ["Evidence", "Tool versions and execution receipts"],
    ],
  },
  {
    name: "Correlate",
    icon: "layers",
    headline: "Group related observations.",
    description:
      "Compare scanner claims about the same code while preserving each tool’s original result.",
    rows: [
      ["Inputs", "Scanner observations"],
      ["Comparison", "Source location and rule"],
      ["Output", "Cases for reviewer triage"],
    ],
  },
  {
    name: "Investigate",
    icon: "search",
    headline: "Open the code behind a finding.",
    description:
      "Read the line at the scanned revision, compare severities, and inspect the evidence for the case.",
    rows: [
      ["Source", "Exact revision and reported line"],
      ["Evidence", "Original scanner claim"],
      ["Review", "Severity and supporting context"],
    ],
  },
  {
    name: "Report",
    icon: "report",
    headline: "Record the review decision.",
    description:
      "Keep the decision, coverage and audit trace together so another reviewer can follow your reasoning.",
    rows: [
      ["Decision", "Recorded by a reviewer"],
      ["Coverage", "Per-scanner status"],
      ["Audit trail", "Four inspectable checkpoints"],
    ],
  },
];

const coverage = [
  {
    icon: "scan",
    title: "Code scanning",
    body: "Run PMD and Semgrep together on approved Java revisions. Use Bandit on approved Python revisions.",
  },
  {
    icon: "deps",
    title: "Supply chain",
    body: "Inspect saved CodeQL and SBOM results, plus project records from Dependency-Track.",
  },
  {
    icon: "policy",
    title: "Evidence and decisions",
    body: "Inspect audit receipts and verified source. Publish approved findings to DefectDojo.",
  },
] satisfies { icon: IconName; title: string; body: string }[];

export function PublicHome() {
  const compare = new URLSearchParams(location.search).has("compare");
  useTitle(compare ? "Compare reports" : "Penguin AppSec");
  if (compare) return <Evidence />;
  return (
    <div className="public-home">
      <a className="skip" href="#public-content">
        Skip to content
      </a>
      <header className="public-header">
        <Brand />
        <nav className="public-nav" aria-label="Main navigation">
          <a href="#how-it-works" className="public-text-link">
            Workflow
          </a>
          <a href="#coverage" className="public-text-link">
            Coverage
          </a>
          <a className="public-nav-signin" href={SIGN_IN}>
            Sign in
          </a>
          <a className="public-nav-signup" href={SIGN_UP}>
            Sign up
          </a>
        </nav>
      </header>
      <main id="public-content">
        <section className="public-hero" aria-labelledby="public-title">
          <div className="public-hero-copy">
            <p className="public-kicker">Application security review</p>
            <h1 id="public-title">
              Scan code.
              <br />
              <em>Follow the evidence.</em>
            </h1>
            <p className="public-lede">
              Review a project folder, compare scanner reports and export your
              decision with the supporting evidence.
            </p>
            <div className="public-actions">
              <a className="public-button public-primary" href={SIGN_IN}>
                Open workspace <Icon name="chevron" size={17} />
              </a>
              <a
                className="public-button public-secondary"
                href="/workspace/app/repositories"
              >
                Start audit
              </a>
              <a className="public-button public-secondary" href="/?compare">
                Compare SARIF files
              </a>
            </div>
            <p className="public-access-note">
              <Icon name="lock" size={14} /> Private workspace
            </p>
          </div>
          <WorkflowPreview />
        </section>

        <section
          id="coverage"
          className="public-coverage"
          aria-labelledby="public-coverage-title"
        >
          <div className="public-section-heading">
            <h2 id="public-coverage-title">Inspect what ran.</h2>
            <p>
              See scanner coverage, execution receipts, and review decisions on
              the same revision.
            </p>
          </div>
          <ul className="public-coverage-grid">
            {coverage.map(({ icon, title, body }) => (
              <li key={title}>
                <span className="public-feature-icon">
                  <Icon name={icon} size={22} />
                </span>
                <h3>{title}</h3>
                <p>{body}</p>
              </li>
            ))}
          </ul>
        </section>
      </main>
      <footer className="public-footer">
        <Brand />
        <nav aria-label="Account links">
          <a href={SIGN_IN}>Sign in</a>
          <a href={SIGN_UP}>Sign up</a>
        </nav>
      </footer>
    </div>
  );
}

function Brand() {
  return (
    <a className="public-brand" href="/" aria-label="Penguin AppSec home">
      <span aria-hidden="true">§</span>Penguin AppSec
    </a>
  );
}

function WorkflowPreview() {
  const [active, setActive] = useState(0);
  const tabs = useRef<(HTMLButtonElement | null)[]>([]);
  function navigate(event: KeyboardEvent<HTMLButtonElement>, index: number) {
    const last = stages.length - 1;
    const next =
      event.key === "ArrowRight"
        ? (index + 1) % stages.length
        : event.key === "ArrowLeft"
          ? (index + last) % stages.length
          : event.key === "Home"
            ? 0
            : event.key === "End"
              ? last
              : undefined;
    if (next === undefined) return;
    event.preventDefault();
    setActive(next);
    tabs.current[next]?.focus();
  }
  return (
    <section
      className="public-demo"
      id="how-it-works"
      aria-labelledby="public-demo-title"
    >
      <div className="public-demo-bar">
        <Icon name="activity" size={18} />
        <h2 id="public-demo-title">Audit workflow</h2>
        <span>Interactive preview</span>
      </div>
      <div
        className="public-demo-tabs"
        role="tablist"
        aria-label="Audit stages"
      >
        {stages.map((stage, index) => (
          <button
            key={stage.name}
            type="button"
            role="tab"
            id={`public-stage-tab-${index}`}
            aria-controls={`public-stage-panel-${index}`}
            aria-selected={active === index}
            tabIndex={active === index ? 0 : -1}
            ref={(el) => {
              tabs.current[index] = el;
            }}
            onKeyDown={(event) => navigate(event, index)}
            onClick={() => setActive(index)}
          >
            <Icon name={stage.icon} size={15} />
            {stage.name}
          </button>
        ))}
      </div>
      {stages.map((stage, index) => (
        <div
          key={stage.name}
          className="public-demo-panel"
          role="tabpanel"
          id={`public-stage-panel-${index}`}
          aria-labelledby={`public-stage-tab-${index}`}
          hidden={active !== index}
          tabIndex={0}
        >
          <h3>{stage.headline}</h3>
          <p>{stage.description}</p>
          <dl>
            {stage.rows.map(([term, description]) => (
              <div key={term}>
                <dt>{term}</dt>
                <dd>{description}</dd>
              </div>
            ))}
          </dl>
        </div>
      ))}
    </section>
  );
}
