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
    name: "Choose",
    icon: "repo",
    headline: "Start with your own project.",
    description:
      "Paste a public GitHub URL. For private code, choose a local folder or import existing reports.",
    rows: [
      ["Public", "GitHub link"],
      ["Private", "Folder on your computer"],
      ["Tool reports", "Two SARIF files"],
    ],
  },
  {
    name: "Check",
    icon: "scan",
    headline: "See what the tools actually checked.",
    description:
      "File checks look for project structure. Imported results show what your analyzers reported. The Java exercise runs two tools on a fixed example.",
    rows: [
      ["Project", "Files and setup"],
      ["Reports", "Locations and severity"],
      ["Live Java", "Semgrep and CodeQL"],
    ],
  },
  {
    name: "Review",
    icon: "agent",
    headline: "Follow the AI recommendations.",
    description:
      "Qwen reviews structured evidence in four steps. Check its suggestion against the original results before deciding.",
    rows: [
      ["Project", "Which check needs attention?"],
      ["Reports", "Where do tools disagree?"],
      ["Your role", "Verify the evidence"],
    ],
  },
  {
    name: "Decide",
    icon: "report",
    headline: "Save a decision you can explain.",
    description:
      "If evidence is missing, request it. Record what you verified, then export a copy before leaving.",
    rows: [
      ["Decision", "Your choice"],
      ["Notes", "Evidence and open questions"],
      ["Download", "JSON review"],
    ],
  },
];
const coverage = [
  {
    icon: "repo",
    title: "Review my project",
    body: "Check a public repository or a local folder for signs of tests, automation, documentation and dependency files. Project code stays unexecuted.",
  },
  {
    icon: "layers",
    title: "Compare my tool reports",
    body: "Choose two SARIF reports from different tools on the same revision. Review each disagreement with Qwen.",
  },
  {
    icon: "scan",
    title: "Try the Java exercise",
    body: "Run Semgrep and CodeQL on the included Java example. Follow four AI decisions, then make your own.",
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
            How it works
          </a>
          <a href="#coverage" className="public-text-link">
            Coverage
          </a>
          <a className="public-text-link" href="/?compare">
            Compare reports
          </a>
          <a className="public-nav-signin" href={SIGN_IN}>
            Sign in
          </a>
          <a className="public-nav-signup" href={SIGN_UP}>
            Create account
          </a>
        </nav>
      </header>
      <main id="public-content">
        <section className="public-hero" aria-labelledby="public-title">
          <div className="public-hero-copy">
            <p className="public-kicker">Application security review</p>
            <h1 id="public-title">
              Review your code
              <br />
              <em>step by step.</em>
            </h1>
            <p className="public-lede">
              Start with a project or two tool reports. See what was checked,
              what the AI recommends and what still needs your judgment.
            </p>
            <div className="public-actions">
              <a
                className="public-button public-primary"
                href="/workspace/app/repositories"
              >
                Review my project <Icon name="chevron" size={17} />
              </a>
              <a
                className="public-button public-secondary"
                href="/workspace/app/agents?audit=1&mode=import"
              >
                <Icon name="layers" size={17} /> Compare reports
              </a>
            </div>
            <p className="public-access-note">
              <Icon name="lock" size={14} /> Report files stay in your browser.
              AI uses selected details.
            </p>
          </div>
        </section>
        <div className="public-process">
          <div className="workflow-description">
            <p className="public-kicker">Review process</p>
            <h2>How Penguin works</h2>
            <p>
              Choose a stage to see what Penguin records and where your decision
              comes in.
            </p>
            <a className="public-workspace-link" href={SIGN_IN}>
              Open workspace <Icon name="chevron" size={17} />
            </a>
          </div>
          <WorkflowPreview />
        </div>

        <section
          id="coverage"
          className="public-coverage"
          aria-labelledby="public-coverage-title"
        >
          <div className="public-section-heading">
            <h2 id="public-coverage-title">What you can review</h2>
            <p>
              Follow the same revision from the original tool results to the
              final report.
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
      <span aria-hidden="true">
        <Icon name="policy" size={22} />
      </span>
      Penguin AppSec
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
