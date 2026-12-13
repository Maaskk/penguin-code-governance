import { useTitle } from "../Shell";

const SIGN_IN = "/workspace/app/overview";
const SIGN_UP = "/workspace/app/accept-invite";

const STAGES = [
  ["A1", "Collect", "Read scanner receipts"],
  ["A2", "Correlate", "Group exact matches"],
  ["A3", "Investigate", "Review supporting evidence"],
  ["A4", "Report", "Hand off for human review"],
] as const;

export function PublicHome() {
  useTitle("Security review, backed by evidence");

  return (
    <div className="public-home">
      <div className="public-announcement">
        <span>Approved scope. Measured evidence. Human decisions.</span>
        <a href="#how-it-works">
          Explore the workflow <span aria-hidden="true">→</span>
        </a>
      </div>
      <header className="public-header">
        <a className="public-brand" href="/" aria-label="Penguin AppSec home">
          <span className="public-brand-mark" aria-hidden="true">
            §
          </span>
          <span>Penguin AppSec</span>
        </a>
        <nav className="public-nav" aria-label="Main navigation">
          <a href="#how-it-works">Workflow</a>
          <a href="#review-principles">Why this workspace</a>
          <a className="public-nav-signin" href={SIGN_IN}>
            Sign in
          </a>
          <a className="public-nav-signup" href={SIGN_UP}>
            Sign up
          </a>
        </nav>
      </header>

      <main>
        <section className="public-hero" aria-labelledby="public-title">
          <div className="public-hero-copy">
            <span className="public-eyebrow">
              Developer security · reviewer-led
            </span>
            <h1 id="public-title">
              Secure the work.
              <br />
              <span>Stand behind every decision.</span>
            </h1>
            <p className="public-lede">
              Run bounded scans on approved revisions, follow every stage, and
              keep the evidence close to the people reviewing it.
            </p>
            <div className="public-actions">
              <a className="public-button primary" href={SIGN_UP}>
                Create an account <span aria-hidden="true">→</span>
              </a>
              <a className="public-button secondary" href="#how-it-works">
                Explore the workflow
              </a>
            </div>
            <p className="public-access-note">
              Have an invitation? Use it to activate your account.
            </p>
          </div>
          <ProductWindow />
        </section>

        <WorkflowSection />
        <PrinciplesSection />
      </main>

      <footer className="public-footer">
        <a className="public-brand" href="/">
          <span className="public-brand-mark" aria-hidden="true">
            §
          </span>
          <span>Penguin AppSec</span>
        </a>
        <p>Operator-issued access · Approved scope · Human review</p>
        <div>
          <a href={SIGN_IN}>Sign in</a>
          <a href={SIGN_UP}>Sign up</a>
        </div>
      </footer>
    </div>
  );
}

function ProductWindow() {
  return (
    <figure
      className="public-product-figure"
      aria-label="Illustrative workspace preview"
    >
      <div className="public-product-window">
        <div className="public-window-chrome">
          <span className="public-window-controls" aria-hidden="true">
            <i />
            <i />
            <i />
          </span>
          <span className="public-window-address">
            Security workspace / review trace
          </span>
          <span className="public-demo-tag">PRODUCT PREVIEW</span>
        </div>
        <div className="public-window-layout">
          <aside
            className="public-window-sidebar"
            aria-label="Illustrative workspace navigation"
          >
            <div className="public-window-brand">
              <span aria-hidden="true">§</span> Review desk
            </div>
            <span className="public-sidebar-label">WORKSPACE</span>
            <span className="public-sidebar-link active">Overview</span>
            <span className="public-sidebar-link">Scans &amp; evidence</span>
            <span className="public-sidebar-link">Agent Studio</span>
            <span className="public-sidebar-link">Integrations</span>
            <span className="public-sidebar-label public-sidebar-bottom">
              REVIEW
            </span>
            <span className="public-sidebar-link">Inbox</span>
          </aside>
          <div className="public-window-main">
            <div className="public-window-breadcrumb">
              PROJECTS <span aria-hidden="true">/</span> APPROVED SCOPE
            </div>
            <div className="public-window-title">
              <div>
                <span className="public-window-kicker">WORKSPACE OVERVIEW</span>
                <h2>Review trace</h2>
              </div>
              <span className="public-review-badge">Human review required</span>
            </div>
            <div className="public-window-summary">
              <div>
                <small>Scope</small>
                <strong>Approved revisions</strong>
              </div>
              <div>
                <small>Process</small>
                <strong>Four recorded stages</strong>
              </div>
              <div>
                <small>Decision</small>
                <strong>Reviewer-led</strong>
              </div>
            </div>
            <div className="public-window-stage-head">
              <strong>Evidence path</strong>
              <span>Illustrative flow · no scan running</span>
            </div>
            <ol className="public-window-stages">
              {STAGES.map(([code, title, detail]) => (
                <li key={code}>
                  <span className="public-window-stage-code">{code}</span>
                  <span className="public-window-stage-text">
                    <strong>{title}</strong>
                    <small>{detail}</small>
                  </span>
                  <span
                    className="public-window-stage-mark"
                    aria-hidden="true"
                  />
                </li>
              ))}
            </ol>
            <div className="public-window-note">
              Example interface only · no live data
            </div>
          </div>
        </div>
      </div>
      <figcaption>Example interface · no scan is running</figcaption>
    </figure>
  );
}

function WorkflowSection() {
  return (
    <section
      id="how-it-works"
      className="public-section"
      aria-labelledby="how-title"
    >
      <div className="public-section-heading">
        <span className="public-eyebrow">
          A clear path from scope to decision
        </span>
        <h2 id="how-title">Four stages. One traceable review.</h2>
        <p>
          Each step stays connected to the approved revision pair, so reviewers
          can see what ran, what it returned, and what still needs attention.
        </p>
      </div>
      <ol className="public-stage-grid">
        {STAGES.map(([code, title, detail]) => (
          <li key={code}>
            <span className="public-grid-code">{code}</span>
            <h3>{title}</h3>
            <p>{detail}.</p>
          </li>
        ))}
      </ol>
    </section>
  );
}

function PrinciplesSection() {
  return (
    <section
      id="review-principles"
      className="public-principles"
      aria-labelledby="principles-title"
    >
      <div className="public-principles-intro">
        <span className="public-eyebrow">
          Built for accountable security work
        </span>
        <h2 id="principles-title">
          Fast checks. Clear evidence. Human decisions.
        </h2>
      </div>
      <ul>
        <li>
          <strong>Explicit scope</strong>
          <span>
            Only approved repositories and revisions can be submitted.
          </span>
        </li>
        <li>
          <strong>Measured evidence</strong>
          <span>Receipts and stage checkpoints make coverage visible.</span>
        </li>
        <li>
          <strong>Human review</strong>
          <span>
            Reviewers record their decisions alongside the scanner evidence.
          </span>
        </li>
      </ul>
      <a className="public-button light" href={SIGN_IN}>
        Sign in to continue <span aria-hidden="true">→</span>
      </a>
    </section>
  );
}
