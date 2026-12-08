---
name: penguin-product-design
description: Redesign and visually validate the authenticated AppSec workspace, including investigation, scan, vulnerability, agent, and governance views without changing evidence semantics.
---

# AppSec product design

Read docs/design/PRODUCT_DESIGN.md before editing. Treat the current React app and authenticated API as the functional foundation. Work in an isolated branch or worktree. Never replace a working route with a static mock, seed invented findings, change decision semantics, hide coverage failures, expose keys, or bypass authorization. Use public fixtures only for browser tests, labelled as such. Never send private source or screenshots to external design tools.

1. Inspect the target route, its actual DTO, available data, keyboard interaction, failure states, and existing screenshots. Choose the primary user decision and establish hierarchy. Do not start with a grid of generic cards.
2. Apply the shared tokens, compact typography, icon vocabulary and semantic status colors. Keep file paths, IDs, revisions, and hashes legible. Evidence takes precedence over decoration. Preserve accessible names and keyboard focus. Responsive layout must work at 1440, 1024, and 390 pixels.
3. Implement in the existing React stack, reuse Monaco, and preserve server authorization and optimistic version checks. Prefer local SVG icons and CSS over new dependencies. Do not add network fonts, animation packages, or third-party CDN calls just for aesthetics.
4. Run formatting, typecheck, production build, existing browser tests, keyboard navigation, and axe. Capture real authenticated fixture renders for loaded evidence, unavailable evidence, inbox, Agent Studio, and mobile. Inspect the screenshots yourself; fix hierarchy, overflow, contrast and spacing. Compare actual screenshots with prior screenshots; never accept purely because the build passes.
5. Document data/API gaps separately. A proposed screen is not shipped just because a route or visual sample exists. Do not deploy or merge main without team acceptance.

Inspiration (not source code dependencies): Leonxlnx/taste-skill for art direction and browser iteration; Anthropic frontend-design for deliberate typography and composition; Linear for compact work queues; GitHub Code Scanning and Sentry for evidence/context; DefectDojo for lifecycle. Adapt landing-page advice to dense operational software. Avoid generic hero sections, excessive rounded cards, decorative gradients, fake glowing charts, and animated indicators not backed by events.
