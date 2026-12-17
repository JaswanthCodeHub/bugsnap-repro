# BugSnap Repro Roadmap

## December 2026 verification follow-up

- [x] Bounded, normal Docker Desktop auto-start and explicit named-pipe permission diagnosis
- [x] Literal and URL-encoded example password rejection at the shared test URL boundary
- [x] Real OSV lowercase GHSA identifier normalization with regression assertions
- [x] Wait for rendered finding filters before UI interaction in integration tests
- [ ] Apply this follow-up from a session allowed to edit the original E: checkout
- [ ] Verify dedicated Docker/PostgreSQL tests once named-pipe access permits credential recovery

## Permanent local test configuration follow-up

- [x] Module-relative automatic .env.test.local loading with strict URL safety and CI precedence
- [x] Repeatable Docker test preparation with private credential recovery and cluster verification
- [x] Fresh-process environment/configuration regression tests
- [x] Unquoted environment-credential detection without source/secret persistence
- [ ] Apply follow-up changes in the original checkout from a session permitted to write E:
- [ ] Run the dedicated PostgreSQL 17 test service and migrations when Docker access is available
- [ ] Complete live GitHub scanning and runtime browser checks when network/localhost access permits

## Repository intelligence vertical slice

- [x] Public GitHub repository connection and project-scoped metadata
- [x] Durable scan queue, bounded immutable-commit retrieval and scan history
- [x] Deterministic source checks and credential-safe detection evidence
- [x] OSV checks for exact supported dependency versions
- [x] Dashboard repository, scan, finding and history screens
- [x] Reviewed, idempotent finding-to-report conversion
- [x] Optional AI contract with explicit unconfigured state
- [ ] Verify Docker/PostgreSQL 17 migration rollout and live upstream scanning in an unrestricted environment
- [ ] Broaden parsers, rule coverage and dependency advisory severity/fix metadata
- [ ] Scan comparison, dedicated worker observability and commercial usage ledger
- [ ] Runtime AI provider, GitHub App authorization and isolated build/test sandbox

This roadmap describes intended work. It is not a promise that every item or date will ship.

## Phase 1 — Foundation

- [ ] TypeScript monorepo and workspace tooling
- [ ] React dashboard application
- [ ] Fastify API application
- [ ] Shared contracts and validation
- [ ] PostgreSQL and Prisma integration
- [ ] Local Docker Compose environment
- [ ] CI for lint, type checks, tests, and builds

## Phase 2 — Reports

- [ ] Authentication and workspace membership
- [ ] Projects and project ingestion credentials
- [ ] Bug report ingestion API
- [ ] Report list and detail views
- [ ] Status updates and comments

## Phase 3 — Browser widget

- [ ] Embeddable reporting widget
- [ ] Screenshot capture
- [ ] Annotation editor
- [ ] Explicit privacy/redaction controls
- [ ] Upload validation and private storage

## Phase 4 — Diagnostics and reproduction

- [ ] Configurable browser event timeline
- [ ] Console error collection
- [ ] Network failure metadata
- [ ] Sensitive-data filtering
- [ ] Playwright test draft generation
- [ ] Manual editing and export

## Phase 5 — Integrations

- [ ] GitHub App or OAuth integration
- [ ] Create GitHub Issues from reports
- [ ] Webhooks and integration error handling

## Phase 6 — Release readiness

- [ ] Unit, integration, and end-to-end tests
- [ ] Threat model and security review
- [ ] Accessibility review
- [ ] Self-hosting documentation
- [ ] Stable release process
# Phase 2 implementation

Contextual credential handling, AST call checks, canonical finding identities, review classifications, audited suppression/rule settings, optional provider explanations, illustrative remediation, reviewed report conversion, assignment/notes, coverage-aware comparison and Overview analytics are implemented in the Phase 2 working copy. Verification and original-checkout application must be reported separately; live AI remains optional configuration.

Next: deploy the approved durable session revocation migration to development/production PostgreSQL (`prisma7.config.ts`), complete optional live AI / disposable GitHub PR write checks if credentials are provisioned, and run shared multi-instance rate-limit quota coordination for multi-replica deployments.

## Phase 13 — Autonomous QA, Concurrency Hardening & Release Readiness

- Fixed Phase 12 fix-verification `RepeatableRead` snapshot isolation and deterministic `orderBy` tie-breakers across workspaces, members, projects, bug reports, scans, findings, and audits.
- Fixed dashboard JSDOM click-race timing and repository disconnect confirmation modal state cleanup (`Repositories.tsx`).
- Added activity-gated sliding session renewal (`POST /auth/refresh`) with CSRF rotation, hard login lifetime ceiling (`SESSION_MAX_LIFETIME_SECONDS`), multi-tab sync (`BroadcastChannel`), and configurable API rate limiting (`API_RATE_LIMIT_MAX`, default `300/min`).
- Implemented durable PostgreSQL-backed token revocation (`RevokedToken` additive migration `20261208191500_durable_session_revocation`, `apps/api/src/revocation.ts`) shared across API restarts and replicas, atomic concurrent refresh exclusion, fail-closed revocation checks, and bounded expired-record pruning; deployed and verified against `bugsnap_test` without modifying development `bugsnap`.
- Executed real headless Chromium verification (`apps/dashboard/test/real-browser-qa.mjs`) against the single local API server (`bugsnap_test`) and Vite dashboard (`10/10` scenarios PASS, zero console/page/unexpected network errors, zero responsive horizontal overflow).
- Documented production hardening, release commands, and development DB migration instructions in [docs/phase13-release-readiness.md](docs/phase13-release-readiness.md).
