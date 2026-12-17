# BugSnap Repro

## Repository intelligence milestone

### Repeatable local test database

Run `pnpm test:prepare` once, and again after stopping/restarting the test service. On Windows it reuses a ready Engine or requests one normal hidden launch of an installed Docker Desktop and waits up to approximately 180 seconds. Named-pipe access denial stops immediately with an actionable error; it does not repeatedly launch Desktop, elevate, switch contexts, change permissions or reset WSL. It then verifies or starts only the dedicated PostgreSQL 17 test container on `127.0.0.1:55432`, reuses its verified private credentials, checks the TCP database/role/cluster identity and applies existing migrations. It never resets databases, removes volumes or changes the development `.env`.

The ignored root `.env.test.local` is generated privately. API tests, dashboard UI tests and `prisma.test.config.ts` automatically load it relative to the helper module, so a **new CMD or PowerShell window needs no SET commands**. An explicit CI `TEST_DATABASE_URL` takes precedence and must still pass all safety checks. `.env.test.example` contains documentation placeholders only.

```powershell
pnpm test:prepare
pnpm exec prisma migrate deploy --config prisma.test.config.ts
pnpm --filter @bugsnap/api test
pnpm --filter @bugsnap/dashboard test
pnpm build
pnpm --filter @bugsnap/dashboard test:ui
```

`pnpm test:environment` verifies fresh-process loading, missing configuration errors, CI precedence, strict URL restrictions and safe container-credential recovery without Docker or a database. Docker unavailability, an unexpected port owner, failed authentication or a mismatched cluster stops preparation before migrations. The existing `scripts/verify-day4-postgres.ps1` command now uses the same permanent configuration and leaves the test container running.

The dashboard now supports connecting public GitHub repositories, bounded static scans, secret-safe findings, OSV lookups for exact supported dependency versions, scan history and reviewed conversion to existing Bug Reports. Apply the additive migration before starting the updated API. AI generation and private GitHub App authorization are future work. See [repository intelligence](docs/repository-intelligence.md) for architecture, routes, limits, migration and run instructions.

**Privacy-first visual bug reporting and Playwright reproduction platform.**

BugSnap Repro helps development teams turn browser bug reports into actionable, reproducible test drafts. It is designed as a self-hostable, open-source developer tool.

> **Project status:** Early development. APIs, package boundaries, and features may change. Do not use with production user data until the security and privacy controls are implemented and reviewed.

## Goals

- Capture visual evidence for browser bug reports.
- Collect configurable browser diagnostics with privacy protections.
- Organize reports by project and workspace.
- Turn recorded interaction metadata into editable Playwright test drafts.
- Connect reports to GitHub Issues.
- Support local development and self-hosting.

## Repository structure

This repository is a TypeScript monorepo:

- `apps/dashboard` — React + Vite dashboard.
- `apps/api` — Fastify HTTP API.
- `packages/widget` — embeddable browser reporting SDK.
- `packages/shared` — shared types and contracts.
- `packages/playwright-generator` — reproduction test generation.
- `infra` — local infrastructure assets.

## Requirements

- Node.js (use an active LTS release).
- pnpm.
- Docker Desktop (only needed for the local PostgreSQL service).

## Local development

Clone the repository:

```bash
git clone https://github.com/JaswanthCodeHub/bugsnap-repro.git
cd bugsnap-repro
```

Install pnpm if it is not already available:

```bash
npm install --global pnpm
```

Install workspace dependencies:

```bash
pnpm install
```

Create your local environment file:

**PowerShell**
```powershell
Copy-Item .env.example .env
```

**macOS / Linux**
```bash
cp .env.example .env
```

Start the development PostgreSQL service. The API uses the database for authentication, workspaces, projects, reports and the database health check.

```bash
docker compose --env-file .env -f infra/docker-compose.yml up -d
```

Set a private JWT_SECRET of at least 32 bytes in the root .env before starting the API. Generate the Prisma client from the repository root with `pnpm exec prisma generate --config prisma7.config.ts`. For a fresh development database, apply the existing migrations with `pnpm exec prisma migrate deploy --config prisma7.config.ts`.

Start the dashboard and API:

```bash
pnpm dev
```

Local development URLs:

- Dashboard: http://127.0.0.1:5173
- API health: http://127.0.0.1:4000/health

Validate the workspace:

```bash
pnpm typecheck
pnpm build
```

The first `.env` values and PostgreSQL password are for local development only. Replace them before using any shared or deployed environment.

## Day 05 dashboard on Windows

Use Node 22.13+ and the pinned pnpm version. From the repository root install with `pnpm install --frozen-lockfile` on a fresh checkout. Keep the root development `.env` private. Its DATABASE_URL must reference your local development PostgreSQL database, its PostgreSQL settings must match the development Compose service, and JWT_SECRET must contain at least 32 bytes. Keep port 4000 for the local API. Use a fresh, dedicated development database when trying the app for the first time.

In CMD window 1, start the development database and API. Generate the client on a fresh checkout. Deploy existing migrations to the intended development database before first use.

```cmd
cd /d E:\Projects\bugsnap-repro
docker compose --env-file .env -f infra/docker-compose.yml up -d --wait
pnpm exec prisma generate --config prisma7.config.ts
pnpm exec prisma migrate deploy --config prisma7.config.ts
pnpm --filter @bugsnap/api dev
```

In CMD window 2, start the dashboard.

```cmd
cd /d E:\Projects\bugsnap-repro
pnpm --filter @bugsnap/dashboard dev
```

Open http://127.0.0.1:5173. Choose **Create an account**, create a workspace and project, then choose **New report**. Vite forwards `/api/*` requests to Fastify. Deployments serving the static build need equivalent same-origin routing. Sign-in is kept in memory and ends on reload, logout or token expiry. Members can submit reports. Owners and admins can manage reports and projects. Only owners can promote a member to admin. Overview totals are computed from the selected workspace’s projects and reports.

### Dashboard and backend verification

Run the permanent preparation command above with Docker Desktop available. Then run these from a new CMD or PowerShell terminal at the repository root; the test helper automatically loads the private root .env.test.local.

```powershell
pnpm test:environment
pnpm exec prisma migrate deploy --config prisma.test.config.ts
pnpm --filter @bugsnap/api test
pnpm --filter @bugsnap/dashboard test
pnpm typecheck
pnpm build
pnpm --filter @bugsnap/dashboard test:ui
```

The existing Windows verifier remains available: `powershell.exe -NoProfile -File .\scripts\verify-day4-postgres.ps1`. It uses the same configuration and keeps the dedicated test service running. Tests validate database bugsnap_test and role bugsnap_test on a dedicated loopback port. Missing configuration, unsafe URLs, Docker permission failures and incorrect test credentials stop verification; they are never redirected to development data.

The test Compose service currently uses tmpfs, so manually stopping it discards its disposable test contents. Run pnpm test:prepare after a restart to reapply migrations without resetting either database. Do not point tests at the development bugsnap database. CI supplies its own explicit TEST_DATABASE_URL and does not use the local private file.

The existing ignored embedded PostgreSQL harness remains a separate diagnostic fallback. Passing embedded checks does not establish Docker/PostgreSQL 17 health or live GitHub access.

## Phase 2 finding intelligence

Scanner 2.0 adds contextual placeholder handling, JavaScript/TypeScript AST checks, separate classification/confidence, stable issue identities, audited review/suppression, illustrative remediation previews, optional AI explanations, coverage-aware scan comparison, canonical Bug Reports and real Overview finding analytics. Existing history is retained; old coverage remains unknown. See [Phase 2 behavior and limitations](docs/phase2-finding-intelligence.md).

After applying the source changes, generate Prisma and deploy additive migrations to the intended development and dedicated test databases. Do not reset either database. The production API now uses the existing TypeScript parser at runtime, so install the updated API dependencies before building. Optional AI requires AI_PROVIDER (`groq` or `openai`), AI_MODEL and the matching provider API key in the local root `.env`; examples remain empty. No provider is needed for deterministic guidance.

Report conversion now requires explicit `reviewed: true`. Classification, suppression and rule changes require reasons. A manual fix is recorded for verification; only comparable rescans can assign FIXED. Previews are clearly illustrative and do not edit repositories.

## Phase 13 release readiness & session hardening

API sessions use `HttpOnly`, `SameSite=Lax` cookies with bounded sliding renewal (`POST /auth/refresh`, `SESSION_TTL_SECONDS=900` default, hard ceiling `SESSION_MAX_LIFETIME_SECONDS=28800`), CSRF token rotation (`bugsnap_csrf` / `x-csrf-token`), and durable PostgreSQL-backed token revocation (`RevokedToken`) with atomic refresh concurrency protection and bounded expired-record cleanup. Global API fallback rate limiting defaults to `API_RATE_LIMIT_MAX=300` requests per minute while preserving strict per-route auth (`5/15m`), refresh (`30/15m`), and scan (`5/1m`) quotas. See [Phase 13 release readiness](docs/phase13-release-readiness.md) for deployment prerequisites, real-browser QA usage, and the development database migration commands.

## Planned technology

TypeScript, React, Vite, Fastify, PostgreSQL, Prisma, Playwright, Vitest, pnpm workspaces, Turborepo, and Docker Compose.

## Development roadmap

1. Repository foundation and local development environment.
2. Projects, workspaces, and bug report ingestion.
3. Browser widget, screenshot capture, and annotations.
4. Privacy-aware browser diagnostics and event timeline.
5. Editable Playwright reproduction test drafts.
6. GitHub Issues integration.
7. Security hardening, documentation, and first stable release.

## Contributing

Bug reports, ideas, and pull requests are welcome. Please read [CONTRIBUTING.md](CONTRIBUTING.md) before contributing and follow the project's [Code of Conduct](CODE_OF_CONDUCT.md).

## Security

Please do not report security vulnerabilities in public issues. See [SECURITY.md](SECURITY.md).

## License

This project is licensed under the MIT License. See [LICENSE](LICENSE).
