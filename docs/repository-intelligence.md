# Repository intelligence, scanner 1.0

The test preparer now includes a separately tested Docker-readiness helper: reuse a ready Engine, launch installed Desktop normally once on Windows when needed, wait at most approximately 180 seconds and stop immediately on access denial. Shared test URL validation rejects literal/encoded example passwords. OSV IDs are case-insensitive alphanumeric/hyphen identifiers so genuine lowercase GHSA records are retained without accepting arbitrary advisory URLs.

This extends the existing Fastify/Prisma API and React dashboard. Authentication, workspace roles, projects and bug reports remain the foundation. This release implements public repository connection, persisted background scans, deterministic findings and reviewed conversion into existing bug reports.

## Architecture and workflow

`repositories/github.ts` validates GitHub URLs and bounds REST responses. It accepts only HTTPS github.com URLs and constructs all outbound requests against api.github.com. Redirects are rejected, credentials are server side, and private repositories are refused. Optional `/tree/branch` URLs support a single unambiguous branch segment; default branches containing slashes work through GitHub metadata.

`repositories/worker.ts` claims PostgreSQL queue records under an advisory transaction lock. It pins retrieval to an immutable commit SHA, retrieves regular blobs only, skips symlinks/submodules/binary data, and stores progress without retaining source. A partial unique database index prevents more than one QUEUED/RUNNING scan per connection. Configured concurrency is enforced across application instances under the claim lock; instances must use identical limits. A dead worker's RUNNING records fail after the scan timeout plus a 60-second grace period. Queued jobs survive restarts. Graceful shutdown cancels running work. Users can manually start another scan after failure.

`repositories/analysis.ts` implements source pattern rules for dynamic evaluation, HTML sinks, shell execution and disabled TLS verification, plus potential credential detection. Each result carries a rule, severity, confidence, location and remediation. These are review candidates, not proofs of exploitability. Source snippets and credential values are deliberately omitted from evidence, including evidence for non-secret rules.

`repositories/dependencies.ts` sends only validated package names and exact versions to OSV querybatch. Supported formats are package.json (exact pins only), package-lock.json packages entries and requirements.txt exact pins. Up to 100 distinct packages per supported file and five OSV requests per scan are checked. Version ranges, pnpm/yarn lockfiles and pyproject dependency parsing remain unsupported. OSV batch results contain advisory IDs; vulnerability severity/fixed versions are not inferred. MEDIUM is a documented triage default for these findings, and the evidence explicitly labels severity unknown. OSV failure produces a coverage warning instead of a clean dependency verdict.

`repositories/explanations.ts` defines an optional typed AI provider contract and structured-output validator. No runtime AI provider is installed or called. The dashboard states this explicitly and uses deterministic explanations and remediation. Runtime API credentials must be configured separately from any ChatGPT or Codex subscription. A future provider must receive only normalized, masked findings, validate its output and treat repository content as data.

`repositories/routes.ts` applies the existing JWT and workspace membership model. Owners/admins connect, scan, disconnect and resolve findings; members may read findings and convert a reviewed finding into a report, matching existing report creation permissions. Finding conversion uses a transaction/advisory lock and unique report link. Repeated requests return the same report. Deleting the generated report clears its link; the finding can then be converted again. Finding resolution and report resolution are separate actions.

## API

All endpoints require a Bearer token. POST requests use JSON objects, including `{}` where no fields are required. IDs inaccessible to the caller return 404.

| Method | Path | Body / query |
| --- | --- | --- |
| POST | /projects/:projectId/repositories | `{ "url": "https://github.com/owner/repository" }` |
| GET | /projects/:projectId/repositories | Project connections, with latest scan |
| GET / DELETE | /repositories/:repositoryId | Details / disconnect; active scans block disconnect |
| POST | /repositories/:repositoryId/scans | `{}`; returns 202 with QUEUED scan; 5 starts/minute/user |
| GET | /repositories/:repositoryId/scans | page, pageSize (default 25, max 100) |
| GET | /scans/:scanId | Status, commit, progress, warnings and timestamps |
| GET | /scans/:scanId/findings | page, pageSize, severity, status, q, sort=severity or file |
| GET | /findings/:findingId | Details, parent repository/scan, AI availability |
| PATCH | /findings/:findingId/status | status: OPEN, RESOLVED or DISMISSED |
| POST | /findings/:findingId/create-report | `{}`; returns 201 initially or 200 for existing link |

Findings responses include whole-scan severity totals alongside the filtered page. Scan history and findings are paginated. Repository lists are bounded by workspace connection limits. Disconnect removes connection history/findings and retains already converted bug reports; the UI requires explicit confirmation.

## Configuration

These optional server environment variables are validated at startup. Usage quotas are centralized separately from analysis logic in config.ts. There is no payment integration or claim that Premium billing exists.

| Variable | Default | Maximum |
| --- | --- | --- |
| GITHUB_TOKEN | absent; public unauthenticated API | Optional server token, never returned |
| SCAN_MAX_FILES | 100 | 500 |
| SCAN_MAX_FILE_BYTES | 128000 | 1000000 |
| SCAN_MAX_TOTAL_BYTES | 2000000 | 10000000 |
| SCAN_MAX_FINDINGS | 500 | 2000 |
| SCAN_TIMEOUT_MS | 120000 | 300000 |
| SCAN_CONCURRENCY | 2 | 4 |
| WORKSPACE_MAX_REPOSITORIES | 10 | 1000 |
| WORKSPACE_MONTHLY_SCANS | 30 | 10000 |

Quotas apply per workspace, with calendar months in UTC. Queued, failed and cancelled starts consume usage. Disconnecting a repository removes its scan history, so this first release is not an abuse-resistant commercial billing ledger. Build an append-only usage ledger before enforcing paid plans.

GitHub requests time out after 10 seconds; tree JSON is capped at 4 MB, other metadata at 2 MB and blobs proportionally to the file cap. GitHub truncation, file/finding limits and dependency failures are visible coverage warnings. Eligible paths exclude node_modules, vendor, dist, build, .git, coverage, generated folders, minified/generated files and traversal/control-character paths. Supported source extensions are JS/TS, Python, PHP, Ruby, Go, Java and selected configuration formats. Only JS/TS/Python/TLS pattern rules currently exist; other text formats participate in secret detection.

## Migration and local run

The additive migration `20261205170000_repository_intelligence` creates Repository, RepositoryScan and ScanFinding, three enums, foreign keys, indices and the active-scan partial unique index. It does not modify existing user, workspace, project or report rows. Prisma cannot express this partial unique index in the model, so retain the checked-in SQL when changing migrations.

From the repository root, with the existing private environment and development database available:

```powershell
pnpm exec prisma generate --config prisma7.config.ts
pnpm exec prisma migrate deploy --config prisma7.config.ts
pnpm exec prisma migrate status --config prisma7.config.ts
pnpm --filter @bugsnap/api dev
# Another terminal:
pnpm --filter @bugsnap/dashboard dev
```

Open http://127.0.0.1:5173, select a workspace/project and choose GitHub Repositories. Connect, start a scan, inspect results, review a finding and create a Bug Report. The existing Bug Reports screen tracks its resolution. Repository Scanner, Scan History and Findings navigation use the same project/repository selectors and live API data.

## Verification and deployment boundaries

Use `pnpm test:prepare` with Docker Desktop to prepare the dedicated bugsnap_test database and role on 127.0.0.1:55432. The script privately recovers the existing dedicated container password where possible, verifies health plus TCP database/role/cluster identity, creates or repairs ignored root .env.test.local and deploys the existing migrations. The module-relative helper automatically loads this file for API tests, dashboard UI tests and prisma.test.config.ts. Explicit CI TEST_DATABASE_URL wins over local configuration; unsafe URLs never fall back. New terminals need no manual SET commands. Never point automated tests at the development database. New tests mock GitHub/OSV responses and use real Prisma persistence. Existing local embedded PostgreSQL harnesses can verify application behavior but do not establish Docker/PostgreSQL 17 deployment health.

```powershell
pnpm typecheck
pnpm build
pnpm --filter @bugsnap/api test
pnpm --filter @bugsnap/dashboard test
pnpm --filter @bugsnap/dashboard test:ui
```

Production requires PostgreSQL migrations before API startup, HTTPS/same-origin API routing, private JWT/GitHub configuration, database backups, outbound access to api.github.com and api.osv.dev, consistent scan limits across API processes, external monitoring, an abuse-resistant usage ledger and a broader security/load review. No third-party repository code, dependency installation, lifecycle hook, shell script, Dockerfile or workflow is executed. Future build/test execution requires a separately isolated sandbox. No scan comparison, GitHub App authorization, billing or runtime AI generation is claimed in this milestone.
