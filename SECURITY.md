# Security Policy

## Local test database credentials

Test URL validation rejects recognized example passwords even when URL encoded, and rejects malformed password percent encoding. The Docker startup helper classifies access denial separately from an unavailable Engine, launches Desktop at most once without elevation, bounds readiness waits and never changes security settings or contexts. OSV advisory identifiers accept mixed-case letters, digits and hyphens, including real lowercase GHSA IDs; URL/path characters remain rejected.

Only root `.env.test.local` is loaded by the test URL helper; development `.env` is never loaded into tests. Explicit CI TEST_DATABASE_URL takes precedence without fallback. The existing loopback-host, test database/role, nonempty-password, dedicated-port and no-query/hash restrictions remain enforced.

`pnpm test:prepare` captures Docker inspection output privately, validates the PostgreSQL 17 test container identity and its exact loopback binding, and verifies matching TCP and container cluster identifiers before migrations. It recovers existing initialization credentials or a working saved test password without changing database roles. The generated local file is Git-ignored; examples contain placeholders only. Neither raw credentials nor Docker inspection data are printed. Linux file mode is 0600; on Windows files inherit directory ACLs. A Windows rename fallback copies validated temporary configuration bytes before removing the temporary file.

## Repository analysis boundary

Public repository content is untrusted input. Outbound GitHub requests use a fixed api.github.com origin, validated owner/repository paths, encoded branch names, rejected redirects, explicit timeouts and response/file/count limits. Blob retrieval pins a commit SHA; symlinks, submodules, binary files and unsafe paths are skipped. No repository code, installer, lifecycle script or workflow executes.

New endpoints require the existing JWT and workspace permissions. PostgreSQL advisory locks and a partial unique index guard duplicate active scans; finding conversion is transactionally idempotent. Configure identical concurrency limits across instances. Scan starts are rate limited per authenticated user. Workspace quotas are configurable but are not a commercial billing ledger.

Finding evidence contains a rule and location rather than source snippets, so unidentified secrets in nearby code are not retained. Server GitHub tokens are never returned to clients. OSV receives validated package/version metadata only. Upstream error bodies are discarded. Review findings before creating reports; deterministic rules can miss vulnerabilities or produce false positives. Dependency severity is explicitly unknown when OSV batch output has no severity, with a MEDIUM triage default.

No runtime AI provider is configured. Any future provider must treat repository content as data, send only masked minimum context, validate structured results and never use application/assistant subscription credentials. See [scanner boundaries and known limitations](docs/repository-intelligence.md).

## Phase 2 review boundary

Scanner findings remain potential issues until contextual review. Placeholder recognition is value/context based, with no blanket exclusion for examples or tests. AST detection avoids treating RegExp.exec, comments and inert literal markup as dynamic execution. Original credential values and surrounding source are never persisted or sent for explanations. Fingerprints omit literal values. Oversized contextual lines restrict coverage, preventing an apparent absence from becoming a verified fix.

Review/suppression/rule mutations require workspace management rights, reasons and audit records. Credential detection cannot be disabled. Canonical issue/report conversion and scan finalization use repository locks and unique constraints; historical observations remain. Failed, same-commit, uncovered, changed-version or changed-rule absence cannot establish FIXED. Scope and file renames can require manual correlation.

AI is an optional, explicit, rate-limited explanation of allowlisted finding metadata through fixed provider origins. It receives no repository source or review notes, treats paths as untrusted data, validates bounded JSON and never changes classification. Timeouts/unavailable states retain deterministic guidance. Phase 11 automated GitHub fix PR creation is strictly opt-in behind server-side repository credentials (`GITHUB_APP_ID`/`GITHUB_APP_PRIVATE_KEY` or `GITHUB_TOKEN`), optional `GITHUB_ALLOWED_REPOSITORIES` allowlisting, deterministic/validated patch generation, and explicit workspace administrator triggers; automated scans never push unsolicited commits to connected repositories. Phase 13 enforces bounded sliding session cookies (`SESSION_TTL_SECONDS`, default `900s`, max lifetime cap `SESSION_MAX_LIFETIME_SECONDS`, default `28800s`) with CSRF-protected `POST /auth/refresh` rotation, durable PostgreSQL-backed `RevokedToken` persistence across restarts and API replicas with atomic single-use refresh locking, fail-closed `503` verification on revocation database errors, bounded expired-row cleanup (`pruneExpiredRevokedTokens`), and configurable fallback rate limiting (`API_RATE_LIMIT_MAX`, default `300/min`) alongside strict per-route limits (`5/15m` auth, `30/15m` refresh, `5/1m` scans). See [Phase 2 documentation](docs/phase2-finding-intelligence.md) and [Phase 13 Release Readiness](docs/phase13-release-readiness.md).

## Project status

BugSnap Repro has completed Phase 13 autonomous verification and durable token revocation hardening against isolated `bugsnap_test`, while applying the additive `RevokedToken` migration to the development `bugsnap` database, live external AI provider validation, authorized disposable-repo GitHub PR write validation, and production deployment remain gated on explicit owner approval and provisioning.

## Reporting a vulnerability

Please do not disclose suspected vulnerabilities in public issues.

Use GitHub's private vulnerability reporting feature for this repository when available. Include:

- A concise description of the vulnerability.
- Steps to reproduce it in a safe test environment.
- The potential impact.
- Relevant logs or screenshots with secrets and personal data removed.

Do not include real credentials, access tokens, cookies, or private customer data.

## Security priorities

Areas requiring particular care include workspace authorization, SDK ingestion keys, browser data collection, screenshot uploads, file validation, signed download URLs, GitHub integration credentials, and generated test execution.

## Supported versions

Until the first stable release, security fixes will target the current development version.
