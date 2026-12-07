# BugSnap repository intelligence implementation

Date: 5 December 2026. Status: first complete repository-to-report vertical slice implemented and locally verified. This is an incremental milestone, not a claim of production readiness or completion of every master-prompt phase.

## Existing-project audit

Source checkout: `E:\Projects\bugsnap-repro`, branch main tracking origin/main. The active ChatGPT folder was empty. The source checkout already contained substantial uncommitted authentication, API, dashboard, Prisma, test and infrastructure work. All changes here were built from that working-tree snapshot, including its untracked source, rather than from HEAD. No existing source changes were reset, deleted or overwritten.

The existing architecture is pnpm/Turborepo, Fastify/TypeScript, Prisma 7.10 with the pg adapter, PostgreSQL 17, JWT/Argon2id and React/Vite. Existing models are User, Workspace, Membership, Project and BugReport. Authorization distinguishes OWNER, ADMIN and MEMBER. The dashboard uses a shared authenticated client, existing forms/dialogs, a responsive sidebar and dark styling. Widget capture and Playwright generation packages remain placeholder entry points; this milestone does not claim to complete them. README, ROADMAP, CONTRIBUTING, SECURITY, package manifests, schema/migrations, API patterns, dashboard components, tests and CI were inspected. No additional applicable AGENTS.md was found in the source root/parents.

The source drive is outside this session's editable roots. Implementation files are in `C:\workspace\bugsnap-repro`. The original checkout's source files remain as they were. A patch is prepared against the original working-tree contents, preserving the pre-existing changes. Its application is checked read-only against the original checkout before delivery. The private development environment was copied only to the ignored working-copy .env; it is excluded from the patch.

## Implemented

- Connect a validated public GitHub repository to an existing project, with optional simple branch URL, default branch, language, visibility and commit metadata.
- Persist repository connections, queued/running/completed/failed/cancelled scan lifecycle, progress and history in PostgreSQL.
- Retrieve bounded regular source blobs at an immutable commit, excluding symlinks, submodules, unsupported/binary files, unsafe paths, generated directories and oversized content.
- Detect deterministic source patterns and potential credentials. Persist rule/location evidence without source or matched credential values.
- Query OSV for supported exact package versions, with explicit unknown-severity triage and incomplete-coverage warnings on service failure.
- View repositories, live scan progress, paginated/filterable/sortable findings, finding detail/remediation and scan history in the existing dashboard.
- Resolve/dismiss findings and convert a reviewed finding into an existing Bug Report, preserving repository, branch, commit, location, evidence and fix. Concurrent conversion requests return the same linked report.
- Enforce JWT/workspace/project permissions, per-user scan rate limits, centralized workspace quotas, bounded concurrency and duplicate active-scan prevention.
- Define an optional AI provider contract with structured-output validation. No runtime AI generation is configured or claimed.
- Extend the existing CI workflow with migration status and dashboard tests.

## Files created and modified

| Area | Files |
| --- | --- |
| New backend services | apps/api/src/repositories/config.ts, github.ts, analysis.ts, dependencies.ts, explanations.ts, worker.ts, routes.ts |
| API integration | apps/api/src/app.ts |
| Data model | prisma/schema.prisma; prisma/migrations/20261205170000_repository_intelligence/migration.sql |
| New dashboard screen | apps/dashboard/src/Repositories.tsx |
| Dashboard integration | apps/dashboard/src/api.ts, Dashboard.tsx, Navigation.tsx, styles.css |
| Tests | apps/api/test/repositories.test.mjs; apps/dashboard/test/client.test.mjs, dashboard.test.mjs |
| CI | .github/workflows/backend.yml |
| Configuration/documentation | .env.example, README.md, ROADMAP.md, SECURITY.md, docs/repository-intelligence.md, docs/implementation-report.md |

Generated Prisma source was regenerated locally and is not included in the patch. Generate it after applying the migration/schema changes. Package manifests, lockfile and workspace dependency configuration are unchanged; no dependency was introduced or upgraded.

## Database migration

The additive migration creates three entities and three enums, foreign keys, lookup indices, a unique finding-to-report link and a partial unique index allowing one QUEUED/RUNNING scan per repository. Existing user, workspace, project and report columns/data are not replaced.

The migration was applied through Prisma migrate deploy to the existing local development PostgreSQL **17.12** database, with database/role verified as bugsnap/bugsnap. Prisma migrate status then reported the schema up to date with three migrations. Existing counts were unchanged: users 1 → 1, workspaces 1 → 1, projects 1 → 1, bug reports 0 → 0.

All three migrations also applied successfully to isolated embedded PostgreSQL instances in both backend and rendered-dashboard verification. The dedicated Docker/PostgreSQL test-service rollout could not be verified because Docker named-pipe access was denied. A temporary embedded protocol-server attempt on port 55439 was unreachable from another command session and was stopped. Application tests therefore used the existing direct embedded harness, not the development database. No database reset, drop, volume deletion or Git-history reset was performed.

## Verification results

| Command / check | Result |
| --- | --- |
| pnpm typecheck | PASS; 2 tasks successful |
| pnpm build | PASS; API TypeScript and dashboard Vite build, 2 tasks successful |
| pnpm --filter @bugsnap/api test --config node_modules/day4-embedded.config.mjs | PASS; 72 tests in 2 files, including all 34 existing backend tests |
| pnpm --filter @bugsnap/dashboard test | PASS; 7 tests |
| pnpm --filter @bugsnap/dashboard test:ui | PASS; 8 rendered integration scenarios plus their enclosing test, 9 reported tests |
| Prisma generate and validate | PASS; Prisma Client 7.10.0 generated, schema valid |
| Development migrate deploy / status | PASS; new migration applied, schema up to date, existing counts unchanged |
| Embedded test migrations | PASS; all three migrations applied in isolated instances |
| Live GitHub public-metadata call | NOT VERIFIED; application returned its safe unavailable/timeout error |
| Dedicated Docker test database / hosted CI | NOT VERIFIED in this session |

The pnpm checks used the unchanged pinned version with `PNPM_CONFIG_VERIFY_DEPS_BEFORE_RUN=false` for this working copy, after reusing locally installed dependencies. Normal dependency restoration was blocked by network/DNS restrictions and junction creation was unavailable. This was a local verification accommodation, not a checked-in dependency/configuration change. Backend tests selected the existing ignored embedded config. For the exact dashboard test:ui command, NODE_OPTIONS preloaded the existing ignored day5-embedded harness with a temporary, validated TEST_DATABASE_URL. No tests touched the development database. The new GitHub and OSV tests use deterministic upstream mocks; those mocks exist only in tests.

## Apply and run

The delivered patch contains code/documentation changes relative to the current original working tree. It does not contain .env, node_modules, generated code, databases or unrelated pre-existing edits.

```powershell
git -C E:/Projects/bugsnap-repro apply --check C:/workspace/bugsnap-repro/bugsnap-repository-intelligence.patch
git -C E:/Projects/bugsnap-repro apply C:/workspace/bugsnap-repro/bugsnap-repository-intelligence.patch
Set-Location E:/Projects/bugsnap-repro
pnpm exec prisma generate --config prisma7.config.ts
pnpm exec prisma migrate deploy --config prisma7.config.ts
pnpm exec prisma migrate status --config prisma7.config.ts
pnpm --filter @bugsnap/api dev
# In a second terminal, from the same checkout:
pnpm --filter @bugsnap/dashboard dev
```

The existing development database already has the new migration; deploy is idempotent once its migration file is present in the original checkout. Open http://127.0.0.1:5173, sign in, select an existing workspace/project and choose GitHub Repositories. No new account/workspace setup is required for existing users. Keep the configured API/dashboard ports free before starting replacement development processes. This session did not stop or replace the user's original running processes or push changes to GitHub.

## Remaining issues and security limitations

- Verify the dedicated PostgreSQL 17 test service, hosted CI and a complete live upstream scan in an environment with Docker/network access.
- Rules are pattern based and can produce false positives or miss issues; there is no AST/data-flow proof, automatic code fix or guarantee that a clean scan means secure code.
- Evidence deliberately omits source, so reviewers must open the linked commit/location for context.
- Only exact supported dependency versions are checked. pnpm/yarn/pyproject parsing, full advisory severity/fixed-version metadata and complete large-repository coverage remain future work.
- Runtime AI generation, private repositories/GitHub App authorization, scan comparison, commercial billing and a durable paid-usage ledger are not implemented.
- Repository deletion removes scan usage history; quota enforcement is not suitable as a commercial billing ledger yet.
- No repository build/test/install/script is executed. Future execution requires a separately isolated sandbox with resource/network limits.
- Worker error observability, retention, stronger abuse controls and a broader production security/load review remain release work. All instances must share concurrency configuration.
- The source-drive permission boundary means the original checkout still needs the prepared patch applied. No automatic permission escalation was attempted.

## Next milestone

Apply the verified patch in the original checkout, run the dedicated PostgreSQL 17 CI/test workflow and verify a real public repository end to end. Then expand lockfile/advisory parsing and worker observability before adding runtime AI explanations or GitHub App authorization.
