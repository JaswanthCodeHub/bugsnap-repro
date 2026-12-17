# Phase 13: Release Readiness, Security Controls & Migration Proposal

## 1. Authentication & Session Lifecycle Architecture

BugSnap issues signed HS256 JWT sessions stored in `HttpOnly`, `SameSite=Lax` (`; Secure` when served over HTTPS / `NODE_ENV=production`) `bugsnap_session` cookies paired with a double-submit `bugsnap_csrf` token validated via `x-csrf-token` on unsafe HTTP methods (`POST`, `PUT`, `PATCH`, `DELETE`).

- **Sliding TTL (`SESSION_TTL_SECONDS`)**: Bounded between `300` and `3600` seconds (default `900` seconds / 15 minutes).
- **Hard Absolute Ceiling (`SESSION_MAX_LIFETIME_SECONDS`)**: Bounded between `SESSION_TTL_SECONDS` and `86400` seconds (default `28800` seconds / 8 hours). Every session token carries an immutable `absExp` claim from initial login/registration.
- **Sliding Renewal (`POST /auth/refresh`)**: Requires valid session authentication plus valid CSRF header (`x-csrf-token`) on cookie auth, verifies the user account still exists and `absExp` has not expired, revokes the prior `jti`, and issues a rotated `bugsnap_session` + `bugsnap_csrf` pair capped at `min(SESSION_TTL_SECONDS, absExp - now)`.
- **Client Multi-Tab Synchronization**: The dashboard tracks local user activity, refreshes cleanly before expiry with a shared `localStorage` throttle guard (storing only non-sensitive timestamp metadata), and synchronizes sign-in, refresh, and sign-out across browser tabs using `BroadcastChannel("bugsnap-auth")`.

### Durable PostgreSQL Token Revocation

Token revocation is durably stored in PostgreSQL (`RevokedToken` table via [revocation.ts](../../apps/api/src/revocation.ts)) alongside a bounded positive in-memory cache (`10_000` entries max; never caches unrevoked state):
- Logged-out and rotated session `jti` values are immediately persisted to PostgreSQL and remain `401 Unauthorized` across API restarts and across multiple API instances sharing PostgreSQL.
- `POST /auth/refresh` atomically claims the prior `jti` via PostgreSQL unique constraint `RevokedToken_jti_key` (`claimForRefresh`) before signing any successor token, ensuring concurrent refresh requests yield strictly one successor session (`200`) and reject duplicates (`401`).
- Revocation lookups and writes fail closed (`503`) if the PostgreSQL revocation store is unreachable, never falling through as authenticated.
- Expired revocation entries are cleaned up in bounded batches (`pruneExpiredRevokedTokens`, default `250` rows/run via `RevokedToken_expiresAt_idx`), preserving active revocations.

---

## 2. Database Migration: `20261208191500_durable_session_revocation`

> **Status**: Additive schema & migration applied cleanly to isolated `bugsnap_test` (`prisma.test.config.ts`). **Not yet applied** to development `bugsnap` pending owner execution/approval.

### Additive `prisma/schema.prisma` Changes

Added to `model User`:

```prisma
  revokedTokens     RevokedToken[]
```

Added model:

```prisma
model RevokedToken {
  id        String   @id @default(cuid())
  jti       String   @unique
  userId    String
  expiresAt DateTime
  revokedAt DateTime @default(now())
  reason    String   @default("logout")

  user User @relation(fields: [userId], references: [id], onDelete: Cascade)

  @@index([userId])
  @@index([expiresAt])
}
```

### Exact Additive PostgreSQL Migration DDL (`prisma/migrations/20261208191500_durable_session_revocation/migration.sql`)

```sql
-- CreateTable
CREATE TABLE "RevokedToken" (
    "id" TEXT NOT NULL,
    "jti" TEXT NOT NULL,
    "userId" TEXT NOT NULL,
    "expiresAt" TIMESTAMP(3) NOT NULL,
    "revokedAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "reason" TEXT NOT NULL DEFAULT 'logout',

    CONSTRAINT "RevokedToken_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE UNIQUE INDEX "RevokedToken_jti_key" ON "RevokedToken"("jti");

-- CreateIndex
CREATE INDEX "RevokedToken_userId_idx" ON "RevokedToken"("userId");

-- CreateIndex
CREATE INDEX "RevokedToken_expiresAt_idx" ON "RevokedToken"("expiresAt");

-- AddForeignKey
ALTER TABLE "RevokedToken" ADD CONSTRAINT "RevokedToken_userId_fkey"
  FOREIGN KEY ("userId") REFERENCES "User"("id") ON DELETE CASCADE ON UPDATE CASCADE;
```

### Applying to Development Database (`bugsnap`) Without Reset

Run against root `.env` (`prisma7.config.ts`) only after approving development DB migration:

```powershell
pnpm exec prisma migrate deploy --config prisma7.config.ts
pnpm exec prisma generate --config prisma7.config.ts
pnpm exec prisma migrate status --config prisma7.config.ts
```

For isolated testing (`bugsnap_test`), `pnpm test:prepare` runs these automatically using `prisma.test.config.ts`.

---

## 3. Rate Limiting & Concurrency Controls

- **Global Read/API Fallback (`API_RATE_LIMIT_MAX`)**: Validated integer in `60..2000`, defaulting to `300` requests per minute per client IP. Prevents single-user SPA multi-screen navigation (`<StrictMode>` mounts, project switches, findings/history lookups) from triggering false `429` errors.
- **Strict Independent Route Quotas**:
  - `POST /auth/login` and `POST /auth/register`: `5` requests / `15 minutes`
  - `POST /auth/refresh`: `30` requests / `15 minutes` keyed per user (`request.user.sub`)
  - Scan enqueue (`POST /repositories/:id/scans`), retry, cancel: `5`–`10` requests / `1 minute`
  - Finding review/suppression/PR/verification endpoints: `10`–`25` requests / `1 minute`
- **Database Snapshot Isolation & Ordering**:
  - `evaluateFixVerification` runs inside a PostgreSQL `RepeatableRead` transaction when invoked with a root `PrismaClient`, eliminating torn reads between `ScanFinding` and `BugReport`.
  - List endpoints use composite tie-breaking `orderBy` (`[{ createdAt: ... }, { id: ... }]`) for deterministic ordering under concurrent timestamps.

---

## 4. Production Deployment Checklist

Before deploying outside local development:

1. **Secrets & Environment**:
   - Replace placeholder `JWT_SECRET` with a unique CSPRNG secret (`>= 32` bytes). Never reuse local secrets.
   - Set distinct strong PostgreSQL credentials in `DATABASE_URL` and enable SSL/TLS (`?sslmode=require`) for remote Postgres.
   - Set `NODE_ENV=production` behind an HTTPS-terminating reverse proxy (`trustProxy` enabled if deployed behind TLS proxy so `isSecureRequest` sets `; Secure` cookies reliably).
2. **Optional External Integrations**:
   - **Optional AI Explanations**: Leave `AI_PROVIDER`, `AI_MODEL`, `GROQ_API_KEY`, and `OPENAI_API_KEY` empty for deterministic guidance only, or configure strictly as server-side secrets.
   - **GitHub Write Workflows (Phase 11)**: Configure a scoped GitHub App (`GITHUB_APP_ID`, `GITHUB_APP_PRIVATE_KEY`) or fine-grained token (`GITHUB_TOKEN`) and restrict write targets using `GITHUB_ALLOWED_REPOSITORIES`.
3. **Health & Operations**:
   - Monitor `GET /health` (liveness) and `GET /health/db` (PostgreSQL connectivity).
   - Ensure `bugsnap_test` remains strictly isolated (`127.0.0.1:55432`) and never shares data or credentials with development or production databases.
4. **Remaining Acceptance & Release Preparation Checklist**:
   - **Development DB Migration**: Run the `prisma migrate deploy --config prisma7.config.ts` steps in Section 2 against `bugsnap`.
   - **Isolated GitHub Write Acceptance Testing (Optional External PR Validation)**:
     1. Provision a dedicated disposable scratch GitHub repository (never a production repository).
     2. Configure server-only `.env`: set `GITHUB_ALLOWED_REPOSITORIES=<owner>/<scratch-repo>`, and configure either a scoped GitHub App (`GITHUB_APP_ID`, `GITHUB_APP_PRIVATE_KEY`) or fine-grained token (`GITHUB_TOKEN`) with `Contents: Read & write` and `Pull requests: Read & write` scoped solely to that scratch repository.
     3. Connect the scratch repository, generate/approve a deterministic non-lockfile or regenerated lockfile patch, click **Create GitHub PR**, verify branch/commit/PR creation, merge on GitHub, and confirm BugSnap post-merge verification rescan resolves cleanly.
   - **Optional AI Provider Configuration**:
     - Set `AI_PROVIDER` (`groq` or `openai`), `AI_MODEL` (supporting JSON object responses), and the matching secret (`GROQ_API_KEY` or `OPENAI_API_KEY`) in server-only `.env` / deployment secrets; validate one finding explanation flow and confirm fallback works when omitted.
   - **Final Git Staging & Commit (After Review)**:
     ```powershell
     git status --short
     git add .env.example README.md ROADMAP.md SECURITY.md prisma/schema.prisma prisma/migrations/20261208191500_durable_session_revocation apps/api/src apps/api/test apps/dashboard/index.html apps/dashboard/src apps/dashboard/test docs/
     # Do NOT stage local .env*, scratch files, or untracked unrelated files (e.g. docker, .agents/, .claude/, .windsurf/, skills-lock.json) unless intended.
     git commit -m "Phase 13: UI redesign, durable token revocation, concurrency fixes, and QA suite"
     ```
   - **Pull Request Creation**:
     - Push branch (`git push -u origin feature/ultimate-ui-redesign`) and open a PR into `main` referencing `docs/phase13-release-readiness.md` and `visual-audit/phase13-final-automated-qa/QA-report.md`.
   - **Production Deployment Sequence**:
     1. Provision managed PostgreSQL (`?sslmode=require`) and set unique production `JWT_SECRET` (`>= 32` CSPRNG bytes), `NODE_ENV=production`, HTTPS TLS reverse proxy with proxy headers enabled (`COOKIE_SECURE=true` or `X-Forwarded-Proto: https`).
     2. Build workspace (`pnpm install --frozen-lockfile && pnpm build`).
     3. Apply additive migrations cleanly (`DATABASE_URL="<prod-url>" pnpm exec prisma migrate deploy --config prisma7.config.ts`).
     4. Start `@bugsnap/api` (`pnpm --filter @bugsnap/api start`) and serve static `@bugsnap/dashboard` bundle behind reverse proxy routing `/api` (or same-origin proxy) to the API.
     5. Verify `GET /health` (`200`), `GET /health/db` (`200`), HTTPS cookie `Secure` flag, login -> refresh -> logout replay rejection (`401`), and zero unhandled errors.
