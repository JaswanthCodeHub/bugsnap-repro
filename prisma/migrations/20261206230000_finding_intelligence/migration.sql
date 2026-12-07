CREATE TYPE "FindingClassification" AS ENUM ('CONFIRMED','FALSE_POSITIVE','NEEDS_REVIEW','ACCEPTED_RISK','FIXED');
ALTER TABLE "ScanFinding" ADD COLUMN "changeType" TEXT NOT NULL DEFAULT 'NEW';
ALTER TABLE "BugReport" ADD COLUMN "assigneeId" TEXT, ADD COLUMN "resolutionNotes" TEXT;
ALTER TABLE "Repository" ADD COLUMN "ruleOverrides" JSONB;
ALTER TABLE "RepositoryScan" ADD COLUMN "inspectedPaths" TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[], ADD COLUMN "enabledRules" TEXT[] NOT NULL DEFAULT ARRAY[]::TEXT[], ADD COLUMN "coverageComplete" BOOLEAN NOT NULL DEFAULT false, ADD COLUMN "placeholderCount" INTEGER NOT NULL DEFAULT 0;
ALTER TABLE "ScanFinding" ADD COLUMN "issueId" TEXT, ADD COLUMN "fingerprint" TEXT, ADD COLUMN "category" TEXT NOT NULL DEFAULT 'SECURITY', ADD COLUMN "classification" "FindingClassification" NOT NULL DEFAULT 'NEEDS_REVIEW', ADD COLUMN "classificationReason" TEXT NOT NULL DEFAULT 'Legacy pattern finding; contextual review required.', ADD COLUMN "evidenceQuality" TEXT NOT NULL DEFAULT 'PATTERN', ADD COLUMN "occurrences" INTEGER NOT NULL DEFAULT 1;
CREATE TABLE "FindingIssue" (
 "id" TEXT NOT NULL, "repositoryId" TEXT NOT NULL, "fingerprint" TEXT NOT NULL, "ruleId" TEXT NOT NULL, "filePath" TEXT NOT NULL,
 "classification" "FindingClassification" NOT NULL DEFAULT 'NEEDS_REVIEW', "classificationReason" TEXT NOT NULL DEFAULT 'Contextual review required.',
 "firstScanId" TEXT NOT NULL, "lastScanId" TEXT NOT NULL, "firstCommit" TEXT NOT NULL, "lastCommit" TEXT NOT NULL,
 "firstSeenAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP, "lastSeenAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP, "absentSinceScanId" TEXT,
 "suppressed" BOOLEAN NOT NULL DEFAULT false, "suppressionReason" TEXT, "suppressedBy" TEXT, "suppressedAt" TIMESTAMP(3), "suppressionExpiresAt" TIMESTAMP(3), "reportId" TEXT,
 CONSTRAINT "FindingIssue_pkey" PRIMARY KEY ("id"));
CREATE TABLE "RepositoryAudit" ("id" TEXT NOT NULL,"repositoryId" TEXT NOT NULL,"issueId" TEXT,"actorId" TEXT,"action" TEXT NOT NULL,"reason" TEXT NOT NULL,"details" JSONB,"createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,CONSTRAINT "RepositoryAudit_pkey" PRIMARY KEY ("id"));
CREATE UNIQUE INDEX "FindingIssue_repositoryId_fingerprint_key" ON "FindingIssue"("repositoryId","fingerprint");
CREATE UNIQUE INDEX "FindingIssue_reportId_key" ON "FindingIssue"("reportId");
CREATE INDEX "FindingIssue_repositoryId_lastSeenAt_idx" ON "FindingIssue"("repositoryId","lastSeenAt");
CREATE UNIQUE INDEX "ScanFinding_scanId_fingerprint_key" ON "ScanFinding"("scanId","fingerprint");
CREATE INDEX "ScanFinding_issueId_createdAt_idx" ON "ScanFinding"("issueId","createdAt");
CREATE INDEX "RepositoryAudit_repositoryId_createdAt_idx" ON "RepositoryAudit"("repositoryId","createdAt");
CREATE INDEX "RepositoryAudit_issueId_createdAt_idx" ON "RepositoryAudit"("issueId","createdAt");
ALTER TABLE "FindingIssue" ADD CONSTRAINT "FindingIssue_repositoryId_fkey" FOREIGN KEY ("repositoryId") REFERENCES "Repository"("id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "FindingIssue" ADD CONSTRAINT "FindingIssue_reportId_fkey" FOREIGN KEY ("reportId") REFERENCES "BugReport"("id") ON DELETE SET NULL ON UPDATE CASCADE;
ALTER TABLE "ScanFinding" ADD CONSTRAINT "ScanFinding_issueId_fkey" FOREIGN KEY ("issueId") REFERENCES "FindingIssue"("id") ON DELETE SET NULL ON UPDATE CASCADE;
ALTER TABLE "RepositoryAudit" ADD CONSTRAINT "RepositoryAudit_repositoryId_fkey" FOREIGN KEY ("repositoryId") REFERENCES "Repository"("id") ON DELETE CASCADE ON UPDATE CASCADE;
ALTER TABLE "RepositoryAudit" ADD CONSTRAINT "RepositoryAudit_issueId_fkey" FOREIGN KEY ("issueId") REFERENCES "FindingIssue"("id") ON DELETE SET NULL ON UPDATE CASCADE;
