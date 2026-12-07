-- CreateEnum
CREATE TYPE "RepositoryScanStatus" AS ENUM ('QUEUED', 'RUNNING', 'COMPLETED', 'FAILED', 'CANCELLED');

-- CreateEnum
CREATE TYPE "FindingStatus" AS ENUM ('OPEN', 'RESOLVED', 'DISMISSED', 'REPORTED');

-- CreateEnum
CREATE TYPE "FindingConfidence" AS ENUM ('LOW', 'MEDIUM', 'HIGH');

-- CreateTable
CREATE TABLE "Repository" (
    "id" TEXT NOT NULL,
    "projectId" TEXT NOT NULL,
    "owner" TEXT NOT NULL,
    "name" TEXT NOT NULL,
    "url" TEXT NOT NULL,
    "branch" TEXT NOT NULL,
    "defaultBranch" TEXT NOT NULL,
    "description" TEXT,
    "language" TEXT,
    "visibility" TEXT NOT NULL DEFAULT 'public',
    "commitSha" TEXT NOT NULL,
    "status" TEXT NOT NULL DEFAULT 'CONNECTED',
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "Repository_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "RepositoryScan" (
    "id" TEXT NOT NULL,
    "repositoryId" TEXT NOT NULL,
    "status" "RepositoryScanStatus" NOT NULL DEFAULT 'QUEUED',
    "commitSha" TEXT,
    "scannerVersion" TEXT NOT NULL DEFAULT '1.0.0',
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "startedAt" TIMESTAMP(3),
    "completedAt" TIMESTAMP(3),
    "filesInspected" INTEGER NOT NULL DEFAULT 0,
    "filesEligible" INTEGER NOT NULL DEFAULT 0,
    "totalBytes" INTEGER NOT NULL DEFAULT 0,
    "totalFindings" INTEGER NOT NULL DEFAULT 0,
    "warnings" TEXT[] DEFAULT ARRAY[]::TEXT[],
    "error" TEXT,

    CONSTRAINT "RepositoryScan_pkey" PRIMARY KEY ("id")
);

-- CreateTable
CREATE TABLE "ScanFinding" (
    "id" TEXT NOT NULL,
    "scanId" TEXT NOT NULL,
    "ruleId" TEXT NOT NULL,
    "title" VARCHAR(200) NOT NULL,
    "description" TEXT NOT NULL,
    "severity" "BugReportSeverity" NOT NULL,
    "confidence" "FindingConfidence" NOT NULL,
    "filePath" TEXT NOT NULL,
    "startLine" INTEGER NOT NULL,
    "endLine" INTEGER NOT NULL,
    "evidence" TEXT NOT NULL,
    "suggestedFix" TEXT NOT NULL,
    "references" TEXT[] DEFAULT ARRAY[]::TEXT[],
    "status" "FindingStatus" NOT NULL DEFAULT 'OPEN',
    "reportId" TEXT,
    "createdAt" TIMESTAMP(3) NOT NULL DEFAULT CURRENT_TIMESTAMP,
    "updatedAt" TIMESTAMP(3) NOT NULL,

    CONSTRAINT "ScanFinding_pkey" PRIMARY KEY ("id")
);

-- CreateIndex
CREATE INDEX "Repository_projectId_createdAt_idx" ON "Repository"("projectId", "createdAt");

-- CreateIndex
CREATE UNIQUE INDEX "Repository_projectId_owner_name_branch_key" ON "Repository"("projectId", "owner", "name", "branch");

-- CreateIndex
CREATE INDEX "RepositoryScan_repositoryId_createdAt_idx" ON "RepositoryScan"("repositoryId", "createdAt");

-- CreateIndex
CREATE INDEX "RepositoryScan_status_createdAt_idx" ON "RepositoryScan"("status", "createdAt");

-- CreateIndex
CREATE UNIQUE INDEX "ScanFinding_reportId_key" ON "ScanFinding"("reportId");

-- CreateIndex
CREATE INDEX "ScanFinding_scanId_severity_createdAt_idx" ON "ScanFinding"("scanId", "severity", "createdAt");

-- AddForeignKey
ALTER TABLE "Repository" ADD CONSTRAINT "Repository_projectId_fkey" FOREIGN KEY ("projectId") REFERENCES "Project"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "RepositoryScan" ADD CONSTRAINT "RepositoryScan_repositoryId_fkey" FOREIGN KEY ("repositoryId") REFERENCES "Repository"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "ScanFinding" ADD CONSTRAINT "ScanFinding_scanId_fkey" FOREIGN KEY ("scanId") REFERENCES "RepositoryScan"("id") ON DELETE CASCADE ON UPDATE CASCADE;

-- AddForeignKey
ALTER TABLE "ScanFinding" ADD CONSTRAINT "ScanFinding_reportId_fkey" FOREIGN KEY ("reportId") REFERENCES "BugReport"("id") ON DELETE SET NULL ON UPDATE CASCADE;

CREATE UNIQUE INDEX "RepositoryScan_one_active_per_repository" ON "RepositoryScan" ("repositoryId") WHERE "status" IN ('QUEUED', 'RUNNING');
