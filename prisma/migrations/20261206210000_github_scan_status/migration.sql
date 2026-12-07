-- Additive only: sanitized status, quota and retry timing; never credentials or source.
ALTER TABLE "RepositoryScan" ADD COLUMN "githubStatus" JSONB;
