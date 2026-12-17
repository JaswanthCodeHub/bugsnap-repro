import { Prisma } from "./generated/prisma/client.js";
import type { PrismaClient } from "./generated/prisma/client.js";

const DEFAULT_CLEANUP_BATCH_SIZE = 250;
const DEFAULT_CLEANUP_INTERVAL_MS = 60_000;
const DEFAULT_CLEANUP_THRESHOLD = 25;
const MAX_POSITIVE_CACHE_ENTRIES = 10_000;

export interface PruneOptions {
  batchSize?: number;
  now?: Date;
}

export interface RevocationStoreOptions {
  cleanupBatchSize?: number;
  cleanupIntervalMs?: number;
  cleanupEveryRevocations?: number;
}

function isPrismaErrorCode(error: unknown, code: string): boolean {
  if (error instanceof Prisma.PrismaClientKnownRequestError) {
    return error.code === code;
  }
  return (
    typeof error === "object" &&
    error !== null &&
    "code" in error &&
    (error as { code?: unknown }).code === code
  );
}

function resolveExpiryDate(expSeconds: unknown, fallbackTtlSeconds: number): Date {
  if (typeof expSeconds === "number" && Number.isFinite(expSeconds) && expSeconds > 0) {
    return new Date(expSeconds * 1000);
  }
  return new Date(Date.now() + fallbackTtlSeconds * 1000);
}

/**
 * Deletes a bounded batch of already-expired revocation rows using the expiresAt index.
 * Active, unexpired revocation entries are never selected or removed.
 */
export async function pruneExpiredRevokedTokens(
  prisma: PrismaClient,
  options: PruneOptions = {},
): Promise<number> {
  const rawBatch = options.batchSize ?? DEFAULT_CLEANUP_BATCH_SIZE;
  const batchSize = Math.max(1, Math.min(1000, Math.floor(rawBatch)));
  const cutoff = options.now ?? new Date();

  const expired = await prisma.revokedToken.findMany({
    where: { expiresAt: { lte: cutoff } },
    select: { id: true },
    orderBy: [{ expiresAt: "asc" }, { id: "asc" }],
    take: batchSize,
  });
  if (expired.length === 0) return 0;

  const result = await prisma.revokedToken.deleteMany({
    where: {
      id: { in: expired.map((row) => row.id) },
      expiresAt: { lte: cutoff },
    },
  });
  return result.count;
}

/**
 * Creates a PostgreSQL-backed durable token revocation store shared across restarts and replicas.
 * Maintains only a bounded positive cache of confirmed revocations; never caches unrevoked state.
 */
export function createRevocationStore(
  prisma: PrismaClient,
  options: RevocationStoreOptions = {},
) {
  const positiveCache = new Map<string, number>();
  const cleanupBatchSize = options.cleanupBatchSize ?? DEFAULT_CLEANUP_BATCH_SIZE;
  const cleanupIntervalMs = options.cleanupIntervalMs ?? DEFAULT_CLEANUP_INTERVAL_MS;
  const cleanupEvery = options.cleanupEveryRevocations ?? DEFAULT_CLEANUP_THRESHOLD;

  let lastCleanupAt = 0;
  let pendingRevocations = 0;
  let cleanupInFlight: Promise<number> | null = null;

  function cachePositive(jti: string, expiresAtMs: number) {
    const now = Date.now();
    if (positiveCache.size >= 1000) {
      for (const [key, expMs] of positiveCache) {
        if (expMs <= now) positiveCache.delete(key);
      }
      while (positiveCache.size >= MAX_POSITIVE_CACHE_ENTRIES) {
        const oldest = positiveCache.keys().next().value;
        if (!oldest) break;
        positiveCache.delete(oldest);
      }
    }
    if (expiresAtMs > now) {
      positiveCache.set(jti, expiresAtMs);
    }
  }

  function triggerOpportunisticCleanup() {
    pendingRevocations += 1;
    const now = Date.now();
    if (
      cleanupInFlight ||
      (now - lastCleanupAt < cleanupIntervalMs && pendingRevocations < cleanupEvery)
    ) {
      return;
    }
    lastCleanupAt = now;
    pendingRevocations = 0;
    cleanupInFlight = pruneExpiredRevokedTokens(prisma, {
      batchSize: cleanupBatchSize,
      now: new Date(now),
    })
      .catch(() => 0)
      .finally(() => {
        cleanupInFlight = null;
      });
  }

  /**
   * Checks durable revocation state. Throws on DB errors so callers fail closed.
   */
  async function isRevoked(jti: string): Promise<boolean> {
    if (!jti) return true;
    const cachedExpMs = positiveCache.get(jti);
    if (cachedExpMs !== undefined) {
      if (cachedExpMs > Date.now()) {
        return true;
      }
      positiveCache.delete(jti);
    }

    const row = await prisma.revokedToken.findUnique({
      where: { jti },
      select: { expiresAt: true },
    });
    if (!row) return false;

    cachePositive(jti, row.expiresAt.getTime());
    return true;
  }

  /**
   * Persists token revocation durably in PostgreSQL. Safe across concurrent calls (P2002 ignored).
   * Throws unexpected database errors so security-critical paths can fail closed.
   */
  async function revoke(
    jti: string,
    userId: string,
    expSeconds: unknown,
    reason: string,
    fallbackTtlSeconds: number,
  ): Promise<void> {
    if (!jti || !userId) return;
    const expiresAt = resolveExpiryDate(expSeconds, fallbackTtlSeconds);
    try {
      await prisma.revokedToken.create({
        data: { jti, userId, expiresAt, reason },
      });
    } catch (error) {
      if (isPrismaErrorCode(error, "P2002")) {
        cachePositive(jti, expiresAt.getTime());
        return;
      }
      if (isPrismaErrorCode(error, "P2003")) {
        // Associated user account no longer exists; access is already denied on user lookup.
        cachePositive(jti, expiresAt.getTime());
        return;
      }
      throw error;
    }
    cachePositive(jti, expiresAt.getTime());
    triggerOpportunisticCleanup();
  }

  /**
   * Atomically claims a session JTI during refresh via PostgreSQL unique constraint.
   * Guarantees only one concurrent caller succeeds in rotating a given token.
   */
  async function claimForRefresh(
    jti: string,
    userId: string,
    expSeconds: unknown,
    fallbackTtlSeconds: number,
  ): Promise<boolean> {
    if (!jti || !userId) return false;
    const expiresAt = resolveExpiryDate(expSeconds, fallbackTtlSeconds);
    try {
      await prisma.revokedToken.create({
        data: { jti, userId, expiresAt, reason: "rotated" },
      });
    } catch (error) {
      if (isPrismaErrorCode(error, "P2002") || isPrismaErrorCode(error, "P2003")) {
        cachePositive(jti, expiresAt.getTime());
        return false;
      }
      throw error;
    }
    cachePositive(jti, expiresAt.getTime());
    triggerOpportunisticCleanup();
    return true;
  }

  return {
    isRevoked,
    revoke,
    claimForRefresh,
  };
}
