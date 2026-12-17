import { randomBytes, randomUUID, timingSafeEqual } from "node:crypto";
import Fastify, {
  type FastifyReply,
  type FastifyRequest
} from "fastify";

import fastifyJwt from "@fastify/jwt";
import rateLimit from "@fastify/rate-limit";
import argon2 from "argon2";
import { repositoryRoutes, type RepositoryOptions } from "./repositories/routes.js";
import { RepositoryError } from "./repositories/github.js";
import { createRevocationStore } from "./revocation.js";

import { Prisma } from "./generated/prisma/client.js";
import type { PrismaClient } from "./generated/prisma/client.js";

// Fastify JWT type definitions
declare module "@fastify/jwt" {
  interface FastifyJWT {
    payload: {
      sub: string;
      jti?: string;
      exp?: number;
      absExp?: number;
    };
    user: {
      sub: string;
      jti?: string;
      exp?: number;
      absExp?: number;
    };
  }
}

const SESSION_COOKIE = "bugsnap_session";
const CSRF_COOKIE = "bugsnap_csrf";
const DEFAULT_SESSION_TTL_SECONDS = 900;
const DEFAULT_SESSION_MAX_LIFETIME_SECONDS = 28_800;
const UNSAFE_METHODS = new Set(["POST", "PUT", "PATCH", "DELETE"]);

function resolveSessionPolicy(): { ttlSeconds: number; maxLifetimeSeconds: number } {
  const parseBounded = (name: string, fallback: number, min: number, max: number) => {
    const raw = process.env[name]?.trim();
    if (!raw) return fallback;
    const n = Number(raw);
    if (!Number.isInteger(n) || n < min || n > max) {
      throw new Error(`Invalid ${name}: expected integer between ${min} and ${max}`);
    }
    return n;
  };
  const ttlSeconds = parseBounded("SESSION_TTL_SECONDS", DEFAULT_SESSION_TTL_SECONDS, 300, 3600);
  const maxLifetimeSeconds = parseBounded(
    "SESSION_MAX_LIFETIME_SECONDS",
    Math.max(DEFAULT_SESSION_MAX_LIFETIME_SECONDS, ttlSeconds),
    ttlSeconds,
    86_400,
  );
  return { ttlSeconds, maxLifetimeSeconds };
}

function parseCookies(header: string | undefined): Record<string, string> {
  const result: Record<string, string> = {};
  if (!header) return result;
  for (const part of header.split(";")) {
    const eq = part.indexOf("=");
    if (eq <= 0) continue;
    const key = part.slice(0, eq).trim();
    const rawVal = part.slice(eq + 1).trim();
    if (!key) continue;
    try {
      result[key] = decodeURIComponent(rawVal);
    } catch {
      result[key] = rawVal;
    }
  }
  return result;
}

function isSecureRequest(request: FastifyRequest): boolean {
  if (process.env.COOKIE_SECURE === "true") return true;
  if (process.env.COOKIE_SECURE === "false") return false;
  if (request.protocol === "https") return true;
  const forwarded = String(request.headers["x-forwarded-proto"] ?? "")
    .split(",")[0]
    .trim()
    .toLowerCase();
  if (forwarded === "https") return true;
  if (process.env.NODE_ENV === "production") {
    const host = String(request.hostname ?? "")
      .replace(/^\[|\]$/g, "")
      .split(":")[0]
      .toLowerCase();
    if (host && host !== "localhost" && host !== "127.0.0.1" && host !== "::1") {
      return true;
    }
  }
  return false;
}

function setSessionCookies(
  request: FastifyRequest,
  reply: FastifyReply,
  accessToken: string,
  csrfToken: string,
  maxAgeSeconds = DEFAULT_SESSION_TTL_SECONDS,
) {
  const secure = isSecureRequest(request) ? "; Secure" : "";
  reply.header("Set-Cookie", [
    `${SESSION_COOKIE}=${encodeURIComponent(accessToken)}; Path=/; HttpOnly; SameSite=Lax; Max-Age=${maxAgeSeconds}${secure}`,
    `${CSRF_COOKIE}=${encodeURIComponent(csrfToken)}; Path=/; SameSite=Lax; Max-Age=${maxAgeSeconds}${secure}`,
  ]);
}

function setCsrfCookie(
  request: FastifyRequest,
  reply: FastifyReply,
  csrfToken: string,
  maxAgeSeconds = DEFAULT_SESSION_TTL_SECONDS,
) {
  const secure = isSecureRequest(request) ? "; Secure" : "";
  reply.header(
    "Set-Cookie",
    `${CSRF_COOKIE}=${encodeURIComponent(csrfToken)}; Path=/; SameSite=Lax; Max-Age=${maxAgeSeconds}${secure}`,
  );
}

function clearSessionCookies(request: FastifyRequest, reply: FastifyReply) {
  const secure = isSecureRequest(request) ? "; Secure" : "";
  reply.header("Set-Cookie", [
    `${SESSION_COOKIE}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0; Expires=Thu, 01 Jan 1970 00:00:00 GMT${secure}`,
    `${CSRF_COOKIE}=; Path=/; SameSite=Lax; Max-Age=0; Expires=Thu, 01 Jan 1970 00:00:00 GMT${secure}`,
  ]);
}

function constantTimeEqual(a: string, b: string): boolean {
  const bufA = Buffer.from(a);
  const bufB = Buffer.from(b);
  if (bufA.length !== bufB.length) return false;
  return timingSafeEqual(bufA, bufB);
}

function hasValidCsrf(cookies: Record<string, string>, request: FastifyRequest): boolean {
  const csrfCookie = cookies[CSRF_COOKIE];
  const csrfHeader = request.headers["x-csrf-token"];
  return (
    typeof csrfCookie === "string" &&
    csrfCookie.length > 0 &&
    typeof csrfHeader === "string" &&
    constantTimeEqual(csrfCookie, csrfHeader)
  );
}

type WorkspaceRole = "OWNER" | "ADMIN" | "MEMBER";

type RegisterBody = {
  email: string;
  password: string;
  name?: string;
};

type LoginBody = {
  email: string;
  password: string;
};

type CreateWorkspaceBody = {
  name: string;
  slug: string;
};

type AddMemberBody = {
  email: string;
  role?: "ADMIN" | "MEMBER";
};

type CreateProjectBody = {
  workspaceId: string;
  name: string;
  slug: string;
  description?: string;
};

type CreateReportBody = {
  title: string;
  description: string;
  pageUrl: string;
  severity?: "LOW" | "MEDIUM" | "HIGH" | "CRITICAL";
  browserName?: string;
  browserVersion?: string;
  operatingSystem?: string;
  viewportWidth?: number;
  viewportHeight?: number;
};

const bugStatuses = [
  "OPEN",
  "IN_PROGRESS",
  "RESOLVED",
  "CLOSED"
] as const;

const bugSeverities = [
  "LOW",
  "MEDIUM",
  "HIGH",
  "CRITICAL"
] as const;

export function buildApp(prisma: PrismaClient, jwtSecret: string, logLevel?: string, repositoryOptions?: RepositoryOptions) {
  if (!jwtSecret || Buffer.byteLength(jwtSecret) < 32) {
    throw new Error("JWT_SECRET is missing or too short");
  }
  const sessionPolicy = resolveSessionPolicy();

  const app = Fastify({
    logger: logLevel ? { level: logLevel, redact: ["req.headers.authorization", "req.headers.cookie"] } : false
  });

  app.addHook("onClose", async () => { await prisma.$disconnect(); });

  // Register JWT plugin
  app.register(fastifyJwt, {
    secret: jwtSecret,
    sign: {
      expiresIn: sessionPolicy.ttlSeconds
    },
    verify: {
      algorithms: ["HS256"]
    }
  });

  const rawGlobalMax = process.env.API_RATE_LIMIT_MAX?.trim();
  const globalRateMax = rawGlobalMax ? Number(rawGlobalMax) : 300;
  if (!Number.isInteger(globalRateMax) || globalRateMax < 60 || globalRateMax > 2000) {
    throw new Error("Invalid API_RATE_LIMIT_MAX: expected integer between 60 and 2000");
  }

  // Register rate limiter (strict auth/scan/mutation route limits still apply independently)
  app.register(rateLimit, {
    max: globalRateMax,
    timeWindow: "1 minute"
  });

  const revocation = createRevocationStore(prisma);

  async function revokeCookieSessionIfValid(request: FastifyRequest): Promise<void> {
    const cookieToken = parseCookies(request.headers.cookie)[SESSION_COOKIE];
    if (typeof cookieToken !== "string" || !cookieToken.trim()) return;
    let decoded: { sub?: string; jti?: string; exp?: number } | null = null;
    try {
      decoded = app.jwt.verify<{ sub?: string; jti?: string; exp?: number }>(cookieToken);
    } catch {
      return;
    }
    if (typeof decoded?.jti === "string" && decoded.jti && typeof decoded?.sub === "string" && decoded.sub) {
      await revocation.revoke(decoded.jti, decoded.sub, decoded.exp, "replaced", sessionPolicy.ttlSeconds);
    }
  }

  app.register(async function routes(app) {
    app.addHook("onSend", async (request, reply) => {
      if (request.headers.authorization || request.headers.cookie || request.routeOptions.url?.startsWith("/auth/")) {
        reply.header("Cache-Control", "no-store");
      }
    });

    app.addHook("preHandler", async (request, reply) => {
      if (["POST", "PATCH"].includes(request.method) &&
          (!request.body || typeof request.body !== "object" || Array.isArray(request.body))) {
        return reply.code(400).send({ error: "Expected a JSON object" });
      }
    });

    // ==========================================
    // UTILITY FUNCTIONS
    // ==========================================

    function isValidString(value: unknown): value is string {
      return (
        typeof value === "string" &&
        value.trim().length > 0
      );
    }

    function isValidEmail(email: string): boolean {
      return (
        email.length <= 254 &&
        /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)
      );
    }

    function isValidPageUrl(value: string): boolean {
      try {
        const url = new URL(value);

        return (
          url.protocol === "http:" ||
          url.protocol === "https:"
        );
      } catch {
        return false;
      }
    }

    function canManageWorkspace(
      role: WorkspaceRole | null
    ): boolean {
      return role === "OWNER" || role === "ADMIN";
    }

    async function getWorkspaceRole(
      userId: string,
      workspaceId: string
    ): Promise<WorkspaceRole | null> {
      const membership = await prisma.membership.findUnique({
        where: {
          workspaceId_userId: {
            workspaceId,
            userId
          }
        },
        select: {
          role: true
        }
      });

      return membership?.role ?? null;
    }

    // ==========================================
    // AUTHENTICATION MIDDLEWARE
    // ==========================================

    const authenticate = async (
      request: FastifyRequest,
      reply: FastifyReply
    ): Promise<void> => {
      const authHeader = request.headers.authorization;
      let cookieAuth = false;
      let cookies: Record<string, string> = {};

      try {
        if (authHeader) {
          await request.jwtVerify();
        } else {
          cookies = parseCookies(request.headers.cookie);
          const cookieToken = cookies[SESSION_COOKIE];
          if (!isValidString(cookieToken)) throw new Error("Missing session cookie");
          const decoded = app.jwt.verify<{ sub: string; jti?: string; exp?: number }>(cookieToken);
          request.user = decoded;
          cookieAuth = true;
        }
        if (!isValidString(request.user?.sub) || !isValidString(request.user?.jti)) {
          throw new Error("Invalid token claims");
        }
      } catch {
        if (!authHeader && isValidString(cookies[SESSION_COOKIE])) {
          clearSessionCookies(request, reply);
        }
        return reply.code(401).send({
          error: "Missing or invalid access token"
        });
      }

      let revoked = false;
      try {
        revoked = await revocation.isRevoked(request.user.jti!);
      } catch (error) {
        app.log.error({ errorType: error instanceof Error ? error.name : "Unknown" }, "Token revocation check failed");
        return reply.code(503).send({
          error: "Session verification unavailable"
        });
      }

      if (revoked) {
        if (!authHeader && isValidString(cookies[SESSION_COOKIE])) {
          clearSessionCookies(request, reply);
        }
        return reply.code(401).send({
          error: "Missing or invalid access token"
        });
      }

      if (cookieAuth) {
        (request as FastifyRequest & { cookieAuthenticated?: boolean; parsedCookies?: Record<string, string> }).cookieAuthenticated = true;
        (request as FastifyRequest & { parsedCookies?: Record<string, string> }).parsedCookies = cookies;
        if (UNSAFE_METHODS.has(request.method) && !hasValidCsrf(cookies, request)) {
          return reply.code(403).send({
            error: "Invalid or missing CSRF token"
          });
        }
      }
    };

    // ==========================================
    // HEALTH CHECK
    // ==========================================

    repositoryRoutes(app, prisma, authenticate, repositoryOptions);

    app.get("/health", async () => ({
      status: "ok",
      service: "bugsnap-api",
      version: "0.1.0",
      timestamp: new Date().toISOString()
    }));

    // DATABASE HEALTH CHECK
    app.get("/health/db", async (_request, reply) => {
      try {
        await prisma.$queryRaw`SELECT 1`;

        return {
          status: "ok",
          database: "connected"
        };
      } catch (error) {
        app.log.error({ errorType: error instanceof Error ? error.name : "Unknown" }, "Database health check failed");

        return reply.code(503).send({
          status: "error",
          database: "unavailable"
        });
      }
    });

    // ==========================================
    // USER REGISTRATION
    // ==========================================

    app.post<{ Body: RegisterBody }>(
      "/auth/register",
      {
        config: {
          rateLimit: {
            max: 5,
            timeWindow: "15 minutes"
          }
        }
      },
      async (request, reply) => {
        const { email, password, name } = request.body;

        if (
          !isValidString(email) ||
          !isValidEmail(email.trim()) ||
          typeof password !== "string" ||
          password.trim().length === 0 ||
          password.length < 12 ||
          password.length > 128
        ) {
          return reply.code(400).send({
            error: "Provide a valid email and password between 12 and 128 characters"
          });
        }

        if (
          name !== undefined &&
          (!isValidString(name) || name.length > 80)
        ) {
          return reply.code(400).send({
            error: "Name must contain 1 to 80 characters"
          });
        }

        const normalizedEmail = email.trim().toLowerCase();

        // Hash password using Argon2id
        const passwordHash = await argon2.hash(password, {
          type: argon2.argon2id
        });

        const user = await prisma.user.create({
          data: {
            email: normalizedEmail,
            passwordHash,
            name: name?.trim() || null
          },
          select: {
            id: true,
            email: true,
            name: true,
            createdAt: true
          }
        });

        try {
          await revokeCookieSessionIfValid(request);
        } catch (error) {
          app.log.error({ errorType: error instanceof Error ? error.name : "Unknown" }, "Failed to revoke prior session on register");
          return reply.code(503).send({
            error: "Session verification unavailable"
          });
        }
        const nowSec = Math.floor(Date.now() / 1000);
        const absExp = nowSec + sessionPolicy.maxLifetimeSeconds;
        const accessToken = app.jwt.sign(
          {
            sub: user.id,
            jti: randomUUID(),
            absExp
          },
          { expiresIn: sessionPolicy.ttlSeconds }
        );
        const csrfToken = randomBytes(24).toString("base64url");
        setSessionCookies(request, reply, accessToken, csrfToken, sessionPolicy.ttlSeconds);

        return reply.code(201).send({
          message: "Registration successful",
          accessToken,
          tokenType: "Bearer",
          expiresIn: sessionPolicy.ttlSeconds,
          maxExpiresIn: sessionPolicy.maxLifetimeSeconds,
          csrfToken,
          user
        });
      }
    );

    // ==========================================
    // USER LOGIN
    // ==========================================

    app.post<{ Body: LoginBody }>(
      "/auth/login",
      {
        config: {
          rateLimit: {
            max: 5,
            timeWindow: "15 minutes"
          }
        }
      },
      async (request, reply) => {
        const { email, password } = request.body;

        if (
          !isValidString(email) ||
          !isValidString(password) || password.length > 128 || !isValidEmail(email.trim())
        ) {
          return reply.code(400).send({
            error: "Email and password are required"
          });
        }

        const normalizedEmail = email.trim().toLowerCase();

        const user = await prisma.user.findUnique({
          where: {
            email: normalizedEmail
          }
        });

        if (!user || !user.passwordHash) {
          return reply.code(401).send({
            error: "Invalid email or password"
          });
        }

        const passwordMatches = await argon2.verify(
          user.passwordHash,
          password
        );

        if (!passwordMatches) {
          return reply.code(401).send({
            error: "Invalid email or password"
          });
        }

        try {
          await revokeCookieSessionIfValid(request);
        } catch (error) {
          app.log.error({ errorType: error instanceof Error ? error.name : "Unknown" }, "Failed to revoke prior session on login");
          return reply.code(503).send({
            error: "Session verification unavailable"
          });
        }
        const nowSec = Math.floor(Date.now() / 1000);
        const absExp = nowSec + sessionPolicy.maxLifetimeSeconds;
        const accessToken = app.jwt.sign(
          {
            sub: user.id,
            jti: randomUUID(),
            absExp
          },
          { expiresIn: sessionPolicy.ttlSeconds }
        );
        const csrfToken = randomBytes(24).toString("base64url");
        setSessionCookies(request, reply, accessToken, csrfToken, sessionPolicy.ttlSeconds);

        return {
          message: "Login successful",
          accessToken,
          tokenType: "Bearer",
          expiresIn: sessionPolicy.ttlSeconds,
          maxExpiresIn: sessionPolicy.maxLifetimeSeconds,
          csrfToken,
          user: {
            id: user.id,
            email: user.email,
            name: user.name
          }
        };
      }
    );

    // ==========================================
    // GET CURRENT USER
    // ==========================================

    app.get(
      "/auth/me",
      {
        onRequest: authenticate
      },
      async (request, reply) => {
        const user = await prisma.user.findUnique({
          where: {
            id: request.user.sub
          },
          select: {
            id: true,
            email: true,
            name: true,
            createdAt: true
          }
        });

        if (!user) {
          clearSessionCookies(request, reply);
          return reply.code(401).send({
            error: "User account not found"
          });
        }

        const nowSec = Math.floor(Date.now() / 1000);
        const exp = request.user.exp;
        const expiresIn = typeof exp === "number"
          ? Math.max(1, Math.floor(exp - nowSec))
          : sessionPolicy.ttlSeconds;
        const rawIat = (request.user as { iat?: unknown }).iat;
        const absExp = typeof request.user.absExp === "number"
          ? request.user.absExp
          : (typeof rawIat === "number" ? rawIat : nowSec) + sessionPolicy.maxLifetimeSeconds;
        const maxExpiresIn = Math.max(expiresIn, Math.floor(absExp - nowSec));
        const reqExt = request as FastifyRequest & { cookieAuthenticated?: boolean; parsedCookies?: Record<string, string> };
        if (reqExt.cookieAuthenticated) {
          let csrfToken = reqExt.parsedCookies?.[CSRF_COOKIE];
          if (!csrfToken) {
            csrfToken = randomBytes(24).toString("base64url");
            setCsrfCookie(request, reply, csrfToken, expiresIn);
          }
          return { user, expiresIn, maxExpiresIn, csrfToken };
        }

        return { user, expiresIn, maxExpiresIn };
      }
    );

    // ==========================================
    // SLIDING SESSION RENEWAL (BOUNDED BY HARD MAX LIFETIME)
    // ==========================================

    app.post(
      "/auth/refresh",
      {
        onRequest: authenticate,
        config: {
          rateLimit: {
            hook: "preHandler",
            max: 30,
            timeWindow: "15 minutes",
            keyGenerator: (request) => request.user.sub
          }
        }
      },
      async (request, reply) => {
        const user = await prisma.user.findUnique({
          where: { id: request.user.sub },
          select: { id: true, email: true, name: true, createdAt: true }
        });

        if (!user) {
          clearSessionCookies(request, reply);
          return reply.code(401).send({
            error: "User account not found"
          });
        }

        const nowSec = Math.floor(Date.now() / 1000);
        const rawIat = (request.user as { iat?: unknown }).iat;
        const absExp = typeof request.user.absExp === "number"
          ? request.user.absExp
          : (typeof rawIat === "number" ? rawIat : nowSec) + sessionPolicy.maxLifetimeSeconds;
        const remainingMax = Math.floor(absExp - nowSec);
        if (remainingMax <= 30) {
          try {
            await revocation.revoke(request.user.jti!, user.id, request.user.exp, "max_lifetime", sessionPolicy.ttlSeconds);
          } catch (error) {
            app.log.error({ errorType: error instanceof Error ? error.name : "Unknown" }, "Session revocation failed at lifetime ceiling");
            clearSessionCookies(request, reply);
            return reply.code(503).send({
              error: "Session verification unavailable"
            });
          }
          clearSessionCookies(request, reply);
          return reply.code(401).send({
            error: "Session maximum lifetime reached. Sign in again."
          });
        }

        const nextTtl = Math.min(sessionPolicy.ttlSeconds, remainingMax);
        let claimed = false;
        try {
          claimed = await revocation.claimForRefresh(
            request.user.jti!,
            user.id,
            request.user.exp,
            sessionPolicy.ttlSeconds,
          );
        } catch (error) {
          app.log.error({ errorType: error instanceof Error ? error.name : "Unknown" }, "Atomic session refresh lock failed");
          return reply.code(503).send({
            error: "Session verification unavailable"
          });
        }
        if (!claimed) {
          clearSessionCookies(request, reply);
          return reply.code(401).send({
            error: "Session token already used or revoked"
          });
        }

        const accessToken = app.jwt.sign(
          {
            sub: user.id,
            jti: randomUUID(),
            absExp
          },
          { expiresIn: nextTtl }
        );
        const csrfToken = randomBytes(24).toString("base64url");
        setSessionCookies(request, reply, accessToken, csrfToken, nextTtl);

        return {
          message: "Session renewed",
          accessToken,
          tokenType: "Bearer",
          expiresIn: nextTtl,
          maxExpiresIn: remainingMax,
          csrfToken,
          user
        };
      }
    );

    // ==========================================
    // USER LOGOUT
    // ==========================================

    app.post(
      "/auth/logout",
      async (request, reply) => {
        const authHeader = request.headers.authorization;
        let handledBearer = false;
        let bearerToken: { sub: string; jti: string; exp?: number } | null = null;
        if (authHeader) {
          try {
            await request.jwtVerify();
            if (isValidString(request.user?.sub) && isValidString(request.user?.jti)) {
              bearerToken = { sub: request.user.sub, jti: request.user.jti, exp: request.user.exp };
            }
            handledBearer = true;
          } catch {
            // Fall through to cookie check if bearer verification failed.
          }
        }
        if (bearerToken) {
          try {
            await revocation.revoke(bearerToken.jti, bearerToken.sub, bearerToken.exp, "logout", sessionPolicy.ttlSeconds);
          } catch (error) {
            app.log.error({ errorType: error instanceof Error ? error.name : "Unknown" }, "Session revocation failed during logout");
            clearSessionCookies(request, reply);
            return reply.code(503).send({ error: "Session revocation unavailable" });
          }
        }
        if (!handledBearer) {
          const cookies = parseCookies(request.headers.cookie);
          const cookieToken = cookies[SESSION_COOKIE];
          if (isValidString(cookieToken)) {
            let decoded: { sub?: string; jti?: string; exp?: number } | null = null;
            try {
              decoded = app.jwt.verify<{ sub?: string; jti?: string; exp?: number }>(cookieToken);
            } catch {
              decoded = null;
            }
            if (decoded && isValidString(decoded.sub) && isValidString(decoded.jti)) {
              let alreadyRevoked = false;
              try {
                alreadyRevoked = await revocation.isRevoked(decoded.jti);
              } catch (error) {
                app.log.error({ errorType: error instanceof Error ? error.name : "Unknown" }, "Session revocation lookup failed during logout");
                clearSessionCookies(request, reply);
                return reply.code(503).send({ error: "Session revocation unavailable" });
              }
              if (!alreadyRevoked) {
                if (!hasValidCsrf(cookies, request)) {
                  return reply.code(403).send({
                    error: "Invalid or missing CSRF token"
                  });
                }
                try {
                  await revocation.revoke(decoded.jti, decoded.sub, decoded.exp, "logout", sessionPolicy.ttlSeconds);
                } catch (error) {
                  app.log.error({ errorType: error instanceof Error ? error.name : "Unknown" }, "Session revocation write failed during logout");
                  clearSessionCookies(request, reply);
                  return reply.code(503).send({ error: "Session revocation unavailable" });
                }
              }
            }
          }
        }
        clearSessionCookies(request, reply);
        return { message: "Signed out" };
      }
    );

    // ==========================================
    // CREATE WORKSPACE
    // ==========================================

    app.post<{ Body: CreateWorkspaceBody }>(
      "/workspaces",
      {
        onRequest: authenticate
      },
      async (request, reply) => {
        const { name, slug } = request.body;

        if (
          !isValidString(name) ||
          name.trim().length > 100 ||
          !isValidString(slug)
        ) {
          return reply.code(400).send({
            error: "Valid workspace name and slug are required"
          });
        }

        const normalizedSlug = slug.trim().toLowerCase();

        if (normalizedSlug.length > 120 || !/^[a-z0-9]+(?:-[a-z0-9]+)*$/.test(normalizedSlug)) {
          return reply.code(400).send({
            error: "Invalid workspace slug"
          });
        }

        // Create workspace and OWNER membership atomically
        const workspace = await prisma.$transaction(async (tx) => {
          const createdWorkspace = await tx.workspace.create({
            data: {
              name: name.trim(),
              slug: normalizedSlug,
              createdById: request.user.sub
            }
          });

          await tx.membership.create({
            data: {
              userId: request.user.sub,
              workspaceId: createdWorkspace.id,
              role: "OWNER"
            }
          });

          return createdWorkspace;
        });

        return reply.code(201).send({
          message: "Workspace created successfully",
          workspace,
          role: "OWNER"
        });
      }
    );

    // ==========================================
    // GET MY WORKSPACES
    // ==========================================

    app.get(
      "/workspaces",
      {
        onRequest: authenticate
      },
      async (request) => {
        const memberships = await prisma.membership.findMany({
          where: {
            userId: request.user.sub
          },
          include: {
            workspace: true
          },
          orderBy: [{ createdAt: "desc" }, { id: "desc" }]
        });

        return {
          count: memberships.length,
          workspaces: memberships.map((membership) => ({
            ...membership.workspace,
            role: membership.role
          }))
        };
      }
    );

    // ==========================================
    // GET WORKSPACE MEMBERS
    // ==========================================

    app.get<{
      Params: { workspaceId: string };
    }>(
      "/workspaces/:workspaceId/members",
      {
        onRequest: authenticate
      },
      async (request, reply) => {
        const { workspaceId } = request.params;

        const role = await getWorkspaceRole(
          request.user.sub,
          workspaceId
        );

        if (!role) {
          return reply.code(403).send({
            error: "Workspace access denied"
          });
        }

        const members = await prisma.membership.findMany({
          where: {
            workspaceId
          },
          include: {
            user: {
              select: {
                id: true,
                email: true,
                name: true
              }
            }
          },
          orderBy: [{ createdAt: "asc" }, { id: "asc" }]
        });

        return {
          count: members.length,
          members
        };
      }
    );

    // ==========================================
    // ADD WORKSPACE MEMBER
    // ==========================================

    app.post<{
      Params: { workspaceId: string };
      Body: AddMemberBody;
    }>(
      "/workspaces/:workspaceId/members",
      {
        onRequest: authenticate
      },
      async (request, reply) => {
        const { workspaceId } = request.params;
        const { email, role: requestedRole } = request.body;

        const requesterRole = await getWorkspaceRole(
          request.user.sub,
          workspaceId
        );

        if (!canManageWorkspace(requesterRole)) {
          return reply.code(403).send({
            error: "Only workspace owners and admins can add members"
          });
        }

        if (
          requestedRole !== undefined &&
          requestedRole !== "ADMIN" &&
          requestedRole !== "MEMBER"
        ) {
          return reply.code(400).send({
            error: "Invalid workspace role"
          });
        }

        const newRole = requestedRole ?? "MEMBER";

        if (
          newRole === "ADMIN" &&
          requesterRole !== "OWNER"
        ) {
          return reply.code(403).send({
            error: "Only the workspace owner can add admins"
          });
        }

        if (!isValidString(email) || !isValidEmail(email.trim())) {
          return reply.code(400).send({
            error: "Valid email is required"
          });
        }

        const user = await prisma.user.findUnique({
          where: {
            email: email.trim().toLowerCase()
          }
        });

        if (!user) {
          return reply.code(404).send({
            error: "User must register before joining a workspace"
          });
        }

        const membership = await prisma.membership.create({
          data: {
            workspaceId,
            userId: user.id,
            role: newRole
          },
          include: {
            user: {
              select: {
                id: true,
                email: true,
                name: true
              }
            }
          }
        });

        return reply.code(201).send({
          message: "Workspace member added",
          membership
        });
      }
    );

    // ==========================================
    // CHANGE WORKSPACE MEMBER ROLE
    // ==========================================

    app.patch<{
      Params: {
        workspaceId: string;
        userId: string;
      };
      Body: {
        role: "ADMIN" | "MEMBER";
      };
    }>(
      "/workspaces/:workspaceId/members/:userId/role",
      {
        onRequest: authenticate
      },
      async (request, reply) => {
        const { workspaceId, userId } = request.params;
        const { role } = request.body;

        const requesterRole = await getWorkspaceRole(
          request.user.sub,
          workspaceId
        );

        if (requesterRole !== "OWNER") {
          return reply.code(403).send({
            error: "Only the workspace owner can change member roles"
          });
        }

        if (role !== "ADMIN" && role !== "MEMBER") {
          return reply.code(400).send({
            error: "Role must be ADMIN or MEMBER"
          });
        }

        const targetMembership = await prisma.membership.findUnique({
          where: {
            workspaceId_userId: {
              workspaceId,
              userId
            }
          }
        });

        if (!targetMembership) {
          return reply.code(404).send({
            error: "Workspace membership not found"
          });
        }

        if (targetMembership.role === "OWNER") {
          return reply.code(403).send({
            error: "Owner role cannot be changed using this endpoint"
          });
        }

        const updatedMembership = await prisma.membership.update({
          where: {
            workspaceId_userId: {
              workspaceId,
              userId
            }
          },
          data: {
            role
          }
        });

        return {
          message: "Workspace role updated",
          membership: updatedMembership
        };
      }
    );

    // ==========================================
    // CREATE PROJECT
    // OWNER AND ADMIN ONLY
    // ==========================================

    app.post<{ Body: CreateProjectBody }>(
      "/projects",
      {
        onRequest: authenticate
      },
      async (request, reply) => {
        const {
          workspaceId,
          name,
          slug,
          description
        } = request.body;

        if (
          (description !== undefined && (typeof description !== "string" || description.length > 20000)) ||
          !isValidString(workspaceId) ||
          !isValidString(name) ||
          name.trim().length > 120 ||
          !isValidString(slug)
        ) {
          return reply.code(400).send({
            error: "workspaceId, name and slug are required"
          });
        }

        const role = await getWorkspaceRole(
          request.user.sub,
          workspaceId
        );

        if (!canManageWorkspace(role)) {
          return reply.code(403).send({
            error: "Only workspace owners and admins can create projects"
          });
        }

        const normalizedSlug = slug.trim().toLowerCase();

        if (normalizedSlug.length > 120 || !/^[a-z0-9]+(?:-[a-z0-9]+)*$/.test(normalizedSlug)) {
          return reply.code(400).send({
            error: "Invalid project slug"
          });
        }

        const project = await prisma.project.create({
          data: {
            workspaceId,
            name: name.trim(),
            slug: normalizedSlug,
            description: description?.trim() || null
          }
        });

        return reply.code(201).send(project);
      }
    );

    // ==========================================
    // GET PROJECTS
    // ==========================================

    app.get<{
      Querystring: { workspaceId?: string };
    }>(
      "/projects",
      {
        onRequest: authenticate
      },
      async (request, reply) => {
        const { workspaceId } = request.query;

        if (!isValidString(workspaceId)) {
          return reply.code(400).send({
            error: "workspaceId query parameter is required"
          });
        }

        const role = await getWorkspaceRole(
          request.user.sub,
          workspaceId
        );

        if (!role) {
          return reply.code(403).send({
            error: "Workspace access denied"
          });
        }

        const projects = await prisma.project.findMany({
          where: {
            workspaceId
          },
          orderBy: [{ createdAt: "desc" }, { id: "desc" }]
        });

        return {
          count: projects.length,
          projects
        };
      }
    );

    app.patch<{
      Params: { projectId: string };
      Body: Partial<Omit<CreateProjectBody, "workspaceId">>;
    }>("/projects/:projectId", { onRequest: authenticate }, async (request, reply) => {
      const { projectId } = request.params;
      const { name, slug, description } = request.body;
      if (name === undefined && slug === undefined && description === undefined) {
        return reply.code(400).send({ error: "Provide a project name, slug or description" });
      }
      if (name !== undefined && (!isValidString(name) || name.trim().length > 120)) {
        return reply.code(400).send({ error: "Project name must contain 1 to 120 characters" });
      }
      if (description !== undefined && (typeof description !== "string" || description.length > 20000)) {
        return reply.code(400).send({ error: "Project description must contain at most 20,000 characters" });
      }
      const normalizedSlug = typeof slug === "string" ? slug.trim().toLowerCase() : "";
      if (slug !== undefined && (normalizedSlug.length > 120 || !/^[a-z0-9]+(?:-[a-z0-9]+)*$/.test(normalizedSlug))) {
        return reply.code(400).send({ error: "Invalid project slug" });
      }

      const project = await prisma.project.findUnique({
        where: { id: projectId },
        select: { workspaceId: true }
      });
      if (!project) return reply.code(404).send({ error: "Project not found" });
      if (!canManageWorkspace(await getWorkspaceRole(request.user.sub, project.workspaceId))) {
        return reply.code(403).send({ error: "Only workspace owners and admins can edit projects" });
      }
      return prisma.project.update({
        where: { id: projectId },
        data: {
          ...(name !== undefined && { name: name.trim() }),
          ...(slug !== undefined && { slug: normalizedSlug }),
          ...(description !== undefined && { description: description.trim() || null })
        }
      });
    });

    app.get<{ Params: { workspaceId: string } }>(
      "/workspaces/:workspaceId/reports",
      { onRequest: authenticate },
      async (request, reply) => {
        const { workspaceId } = request.params;
        if (!await getWorkspaceRole(request.user.sub, workspaceId)) {
          return reply.code(403).send({ error: "Workspace access denied" });
        }
        const reports = await prisma.bugReport.findMany({
          where: { project: { workspaceId } },
          orderBy: [{ createdAt: "desc" }, { id: "desc" }]
        });
        return { count: reports.length, reports };
      }
    );

    // ==========================================
    // CREATE BUG REPORT
    // ==========================================

    app.post<{
      Params: { projectId: string };
      Body: CreateReportBody;
    }>(
      "/projects/:projectId/reports",
      {
        onRequest: authenticate
      },
      async (request, reply) => {
        const { projectId } = request.params;

        const {
          title,
          description,
          pageUrl,
          severity,
          browserName,
          browserVersion,
          operatingSystem,
          viewportWidth,
          viewportHeight
        } = request.body;

        if (
          !isValidString(title) ||
          title.trim().length > 200 ||
          !isValidString(description) ||
          description.length > 20000 ||
          !isValidString(pageUrl) ||
          !isValidPageUrl(pageUrl)
        ) {
          return reply.code(400).send({
            error: "Valid title, description and HTTP/HTTPS pageUrl are required"
          });
        }

        if (
          severity !== undefined &&
          !bugSeverities.includes(severity)
        ) {
          return reply.code(400).send({
            error: "Invalid severity"
          });
        }

        if ([browserName, browserVersion, operatingSystem].some(value =>
          value !== undefined && (typeof value !== "string" || value.length > 256)
        )) {
          return reply.code(400).send({ error: "Invalid browser or operating system metadata" });
        }
        for (const dimension of [viewportWidth, viewportHeight]) {
          if (
            dimension !== undefined &&
            (!Number.isInteger(dimension) || dimension < 0 || dimension > 2147483647)
          ) {
            return reply.code(400).send({
              error: "Viewport dimensions must be non-negative integers"
            });
          }
        }

        const project = await prisma.project.findUnique({
          where: {
            id: projectId
          },
          select: {
            workspaceId: true
          }
        });

        if (!project) {
          return reply.code(404).send({
            error: "Project not found"
          });
        }

        const role = await getWorkspaceRole(
          request.user.sub,
          project.workspaceId
        );

        if (!role) {
          return reply.code(403).send({
            error: "Workspace access denied"
          });
        }

        const report = await prisma.bugReport.create({
          data: {
            projectId,
            title: title.trim(),
            description,
            pageUrl,
            ...(severity !== undefined && { severity }),
            browserName,
            browserVersion,
            operatingSystem,
            viewportWidth,
            viewportHeight
          }
        });

        return reply.code(201).send(report);
      }
    );

    // ==========================================
    // GET BUG REPORTS FOR A PROJECT
    // ==========================================

    app.get<{
      Params: { projectId: string };
    }>(
      "/projects/:projectId/reports",
      {
        onRequest: authenticate
      },
      async (request, reply) => {
        const project = await prisma.project.findUnique({
          where: {
            id: request.params.projectId
          },
          select: {
            workspaceId: true
          }
        });

        if (!project) {
          return reply.code(404).send({
            error: "Project not found"
          });
        }

        const role = await getWorkspaceRole(
          request.user.sub,
          project.workspaceId
        );

        if (!role) {
          return reply.code(403).send({
            error: "Workspace access denied"
          });
        }

        const reports = await prisma.bugReport.findMany({
          where: {
            projectId: request.params.projectId
          },
          orderBy: [{ createdAt: "desc" }, { id: "desc" }]
        });

        return {
          count: reports.length,
          reports
        };
      }
    );

    // ==========================================
    // GET SINGLE BUG REPORT
    // ==========================================

    app.get<{
      Params: { reportId: string };
    }>(
      "/reports/:reportId",
      {
        onRequest: authenticate
      },
      async (request, reply) => {
        const report = await prisma.bugReport.findUnique({
          where: {
            id: request.params.reportId
          },
          include: {
            project: {
              select: {
                id: true,
                workspaceId: true,
                name: true,
                slug: true
              }
            }
          }
        });

        if (!report) {
          return reply.code(404).send({
            error: "Bug report not found"
          });
        }

        const role = await getWorkspaceRole(
          request.user.sub,
          report.project.workspaceId
        );

        if (!role) {
          return reply.code(403).send({
            error: "Workspace access denied"
          });
        }

        return report;
      }
    );

    // ==========================================
    // UPDATE BUG REPORT
    // OWNER AND ADMIN ONLY
    // ==========================================

    app.patch<{
      Params: { reportId: string };
      Body: Partial<Pick<CreateReportBody, "title" | "description" | "pageUrl" | "severity">> & {
        status?: (typeof bugStatuses)[number];
      };
    }>(
      "/reports/:reportId",
      {
        onRequest: authenticate
      },
      async (request, reply) => {
        const { status, severity, title, description, pageUrl } = request.body;

        if ([status, severity, title, description, pageUrl].every(value => value === undefined)) {
          return reply.code(400).send({
            error: "Provide at least one report field to update"
          });
        }
        if (title !== undefined && (!isValidString(title) || title.trim().length > 200)) {
          return reply.code(400).send({ error: "Report title must contain 1 to 200 characters" });
        }
        if (description !== undefined && (!isValidString(description) || description.length > 20000)) {
          return reply.code(400).send({ error: "Report description must contain 1 to 20,000 characters" });
        }
        if (pageUrl !== undefined && (!isValidString(pageUrl) || !isValidPageUrl(pageUrl))) {
          return reply.code(400).send({ error: "Enter a valid HTTP or HTTPS page URL" });
        }

        if (
          status !== undefined &&
          !bugStatuses.includes(status)
        ) {
          return reply.code(400).send({
            error: "Invalid bug status"
          });
        }

        if (
          severity !== undefined &&
          !bugSeverities.includes(severity)
        ) {
          return reply.code(400).send({
            error: "Invalid bug severity"
          });
        }

        const existingReport = await prisma.bugReport.findUnique({
          where: {
            id: request.params.reportId
          },
          select: {
            project: {
              select: {
                workspaceId: true
              }
            }
          }
        });

        if (!existingReport) {
          return reply.code(404).send({
            error: "Bug report not found"
          });
        }

        const role = await getWorkspaceRole(
          request.user.sub,
          existingReport.project.workspaceId
        );

        if (!canManageWorkspace(role)) {
          return reply.code(403).send({
            error: "Only workspace owners and admins can update bug reports"
          });
        }

        const report = await prisma.bugReport.update({
          where: {
            id: request.params.reportId
          },
          data: {
            ...(title !== undefined && { title: title.trim() }),
            ...(description !== undefined && { description }),
            ...(pageUrl !== undefined && { pageUrl }),
            ...(status !== undefined && { status }),
            ...(severity !== undefined && { severity })
          }
        });

        return report;
      }
    );

    // ==========================================
    // DELETE BUG REPORT
    // OWNER AND ADMIN ONLY
    // ==========================================

    app.delete<{
      Params: { reportId: string };
    }>(
      "/reports/:reportId",
      {
        onRequest: authenticate
      },
      async (request, reply) => {
        const existingReport = await prisma.bugReport.findUnique({
          where: {
            id: request.params.reportId
          },
          select: {
            project: {
              select: {
                workspaceId: true
              }
            }
          }
        });

        if (!existingReport) {
          return reply.code(404).send({
            error: "Bug report not found"
          });
        }

        const role = await getWorkspaceRole(
          request.user.sub,
          existingReport.project.workspaceId
        );

        if (!canManageWorkspace(role)) {
          return reply.code(403).send({
            error: "Only workspace owners and admins can delete bug reports"
          });
        }

        await prisma.bugReport.delete({
          where: {
            id: request.params.reportId
          }
        });

        return {
          status: "success",
          message: "Bug report deleted successfully"
        };
      }
    );

    // ==========================================
    // GLOBAL ERROR HANDLER
    // ==========================================

    app.setErrorHandler((error, request, reply) => {
      // These upstream messages are constants constructed by our repository service;
      // preserve their gateway status without exposing arbitrary internal errors.
      if (error instanceof RepositoryError) {
        return reply.code(error.statusCode).send({
          error: error.message,
          ...(error.code ? { code: error.code } : {}),
        });
      }
      request.log.error({
        errorType: error instanceof Error ? error.name : "Unknown",
        code: error instanceof Prisma.PrismaClientKnownRequestError ? error.code : undefined
      }, "API request failed");

      // Handle Prisma errors
      if (error instanceof Prisma.PrismaClientKnownRequestError) {
        switch (error.code) {
          case "P2002":
            return reply.code(409).send({
              error: "A record with this unique value already exists"
            });

          case "P2025":
            return reply.code(404).send({
              error: "Requested record not found"
            });

          case "P2003":
            return reply.code(400).send({
              error: "Invalid related record reference"
            });
        }
      }

      // Handle HTTP errors safely.
      // This avoids TypeScript error TS18046.
      if (error instanceof Error) {
        const statusCode =
          "statusCode" in error ? error.statusCode : undefined;

        if (
          typeof statusCode === "number" &&
          statusCode >= 400 &&
          statusCode < 500
        ) {
          return reply.code(statusCode).send({
            error: statusCode === 400 ? "Invalid request" : error.message
          });
        }
      }

      // Unexpected server errors
      return reply.code(500).send({
        error: "Internal server error"
      });
    });
  });
  return app;
}
