import { maskSecrets, type Finding } from "./analysis.js";
import { parseOsvContext, type AnalysisContext } from "./analysis-engine.js";
import { boundedJson, type Fetcher } from "./github.js";
import { normalizePyName } from "./lockfiles.js";

export type AdvisorySeverityLevel = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "UNKNOWN";

export interface OsvAffectedRange {
  type: string;
  introduced: string | null;
  fixed: string | null;
  lastAffected: string | null;
}

export interface OsvReferenceLink {
  type: string;
  url: string;
}

export interface OsvAdvisoryDetail {
  status: "RESOLVED" | "NOT_FOUND" | "UNAVAILABLE" | "MALFORMED";
  advisoryId: string;
  advisoryUrl: string;
  aliases: string[];
  summary: string | null;
  details: string | null;
  withdrawn: string | null;
  isWithdrawn: boolean;
  severity: {
    level: AdvisorySeverityLevel;
    cvssScore: number | null;
    cvssVector: string | null;
    cvssType: string | null;
    source: "DATABASE_SPECIFIC" | "CVSS_VECTOR" | "UNKNOWN";
  };
  affectedPackage: {
    ecosystem: string | null;
    name: string | null;
  };
  affectedRanges: OsvAffectedRange[];
  affectedVersions: string[];
  fixedVersions: string[];
  references: OsvReferenceLink[];
  preconditions: string[];
  error?: string;
}

export interface PackageFixResolution {
  ecosystem: "npm" | "PyPI" | null;
  packageName: string | null;
  currentVersion: string | null;
  candidateFixedVersion: string | null;
  upgradeKind: "ADVISORY_SUPPORTED_CANDIDATE" | "NONE_AVAILABLE";
  testedCompatible: false;
  compatibilityNote: string;
  sameMajorCandidate: boolean | null;
  applicableAdvisoryIds: string[];
  withdrawnAdvisoryIds: string[];
  highestSeverity: AdvisorySeverityLevel;
  allAdvisoriesSatisfied: boolean;
  unresolvedReason: string | null;
  advisories: OsvAdvisoryDetail[];
}

const VALID_ADVISORY_ID = /^[A-Z0-9][A-Z0-9-]{0,99}$/i;

function normalizeNameForCompare(name: string, ecosystem?: string | null) {
  return ecosystem === "PyPI" ? normalizePyName(name) : name.trim().toLowerCase();
}

function mapSeverityLabel(raw: unknown): AdvisorySeverityLevel {
  if (typeof raw !== "string") return "UNKNOWN";
  const upper = raw.trim().toUpperCase();
  if (upper === "CRITICAL") return "CRITICAL";
  if (upper === "HIGH") return "HIGH";
  if (upper === "MODERATE" || upper === "MEDIUM") return "MEDIUM";
  if (upper === "LOW") return "LOW";
  return "UNKNOWN";
}

function scoreToSeverity(score: number): AdvisorySeverityLevel {
  if (score >= 9.0) return "CRITICAL";
  if (score >= 7.0) return "HIGH";
  if (score >= 4.0) return "MEDIUM";
  if (score > 0) return "LOW";
  return "UNKNOWN";
}

// Standard CVSS v3.0/v3.1 Base Score calculation from an exact vector string.
export function computeCvss3BaseScore(vector: string): number | null {
  if (!/^CVSS:3\.[01]\//i.test(vector)) return null;
  const parts = Object.fromEntries(
    vector
      .split("/")
      .slice(1)
      .map((seg) => {
        const idx = seg.indexOf(":");
        return idx > 0 ? [seg.slice(0, idx), seg.slice(idx + 1)] : ["", ""];
      }),
  );

  const av: Record<string, number> = { N: 0.85, A: 0.62, L: 0.55, P: 0.2 };
  const ac: Record<string, number> = { L: 0.77, H: 0.44 };
  const ui: Record<string, number> = { N: 0.85, R: 0.62 };
  const cia: Record<string, number> = { N: 0, L: 0.22, H: 0.56 };
  const scope = parts.S;
  if (!["U", "C"].includes(scope)) return null;
  const prMap: Record<string, number> =
    scope === "U" ? { N: 0.85, L: 0.62, H: 0.27 } : { N: 0.85, L: 0.68, H: 0.5 };

  const AV = av[parts.AV],
    AC = ac[parts.AC],
    PR = prMap[parts.PR],
    UI = ui[parts.UI],
    C = cia[parts.C],
    I = cia[parts.I],
    A = cia[parts.A];

  if ([AV, AC, PR, UI, C, I, A].some((v) => v === undefined)) return null;

  const iss = 1 - (1 - C) * (1 - I) * (1 - A);
  if (iss <= 0) return 0;
  const impact =
    scope === "U"
      ? 6.42 * iss
      : 7.52 * (iss - 0.029) - 3.25 * Math.pow(iss - 0.02, 15);
  if (impact <= 0) return 0;
  const exploitability = 8.22 * AV * AC * PR * UI;
  const raw =
    scope === "U"
      ? Math.min(impact + exploitability, 10)
      : Math.min(1.08 * (impact + exploitability), 10);
  return Math.ceil(raw * 10) / 10;
}

interface ParsedVersion {
  nums: number[];
  pre: Array<string | number>;
}

function parseVersionParts(raw: string): ParsedVersion | null {
  const cleaned = raw.trim().replace(/^v/i, "").split("+")[0];
  if (!cleaned || !/^\d/.test(cleaned)) return null;
  // Handle PEP 440 prerelease markers (a1, b2, rc3, post1, dev1) as well as semver (-alpha.1)
  const dashIdx = cleaned.indexOf("-");
  const coreStr = dashIdx >= 0 ? cleaned.slice(0, dashIdx) : cleaned;
  const preStr = dashIdx >= 0 ? cleaned.slice(dashIdx + 1) : "";

  const pepMatch = coreStr.match(/^(\d+(?:\.\d+)*)((?:a|b|rc|post|dev)\d+)?$/i);
  if (!pepMatch) return null;
  const nums = pepMatch[1].split(".").map((n) => Number(n));
  if (nums.some((n) => !Number.isFinite(n))) return null;

  const preTokens: Array<string | number> = [];
  const combinedPre = [pepMatch[2], preStr].filter(Boolean).join(".");
  if (combinedPre) {
    for (const part of combinedPre.split(/[._-]+/)) {
      if (!part) continue;
      if (/^\d+$/.test(part)) preTokens.push(Number(part));
      else {
        const split = part.match(/^([a-z]+)(\d+)$/i);
        if (split) preTokens.push(split[1].toLowerCase(), Number(split[2]));
        else preTokens.push(part.toLowerCase());
      }
    }
  }
  return { nums, pre: preTokens };
}

export function compareVersions(a: string, b: string): number {
  const pa = parseVersionParts(a);
  const pb = parseVersionParts(b);
  if (!pa || !pb) return a.localeCompare(b);
  const maxLen = Math.max(pa.nums.length, pb.nums.length);
  for (let i = 0; i < maxLen; i++) {
    const da = pa.nums[i] ?? 0;
    const db = pb.nums[i] ?? 0;
    if (da !== db) return da < db ? -1 : 1;
  }
  if (pa.pre.length === 0 && pb.pre.length === 0) return 0;
  if (pa.pre.length === 0) return 1; // release > prerelease
  if (pb.pre.length === 0) return -1;
  const maxPre = Math.max(pa.pre.length, pb.pre.length);
  for (let i = 0; i < maxPre; i++) {
    const xa = pa.pre[i];
    const xb = pb.pre[i];
    if (xa === undefined) return -1;
    if (xb === undefined) return 1;
    if (typeof xa === "number" && typeof xb === "number") {
      if (xa !== xb) return xa < xb ? -1 : 1;
    } else if (typeof xa === "number") {
      return -1;
    } else if (typeof xb === "number") {
      return 1;
    } else if (xa !== xb) {
      return xa < xb ? -1 : 1;
    }
  }
  return 0;
}

function extractPreconditions(summary: string | null, details: string | null): string[] {
  const text = `${summary ?? ""} ${details ?? ""}`.trim();
  if (!text) return ["Inspect the linked OSV advisory to verify vulnerability preconditions and reachability."];
  const sentences = text
    .replace(/\s+/g, " ")
    .split(/(?<=[.!?])\s+/)
    .filter((s) => /\b(?:when|if|only|requires?|attacker|crafted|untrusted|allows?|unless|via)\b/i.test(s))
    .slice(0, 3)
    .map((s) => maskSecrets(s).slice(0, 350));
  if (sentences.length > 0) return sentences;
  return ["Verify whether the affected package feature or API referenced in the advisory is invoked with untrusted input."];
}

export function parseOsvAdvisoryJson(
  raw: unknown,
  advisoryId: string,
  target?: { ecosystem?: string | null; packageName?: string | null },
): OsvAdvisoryDetail {
  const advisoryUrl = `https://osv.dev/vulnerability/${encodeURIComponent(advisoryId)}`;
  if (!raw || typeof raw !== "object" || Array.isArray(raw)) {
    return {
      status: "MALFORMED",
      advisoryId,
      advisoryUrl,
      aliases: [],
      summary: null,
      details: null,
      withdrawn: null,
      isWithdrawn: false,
      severity: { level: "UNKNOWN", cvssScore: null, cvssVector: null, cvssType: null, source: "UNKNOWN" },
      affectedPackage: { ecosystem: target?.ecosystem ?? null, name: target?.packageName ?? null },
      affectedRanges: [],
      affectedVersions: [],
      fixedVersions: [],
      references: [{ type: "ADVISORY", url: advisoryUrl }],
      preconditions: [],
      error: "OSV advisory payload was malformed.",
    };
  }

  const obj = raw as Record<string, unknown>;
  const id = typeof obj.id === "string" && VALID_ADVISORY_ID.test(obj.id) ? obj.id : advisoryId;
  const aliases = Array.isArray(obj.aliases)
    ? obj.aliases.filter((a): a is string => typeof a === "string" && VALID_ADVISORY_ID.test(a)).slice(0, 10)
    : [];
  const summary =
    typeof obj.summary === "string" && obj.summary.trim()
      ? maskSecrets(obj.summary.trim()).slice(0, 1000)
      : null;
  const details =
    typeof obj.details === "string" && obj.details.trim()
      ? maskSecrets(obj.details.trim()).slice(0, 2500)
      : null;
  const withdrawn = typeof obj.withdrawn === "string" && obj.withdrawn.trim() ? obj.withdrawn.trim().slice(0, 64) : null;

  // Severity extraction: database_specific.severity and/or CVSS vector
  const dbSpec = obj.database_specific && typeof obj.database_specific === "object" ? (obj.database_specific as Record<string, unknown>) : null;
  const dbSev = mapSeverityLabel(dbSpec?.severity);
  let cvssVector: string | null = null;
  let cvssType: string | null = null;
  let cvssScore: number | null = null;
  if (Array.isArray(obj.severity)) {
    for (const entry of obj.severity) {
      if (!entry || typeof entry !== "object") continue;
      const e = entry as Record<string, unknown>;
      if (typeof e.score === "string") {
        const trimmed = e.score.trim().slice(0, 160);
        if (/^CVSS:/i.test(trimmed)) {
          cvssVector = trimmed;
          cvssType = typeof e.type === "string" ? e.type.slice(0, 32) : null;
          cvssScore = computeCvss3BaseScore(trimmed);
          break;
        }
        const numeric = Number(trimmed);
        if (Number.isFinite(numeric) && numeric >= 0 && numeric <= 10) {
          cvssScore = numeric;
          cvssType = typeof e.type === "string" ? e.type.slice(0, 32) : null;
          break;
        }
      }
    }
  }

  let level: AdvisorySeverityLevel = dbSev;
  let sevSource: OsvAdvisoryDetail["severity"]["source"] = dbSev !== "UNKNOWN" ? "DATABASE_SPECIFIC" : "UNKNOWN";
  if (level === "UNKNOWN" && cvssScore !== null) {
    level = scoreToSeverity(cvssScore);
    sevSource = "CVSS_VECTOR";
  }

  const affectedRanges: OsvAffectedRange[] = [];
  const affectedVersionsSet = new Set<string>();
  const fixedVersionsSet = new Set<string>();
  let matchedEcosystem: string | null = target?.ecosystem ?? null;
  let matchedName: string | null = target?.packageName ?? null;

  const targetPkgNorm = target?.packageName ? normalizeNameForCompare(target.packageName, target.ecosystem) : null;

  if (Array.isArray(obj.affected)) {
    for (const aff of obj.affected) {
      if (!aff || typeof aff !== "object") continue;
      const a = aff as Record<string, unknown>;
      const pkg = a.package && typeof a.package === "object" ? (a.package as Record<string, unknown>) : null;
      const eco = typeof pkg?.ecosystem === "string" ? pkg.ecosystem : null;
      const pkgName = typeof pkg?.name === "string" ? pkg.name : null;

      if (target?.ecosystem && eco && eco.toLowerCase() !== target.ecosystem.toLowerCase()) continue;
      if (targetPkgNorm && pkgName && normalizeNameForCompare(pkgName, eco ?? target?.ecosystem) !== targetPkgNorm) continue;

      if (!matchedEcosystem && eco) matchedEcosystem = eco;
      if (!matchedName && pkgName) matchedName = pkgName;

      if (Array.isArray(a.versions)) {
        for (const v of a.versions) {
          if (typeof v === "string" && v.trim() && affectedVersionsSet.size < 100) {
            affectedVersionsSet.add(v.trim().slice(0, 80));
          }
        }
      }

      if (Array.isArray(a.ranges)) {
        for (const r of a.ranges) {
          if (!r || typeof r !== "object") continue;
          const rangeObj = r as Record<string, unknown>;
          const rangeType = typeof rangeObj.type === "string" ? rangeObj.type : "ECOSYSTEM";
          const events = Array.isArray(rangeObj.events) ? rangeObj.events : [];
          let currentIntroduced: string | null = null;

          for (const ev of events) {
            if (!ev || typeof ev !== "object") continue;
            const e = ev as Record<string, unknown>;
            if (typeof e.introduced === "string") {
              currentIntroduced = e.introduced.trim().slice(0, 80);
            }
            if (typeof e.fixed === "string" && e.fixed.trim()) {
              const fixed = e.fixed.trim().slice(0, 80);
              fixedVersionsSet.add(fixed);
              affectedRanges.push({
                type: rangeType,
                introduced: currentIntroduced,
                fixed,
                lastAffected: null,
              });
              currentIntroduced = null;
            }
            if (typeof e.last_affected === "string" && e.last_affected.trim()) {
              affectedRanges.push({
                type: rangeType,
                introduced: currentIntroduced,
                fixed: null,
                lastAffected: e.last_affected.trim().slice(0, 80),
              });
              currentIntroduced = null;
            }
          }
          if (currentIntroduced !== null) {
            affectedRanges.push({
              type: rangeType,
              introduced: currentIntroduced,
              fixed: null,
              lastAffected: null,
            });
          }
        }
      }
    }
  }

  const references: OsvReferenceLink[] = [];
  const seenUrls = new Set<string>();
  const addRef = (type: string, rawUrl: unknown) => {
    if (typeof rawUrl !== "string" || references.length >= 15) return;
    try {
      const parsed = new URL(rawUrl.trim());
      if (!["https:", "http:"].includes(parsed.protocol)) return;
      const safe = parsed.toString();
      if (!seenUrls.has(safe)) {
        seenUrls.add(safe);
        references.push({ type: type.slice(0, 32), url: safe });
      }
    } catch {
      // Ignore invalid URLs
    }
  };
  addRef("ADVISORY", advisoryUrl);
  if (Array.isArray(obj.references)) {
    for (const ref of obj.references) {
      if (ref && typeof ref === "object") {
        const r = ref as Record<string, unknown>;
        addRef(typeof r.type === "string" ? r.type : "WEB", r.url);
      }
    }
  }

  const fixedVersions = [...fixedVersionsSet].sort(compareVersions);

  return {
    status: "RESOLVED",
    advisoryId: id,
    advisoryUrl: `https://osv.dev/vulnerability/${encodeURIComponent(id)}`,
    aliases,
    summary,
    details,
    withdrawn,
    isWithdrawn: Boolean(withdrawn),
    severity: {
      level,
      cvssScore,
      cvssVector,
      cvssType,
      source: sevSource,
    },
    affectedPackage: {
      ecosystem: matchedEcosystem,
      name: matchedName,
    },
    affectedRanges,
    affectedVersions: [...affectedVersionsSet],
    fixedVersions,
    references,
    preconditions: extractPreconditions(summary, details),
  };
}

export class OsvAdvisoryClient {
  private cache = new Map<string, { expires: number; detail: OsvAdvisoryDetail }>();
  private inFlight = new Map<string, Promise<OsvAdvisoryDetail>>();

  constructor(private fetcher: Fetcher = fetch, private ttlMs = 30 * 60_000) {}

  async getAdvisory(
    advisoryId: string,
    target?: { ecosystem?: string | null; packageName?: string | null },
    signal?: AbortSignal,
  ): Promise<OsvAdvisoryDetail> {
    if (!VALID_ADVISORY_ID.test(advisoryId)) {
      return {
        status: "MALFORMED",
        advisoryId,
        advisoryUrl: "https://osv.dev/",
        aliases: [],
        summary: null,
        details: null,
        withdrawn: null,
        isWithdrawn: false,
        severity: { level: "UNKNOWN", cvssScore: null, cvssVector: null, cvssType: null, source: "UNKNOWN" },
        affectedPackage: { ecosystem: target?.ecosystem ?? null, name: target?.packageName ?? null },
        affectedRanges: [],
        affectedVersions: [],
        fixedVersions: [],
        references: [],
        preconditions: [],
        error: "Invalid OSV advisory identifier.",
      };
    }

    const cacheKey = `${advisoryId}:${target?.ecosystem ?? ""}:${target?.packageName ?? ""}`;
    const cached = this.cache.get(cacheKey);
    if (cached && cached.expires > Date.now()) {
      return cached.detail;
    }

    const pending = this.inFlight.get(cacheKey);
    if (pending) return pending;

    const task = this.fetchAndParse(advisoryId, target, signal)
      .then((detail) => {
        if (detail.status === "RESOLVED" || detail.status === "NOT_FOUND") {
          if (this.cache.size >= 250) {
            this.cache.delete(this.cache.keys().next().value!);
          }
          this.cache.set(cacheKey, { expires: Date.now() + this.ttlMs, detail });
        }
        return detail;
      })
      .finally(() => {
        this.inFlight.delete(cacheKey);
      });

    this.inFlight.set(cacheKey, task);
    return task;
  }

  private async fetchAndParse(
    advisoryId: string,
    target?: { ecosystem?: string | null; packageName?: string | null },
    signal?: AbortSignal,
  ): Promise<OsvAdvisoryDetail> {
    const advisoryUrl = `https://osv.dev/vulnerability/${encodeURIComponent(advisoryId)}`;
    const fallback = (
      status: OsvAdvisoryDetail["status"],
      error: string,
    ): OsvAdvisoryDetail => ({
      status,
      advisoryId,
      advisoryUrl,
      aliases: [],
      summary: null,
      details: null,
      withdrawn: null,
      isWithdrawn: false,
      severity: { level: "UNKNOWN", cvssScore: null, cvssVector: null, cvssType: null, source: "UNKNOWN" },
      affectedPackage: { ecosystem: target?.ecosystem ?? null, name: target?.packageName ?? null },
      affectedRanges: [],
      affectedVersions: [],
      fixedVersions: [],
      references: [{ type: "ADVISORY", url: advisoryUrl }],
      preconditions: ["Inspect the linked OSV advisory to verify severity, affected functions, and fixed versions."],
      error,
    });

    const timeout = AbortSignal.timeout(8_000);
    const combined = signal ? AbortSignal.any([signal, timeout]) : timeout;
    let response: Response;
    try {
      response = await this.fetcher(`https://api.osv.dev/v1/vulns/${encodeURIComponent(advisoryId)}`, {
        method: "GET",
        redirect: "error",
        signal: combined,
        headers: { Accept: "application/json" },
      });
    } catch {
      return fallback("UNAVAILABLE", "OSV advisory lookup timed out or service is unavailable.");
    }

    if (!response.ok) {
      await response.body?.cancel();
      if (response.status === 404) {
        return fallback("NOT_FOUND", `OSV advisory ${advisoryId} was not found.`);
      }
      return fallback("UNAVAILABLE", `OSV advisory lookup returned HTTP ${response.status}.`);
    }

    try {
      const json = await boundedJson(response, 512_000);
      return parseOsvAdvisoryJson(json, advisoryId, target);
    } catch {
      return fallback("MALFORMED", "OSV advisory response exceeded safety limit or contained invalid JSON.");
    }
  }
}

const SEV_ORDER: Record<AdvisorySeverityLevel, number> = {
  UNKNOWN: 0,
  LOW: 1,
  MEDIUM: 2,
  HIGH: 3,
  CRITICAL: 4,
};

export function versionAffectedByRange(version: string, range: OsvAffectedRange): boolean {
  if (range.introduced !== null && range.introduced !== "0" && compareVersions(version, range.introduced) < 0) {
    return false;
  }
  if (range.fixed !== null) {
    return compareVersions(version, range.fixed) < 0;
  }
  if (range.lastAffected !== null) {
    return compareVersions(version, range.lastAffected) <= 0;
  }
  // Open-ended introduced range with neither fixed nor lastAffected
  return true;
}

export function isVersionAffectedByAdvisory(version: string, advisory: OsvAdvisoryDetail): boolean {
  if (advisory.status !== "RESOLVED" || advisory.isWithdrawn) return false;
  if (advisory.affectedVersions.includes(version)) return true;
  return advisory.affectedRanges.some((range) => versionAffectedByRange(version, range));
}

function majorBucket(version: string): string | null {
  const parsed = parseVersionParts(version);
  if (!parsed || parsed.nums.length === 0) return null;
  if (parsed.nums[0] === 0 && parsed.nums.length > 1) {
    return `0.${parsed.nums[1]}`;
  }
  return String(parsed.nums[0]);
}

export function resolvePackageAdvisories(params: {
  ecosystem: "npm" | "PyPI" | null;
  packageName: string | null;
  currentVersion: string | null;
  advisories: OsvAdvisoryDetail[];
}): PackageFixResolution {
  const { ecosystem, packageName, currentVersion, advisories } = params;
  const activeAdvisories = advisories.filter((a) => a.status === "RESOLVED" && !a.isWithdrawn);
  const withdrawnAdvisoryIds = advisories.filter((a) => a.isWithdrawn).map((a) => a.advisoryId);
  const highestSeverity = advisories.reduce<AdvisorySeverityLevel>(
    (best, a) => (SEV_ORDER[a.severity.level] > SEV_ORDER[best] ? a.severity.level : best),
    "UNKNOWN",
  );

  const unavailable = advisories.filter((a) => a.status !== "RESOLVED");
  if (activeAdvisories.length === 0) {
    const onlyWithdrawn = advisories.length > 0 && withdrawnAdvisoryIds.length === advisories.length;
    return {
      ecosystem,
      packageName,
      currentVersion,
      candidateFixedVersion: null,
      upgradeKind: "NONE_AVAILABLE",
      testedCompatible: false,
      compatibilityNote: onlyWithdrawn
        ? "All matched OSV advisories were marked withdrawn; review advisory records before changing versions."
        : "Advisory details are currently unavailable; fixed versions cannot be verified automatically.",
      sameMajorCandidate: null,
      applicableAdvisoryIds: advisories.map((a) => a.advisoryId),
      withdrawnAdvisoryIds,
      highestSeverity,
      allAdvisoriesSatisfied: false,
      unresolvedReason: unavailable[0]?.error ?? (onlyWithdrawn ? "Advisory withdrawn." : "No active resolved advisory metadata."),
      advisories,
    };
  }

  const allFixedCandidates = [...new Set(activeAdvisories.flatMap((a) => a.fixedVersions))].sort(compareVersions);
  const validCandidates = allFixedCandidates.filter((cand) => {
    if (currentVersion && compareVersions(cand, currentVersion) < 0) return false;
    return activeAdvisories.every((adv) => {
      if (adv.affectedVersions.includes(cand)) return false;
      return !adv.affectedRanges.some((r) => versionAffectedByRange(cand, r));
    });
  });

  if (validCandidates.length === 0) {
    return {
      ecosystem,
      packageName,
      currentVersion,
      candidateFixedVersion: null,
      upgradeKind: "NONE_AVAILABLE",
      testedCompatible: false,
      compatibilityNote:
        "No single published fixed version satisfies all applicable advisories simultaneously without leaving an affected range open.",
      sameMajorCandidate: null,
      applicableAdvisoryIds: activeAdvisories.map((a) => a.advisoryId),
      withdrawnAdvisoryIds,
      highestSeverity,
      allAdvisoriesSatisfied: false,
      unresolvedReason:
        allFixedCandidates.length === 0
          ? "Applicable OSV advisories do not specify a fixed version."
          : "Published fixed versions do not cover all concurrent advisories on this package.",
      advisories,
    };
  }

  // Prefer the lowest safe candidate within the same major compatibility bucket if one exists, otherwise the lowest safe candidate overall.
  const currentBucket = currentVersion ? majorBucket(currentVersion) : null;
  const sameMajorCandidateMatch = currentBucket
    ? validCandidates.find((v) => majorBucket(v) === currentBucket)
    : undefined;
  const chosen = sameMajorCandidateMatch ?? validCandidates[0];
  const sameMajor = currentBucket ? majorBucket(chosen) === currentBucket : null;

  return {
    ecosystem,
    packageName,
    currentVersion,
    candidateFixedVersion: chosen,
    upgradeKind: "ADVISORY_SUPPORTED_CANDIDATE",
    testedCompatible: false,
    compatibilityNote:
      sameMajor === true
        ? `Advisory-supported candidate ${chosen} stays within the same compatibility series as ${currentVersion}; still requires package-manager resolution and regression tests (not a tested compatible upgrade).`
        : sameMajor === false
          ? `Advisory-supported candidate ${chosen} crosses a major/minor compatibility boundary from ${currentVersion}; review breaking changes and run tests (not a tested compatible upgrade).`
          : `Advisory-supported candidate ${chosen} satisfies all known advisories; compatibility and tests remain required.`,
    sameMajorCandidate: sameMajor,
    applicableAdvisoryIds: activeAdvisories.map((a) => a.advisoryId),
    withdrawnAdvisoryIds,
    highestSeverity,
    allAdvisoriesSatisfied: true,
    unresolvedReason: null,
    advisories,
  };
}

export interface FindingAdvisoryBundle {
  advisory: PackageFixResolution;
  primaryAdvisory: OsvAdvisoryDetail | null;
  advisoryMetadata: NonNullable<AnalysisContext["advisoryMetadata"]> & {
    compatibilityNote?: string;
    applicableAdvisoryIds?: string[];
    withdrawnAdvisoryIds?: string[];
  };
}

export async function resolveFindingAdvisoryBundle(params: {
  advisories: OsvAdvisoryClient;
  finding: Pick<Finding, "ruleId" | "title" | "evidence" | "references"> & {
    description?: string;
    filePath?: string;
  };
  siblingFindings?: Array<
    Pick<Finding, "ruleId" | "title" | "evidence" | "references"> & {
      description?: string;
      filePath?: string;
    }
  >;
  signal?: AbortSignal;
}): Promise<FindingAdvisoryBundle | null> {
  const osv = parseOsvContext(params.finding);
  if (!osv) return null;

  const samePackage = (other: NonNullable<ReturnType<typeof parseOsvContext>>) => {
    if (!other.packageName || !osv.packageName) return false;
    if (other.ecosystem && osv.ecosystem && other.ecosystem !== osv.ecosystem) return false;
    if (osv.ecosystem === "PyPI") {
      return (
        normalizePyName(other.packageName) === normalizePyName(osv.packageName) &&
        other.currentVersion === osv.currentVersion
      );
    }
    return other.packageName === osv.packageName && other.currentVersion === osv.currentVersion;
  };

  const ids = new Set<string>();
  if (osv.advisoryId) ids.add(osv.advisoryId);
  for (const sibling of params.siblingFindings ?? []) {
    const sCtx = parseOsvContext(sibling);
    if (sCtx?.advisoryId && samePackage(sCtx)) {
      ids.add(sCtx.advisoryId);
      if (ids.size >= 12) break;
    }
  }

  const details = await Promise.all(
    [...ids].map((id) =>
      params.advisories.getAdvisory(id, { ecosystem: osv.ecosystem, packageName: osv.packageName }, params.signal),
    ),
  );

  const resolution = resolvePackageAdvisories({
    ecosystem: osv.ecosystem,
    packageName: osv.packageName,
    currentVersion: osv.currentVersion,
    advisories: details,
  });

  const primaryAdvisory = details.find((d) => d.advisoryId === osv.advisoryId) ?? details[0] ?? null;
  const fixedVersions = primaryAdvisory?.fixedVersions.length
    ? primaryAdvisory.fixedVersions
    : resolution.candidateFixedVersion
      ? [resolution.candidateFixedVersion]
      : [];
  const severityLevel =
    primaryAdvisory?.severity.level && primaryAdvisory.severity.level !== "UNKNOWN"
      ? primaryAdvisory.severity.level
      : resolution.highestSeverity !== "UNKNOWN"
        ? resolution.highestSeverity
        : "UNKNOWN";

  const advisoryMetadata: FindingAdvisoryBundle["advisoryMetadata"] = {
    advisoryId: osv.advisoryId ?? undefined,
    ecosystem: osv.ecosystem,
    packageName: osv.packageName ?? undefined,
    currentVersion: osv.currentVersion ?? undefined,
    fixedVersions,
    candidateVersion: resolution.candidateFixedVersion,
    severityLevel,
    cvssScore: primaryAdvisory?.severity.cvssScore ?? null,
    summary: primaryAdvisory?.summary ?? null,
    withdrawn: primaryAdvisory?.withdrawn ?? null,
    preconditions: primaryAdvisory?.preconditions ?? [],
    compatibilityNote: resolution.compatibilityNote,
    applicableAdvisoryIds: resolution.applicableAdvisoryIds,
    withdrawnAdvisoryIds: resolution.withdrawnAdvisoryIds,
  };

  return {
    advisory: resolution,
    primaryAdvisory,
    advisoryMetadata,
  };
}
