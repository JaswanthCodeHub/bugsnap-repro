# Finding intelligence, review and remediation

Scanner 2.0 adds contextual detection, a canonical issue record and per-scan observations. Existing scans, findings and reports are retained. Legacy classifications default to NEEDS_REVIEW; historical coverage is unknown until a new scan records inspected paths and enabled rules.

## Evidence and classifications

Severity is potential impact; confidence is evidence strength. New static and OSV findings remain NEEDS_REVIEW, including recognized credential formats and exact affected dependency versions. Human reviewers can select CONFIRMED, FALSE_POSITIVE, NEEDS_REVIEW or ACCEPTED_RISK with a required reason. FIXED is reserved for a previously CONFIRMED issue that disappears at another commit with matching scanner/rules and adequate file coverage. This verifies detector absence, not exploitability, all tests or overall repository security.

Known placeholders and environment references are counted separately and excluded from credential findings. Examples include YOUR_API_KEY, CHANGE_ME, EXAMPLE_PASSWORD, dummy-secret, `${API_KEY}` and `process.env.SECRET`. Example/test/documentation paths are not blanket exclusions. Recognized token formats are still reported, and random high-entropy suffixes are not trusted merely because they have an example-like prefix. Weak unknown assignments in templates have lower confidence. Credential values and source context are omitted from stored evidence.

JavaScript/TypeScript AST checks distinguish calls from comments/strings, resolve imported/aliased node:child_process exec calls, exclude RegExp.exec and inert literal HTML, and retain active/dynamic HTML sinks. Python subprocess/TLS rules remain pattern-based. There is no whole-program data-flow or semantic vulnerability proof. Contextual assignment matching is bounded on oversized lines and marks coverage incomplete; recognized credential formats are still checked.

## Stable identity and history

Fingerprints use rule ID, file path and a non-secret structural identity: binding names or scoped AST call shapes with literal values omitted. No matched credential value is hashed or persisted. Repeated equivalent patterns are grouped with an occurrence count; individual snapshot locations and history remain available. File moves, identifier/scope changes and ambiguous legacy patterns may require manual correlation; fingerprints do not prove semantic equivalence.

Each FindingIssue records first/last scan and commit, classification, suppression and optional report. ScanFinding remains an immutable observation except for additive links and existing explicit user status changes. Unambiguous scanner-1.0 history can be linked to a new issue without deleting observations or duplicating its report. Ambiguous legacy occurrences remain separate rather than being guessed away.

Repository advisory locks and database uniqueness constraints serialize issue/report transitions. Report conversion requires `reviewed: true`, retains the original report across later observations and includes scan/finding/issue IDs, repository, branch, immutable commit, file/line, severity, confidence, classification and remediation guidance. Existing reports are not rewritten. Reviewed confirmed issues can resolve their linked report after verified detector absence; regressions reopen it for review.

## Remediation and AI

The remediation preview contains registry-authored before/after examples, an illustrative unified diff, security implications, verification steps and regression risks. It explicitly has no source context and is not an applicable repository patch. Copying code does not apply it. Users can accept, reject or record a manual fix for rescan verification. No connected repository file, commit or PR is created or changed.

Optional AI explains an existing finding; it does not detect or confirm one. Configure AI_PROVIDER as `groq` or `openai`, a provider-supported AI_MODEL with JSON object mode, and the corresponding GROQ_API_KEY or OPENAI_API_KEY in your existing local root .env or server secret manager. Leave these empty for deterministic guidance. Restart the API after changing configuration. ChatGPT/Codex subscriptions are not API credentials.

Provider endpoints are fixed to api.groq.com and api.openai.com; redirects are rejected. Requests include only allowlisted rule metadata, severity/confidence/classification and masked location, never raw source, evidence, discovered values, user review notes or GitHub credentials. Paths are untrusted JSON data and cannot override the system instruction. Generated JSON is schema-validated and masked; dangerous code suggestions are omitted. Generated advice remains unverified. Calls have a 15-second deadline, concurrency two, per-user rate limiting, coalescing and a five-minute bounded cache. AI generation is explicit rather than automatic; provider charges may apply when configured. Invalid, timed-out or unavailable providers preserve deterministic guidance.

Provider references: https://console.groq.com/docs/api-reference and https://platform.openai.com/docs/api-reference/chat/create.

## Coverage and comparisons

Comparisons distinguish NEW, PERSISTING, REGRESSED, RESOLVED and UNKNOWN. Failed/cancelled scans, same-commit absence, changed rule sets/scanner versions and uncovered files cannot establish a fix. Recorded complete eligible-tree coverage can establish deletion; a partial scan can establish absence only in an explicitly inspected file. Unsupported manifests, dependency lookup failures, file/byte/finding limits, oversized lines and GitHub truncation restrict coverage. Canonical resolution compares against the issue's own last observed scan, not an unrelated previous scan.

Suppression requires a reason and records actor/time plus optional expiry within one year. Unsuppression and remediation decisions are audited. Expired suppression ceases to apply without deleting history. Authorized workspace owners/admins can change configurable rules with a reason; credential detection remains mandatory. Overrides are recorded on future scans so rule changes cannot silently create FIXED issues.

## Dashboard and APIs

Finding screens include classification/confidence/rule/path filters, analytics, contextual reasons, suppression, generated advice, remediation review, observation history and linked-report navigation. Report details support assignment to an existing workspace member and resolution notes. Overview aggregates only each repository's latest successful snapshot; a newer failed/pending scan makes that repository's counts unavailable. Partial/legacy coverage remains explicit. Overview is bounded to 100 repositories and 2,000 findings per snapshot.

New endpoints use existing JWT/workspace authorization: workspace finding-overview; repository rules and compare; finding review, suppression, remediation/review, explanation and history; report finding-context and triage. Existing scan/finding/report APIs remain available. GET explanation metadata does not trigger a paid request.

## Migration and verification

Additive migrations add canonical issues/audits, nullable report assignment/notes and scan coverage/finding metadata. No database reset, data deletion, credential rotation or history reset is needed. Retain the preceding GitHub scan-status migration when applying the new schema to an existing test database.

Run the existing test preparation only in your normal authorized environment with the dedicated PostgreSQL service available, then Prisma generate/migrate deploy, API tests, dashboard tests, typecheck, build and rendered UI tests. Never target development data. An isolated embedded PostgreSQL diagnostic can exercise the same schemas and suites when Docker is blocked; its results do not prove Docker health, PostgreSQL-17 connectivity or deployment durability. AI tests use mocks and do not establish live provider availability.
