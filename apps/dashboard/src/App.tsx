import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { ApiError, client, message } from "./api";
import type { User } from "./api";
import { Brand, Callout, Form, Loading, field } from "./ui";
import { Icon } from "./Icon";
import Dashboard from "./Dashboard";

interface Session {
  user: User;
  deadline: number;
  maxDeadline: number;
  ttlMs: number;
  csrfToken?: string;
}

export default function App() {
  const [session, setSession] = useState<Session | null>(null);
  const [restoring, setRestoring] = useState(true);
  const [notice, setNotice] = useState("");
  const [register, setRegister] = useState(false);
  const [visible, setVisible] = useState(false);
  const authEpochRef = useRef(0);
  const sessionIdRef = useRef(0);
  const loggingOutRef = useRef(false);
  const csrfRef = useRef("");
  const lastActivityRef = useRef(Date.now());
  const refreshPromiseRef = useRef<Promise<void> | null>(null);
  const logoutPromiseRef = useRef<Promise<void> | null>(null);
  const authChannelRef = useRef<BroadcastChannel | null>(null);
  const [theme, setTheme] = useState<"dark" | "light">(() => {
    try {
      return localStorage.getItem("bugsnap.theme") === "light" ? "light" : "dark";
    } catch {
      return "dark";
    }
  });

  useEffect(() => {
    document.documentElement.dataset.theme = theme;
    try {
      localStorage.setItem("bugsnap.theme", theme);
    } catch {
      /* The current tab can still use the selected theme. */
    }
  }, [theme]);

  const toggleTheme = useCallback(() => {
    setTheme((current) => (current === "dark" ? "light" : "dark"));
  }, []);

  useEffect(() => {
    const epoch = ++authEpochRef.current;
    let active = true;
    client()
      .me()
      .then((res) => {
        if (!active || epoch !== authEpochRef.current) return;
        const user = res.user;
        if (
          !user?.id ||
          typeof user.email !== "string" ||
          (user.name !== null && typeof user.name !== "string")
        ) {
          return;
        }
        if (typeof res.expiresIn === "number" && res.expiresIn <= 0) {
          return;
        }
        const ttlMs =
          (res.expiresIn !== undefined ? res.expiresIn : 900) * 1000;
        const maxTtlMs =
          (res.maxExpiresIn !== undefined ? res.maxExpiresIn : ttlMs / 1000) * 1000;
        const now = Date.now();
        sessionIdRef.current = epoch;
        lastActivityRef.current = now;
        csrfRef.current = res.csrfToken ?? "";
        setNotice("");
        setSession({
          user,
          deadline: now + ttlMs,
          maxDeadline: now + Math.max(ttlMs, maxTtlMs),
          ttlMs,
          csrfToken: res.csrfToken,
        });
      })
      .catch((err) => {
        if (!active || epoch !== authEpochRef.current) return;
        if (!(err instanceof ApiError && err.status === 401)) {
          setNotice(message(err));
        }
      })
      .finally(() => {
        if (active && epoch === authEpochRef.current) {
          setRestoring(false);
        }
      });
    return () => {
      active = false;
    };
  }, []);

  useEffect(() => {
    if (typeof window === "undefined" || typeof window.BroadcastChannel !== "function") {
      return;
    }
    const channel = new window.BroadcastChannel("bugsnap-auth");
    authChannelRef.current = channel;
    channel.onmessage = (event) => {
      if (event.data?.type === "signed-out" && sessionIdRef.current) {
        sessionIdRef.current = 0;
        csrfRef.current = "";
        authEpochRef.current++;
        setSession(null);
        setRestoring(false);
        setRegister(false);
        setVisible(false);
        setNotice("Signed out.");
      } else if (event.data?.type === "refreshed" && sessionIdRef.current) {
        const nextDeadline = Number(event.data.deadline);
        const nextMaxDeadline = Number(event.data.maxDeadline);
        const nextTtlMs = Number(event.data.ttlMs);
        if (Number.isFinite(nextDeadline) && nextDeadline > Date.now()) {
          if (typeof event.data.csrfToken === "string") {
            csrfRef.current = event.data.csrfToken;
          }
          setSession((prev) =>
            prev
              ? {
                  ...prev,
                  deadline: nextDeadline,
                  maxDeadline: Number.isFinite(nextMaxDeadline)
                    ? Math.max(nextDeadline, nextMaxDeadline)
                    : prev.maxDeadline,
                  ttlMs: Number.isFinite(nextTtlMs) && nextTtlMs > 0 ? nextTtlMs : prev.ttlMs,
                  csrfToken:
                    typeof event.data.csrfToken === "string"
                      ? event.data.csrfToken
                      : prev.csrfToken,
                }
              : prev,
          );
        }
      }
    };
    return () => {
      authChannelRef.current = null;
      channel.close();
    };
  }, []);

  const logout = useCallback(async () => {
    if (loggingOutRef.current) return;
    loggingOutRef.current = true;
    const csrf = session?.csrfToken ?? csrfRef.current;
    sessionIdRef.current = 0;
    csrfRef.current = "";
    authEpochRef.current++;
    const pending = client("", () => {}, false, csrf)
      .logout()
      .catch(() => {})
      .then(() => {});
    logoutPromiseRef.current = pending;
    try {
      await pending;
    } finally {
      if (logoutPromiseRef.current === pending) {
        logoutPromiseRef.current = null;
      }
      loggingOutRef.current = false;
      setSession(null);
      setRestoring(false);
      setRegister(false);
      setVisible(false);
      setNotice("Signed out.");
      authChannelRef.current?.postMessage({ type: "signed-out" });
    }
  }, [session?.csrfToken]);

  const expire = useCallback(() => {
    if (!sessionIdRef.current) return;
    const csrf = csrfRef.current;
    sessionIdRef.current = 0;
    csrfRef.current = "";
    authEpochRef.current++;
    setSession(null);
    setRestoring(false);
    setNotice("Session expired. Sign in again.");
    const pending = client("", () => {}, false, csrf)
      .logout()
      .catch(() => {})
      .then(() => {})
      .finally(() => {
        if (logoutPromiseRef.current === pending) {
          logoutPromiseRef.current = null;
        }
      });
    logoutPromiseRef.current = pending;
  }, []);

  const api = useMemo(
    () => client("", expire, Boolean(session), session?.csrfToken),
    [expire, session],
  );

  useEffect(() => {
    if (!session) return;
    const markActive = () => {
      lastActivityRef.current = Date.now();
    };
    const remaining = Math.max(0, session.deadline - Date.now());
    const timer = setTimeout(expire, remaining);

    const leadMs = Math.min(180_000, Math.floor(session.ttlMs * 0.25));
    const canRenew = session.maxDeadline - Date.now() > 45_000;
    const renewDelayMs = canRenew ? Math.max(0, remaining - leadMs) : null;

    const renewSession = () => {
      if (!sessionIdRef.current || loggingOutRef.current) return;
      if (refreshPromiseRef.current) return;
      const currentEpoch = authEpochRef.current;
      const now = Date.now();
      // Never auto-extend abandoned idle sessions beyond the current access window.
      if (now - lastActivityRef.current > session.ttlMs) return;
      if (session.maxDeadline - now <= 45_000) return;

      let refreshedRecently = false;
      try {
        const lastShared = Number(localStorage.getItem("bugsnap.sessionRefreshedAt") ?? "0");
        refreshedRecently = Number.isFinite(lastShared) && now - lastShared < 30_000;
      } catch {
        refreshedRecently = false;
      }

      const bgClient = client("", () => {}, false, csrfRef.current);
      let pending: Promise<void> | null = null;
      pending = (async () => {
        try {
          const res = refreshedRecently
            ? await bgClient.me()
            : await bgClient.refresh().catch(async (err) => {
                if (err instanceof ApiError && err.status === 401) {
                  // Another tab may have rotated the HttpOnly session cookie milliseconds earlier.
                  return await client("", () => {}, false, csrfRef.current).me();
                }
                throw err;
              });
          if (currentEpoch !== authEpochRef.current || !sessionIdRef.current) return;
          if (typeof res.expiresIn === "number" && res.expiresIn > 0) {
            const nextTtlMs = res.expiresIn * 1000;
            const syncedAt = Date.now();
            const nextDeadline = syncedAt + nextTtlMs;
            const nextMaxDeadline =
              typeof res.maxExpiresIn === "number"
                ? syncedAt + Math.max(res.expiresIn, res.maxExpiresIn) * 1000
                : session.maxDeadline;
            const nextCsrf = res.csrfToken ?? csrfRef.current;
            csrfRef.current = nextCsrf;
            try {
              localStorage.setItem("bugsnap.sessionRefreshedAt", String(syncedAt));
            } catch {
              /* Best-effort multi-tab coordination only; no secret state stored. */
            }
            setSession((prev) =>
              prev
                ? {
                    ...prev,
                    deadline: nextDeadline,
                    maxDeadline: nextMaxDeadline,
                    ttlMs: nextTtlMs,
                    csrfToken: nextCsrf,
                  }
                : prev,
            );
            authChannelRef.current?.postMessage({
              type: "refreshed",
              deadline: nextDeadline,
              maxDeadline: nextMaxDeadline,
              ttlMs: nextTtlMs,
              csrfToken: nextCsrf,
            });
          }
        } catch (err) {
          if (
            currentEpoch === authEpochRef.current &&
            err instanceof ApiError &&
            err.status === 401
          ) {
            expire();
          }
        } finally {
          if (refreshPromiseRef.current === pending) {
            refreshPromiseRef.current = null;
          }
        }
      })();
      refreshPromiseRef.current = pending;
    };

    const renewTimer = renewDelayMs !== null ? setTimeout(renewSession, renewDelayMs) : null;
    const checkDeadline = () => {
      markActive();
      const now = Date.now();
      if (now >= session.deadline) {
        expire();
      } else if (canRenew && session.deadline - now <= leadMs) {
        renewSession();
      }
    };
    window.addEventListener("pointerdown", markActive);
    window.addEventListener("keydown", markActive);
    window.addEventListener("focus", checkDeadline);
    document.addEventListener("visibilitychange", checkDeadline);
    return () => {
      clearTimeout(timer);
      if (renewTimer !== null) clearTimeout(renewTimer);
      window.removeEventListener("pointerdown", markActive);
      window.removeEventListener("keydown", markActive);
      window.removeEventListener("focus", checkDeadline);
      document.removeEventListener("visibilitychange", checkDeadline);
    };
  }, [session, expire]);

  if (restoring && !session) {
    return (
      <main className="auth-restoring" aria-busy="true">
        <div className="auth-restoring-card">
          <Brand />
          <Loading label="Verifying your session…" />
          <p className="muted" role="status">
            Verifying your session…
          </p>
        </div>
      </main>
    );
  }

  if (session) {
    return (
      <Dashboard
        key={session.user.id}
        api={api}
        user={session.user}
        deadline={session.deadline}
        logout={logout}
        theme={theme}
        toggleTheme={toggleTheme}
      />
    );
  }

  return (
    <main className="auth">
      <section className="auth-art">
        <Brand />
        <div className="art-copy">
          <h1>
            From first report
            <br />
            to <em>resolution.</em>
          </h1>
          <p>
            Inspect public repositories for security risks, review findings with
            audit trails, and triage bug reports in one workspace.
          </p>
          <ul className="auth-pillars" aria-label="Platform capabilities">
            <li>
              <Icon name="shield" size={16} />
              <span>Deterministic static &amp; OSV dependency scanning</span>
            </li>
            <li>
              <Icon name="lock" size={16} />
              <span>Secret-safe evidence without storing credentials</span>
            </li>
            <li>
              <Icon name="bug" size={16} />
              <span>Reviewed finding-to-report triage workflow</span>
            </li>
          </ul>
        </div>
        <div className="radar" aria-hidden="true">
          <i className="pin p1" />
          <i className="pin p2" />
          <i className="pin p3" />
          <span className="cross">
            <Icon name="bug" size={48} />
          </span>
        </div>
      </section>

      <section className="auth-form">
        <div className="auth-theme-bar">
          <button
            type="button"
            className="auth-theme-toggle"
            aria-label={theme === "dark" ? "Switch to light theme" : "Switch to dark theme"}
            onClick={toggleTheme}
          >
            <Icon name={theme === "dark" ? "sun" : "moon"} size={15} />
            <span>{theme === "dark" ? "Light theme" : "Dark theme"}</span>
          </button>
        </div>

        <div className="auth-box">
          <div className="mobile-brand">
            <Brand />
          </div>
          <div className="auth-header">
            <h2>{register ? "Create your account" : "Welcome back"}</h2>
            <p className="muted">
              {register
                ? "Set up your BugSnap profile to get started."
                : "Sign in to your BugSnap workspace."}
            </p>
          </div>

          {notice && (
            <Callout tone="info" icon="info">
              {notice}
            </Callout>
          )}

          <Form
            key={String(register)}
            action={register ? "Create account" : "Sign in"}
            submit={async (d) => {
              const email = field(d, "email");
              const password = String(d.get("password"));
              if (register && password !== d.get("confirm")) {
                throw Error("Passwords must match.");
              }
              const loginEpoch = ++authEpochRef.current;
              if (logoutPromiseRef.current) {
                await logoutPromiseRef.current;
                if (loginEpoch !== authEpochRef.current) return;
              }
              const result = await client().auth(
                register ? "register" : "login",
                {
                  email,
                  password,
                  ...(register && { name: field(d, "name") }),
                },
              );
              if (!(result.expiresIn > 0)) {
                throw Error("Invalid session response.");
              }
              let me: { user: User; expiresIn?: number; maxExpiresIn?: number; csrfToken?: string };
              try {
                me = await client("", () => {}, false, result.csrfToken).me();
              } catch (err) {
                if (err instanceof ApiError && err.status === 401) {
                  throw Error("Unable to persist your session cookie. Check browser cookie settings and try again.");
                }
                throw err;
              }
              const user = me.user;
              if (
                !user?.id ||
                typeof user.email !== "string" ||
                (user.name !== null && typeof user.name !== "string")
              ) {
                throw Error("Unable to load your profile.");
              }
              if (typeof me.expiresIn === "number" && me.expiresIn <= 0) {
                throw Error("Session expired immediately.");
              }
              if (loginEpoch !== authEpochRef.current) return;
              const ttlMs =
                (me.expiresIn !== undefined ? me.expiresIn : result.expiresIn) * 1000;
              const maxTtlMs =
                (me.maxExpiresIn !== undefined
                  ? me.maxExpiresIn
                  : result.maxExpiresIn ?? ttlMs / 1000) * 1000;
              const nextCsrf = me.csrfToken ?? result.csrfToken;
              const now = Date.now();
              sessionIdRef.current = loginEpoch;
              lastActivityRef.current = now;
              csrfRef.current = nextCsrf ?? "";
              setRestoring(false);
              setRegister(false);
              setVisible(false);
              setNotice("");
              setSession({
                user,
                deadline: now + ttlMs,
                maxDeadline: now + Math.max(ttlMs, maxTtlMs),
                ttlMs,
                csrfToken: nextCsrf,
              });
            }}
          >
            {register && (
              <label>
                Full name
                <input
                  name="name"
                  autoComplete="name"
                  placeholder="Alex Morgan"
                  required
                  maxLength={80}
                  pattern=".*\S.*"
                />
              </label>
            )}
            <label>
              Email address
              <input
                name="email"
                type="email"
                autoComplete="email"
                placeholder="you@company.com"
                required
                maxLength={254}
              />
            </label>
            <label>
              Password
              <span className="password">
                <input
                  name="password"
                  type={visible ? "text" : "password"}
                  autoComplete={register ? "new-password" : "current-password"}
                  minLength={register ? 12 : 1}
                  maxLength={128}
                  placeholder={
                    register ? "At least 12 characters" : "Enter your password"
                  }
                  required
                />
                <button
                  type="button"
                  aria-pressed={visible}
                  onClick={() => setVisible(!visible)}
                >
                  {visible ? "Hide" : "Show"}
                </button>
              </span>
              {register && (
                <small className="field-hint">
                  Use 12 to 128 characters for your workspace password.
                </small>
              )}
            </label>
            {register && (
              <label>
                Confirm password
                <input
                  name="confirm"
                  autoComplete="new-password"
                  type={visible ? "text" : "password"}
                  placeholder="Re-enter your password"
                  required
                />
              </label>
            )}
          </Form>

          <p className="auth-switch">
            {register ? "Already have an account?" : "New to BugSnap?"}{" "}
            <button
              type="button"
              className="link"
              onClick={() => {
                setRegister(!register);
                setVisible(false);
                setNotice("");
              }}
            >
              {register ? "Sign in" : "Create an account"}
            </button>
          </p>
        </div>
      </section>
    </main>
  );
}
