import { useCallback, useEffect, useMemo, useState } from "react";
import { client } from "./api";
import type { User } from "./api";
import { Brand, Form, field } from "./ui";
import { Icon } from "./Icon";
import Dashboard from "./Dashboard";

interface Session {
  token: string;
  user: User;
  deadline: number;
}
export default function App() {
  const [session, setSession] = useState<Session | null>(null),
    [notice, setNotice] = useState("");
  const [register, setRegister] = useState(false),
    [visible, setVisible] = useState(false);
  const [theme, setTheme] = useState<"dark" | "light">(() => {
    try { return localStorage.getItem("bugsnap.theme") === "light" ? "light" : "dark"; }
    catch { return "dark"; }
  });
  useEffect(() => {
    document.documentElement.dataset.theme = theme;
    try { localStorage.setItem("bugsnap.theme", theme); }
    catch { /* The current tab can still use the selected theme. */ }
  }, [theme]);
  const logout = useCallback(() => {
    setSession(null);
    setRegister(false);
    setVisible(false);
    setNotice("Signed out.");
  }, []);
  const token = session?.token;
  const expire = useCallback(() => {
    setSession((current) => (current?.token === token ? null : current));
    setNotice("Session expired. Sign in again.");
  }, [token]);
  const api = useMemo(() => client(token, expire), [token, expire]);
  useEffect(() => {
    if (session) {
      const timer = setTimeout(
        expire,
        Math.max(0, session.deadline - Date.now()),
      );
      return () => clearTimeout(timer);
    }
  }, [session, expire]);
  if (session)
    return <Dashboard api={api} user={session.user} deadline={session.deadline} logout={logout}
      theme={theme} toggleTheme={() => setTheme(current => current === "dark" ? "light" : "dark")} />;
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
            Track issues, triage priorities, and keep your team’s projects in
            view.
          </p>
        </div>
        <div className="radar" aria-hidden="true">
          <i className="pin p1" />
          <i className="pin p2" />
          <i className="pin p3" />
          <span className="cross"><Icon name="bug" size={48}/></span>
        </div>
      </section>
      <section className="auth-form">
        <div className="auth-box">
          <div className="mobile-brand"><Brand /></div>
          <h2>{register ? "Create your account" : "Welcome back"}</h2>
          <p className="muted">
            {register
              ? "Set up your BugSnap profile to get started."
              : "Sign in to your BugSnap workspace."}
          </p>
          {notice && <p role="status">{notice}</p>}
          <Form
            key={String(register)}
            action={register ? "Create account" : "Sign in"}
            submit={async (d) => {
              const email = field(d, "email"),
                password = String(d.get("password"));
              if (register && password !== d.get("confirm"))
                throw Error("Passwords must match.");
              const result = await client().auth(
                register ? "register" : "login",
                {
                  email,
                  password,
                  ...(register && { name: field(d, "name") }),
                },
              );
              if (
                typeof result.accessToken !== "string" ||
                !(result.expiresIn > 0)
              )
                throw Error("Invalid session response.");
              const deadline = Date.now() + result.expiresIn * 1000;
              const { user } = await client(result.accessToken).me();
              if (!user?.id || typeof user.email !== "string" || (user.name !== null && typeof user.name !== "string")) throw Error("Unable to load your profile.");
              setRegister(false);
              setVisible(false);
              setNotice("");
              setSession({ token: result.accessToken, user, deadline });
            }}
          >
            {register && (
              <label>
                Full name
                <input
                  name="name"
                  autoComplete="name"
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
            </label>
            {register && (
              <label>
                Confirm password
                <input
                  name="confirm"
                  autoComplete="new-password"
                  type={visible ? "text" : "password"}
                  required
                />
              </label>
            )}
          </Form>
          <p className="auth-switch">
            {register ? "Already have an account?" : "New to BugSnap?"}{" "}
            <button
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
