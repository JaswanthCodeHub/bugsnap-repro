import { useEffect, useRef, useState } from "react";
import type { User, Workspace } from "./api";
import { Icon } from "./Icon";
import type { IconName } from "./Icon";
import { Avatar, Badge, Brand, Modal } from "./ui";

const routes = {
  Overview: "overview",
  Workspaces: "workspace",
  Projects: "project",
  "GitHub Repositories": "repo",
  "Repository Scanner": "scan",
  "Scan History": "history",
  Findings: "shield",
  "Bug Reports": "bug",
  Settings: "settings",
} as const satisfies Record<string, IconName>;

export type Page = keyof typeof routes;

const navGroups: { label: string; items: Page[] }[] = [
  { label: "WORKSPACE", items: ["Overview", "Workspaces", "Projects"] },
  {
    label: "CODE SECURITY",
    items: [
      "GitHub Repositories",
      "Repository Scanner",
      "Scan History",
      "Findings",
    ],
  },
  { label: "ISSUE TRACKING", items: ["Bug Reports"] },
  { label: "SYSTEM", items: ["Settings"] },
];

interface Props {
  page: Page;
  user: User;
  workspace?: Workspace;
  workspaces: Workspace[];
  navigate: (page: Page) => void;
  switchTo: (id: string) => void;
  logout: () => void;
  theme: "dark" | "light";
  toggleTheme: () => void;
}

export function Navigation({
  page,
  user,
  workspace,
  workspaces,
  navigate,
  switchTo,
  logout,
  theme,
  toggleTheme,
}: Props) {
  const [mobile, setMobile] = useState(false);
  const account = useRef<HTMLDetailsElement>(null);

  function go(target: Page) {
    setMobile(false);
    if (account.current) account.current.open = false;
    navigate(target);
  }

  useEffect(() => {
    const dismiss = (event: PointerEvent) => {
      if (account.current && !account.current.contains(event.target as Node)) {
        account.current.open = false;
      }
    };
    document.addEventListener("pointerdown", dismiss);
    return () => document.removeEventListener("pointerdown", dismiss);
  }, []);

  useEffect(() => {
    if (!mobile) return;
    const resize = () => {
      if (window.innerWidth > 900) setMobile(false);
    };
    window.addEventListener("resize", resize);
    return () => window.removeEventListener("resize", resize);
  }, [mobile]);

  const activeGroup = navGroups.find((g) => g.items.includes(page))?.label;

  const links = (
    <>
      <nav aria-label="Main navigation">
        {navGroups.map((group) => (
          <div className="nav-group" key={group.label}>
            <span className="nav-label">{group.label}</span>
            {group.items.map((item) => (
              <button
                key={item}
                type="button"
                aria-current={page === item ? "page" : undefined}
                onClick={() => go(item)}
              >
                <Icon name={routes[item]} size={17} />
                <span>{item}</span>
              </button>
            ))}
          </div>
        ))}
      </nav>
      <div className="profile">
        <Avatar name={user.name || user.email} />
        <div>
          <strong>{user.name || user.email}</strong>
          <small>{user.email}</small>
        </div>
        <button
          type="button"
          className="icon-button"
          aria-label="Sign out"
          title="Sign out"
          onClick={logout}
        >
          <Icon name="logout" size={16} />
          <span className="sr-only">Sign out</span>
        </button>
      </div>
    </>
  );

  return (
    <>
      <aside className="sidebar">
        <Brand />
        {links}
      </aside>
      <header className="topbar">
        <button
          type="button"
          className="icon-button mobile-toggle"
          aria-label="Open navigation"
          aria-expanded={mobile}
          onClick={() => setMobile(true)}
        >
          <Icon name="menu" />
        </button>
        <div className="crumb" role="navigation" aria-label="Breadcrumb">
          <Icon name={routes[page]} size={16} />
          {page !== "Workspaces" && (
            <>
              <button type="button" onClick={() => go("Workspaces")}>
                Workspaces
              </button>
              <Icon name="chevronRight" size={13} className="crumb-sep" />
            </>
          )}
          {activeGroup && activeGroup !== "WORKSPACE" && page !== "Workspaces" && (
            <>
              <span className="crumb-section">{activeGroup.toLowerCase()}</span>
              <Icon name="chevronRight" size={13} className="crumb-sep" />
            </>
          )}
          <strong>{page}</strong>
        </div>
        <div className="header-tools">
          {workspace && (
            <div className="workspace-select">
              <Icon name="workspace" size={15} />
              <select
                aria-label="Active workspace"
                value={workspace.id}
                onChange={(e) => switchTo(e.target.value)}
              >
                {workspaces.map((w) => (
                  <option key={w.id} value={w.id}>
                    {w.name}
                  </option>
                ))}
              </select>
              <Badge value={workspace.role} size="sm" />
            </div>
          )}
          <button
            type="button"
            className="icon-button theme-icon-btn"
            aria-label={theme === "dark" ? "Switch to light theme" : "Switch to dark theme"}
            title={theme === "dark" ? "Switch to light theme" : "Switch to dark theme"}
            onClick={toggleTheme}
          >
            <Icon name={theme === "dark" ? "sun" : "moon"} size={17} />
          </button>
          <details
            ref={account}
            className="account-menu"
            onKeyDown={(e) => {
              if (e.key === "Escape" && account.current) {
                account.current.open = false;
                account.current.querySelector("summary")?.focus();
              }
            }}
          >
            <summary aria-label="Account menu">
              <Avatar name={user.name || user.email} />
            </summary>
            <div className="popover">
              <div className="popover-user">
                <strong>{user.name || user.email}</strong>
                <small>{user.email}</small>
                {workspace && <Badge value={workspace.role} size="sm" />}
              </div>
              <button type="button" onClick={() => go("Settings")}>
                <Icon name="user" size={16} />
                Account settings
              </button>
              <button type="button" onClick={toggleTheme}>
                <Icon name={theme === "dark" ? "sun" : "moon"} size={16} />
                {theme === "dark" ? "Light theme" : "Dark theme"}
              </button>
              <button type="button" className="popover-danger" onClick={logout}>
                <Icon name="logout" size={16} />
                Sign out
              </button>
            </div>
          </details>
        </div>
      </header>
      {mobile && (
        <Modal
          title="Navigation"
          header={<Brand />}
          variant="navigation"
          close={() => setMobile(false)}
        >
          {links}
        </Modal>
      )}
    </>
  );
}
