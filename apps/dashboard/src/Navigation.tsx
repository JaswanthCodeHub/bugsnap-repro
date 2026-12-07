import { useEffect, useRef, useState } from "react";
import type { User, Workspace } from "./api";
import { Icon } from "./Icon";
import type { IconName } from "./Icon";
import { Avatar, Brand, Modal } from "./ui";

const routes = { Overview: "overview", Workspaces: "workspace", Projects: "project", "GitHub Repositories": "project", "Repository Scanner": "activity", "Scan History": "clock", Findings: "shield", "Bug Reports": "bug", Settings: "settings" } as const satisfies Record<string, IconName>;
export type Page = keyof typeof routes;
interface Props {
  page: Page; user: User; workspace?: Workspace; workspaces: Workspace[];
  navigate: (page: Page) => void; switchTo: (id: string) => void; logout: () => void;
  theme: "dark" | "light"; toggleTheme: () => void;
}
export function Navigation({page, user, workspace, workspaces, navigate, switchTo, logout, theme, toggleTheme}: Props) {
  const [mobile, setMobile] = useState(false);
  const account = useRef<HTMLDetailsElement>(null);
  function go(target: Page) {
    setMobile(false);
    if (account.current) account.current.open = false;
    navigate(target);
  }
  useEffect(() => {
    const dismiss = (event: PointerEvent) => {
      if (account.current && !account.current.contains(event.target as Node)) account.current.open = false;
    };
    document.addEventListener("pointerdown", dismiss);
    return () => document.removeEventListener("pointerdown", dismiss);
  }, []);
  useEffect(() => {
    if (!mobile) return;
    const resize = () => { if (window.innerWidth > 900) setMobile(false); };
    window.addEventListener("resize", resize);
    return () => window.removeEventListener("resize", resize);
  }, [mobile]);
  const links = <>
    <nav aria-label="Main navigation">{(Object.keys(routes) as Page[]).map(item =>
      <button key={item} aria-current={page === item ? "page" : undefined} onClick={() => go(item)}><Icon name={routes[item]}/>{item}</button>
    )}</nav>
    <div className="profile"><Avatar name={user.name || user.email}/><div><strong>{user.name || user.email}</strong><small>{user.email}</small></div>
      <button className="icon-button" aria-label="Sign out" title="Sign out" onClick={logout}><Icon name="logout"/><span className="sr-only">Sign out</span></button></div>
  </>;
  return <>
    <aside className="sidebar"><Brand/>{links}</aside>
    <header className="topbar">
      <button className="icon-button mobile-toggle" aria-label="Open navigation" aria-expanded={mobile} onClick={() => setMobile(true)}><Icon name="menu"/></button>
      <div className="crumb"><Icon name={routes[page]}/>{page !== "Workspaces" && <><button onClick={() => go("Workspaces")}>Workspaces</button><span>/</span></>}<strong>{page}</strong></div>
      <div className="header-tools">
        {workspace && <label className="workspace-select"><Icon name="workspace" size={16}/><select aria-label="Active workspace" value={workspace.id} onChange={e => switchTo(e.target.value)}>{workspaces.map(w => <option key={w.id} value={w.id}>{w.name}</option>)}</select></label>}
        <details ref={account} className="account-menu" onKeyDown={e => {if (e.key === "Escape" && account.current) {account.current.open=false;account.current.querySelector("summary")?.focus();}}}>
          <summary aria-label="Account menu"><Avatar name={user.name || user.email}/></summary>
          <div className="popover">
            <strong>{user.name || user.email}</strong><small>{user.email}</small>
            <button onClick={() => go("Settings")}><Icon name="user"/>Account settings</button>
            <button onClick={toggleTheme}><Icon name="settings"/>{theme === "dark" ? "Light theme" : "Dark theme"}</button>
            <button onClick={logout}><Icon name="logout"/>Sign out</button>
          </div>
        </details>
      </div>
    </header>
    {mobile && <Modal title="Navigation" variant="navigation" close={() => setMobile(false)}><Brand/>{links}</Modal>}
  </>;
}
