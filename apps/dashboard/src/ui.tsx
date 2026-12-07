import { useEffect, useId, useRef, useState } from "react";
import type { FormEvent, ReactNode } from "react";
import { label, message } from "./api";
import { Icon } from "./Icon";
import type { IconName } from "./Icon";

export function Avatar({name}: {name: string}) {
  const words = name.trim().split(/\s+/);
  return <span aria-hidden="true" className="avatar">{(words[0][0] + (words.length > 1 ? words[words.length - 1][0] : "")).toUpperCase()}</span>;
}
export function Brand() {
  return (
    <div className="brand">
      <span className="mark"><Icon name="bug" size={23} /></span>BugSnap
    </div>
  );
}
export function Badge({ value }: { value: string }) {
  return <span className={"badge " + value}>{label(value)}</span>;
}
export function Modal({
  title,
  close,
  children,
  variant,
}: {
  title: string;
  variant?: "drawer" | "navigation";
  close: () => void;
  children: ReactNode;
}) {
  const titleId = useId();
  const ref = useRef<HTMLDialogElement>(null);
  useEffect(() => {
    const el = ref.current!;
    el.showModal();
    return () => el.close();
  }, []);
  return (
    <dialog ref={ref} className={variant} aria-labelledby={titleId} onCancel={close} onClick={e => { if (e.target === e.currentTarget) { const rect = e.currentTarget.getBoundingClientRect(); if (e.clientX < rect.left || e.clientX > rect.right || e.clientY < rect.top || e.clientY > rect.bottom) close(); } }}>
      <div className="dialog-head">
        <h2 id={titleId}>{title}</h2>
        <button className="icon-button" aria-label="Close dialog" onClick={close}><Icon name="close" /></button>
      </div>
      {children}
    </dialog>
  );
}
export function Form({
  submit,
  action,
  children,
}: {
  submit: (data: FormData) => Promise<void>;
  action: string;
  children: ReactNode;
}) {
  const [busy, setBusy] = useState(false),
    [error, setError] = useState("");
  const lock = useRef(false);
  async function handle(e: FormEvent<HTMLFormElement>) {
    e.preventDefault();
    if (lock.current) return;
    lock.current = true;
    const data = new FormData(e.currentTarget);
    setBusy(true);
    setError("");
    try {
      await submit(data);
    } catch (err) {
      setError(message(err));
    } finally {
      lock.current = false;
      setBusy(false);
    }
  }
  return (
    <form onSubmit={handle}>
      <fieldset disabled={busy}>{children}</fieldset>
      {error && <p role="alert">{error}</p>}
      <button className="primary" disabled={busy}>
        {busy ? "Working…" : action}
      </button>
    </form>
  );
}
export function field(d: FormData, k: string) {
  return String(d.get(k) ?? "").trim();
}
export function Empty({ children }: { children: ReactNode }) {
  return <div className="empty"><span className="empty-icon"><Icon name="inbox" size={24}/></span><div>{children}</div></div>;
}
export function Loading() {
  return (
    <div className="loading" role="status">
      Loading…
      <i />
      <i />
      <i />
    </div>
  );
}
export function useLoad<T>(
  load: () => Promise<T>,
  deps: readonly unknown[],
  retainWhileRefreshing = false,
): { data?: T; error?: string } {
  const [state, set] = useState<{
    deps: readonly unknown[];
    data?: T;
    error?: string;
  }>({ deps: [] });
  useEffect(() => {
    let active = true;
    load()
      .then((data) => {
        if (active) set({ deps, data });
      })
      .catch((e) => {
        if (active) set({ deps, error: message(e) });
      });
    return () => {
      active = false;
    };
  }, deps);
  return deps.length === state.deps.length &&
    deps.every((d, i) => d === state.deps[i])
    ? state
    : retainWhileRefreshing ? {data: state.data} : {};
}

export function PanelTitle({icon, children, end}: {icon: IconName; children: ReactNode; end?: ReactNode}) {
  return <div className="panel-head"><h2><Icon name={icon}/>{children}</h2>{end}</div>;
}
export function SearchBox({label, value, change}: {label: string; value: string; change: (v: string) => void}) {
  return <div className="searchbox"><Icon name="search"/><input type="search" aria-label={label} placeholder={label + "…"} value={value} onChange={e => change(e.target.value)}/></div>;
}
