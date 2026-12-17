import { useEffect, useId, useRef, useState } from "react";
import type { FormEvent, KeyboardEvent, ReactNode } from "react";
import { label, message } from "./api";
import { Icon } from "./Icon";
import type { IconName } from "./Icon";

export function Avatar({ name }: { name: string }) {
  const words = name.trim().split(/\s+/).filter(Boolean);
  const first = words[0]?.[0] ?? "?";
  const last = words.length > 1 ? (words[words.length - 1]?.[0] ?? "") : "";
  return (
    <span aria-hidden="true" className="avatar">
      {(first + last).toUpperCase()}
    </span>
  );
}

export function Brand() {
  return (
    <div className="brand">
      <span className="mark">
        <Icon name="bug" size={21} />
      </span>
      <span>BugSnap</span>
    </div>
  );
}

export function Badge({ value, size }: { value: string; size?: "sm" | "md" }) {
  return (
    <span className={"badge " + value + (size ? " badge-" + size : "")}>
      {label(value)}
    </span>
  );
}

export function Modal({
  title,
  header,
  close,
  children,
  variant,
  size,
}: {
  title: string;
  header?: ReactNode;
  variant?: "drawer" | "navigation";
  size?: "sm" | "md" | "lg";
  close: () => void;
  children: ReactNode;
}) {
  const titleId = useId();
  const ref = useRef<HTMLDialogElement>(null);

  useEffect(() => {
    const el = ref.current!;
    const previouslyFocused = document.activeElement as HTMLElement | null;
    el.showModal();
    return () => {
      el.close();
      if (previouslyFocused && typeof previouslyFocused.focus === "function" && document.contains(previouslyFocused)) {
        previouslyFocused.focus();
      }
    };
  }, []);

  const classes = [variant, size ? `dialog-${size}` : ""].filter(Boolean).join(" ") || undefined;

  return (
    <dialog
      ref={ref}
      className={classes}
      aria-labelledby={titleId}
      onCancel={(e) => {
        e.preventDefault();
        close();
      }}
      onClick={(e) => {
        if (e.target === e.currentTarget) {
          const rect = e.currentTarget.getBoundingClientRect();
          if (
            e.clientX < rect.left ||
            e.clientX > rect.right ||
            e.clientY < rect.top ||
            e.clientY > rect.bottom
          ) {
            close();
          }
        }
      }}
    >
      <div className="dialog-head">
        {header ? (
          <div id={titleId} className="dialog-brand-head">
            {header}
          </div>
        ) : (
          <h2 id={titleId}>{title}</h2>
        )}
        <button type="button" className="icon-button" aria-label="Close dialog" onClick={close}>
          <Icon name="close" />
        </button>
      </div>
      <div className="dialog-body">{children}</div>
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
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");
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
      {error && (
        <p role="alert" className="form-error">
          <Icon name="warning" size={16} />
          <span>{error}</span>
        </p>
      )}
      <button className="primary" disabled={busy}>
        {busy ? "Working…" : action}
      </button>
    </form>
  );
}

export function field(d: FormData, k: string) {
  return String(d.get(k) ?? "").trim();
}

export function Empty({
  children,
  icon = "inbox",
  action,
}: {
  children: ReactNode;
  icon?: IconName;
  action?: ReactNode;
}) {
  return (
    <div className="empty">
      <span className="empty-icon">
        <Icon name={icon} size={22} />
      </span>
      <div className="empty-copy">{children}</div>
      {action && <div className="empty-action">{action}</div>}
    </div>
  );
}

export function Loading({ label: text = "Loading…" }: { label?: string }) {
  return (
    <div className="loading" role="status" aria-label={text}>
      <span className="sr-only">{text}</span>
      <i />
      <i />
      <i />
    </div>
  );
}

export function ErrorState({
  error,
  onRetry,
  retryLabel = "Retry",
  title = "Unable to load data",
}: {
  error: string;
  onRetry?: () => void;
  retryLabel?: string;
  title?: string;
}) {
  return (
    <div className="error-state" role="alert">
      <span className="error-state-icon">
        <Icon name="warning" size={18} />
      </span>
      <div className="error-state-copy">
        <strong>{title}</strong>
        <p>{error}</p>
      </div>
      {onRetry && (
        <button type="button" onClick={onRetry}>
          <Icon name="refresh" size={15} />
          {retryLabel}
        </button>
      )}
    </div>
  );
}

export function Callout({
  tone = "info",
  title,
  icon,
  children,
  action,
}: {
  tone?: "info" | "warning" | "danger" | "success";
  title?: string;
  icon?: IconName;
  children: ReactNode;
  action?: ReactNode;
}) {
  const defaultIcon: IconName =
    tone === "danger" ? "critical" : tone === "warning" ? "warning" : tone === "success" ? "check" : "info";
  const isAlert = tone === "danger" || tone === "warning";
  return (
    <div className={`callout callout-${tone}`} role={isAlert ? "alert" : "status"}>
      <span className="callout-icon">
        <Icon name={icon ?? defaultIcon} size={17} />
      </span>
      <div className="callout-body">
        {title && <strong className="callout-title">{title}</strong>}
        <div>{children}</div>
      </div>
      {action && <div className="callout-action">{action}</div>}
    </div>
  );
}

export function ProgressBar({
  value,
  max = 100,
  label: text,
  ariaLabel,
  tone = "accent",
  showValue = true,
  indeterminate = false,
}: {
  value: number;
  max?: number;
  label?: string;
  ariaLabel?: string;
  tone?: "accent" | "success" | "warning" | "danger";
  showValue?: boolean;
  indeterminate?: boolean;
}) {
  const safeMax = max > 0 ? max : 1;
  const clamped = Math.max(0, Math.min(value, safeMax));
  const percent = Math.round((clamped / safeMax) * 100);
  return (
    <div className={`progress progress-${tone}`}>
      {(text || (showValue && !indeterminate)) && (
        <div className="progress-head">
          {text && <span className="progress-label">{text}</span>}
          {showValue && !indeterminate && (
            <span className="progress-value">{percent}%</span>
          )}
        </div>
      )}
      <div
        className="progress-track"
        role="progressbar"
        aria-label={ariaLabel || text || "Progress"}
        {...(!indeterminate && {
          "aria-valuenow": clamped,
          "aria-valuemin": 0,
          "aria-valuemax": safeMax,
        })}
      >
        <i
          className={
            "progress-fill" + (indeterminate ? " progress-indeterminate" : "")
          }
          style={indeterminate ? undefined : { width: `${percent}%` }}
        />
      </div>
    </div>
  );
}

export interface TabItem {
  id: string;
  label: string;
  count?: number;
  icon?: IconName;
  content: ReactNode;
}

export function Tabs({
  items,
  active,
  defaultTab,
  onChange,
  ariaLabel = "Sections",
  keepMounted = false,
}: {
  items: TabItem[];
  active?: string;
  defaultTab?: string;
  onChange?: (id: string) => void;
  ariaLabel?: string;
  keepMounted?: boolean;
}) {
  const baseId = useId();
  const [internal, setInternal] = useState(defaultTab ?? items[0]?.id ?? "");
  const currentId =
    active ?? (items.some((t) => t.id === internal) ? internal : (items[0]?.id ?? ""));
  const tabRefs = useRef<(HTMLButtonElement | null)[]>([]);

  function select(id: string) {
    if (active === undefined) setInternal(id);
    onChange?.(id);
  }

  function handleKeyDown(e: KeyboardEvent<HTMLButtonElement>, index: number) {
    if (!items.length) return;
    let next = -1;
    if (e.key === "ArrowRight") next = (index + 1) % items.length;
    else if (e.key === "ArrowLeft") next = (index - 1 + items.length) % items.length;
    else if (e.key === "Home") next = 0;
    else if (e.key === "End") next = items.length - 1;
    if (next >= 0) {
      e.preventDefault();
      select(items[next].id);
      tabRefs.current[next]?.focus();
    }
  }

  const currentItem = items.find((t) => t.id === currentId) ?? items[0];

  return (
    <div className="tabs">
      <div className="tab-list" role="tablist" aria-label={ariaLabel}>
        {items.map((item, idx) => {
          const selected = item.id === currentItem?.id;
          return (
            <button
              key={item.id}
              ref={(el) => {
                tabRefs.current[idx] = el;
              }}
              type="button"
              role="tab"
              id={`${baseId}-tab-${item.id}`}
              aria-selected={selected}
              aria-controls={keepMounted || selected ? `${baseId}-panel-${item.id}` : undefined}
              tabIndex={selected ? 0 : -1}
              className="tab-button"
              onClick={() => select(item.id)}
              onKeyDown={(e) => handleKeyDown(e, idx)}
            >
              {item.icon && <Icon name={item.icon} size={15} />}
              <span>{item.label}</span>
              {item.count !== undefined && (
                <span className="tab-count">{item.count}</span>
              )}
            </button>
          );
        })}
      </div>
      {keepMounted
        ? items.map((item) => {
            const selected = item.id === currentItem?.id;
            return (
              <div
                key={item.id}
                role="tabpanel"
                id={`${baseId}-panel-${item.id}`}
                aria-labelledby={`${baseId}-tab-${item.id}`}
                tabIndex={0}
                hidden={!selected}
                className="tab-panel"
              >
                {item.content}
              </div>
            );
          })
        : currentItem && (
            <div
              role="tabpanel"
              id={`${baseId}-panel-${currentItem.id}`}
              aria-labelledby={`${baseId}-tab-${currentItem.id}`}
              tabIndex={0}
              className="tab-panel"
            >
              {currentItem.content}
            </div>
          )}
    </div>
  );
}

function useCopyFeedback(text: string) {
  const [copied, setCopied] = useState(false);
  const timerRef = useRef<ReturnType<typeof setTimeout> | undefined>(undefined);

  useEffect(() => {
    return () => {
      if (timerRef.current !== undefined) clearTimeout(timerRef.current);
    };
  }, []);

  async function copy() {
    try {
      await navigator.clipboard.writeText(text);
      if (timerRef.current !== undefined) clearTimeout(timerRef.current);
      setCopied(true);
      timerRef.current = setTimeout(() => {
        timerRef.current = undefined;
        setCopied(false);
      }, 2000);
    } catch {
      setCopied(false);
    }
  }

  return { copied, copy };
}

export function CodeBlock({
  code,
  label: title,
  language,
  copyable = true,
}: {
  code: string;
  label?: string;
  language?: string;
  copyable?: boolean;
}) {
  const { copied, copy } = useCopyFeedback(code);

  return (
    <div className="code-block">
      {(title || language || copyable) && (
        <div className="code-head">
          <div className="code-meta">
            <Icon name="terminal" size={14} />
            {title && <span>{title}</span>}
            {language && <span className="code-lang">{language}</span>}
          </div>
          {copyable && (
            <button type="button" className="code-copy" onClick={() => void copy()}>
              <Icon name={copied ? "check" : "copy"} size={13} />
              <span>{copied ? "Copied" : "Copy"}</span>
            </button>
          )}
        </div>
      )}
      <pre className="code-pre" aria-label={title}>
        <code>{code}</code>
      </pre>
    </div>
  );
}

export function DiffViewer({
  diff,
  label: title = "Suggested remediation diff",
  copyable = true,
}: {
  diff: string;
  label?: string;
  copyable?: boolean;
}) {
  const { copied, copy } = useCopyFeedback(diff);
  const lines = diff.split("\n");

  return (
    <div className="code-block diff-viewer">
      <div className="code-head">
        <div className="code-meta">
          <Icon name="repo" size={14} />
          <span>{title}</span>
        </div>
        {copyable && (
          <button type="button" className="code-copy" onClick={() => void copy()}>
            <Icon name={copied ? "check" : "copy"} size={13} />
            <span>{copied ? "Copied" : "Copy diff"}</span>
          </button>
        )}
      </div>
      <pre className="diff-pre" aria-label={title}>
        {lines.map((line, idx) => {
          const kind =
            line.startsWith("@@") || line.startsWith("--- ") || line.startsWith("+++ ")
              ? "hunk"
              : line.startsWith("+")
                ? "add"
                : line.startsWith("-")
                  ? "del"
                  : "ctx";
          return (
            <span key={idx} className={`diff-line diff-${kind}`}>
              {line || " "}
            </span>
          );
        })}
      </pre>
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
    : retainWhileRefreshing
      ? { data: state.data }
      : {};
}

export function PanelTitle({
  icon,
  children,
  end,
}: {
  icon: IconName;
  children: ReactNode;
  end?: ReactNode;
}) {
  return (
    <div className="panel-head">
      <h2>
        <Icon name={icon} />
        {children}
      </h2>
      {end}
    </div>
  );
}

export function SearchBox({
  label: text,
  value,
  change,
}: {
  label: string;
  value: string;
  change: (v: string) => void;
}) {
  const inputRef = useRef<HTMLInputElement>(null);
  return (
    <div className="searchbox">
      <Icon name="search" size={16} />
      <input
        ref={inputRef}
        type="search"
        aria-label={text}
        placeholder={text + "…"}
        value={value}
        onChange={(e) => change(e.target.value)}
      />
      {value && (
        <button
          type="button"
          className="icon-button searchbox-clear"
          aria-label="Clear search"
          onClick={() => {
            change("");
            inputRef.current?.focus();
          }}
        >
          <Icon name="close" size={14} />
        </button>
      )}
    </div>
  );
}
