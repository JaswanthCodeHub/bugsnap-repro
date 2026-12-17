const paths = {
  bug: "M8 10a4 4 0 0 1 8 0v5a4 4 0 0 1-8 0z M9 5 7 3m8 2 2-2M5 9l3 2m8 0 3-2M4 14h4m8 0h4M5 19l3-2m8 0 3 2m-7-7v5",
  overview: "M3 3h7v7H3z M14 3h7v4h-7z M3 14h7v7H3z M14 11h7v10h-7z",
  workspace: "m3 8 9-5 9 5-9 5z M3 12l9 5 9-5 M3 16l9 5 9-5",
  project: "M3 7V5h6l2 2h10v12H3z",
  settings: "M4 6h8m4 0h4M4 12h2m4 0h10M4 18h10m4 0h2 M12 3v6M7 9v6m8 0v6",
  user: "M16 8a4 4 0 1 1-8 0 4 4 0 0 1 8 0z M4 21v-2a8 6 0 0 1 16 0v2",
  team: "M14 8a3 3 0 1 1-6 0 3 3 0 0 1 6 0z M3 20v-2a8 5 0 0 1 16 0v2m-2-15a3 3 0 0 1 0 6m3 3a5 5 0 0 1 2 4",
  logout: "M10 4H4v16h6m-1-8h12m-5-5 5 5-5 5",
  menu: "M3 6h18M3 12h18M3 18h18",
  close: "m6 6 12 12M18 6 6 18",
  arrow: "M4 12h15m-6-6 6 6-6 6",
  search: "M16 10a6 6 0 1 1-12 0 6 6 0 0 1 12 0zm-2 5 6 6",
  open: "M21 12a9 9 0 1 1-9-9m4 0h5v5m0-5-8 8",
  critical: "m12 3 10 17H2z M12 9v4m0 3v.4",
  activity: "M2 12h5l3-8 4 16 3-8h5",
  check: "m4 13 5 5L20 7",
  chart: "M4 20V5m0 15h16M8 16v-4m5 4V8m5 8v-6",
  clock: "M21 12a9 9 0 1 1-18 0 9 9 0 0 1 18 0zM12 6v6l4 2",
  chevron: "m8 10 4 4 4-4",
  chevronRight: "m9 6 6 6-6 6",
  inbox: "m3 14 3-9h12l3 9v5H3z M3 14h5l2 2h4l2-2h5",
  shield: "m12 3 8 3v5c0 5-4 8-8 10-4-2-8-5-8-10V6z M8 12l3 3 5-6",
  copy: "M9 8h11v13H9z M6 17H4V3h12v2",
  repo: "M6 3.5a2.5 2.5 0 1 1 0 5 2.5 2.5 0 0 1 0-5z M6 15.5a2.5 2.5 0 1 1 0 5 2.5 2.5 0 0 1 0-5z M18 5.5a2.5 2.5 0 1 1 0 5 2.5 2.5 0 0 1 0-5z M6 8.5v7 M18 10.5c0 4.5-6 4.5-12 4.5",
  scan: "M4 8V6a2 2 0 0 1 2-2h2 M16 4h2a2 2 0 0 1 2 2v2 M4 16v2a2 2 0 0 0 2 2h2 M16 20h2a2 2 0 0 0 2-2v-2 M7 12h10",
  history: "M3 12a9 9 0 1 0 3-6.7L3 8 M3 3v5h5 M12 7v5l3 2",
  filter: "M4 6h16 M7 12h10 M10 18h4",
  sun: "M12 16a4 4 0 1 0 0-8 4 4 0 0 0 0 8z M12 2v2 M12 20v2 M4.93 4.93l1.41 1.41 M17.66 17.66l1.41 1.41 M2 12h2 M20 12h2 M6.34 17.66l-1.41 1.41 M19.07 4.93l-1.41 1.41",
  moon: "M20.5 14.5A8.5 8.5 0 0 1 9.5 3.5a8.5 8.5 0 1 0 11 11z",
  external: "M14 4h6v6 M10 14 20 4 M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6",
  terminal: "M4 17l6-5-6-5 M12 19h8",
  warning: "M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18z M12 8v5 M12 16v.5",
  info: "M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18z M12 16v-4 M12 8v.5",
  lock: "M5 11h14v10H5z M8 11V7a4 4 0 0 1 8 0v4",
  sparkles: "M12 3l1.5 4.5L18 9l-4.5 1.5L12 15l-1.5-4.5L6 9l4.5-1.5z M19 15l.75 2.25L22 18l-2.25.75L19 21l-.75-2.25L16 18l2.25-.75z",
  refresh: "M21 12a9 9 0 0 1-15.5 6.3 M3 12a9 9 0 0 1 15.5-6.3 M18 3v4h-4 M6 21v-4h4",
  trash: "M4 7h16 M10 11v6 M14 11v6 M6 7l1 13h10l1-13 M9 7V4h6v3",
  download: "M12 3v12m0 0-4-4m4 4 4-4M4 17v2a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2v-2",
  file: "M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z M14 2v6h6 M8 13h8 M8 17h6",
} as const;

export type IconName = keyof typeof paths;

export function Icon({ name, size = 18, className }: { name: IconName; size?: number; className?: string }) {
  return (
    <svg
      aria-hidden="true"
      className={className}
      width={size}
      height={size}
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.65"
      strokeLinecap="round"
      strokeLinejoin="round"
    >
      <path d={paths[name]} />
    </svg>
  );
}
