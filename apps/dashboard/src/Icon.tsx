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
  inbox: "m3 14 3-9h12l3 9v5H3z M3 14h5l2 2h4l2-2h5",
  shield: "m12 3 8 3v5c0 5-4 8-8 10-4-2-8-5-8-10V6z M8 12l3 3 5-6",
  copy: "M9 8h11v13H9z M6 17H4V3h12v2"
} as const;
export type IconName = keyof typeof paths;
export function Icon({name, size = 18}: {name: IconName; size?: number}) {
  return <svg aria-hidden="true" width={size} height={size} viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.65" strokeLinecap="round" strokeLinejoin="round"><path d={paths[name]} /></svg>;
}
