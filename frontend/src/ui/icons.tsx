const PATHS = {
  folder: "M3 7V5a1 1 0 011-1h5l3 3h8a1 1 0 011 1v11H3z M3 10h18",
  refresh: "M20 10a8 8 0 00-14-4l-3 4m0-6v6h6 M4 14a8 8 0 0014 4l3-4m0 6v-6h-6",
  home: "M4 11l8-7 8 7v9h-5v-6H9v6H4z",
  inbox: "M4 13l2.5-8h11L20 13v6H4z M4 13h5l1 2h4l1-2h5",
  repo: "M6 3h11a1 1 0 0 1 1 1v13H7a2 2 0 0 0-2 2V5a2 2 0 0 1 1-2z M5 19a2 2 0 0 0 2 2h11v-4 M9 7h5",
  scan: "M4 8V4h4 M16 4h4v4 M20 16v4h-4 M8 20H4v-4 M4 12h16",
  activity: "M3 12h4l3-7 4 14 3-7h4",
  pr: "M7 4v12 M7 16a2 2 0 1 0 0 4 2 2 0 0 0 0-4z M7 4a2 2 0 1 0 0 .01 M17 20V9a3 3 0 0 0-3-3h-3 M13 4l-2 2 2 2 M17 20a2 2 0 1 0 0 .01",
  agent: "M5 7h14v10H5z M9 3v4 M15 3v4 M9 12h.01 M15 12h.01 M9 21v-4 M15 21v-4",
  intel: "M11 4a7 7 0 1 0 0 14 7 7 0 0 0 0-14z M20 20l-4-4 M8 11h6 M11 8v6",
  deps: "M12 3l8 4.5v9L12 21l-8-4.5v-9z M12 12l8-4.5 M12 12v9 M12 12L4 7.5",
  research: "M9 3h6 M10 3v6l-5 9a2 2 0 0 0 2 3h10a2 2 0 0 0 2-3l-5-9V3 M8 15h8",
  report: "M6 3h9l4 4v14H6z M14 3v5h5 M9 13h7 M9 17h5",
  plug: "M9 3v5 M15 3v5 M6 8h12v3a6 6 0 0 1-12 0z M12 17v4",
  policy: "M12 3l8 3v6c0 4.5-3.4 8.2-8 9-4.6-.8-8-4.5-8-9V6z M9 12l2 2 4-4",
  settings:
    "M12 9a3 3 0 1 0 0 6 3 3 0 0 0 0-6z M19 12l2-1-1-3-2 .2-1.4-1.4.2-2-3-1-1 2h-2l-1-2-3 1 .2 2L5.6 7.2 3.6 7l-1 3 2 1v2l-2 1 1 3 2-.2 1.4 1.4-.2 2 3 1 1-2h2l1 2 3-1-.2-2 1.4-1.4 2 .2 1-3-2-1z",
  search: "M11 4a7 7 0 1 0 0 14 7 7 0 0 0 0-14z M20 20l-4-4",
  external: "M14 4h6v6 M20 4l-9 9 M18 14v6H4V6h6",
  copy: "M8 8h12v12H8z M4 16V4h12",
  lock: "M6 11h12v10H6z M8 11V7a4 4 0 0 1 8 0v4",
  file: "M6 3h9l4 4v14H6z M14 3v5h5",
  commit: "M12 8a4 4 0 1 0 0 8 4 4 0 0 0 0-8z M3 12h5 M16 12h5",
  clock: "M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18z M12 7v5l3 2",
  chevron: "M9 6l6 6-6 6",
  down: "M6 9l6 6 6-6",
  user: "M12 4a4 4 0 1 0 0 8 4 4 0 0 0 0-8z M4 21a8 8 0 0 1 16 0",
  check: "M5 12l5 5 9-10",
  alert: "M12 3l10 18H2z M12 10v5 M12 18h.01",
  info: "M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18z M12 11v6 M12 7.5h.01",
  layers: "M12 3l9 5-9 5-9-5z M3 13l9 5 9-5",
  sun: "M12 8a4 4 0 1 0 0 8 4 4 0 0 0 0-8z M12 2v2 M12 20v2 M4.9 4.9l1.4 1.4 M17.7 17.7l1.4 1.4 M2 12h2 M20 12h2 M4.9 19.1l1.4-1.4 M17.7 6.3l1.4-1.4",
  moon: "M20 14.5A8 8 0 0 1 9.5 4a8 8 0 1 0 10.5 10.5z",
  keyboard: "M3 6h18v12H3z M7 10h.01 M11 10h.01 M15 10h.01 M7 14h10",
} as const;

export type IconName = keyof typeof PATHS;

export function Icon({
  name,
  size = 16,
  label,
}: {
  name: IconName;
  size?: number;
  label?: string;
}) {
  return (
    <svg
      className="icon"
      width={size}
      height={size}
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.6"
      strokeLinecap="round"
      strokeLinejoin="round"
      role={label ? "img" : undefined}
      aria-label={label}
      aria-hidden={label ? undefined : true}
    >
      <path d={PATHS[name]} />
    </svg>
  );
}

/** Severity shapes so level is never conveyed by color alone. */
export function LevelGlyph({ level }: { level: string }) {
  const shape =
    level === "error" ? (
      <path d="M8 1.5 14.5 8 8 14.5 1.5 8z" />
    ) : level === "warning" ? (
      <path d="M8 2 14.5 13.5h-13z" />
    ) : level === "note" ? (
      <circle cx="8" cy="8" r="5.5" />
    ) : (
      <path d="M3 8h10" />
    );
  return (
    <svg
      className="glyph"
      width="12"
      height="12"
      viewBox="0 0 16 16"
      aria-hidden="true"
      fill="none"
      stroke="currentColor"
      strokeWidth="2"
    >
      {shape}
    </svg>
  );
}
