// Line icons (24px grid, stroke = currentColor).
const P = {
  dashboard: <><rect x="4" y="4" width="7" height="7" rx="2" /><rect x="13" y="4" width="7" height="7" rx="2" /><rect x="4" y="13" width="7" height="7" rx="2" /><rect x="13" y="13" width="7" height="7" rx="2" /></>,
  incidents: <><path d="M12 3 20 6v6c0 5-3.5 7.5-8 9-4.5-1.5-8-4-8-9V6z" /><path d="M12 8v5m0 3v.1" /></>,
  alert: <><path d="M12 4 21 20H3z" /><path d="M12 10v4m0 3v.1" /></>,
  heart: <path d="M12 20S4 15 4 9.5A4.2 4.2 0 0 1 12 7.5a4.2 4.2 0 0 1 8 2c0 5.5-8 10.5-8 10.5z" />,
  check: <><circle cx="12" cy="12" r="8.5" /><path d="m8 12.5 3 3 5-6" /></>,
  triage: <path d="M4 5h16l-6 8v6l-4-2v-4z" />,
  investigation: <><circle cx="11" cy="11" r="6.5" /><path d="m16 16 4.5 4.5" /></>,
  search: <><circle cx="11" cy="11" r="6.5" /><path d="m16 16 4.5 4.5" /></>,
  response: <path d="M13 3 5 14h6l-1 7 8-11h-6z" />,
  containment: <><rect x="5" y="11" width="14" height="9" rx="2" /><path d="M8 11V8a4 4 0 0 1 8 0v3" /></>,
  notification: <path d="M6 17V11a6 6 0 0 1 12 0v6l2 2H4zM10 21h4" />,
  learning: <><path d="m3 9 9-5 9 5-9 5z" /><path d="M7 12v4c3 2.5 7 2.5 10 0v-4" /></>,
  timer: <><circle cx="12" cy="13" r="7.5" /><path d="M12 9v4l3 2M10 3h4" /></>,
  agents: <><rect x="6" y="7" width="12" height="11" rx="3" /><path d="M12 3v4M9.5 12h.01M14.5 12h.01M3 12v2M21 12v2" /></>,
  verification: <><path d="M12 3 20 6v6c0 5-3.5 7.5-8 9-4.5-1.5-8-4-8-9V6z" /><path d="m8.5 12 2.5 2.5 4.5-5" /></>,
  system: <path d="M3 12h4l3-7 4 14 3-7h4" />,
  analyst: <><circle cx="10" cy="8" r="4" /><path d="M3 20c.7-3.5 3.3-5.5 7-5.5 1.4 0 2.7.3 3.7.9M15 19l2 2 4-4.5" /></>,
  database: <><ellipse cx="12" cy="6" rx="7" ry="3" /><path d="M5 6v6c0 1.7 3.1 3 7 3s7-1.3 7-3V6M5 12v6c0 1.7 3.1 3 7 3s7-1.3 7-3v-6" /></>,
  vector: <><circle cx="6" cy="6" r="2" /><circle cx="18" cy="8" r="2" /><circle cx="8" cy="18" r="2" /><circle cx="17" cy="17" r="2" /><path d="m7.8 6.6 8.3 1M6.3 8l1.5 8M9.9 17.8l5.1-.6M17.6 10l-.4 5" /></>,
  metrics: <><path d="M4 20V10M10 20V4M16 20v-7M22 20H2" /></>,
  users: <><circle cx="9" cy="8" r="3.5" /><path d="M2.5 20c.6-3.4 3.1-5.5 6.5-5.5s5.9 2.1 6.5 5.5M16 4.5a3.5 3.5 0 0 1 0 7M18 14.8c2 .7 3.2 2.5 3.5 5.2" /></>,
  audit: <><rect x="5" y="3" width="14" height="18" rx="2" /><path d="M9 8h6M9 12h6M9 16h4" /></>,
  download: <path d="M12 4v11m-4.5-4.5L12 15l4.5-4.5M5 19h14" />,
  menu: <path d="M4 7h16M4 12h16M4 17h16" />,
  logout: <><path d="M15 4h3a2 2 0 0 1 2 2v12a2 2 0 0 1-2 2h-3M10 16l-4-4 4-4M6 12h10" /></>,
  eye: <><path d="M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7S2 12 2 12z" /><circle cx="12" cy="12" r="3" /></>,
  eyeOff: <><path d="M3 3l18 18M10.6 5.1A10 10 0 0 1 12 5c6.5 0 10 7 10 7a17 17 0 0 1-3.2 4.1M6.6 6.6C3.8 8.4 2 12 2 12s3.5 7 10 7a9.6 9.6 0 0 0 4.4-1.1" /><path d="M9.9 9.9a3 3 0 0 0 4.2 4.2" /></>,
  arrow: <path d="M5 12h14m-5-5 5 5-5 5" />,
  shield: <><path d="M12 3 20 6v6c0 5-3.5 7.5-8 9-4.5-1.5-8-4-8-9V6z" /><path d="m8.5 12 2.5 2.5 4.5-5" /></>,
  brain: <><path d="M9 4a3 3 0 0 0-3 3 3 3 0 0 0-2 5 3 3 0 0 0 2 5 3 3 0 0 0 6 1V5a2 2 0 0 0-3-1zM15 4a3 3 0 0 1 3 3 3 3 0 0 1 2 5 3 3 0 0 1-2 5 3 3 0 0 1-6 1" /></>,
  plug: <><path d="M9 7V3M15 7V3M7 7h10v4a5 5 0 0 1-10 0zM12 16v5" /></>,
  user: <><circle cx="12" cy="8" r="4" /><path d="M4.5 20.5c.8-4 3.7-6 7.5-6s6.7 2 7.5 6" /></>,
  refresh: <path d="M20 11a8 8 0 1 0-2.3 5.7M20 4v7h-7" />,
  home: <path d="M4 11 12 4l8 7v9h-5v-6H9v6H4z" />,
  sun: <><circle cx="12" cy="12" r="4" /><path d="M12 2.5v2M12 19.5v2M2.5 12h2M19.5 12h2M5.3 5.3l1.4 1.4M17.3 17.3l1.4 1.4M18.7 5.3l-1.4 1.4M6.7 17.3l-1.4 1.4" /></>,
  moon: <path d="M20 14.5A8.5 8.5 0 0 1 9.5 4a8.5 8.5 0 1 0 10.5 10.5z" />,
  close: <path d="M6 6l12 12M18 6 6 18" />,
};
export function Icon({ name, size = 20, className = '' }) {
  return <svg className={`i ${className}`} width={size} height={size} viewBox="0 0 24 24" aria-hidden="true">{P[name] ?? P.check}</svg>;
}
export function IconBox({ name, tone = '' }) {
  return <span className={`ico ${tone}`} aria-hidden="true"><Icon name={name} /></span>;
}
