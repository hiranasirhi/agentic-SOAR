// Applies the saved theme before the first paint, so a light-theme user does
// not see a dark flash. A separate file because the CSP blocks inline scripts.
// Everything else about themes is in frontend/src/lib/theme.js (same key).
try { if (localStorage.getItem('protego-theme') === 'light') document.documentElement.dataset.theme = 'light'; } catch { /* storage blocked: stay dark */ }
