import { useEffect, useState } from 'react';

// The theme is one attribute, <html data-theme="dark|light">. Dark is the default
// and is styled by app.css and site.css; theme.css adds the light theme on top.
// static/theme.js restores the saved choice before the first paint (same key).
export const THEME_KEY = 'protego-theme';

const root = () => document.documentElement;
export const getTheme = () => root().dataset.theme === 'light' ? 'light' : 'dark';

export function setTheme(theme) {
  root().dataset.theme = theme === 'light' ? 'light' : 'dark';
  try { localStorage.setItem(THEME_KEY, getTheme()); } catch { /* storage blocked: lasts until reload */ }
}

/** [theme, toggle]. Also follows a change made in another tab. */
export function useTheme() {
  const [theme, show] = useState(getTheme);
  useEffect(() => {
    const on = e => {
      if (e.key !== THEME_KEY) return;
      root().dataset.theme = e.newValue === 'light' ? 'light' : 'dark';
      show(getTheme());
    };
    addEventListener('storage', on);
    return () => removeEventListener('storage', on);
  }, []);
  return [theme, () => { setTheme(theme === 'light' ? 'dark' : 'light'); show(getTheme()); }];
}
