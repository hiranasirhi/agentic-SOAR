import { createContext, useCallback, useContext, useEffect, useRef, useState } from 'react';
import { POLL_MS } from './api.js';

export const AppCtx = createContext(null);
export const useApp = () => useContext(AppCtx);

export const reducedMotion = () => typeof matchMedia === 'function' && matchMedia('(prefers-reduced-motion: reduce)').matches;

// Current route from the URL hash: '#/incident/x?y=1' -> { path: ['incident', 'x'], query }
export function parseHash() {
  const raw = location.hash.replace(/^#\/?/, '');
  const [p, q = ''] = raw.split('?');
  return { path: p.split('/').filter(Boolean).map(decodeURIComponent), query: new URLSearchParams(q), raw };
}
export function useRoute() {
  const [route, setRoute] = useState(parseHash);
  useEffect(() => {
    const on = () => setRoute(parseHash());
    addEventListener('hashchange', on);
    return () => removeEventListener('hashchange', on);
  }, []);
  return route;
}
export const go = h => { if (location.hash !== h) location.hash = h; };

/** Load data now and every `interval` ms while the tab is visible. Stale answers are dropped. */
export function usePoll(loader, deps = [], interval = POLL_MS) {
  const [state, setState] = useState({ data: null, error: null, loading: true, at: null });
  const seq = useRef(0);
  // A 401 means the session ended (expired, revoked, signed out elsewhere): go back to sign-in.
  const app = useContext(AppCtx), lost = useRef(null);
  lost.current = app?.user ? app.authLost : null;
  const load = useCallback(async () => {
    const mine = ++seq.current;
    try {
      const data = await loader();
      if (mine === seq.current) setState({ data, error: null, loading: false, at: Date.now() });
    } catch (error) {
      if (mine === seq.current) setState(s => ({ ...s, error, loading: false }));
      if (error?.status === 401 && lost.current) { const f = lost.current; lost.current = null; f(); }
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, deps);
  useEffect(() => {
    setState(s => ({ ...s, loading: true, error: null }));
    load();
    let timer = setInterval(() => { if (!document.hidden) load(); }, interval);
    const vis = () => { if (!document.hidden) load(); };
    document.addEventListener('visibilitychange', vis);
    return () => { seq.current++; clearInterval(timer); document.removeEventListener('visibilitychange', vis); };
  }, [load, interval]);
  return { ...state, reload: load };
}

/** Adds the class "in" once the element scrolls into view (once). */
export function useReveal() {
  const ref = useRef(null);
  useEffect(() => {
    const el = ref.current; if (!el) return;
    if (reducedMotion() || typeof IntersectionObserver !== 'function') { el.classList.add('in'); return; }
    const io = new IntersectionObserver(es => es.forEach(e => { if (e.isIntersecting) { e.target.classList.add('in'); io.unobserve(e.target); } }), { threshold: 0.12 });
    io.observe(el);
    return () => io.disconnect();
  }, []);
  return ref;
}

/** Smoothly counts a number to its new value; non-numbers pass through. */
export function useCountUp(value, duration = 650) {
  const [shown, setShown] = useState(value);
  const from = useRef(typeof value === 'number' ? value : 0);
  useEffect(() => {
    if (typeof value !== 'number' || reducedMotion()) { setShown(value); from.current = typeof value === 'number' ? value : 0; return; }
    const start = performance.now(), a = from.current, b = value;
    if (a === b) { setShown(b); return; }
    let raf;
    const step = t => {
      const k = Math.min(1, (t - start) / duration), e = 1 - Math.pow(1 - k, 3);
      const v = a + (b - a) * e;
      setShown(Number.isInteger(b) ? Math.round(v) : Math.round(v * 10) / 10);
      if (k < 1) raf = requestAnimationFrame(step); else from.current = b;
    };
    raf = requestAnimationFrame(step);
    return () => cancelAnimationFrame(raf);
  }, [value, duration]);
  return shown;
}
