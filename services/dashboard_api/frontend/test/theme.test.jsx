import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest';
import { act, fireEvent, render, screen } from '@testing-library/react';
import { App } from '../src/main.jsx';
import { THEME_KEY } from '../src/lib/theme.js';
import { mockApi } from './fetch.js';

const root = document.documentElement;
const session = { login_required: true, user: 'analyst', profile: { username: 'analyst', display_name: 'analyst', role: 'analyst', can_approve: true } };
const file = f => readFileSync(resolve(__dirname, '../../static', f), 'utf8');
const preload = () => new Function(file('theme.js'))(); // what index.html runs before the first paint

async function open() {
  location.hash = '#/account';
  mockApi({ 'GET /api/session': session, 'GET /api/approvals': { approvals: [] }, 'GET /api/account/sessions': { sessions: [] },
    'GET /api/mfa/status': { enabled: false, required: false, recovery_left: 0 } });
  render(<App />);
  return screen.findByRole('switch', { name: 'Light mode' });
}

beforeEach(() => { localStorage.clear(); root.dataset.theme = 'dark'; });
afterEach(() => { vi.restoreAllMocks(); });

describe('theme', () => {
  it('is dark when nothing is saved', async () => {
    preload();
    expect(await open()).not.toBeChecked();
    expect(root.dataset.theme).toBe('dark');
  });

  it('switches to light and back at once, and saves the choice', async () => {
    const sw = await open();
    expect(sw).toHaveAttribute('title', 'Switch to light mode');
    fireEvent.click(sw);
    expect(root.dataset.theme).toBe('light');
    expect(sw).toBeChecked();
    expect(sw).toHaveAttribute('title', 'Switch to dark mode');
    expect(localStorage.getItem(THEME_KEY)).toBe('light');
    fireEvent.click(sw);
    expect(root.dataset.theme).toBe('dark');
    expect(localStorage.getItem(THEME_KEY)).toBe('dark');
  });

  it('restores a saved light theme before the app starts', async () => {
    localStorage.setItem(THEME_KEY, 'light');
    preload();
    expect(root.dataset.theme).toBe('light');
    expect(await open()).toBeChecked();
  });

  it('still switches when storage is blocked', async () => {
    const sw = await open();
    vi.spyOn(Storage.prototype, 'setItem').mockImplementation(() => { throw new Error('blocked'); });
    fireEvent.click(sw);
    expect(root.dataset.theme).toBe('light');
  });

  it('follows a change made in another tab', async () => {
    const sw = await open();
    act(() => { window.dispatchEvent(new StorageEvent('storage', { key: THEME_KEY, newValue: 'light' })); });
    expect(root.dataset.theme).toBe('light');
    expect(sw).toBeChecked();
  });

  it('theme.css cannot restyle the dark theme: only the switch is unscoped', () => {
    const css = file('theme.css').replace(/\/\*[\s\S]*?\*\//g, '');
    const selectors = [...css.matchAll(/([^{}]+)\{[^{}]*\}/g)].flatMap(m => m[1].split(/,(?![^(]*\))/)).map(s => s.trim());
    expect(selectors.length).toBeGreaterThan(80);
    expect(selectors.filter(s => !s.includes('[data-theme="light"]') && !s.startsWith('.theme-toggle'))).toEqual([]);
  });
});
