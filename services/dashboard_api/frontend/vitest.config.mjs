// Frontend unit tests: Vitest + React Testing Library in jsdom.
import { defineConfig } from 'vitest/config';

export default defineConfig({
  esbuild: { jsx: 'automatic', include: /src\/.*\.jsx?$|test\/.*\.jsx?$/, loader: 'jsx' },
  test: {
    environment: 'jsdom',
    include: ['test/**/*.test.{js,jsx}'],
    setupFiles: ['test/setup.js'],
    restoreMocks: true,
  },
});
