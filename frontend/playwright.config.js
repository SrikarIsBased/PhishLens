// End-to-end tests: a real browser against a real backend (its own throwaway SQLite database)
// and the production build of the frontend (vite preview), on separate ports so they never touch the dev instance.
// Live lookups are off (PHISHLENS_LIVE_CHECKS=0): the tests never contact outside services.
import { defineConfig } from '@playwright/test'
import { fileURLToPath } from 'node:url'
import { dirname, join } from 'node:path'

const here = dirname(fileURLToPath(import.meta.url))
const backend = join(here, '..', 'backend')
const python = process.env.E2E_PYTHON || (process.platform === 'win32' ? join(backend, '.venv', 'Scripts', 'python.exe') : 'python')
const db = join(here, 'e2e', '.data', `e2e-${Date.now()}.db`).replace(/\\/g, '/')
const API = 8100, WEB = 5180

export default defineConfig({
  testDir: 'e2e',
  timeout: 30_000,
  fullyParallel: false,
  retries: process.env.CI ? 1 : 0,
  reporter: process.env.CI ? [['list'], ['html', { open: 'never' }]] : 'list',
  use: {
    baseURL: `http://localhost:${WEB}`,
    // Locally use the Edge that ships with Windows; CI installs Playwright's Chromium.
    channel: process.env.CI ? undefined : (process.env.E2E_CHANNEL || 'msedge'),
    trace: 'off',
  },
  webServer: [
    {
      command: `"${python}" -m uvicorn app.main:app --port ${API} --no-access-log`,
      cwd: backend,
      url: `http://127.0.0.1:${API}/api/health`,
      reuseExistingServer: false,
      timeout: 180_000,
      env: {
        PHISHLENS_DATABASE_URL: `sqlite:///${db}`,
        PHISHLENS_LIVE_CHECKS: '0',
        PHISHLENS_OPENPHISH: '0',
        PHISHLENS_ADMIN_EMAILS: 'e2e-admin@phishlens.test',
        PHISHLENS_CORS_ORIGINS: `http://localhost:${WEB}`,
        PHISHLENS_RATE_LIMIT_PER_MIN: '1000',
        PHISHLENS_AUTH_RATE_LIMIT_PER_MIN: '1000',
      },
    },
    {
      command: `npm run build && npx vite preview --port ${WEB} --strictPort`,
      url: `http://localhost:${WEB}`,
      reuseExistingServer: false,
      timeout: 180_000,
      env: { PORT: String(WEB), PHISHLENS_API_URL: `http://127.0.0.1:${API}` },
    },
  ],
})
