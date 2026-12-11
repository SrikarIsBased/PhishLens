import { expect, test } from '@playwright/test'

const password = `e2e-${Math.random().toString(36).slice(2)}-pass`

test.beforeEach(async ({ page }) => {
  await page.addInitScript(() => localStorage.setItem('pl-lang', 'en'))
})

async function signUp(page, email) {
  await page.goto('/')
  await page.getByRole('button', { name: 'Sign in' }).click()
  const dialog = page.getByRole('dialog')
  await dialog.getByRole('button', { name: 'Create an account' }).click()
  await dialog.getByLabel('Email').fill(email)
  await dialog.getByLabel('Password').fill(password)
  await dialog.getByRole('button', { name: 'Create account' }).click()
  await expect(page.getByRole('button', { name: `Account: ${email}` })).toBeVisible()
}

test('account: opt-in history, language saved to the account, delete account', async ({ page }) => {
  const email = `e2e-${Date.now()}@phishlens.test`
  await signUp(page, email)
  const menu = page.getByRole('button', { name: `Account: ${email}` })
  await menu.click()
  const optIn = page.getByLabel(/Save my scans to my account/)
  await optIn.click() // flips once the server has saved the setting
  await expect(optIn).toBeChecked()
  await menu.click()

  await page.getByRole('tab', { name: 'SMS / WhatsApp' }).click()
  await page.getByRole('button', { name: 'Task job scam' }).click()
  await expect(page.locator('#result').getByRole('heading', { level: 2 })).toBeVisible()
  await expect(page.getByText('saved to your account', { exact: false })).toBeVisible()

  await page.getByRole('button', { name: 'తెలుగు' }).click()
  const me = await page.request.get('/api/me')
  expect((await me.json()).language).toBe('te')
  await page.getByRole('button', { name: 'English' }).click()

  await menu.click()
  await page.getByRole('button', { name: 'Delete account' }).click()
  await page.getByLabel('Password', { exact: true }).last().fill(password)
  await page.getByRole('button', { name: 'Delete permanently' }).click()
  await expect(page.getByRole('button', { name: 'Sign in' })).toBeVisible()
  expect((await page.request.get('/api/me')).status()).toBe(401)
})

test('admin dashboard is only for admins and shows no scanned content', async ({ page }) => {
  await page.goto('/')
  await page.getByRole('tab', { name: 'Link' }).click()
  await page.getByRole('textbox', { name: 'Link to check' }).fill('http://e2e-private-marker.online/login')
  await page.getByRole('button', { name: 'Scan now' }).click()
  await expect(page.locator('#result')).toBeVisible()

  await page.goto('/#admin') // a guest just sees the normal page
  await expect(page.getByRole('heading', { name: 'Admin dashboard' })).toHaveCount(0)

  await signUp(page, 'e2e-admin@phishlens.test')
  await page.getByRole('button', { name: 'Account: e2e-admin@phishlens.test' }).click()
  await page.getByRole('link', { name: /Admin dashboard/ }).click()
  await expect(page.getByRole('heading', { name: 'Admin dashboard' })).toBeVisible()
  await expect(page.getByText('Scans per day, by verdict')).toBeVisible()
  await page.getByRole('button', { name: 'Show table' }).click()
  await expect(page.getByRole('table').first()).toBeVisible()
  await expect(page.getByText('e2e-private-marker')).toHaveCount(0)
})
