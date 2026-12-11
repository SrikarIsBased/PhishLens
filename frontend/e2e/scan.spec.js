import { expect, test } from '@playwright/test'

test.beforeEach(async ({ page }) => {
  await page.addInitScript(() => localStorage.setItem('pl-lang', 'en'))
})

test('SMS scam demo is flagged with highlighted evidence and advice', async ({ page }) => {
  await page.goto('/')
  await page.getByRole('tab', { name: 'SMS / WhatsApp' }).click()
  await page.getByRole('button', { name: 'KYC + OTP' }).click()
  const result = page.locator('#result')
  await expect(result.getByRole('heading', { name: /Malicious/ })).toBeVisible()
  await expect(result.getByText('Asks for OTP / PIN / CVV')).toBeVisible()
  await expect(result.locator('mark').first()).toBeVisible()
  await expect(result.getByText(/call 1930/i).first()).toBeVisible()
  await expect(page.getByText('Your recent scans')).toBeVisible()
})

test('an ordinary message with no signals is Unknown, never Safe', async ({ page }) => {
  await page.goto('/')
  await page.getByRole('tab', { name: 'SMS / WhatsApp' }).click()
  await page.getByRole('textbox', { name: 'Message to check' }).fill('See you at the cafe at 6, bring the notes.')
  await page.getByRole('button', { name: 'Scan now' }).click()
  await expect(page.locator('#result').getByRole('heading', { name: /Unknown/ })).toBeVisible()
})

test('link scan: look-alike bank domain is Malicious, official domain is Safe', async ({ page }) => {
  await page.goto('/')
  await page.getByRole('tab', { name: 'Link' }).click()
  const box = page.getByRole('textbox', { name: 'Link to check' })
  await box.fill('http://sbi-kyc-update.online/login')
  await page.getByRole('button', { name: 'Scan now' }).click()
  await expect(page.locator('#result').getByRole('heading', { name: /Malicious/ })).toBeVisible()
  await page.getByRole('button', { name: 'New scan' }).click()
  await box.fill('https://onlinesbi.sbi/')
  await page.getByRole('button', { name: 'Scan now' }).click()
  await expect(page.locator('#result').getByRole('heading', { name: /Safe/ })).toBeVisible()
})

test('email demo shows sender authentication and the attachment, without opening it', async ({ page }) => {
  await page.goto('/')
  await page.getByRole('tab', { name: 'Email' }).click()
  await page.getByRole('button', { name: 'Invoice with .pdf.exe' }).click()
  const result = page.locator('#result')
  await expect(result.getByRole('heading', { name: /Malicious/ })).toBeVisible()
  await expect(result.getByText(/Double file extension|Dangerous attachment/).first()).toBeVisible()
  await expect(result.getByText('Attachments (not opened)')).toBeVisible()
})

test('QR demo decodes a UPI request and shows who gets paid', async ({ page }) => {
  await page.goto('/')
  await page.getByRole('tab', { name: 'QR code' }).click()
  await page.getByRole('button', { name: 'Fake refund UPI QR' }).click()
  const result = page.locator('#result')
  await expect(result.getByText('Pays to')).toBeVisible()
  await expect(result.getByRole('heading', { name: /Malicious|Suspicious/ })).toBeVisible()
})

test('Hindi and Telugu translate the interface and the explanations', async ({ page }) => {
  await page.goto('/')
  await page.getByRole('button', { name: 'हिन्दी' }).click()
  await expect(page.getByRole('heading', { level: 1 })).toHaveText('क्लिक करने से पहले धोखा पहचानें।')
  await expect(page.locator('html')).toHaveAttribute('lang', 'hi')
  await page.getByRole('tab', { name: 'SMS / WhatsApp' }).click()
  await page.getByRole('button', { name: 'KYC + OTP' }).click()
  const result = page.locator('#result')
  await expect(result.getByRole('heading', { name: /खतरनाक/ })).toBeVisible()
  await expect(result.getByText('OTP / PIN / CVV माँगा जा रहा है')).toBeVisible()
  await page.getByRole('button', { name: 'తెలుగు' }).click()
  await expect(result.getByText('OTP / PIN / CVV అడుగుతోంది')).toBeVisible()
})
