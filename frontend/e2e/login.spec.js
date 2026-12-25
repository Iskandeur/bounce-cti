import { test, expect } from './harness.js'

test.use({ authenticated: false })

test('the login field takes a 6-digit PIN or a long code, and sends it as typed', async ({ page }) => {
  const sent = []
  await page.route('**/api/auth/login', async route => {
    sent.push(route.request().postDataJSON().pin)
    await route.fulfill({ status: sent.length === 1 ? 401 : 429, json: { detail: 'no' } })
  })
  await page.goto('/')
  const field = page.getByPlaceholder('••••••')
  const submit = page.getByRole('button', { name: 'Sign in' })

  for (const [code, ok] of [['12345', false], ['123456', true], ['1234567', false], ['short-code', false],
    ['123456789012', false], ['Example-code-42', true]]) {
    await field.fill(code)
    await expect(submit).toBeEnabled({ enabled: ok })
  }
  await submit.click()
  await expect(page.getByText('Invalid PIN.')).toBeVisible()
  await field.fill('123456')
  await field.press('Enter')
  await expect(page.getByText('Too many attempts.')).toBeVisible()
  expect(sent).toEqual(['Example-code-42', '123456'])
})

test('a phone gets the digit keyboard, or the full one on request', async ({ page }) => {
  await page.goto('/')
  const field = page.getByPlaceholder('••••••')
  await expect(field).toHaveAttribute('inputmode', 'numeric')
  await page.getByRole('button', { name: 'Code with letters' }).click()
  await expect(field).toHaveAttribute('inputmode', 'text')
})
