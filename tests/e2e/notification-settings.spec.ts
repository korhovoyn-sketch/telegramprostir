import { test, expect, type Page } from '@playwright/test'
import { ownerFixtures, guestFixtures, GUEST_SCREENS } from './helpers/screens'

/**
 * Вимикач «Повідомлення в Telegram» і права гостя в календарі платежів.
 *
 * Бот не може написати першим, доки людина не дозволила: доти вимикач стояв «увімкнено», дозволу ніхто не питав, і
 * повідомлення не приходили мовчки.
 */
async function withAccess(page: Page, allowed: boolean) {
  await page.addInitScript((a) => {
    const w = window as unknown as { __asked: number; Telegram: { WebApp: Record<string, unknown> } }
    w.__asked = 0
    w.Telegram.WebApp.requestWriteAccess = (cb: (ok: boolean) => void) => { w.__asked++; setTimeout(() => cb(a), 50) }
  }, allowed)
}
const asked = (page: Page) => page.evaluate(() => (window as unknown as { __asked: number }).__asked)

async function openProfile(page: Page, patches: Record<string, unknown>[]) {
  await page.route('**/rest/v1/users**', (r) => {
    if (r.request().method() === 'PATCH') patches.push(r.request().postDataJSON() as Record<string, unknown>)
    return r.fallback()
  })
  await page.goto('/')
  await page.locator('.tabbar [aria-label="Профіль"]').click({ timeout: 20_000 })
  return page.getByRole('switch', { name: 'Повідомлення в Telegram' })
}

test('вмикання питає дозвіл у Telegram; відмова повертає вимикач і пояснює', async ({ page }) => {
  const patches: Record<string, unknown>[] = []
  await ownerFixtures(page)
  await withAccess(page, false)
  const sw = await openProfile(page, patches)
  await expect(sw).toHaveAttribute('aria-checked', 'true', { timeout: 15_000 })
  await sw.click()
  await expect.poll(() => patches.some((p) => p.notification_push === false)).toBe(true)
  expect(await asked(page), 'вимикання нічого не питає').toBe(0)

  await sw.click()
  await expect(page.locator('.toast')).toContainText('Telegram не дозволив боту писати')
  await expect(sw).toHaveAttribute('aria-checked', 'false')
  expect(patches.some((p) => p.notification_push === true), 'відмовлено — на сервері лишається вимкнено').toBe(false)
})

test('дозвіл дано — увімкнення зберігається', async ({ page }) => {
  const patches: Record<string, unknown>[] = []
  await ownerFixtures(page)
  await withAccess(page, true)
  const sw = await openProfile(page, patches)
  await sw.click({ timeout: 15_000 })
  await expect.poll(() => patches.length).toBeGreaterThan(0)
  await sw.click()
  await expect.poll(() => patches.some((p) => p.notification_push === true)).toBe(true)
  expect(await asked(page)).toBe(1)
})

test('вимикача, який нічого не робить, немає: «Щотижневий звіт» не надсилав ніхто', async ({ page }) => {
  await ownerFixtures(page)
  await openProfile(page, [])
  await expect(page.getByText('Повідомлення в Telegram', { exact: true })).toBeVisible({ timeout: 15_000 })
  await expect(page.getByText(/Щотижнев/)).toHaveCount(0)
})

test('гість із нагадування потрапляє в календар і бачить платіж, але без дій, які йому заборонені', async ({ page }) => {
  await guestFixtures(page)
  await GUEST_SCREENS.find((s) => s.label === 'guest-payment-calendar')!.go(page)
  // Антивакуум: платіж на екрані є.
  await expect(page.locator('.pay-card, .glass-s').filter({ hasText: '$' }).first()).toBeVisible({ timeout: 15_000 })
  for (const name of [/Отримано/, /Доплата/, /Редагувати розклад/, /Видалити розклад/, /Налаштувати/, /Скасувати/]) {
    await expect(page.getByRole('button', { name })).toHaveCount(0)
  }
})
