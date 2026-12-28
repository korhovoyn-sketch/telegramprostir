import { test, expect, type Page } from '@playwright/test'
import { setupApp, DEFAULT_USER, jsonRoute } from './helpers/harness'

// Перемикання ролі (085). Доти рієлтор і гість не могли повернутись до ролі
// власника взагалі: тригер блокував запис, а перемикача не було — людина
// назавжди лишалась без «Моїх баз». Гард питає, що (1) у запиті летить саме
// роль, (2) після запису застосунок переходить на домашній екран нової ролі з
// її вкладками, (3) дорога назад відкрита, (4) «Гість» є лише в того, кому
// справді відкрили обʼєкт, і (5) відмова сервера не прикидається успіхом.

type Patch = Record<string, unknown>

async function setup(page: Page, role: 'owner' | 'realtor', opts: { guestLink?: boolean; refuse?: boolean } = {}) {
  const patches: Patch[] = []
  await setupApp(page, { user: { ...DEFAULT_USER, role } })
  await page.route('**/rest/v1/guest_links**', (r) => jsonRoute(r, opts.guestLink ? [{ id: 'g1' }] : []))
  if (opts.refuse) {
    // Як старий тригер без 085: запис відхилено, роль лишається.
    await page.route('**/rest/v1/users**', async (r) => {
      if (r.request().method() !== 'PATCH') return r.fallback()
      patches.push(r.request().postDataJSON() as Patch)
      return r.fulfill({ status: 400, contentType: 'application/json',
        body: JSON.stringify({ code: 'P0001', message: 'role_escalation_blocked: realtor→owner not allowed' }) })
    })
  } else {
    page.on('request', (req) => {
      if (req.method() === 'PATCH' && req.url().includes('/rest/v1/users')) patches.push(req.postDataJSON() as Patch)
    })
  }
  await page.addInitScript(() =>
    localStorage.setItem('ob_v1', JSON.stringify(['owner-fab', 'obj-fab', 'realtor-qr', 'col-fab'])))
  await page.goto('/')
  return patches
}

async function openProfile(page: Page) {
  await page.locator('.tabbar [aria-label="Профіль"]').click()
  await expect(page.getByText('Налаштування')).toBeVisible({ timeout: 15_000 })
}

const roleGroup = (page: Page) => page.getByRole('radiogroup', { name: 'Роль' })

test('власник → рієлтор → назад власник: домашній екран і вкладки міняються, у запиті лише роль', async ({ page }) => {
  const patches = await setup(page, 'owner')
  await expect(page.getByText('Мої бази')).toBeVisible({ timeout: 20_000 })
  await openProfile(page)
  await expect(roleGroup(page).getByRole('radio', { name: 'Власник' })).toHaveAttribute('aria-checked', 'true')

  await roleGroup(page).getByRole('radio', { name: 'Ріелтор' }).click()
  await expect(page.locator('.tabbar [aria-label="Підбірки"]')).toBeVisible({ timeout: 15_000 })
  await expect(page.getByText('Мої бази')).toHaveCount(0)
  expect(patches.map((p) => p.role)).toEqual(['realtor'])
  expect(Object.keys(patches[0]).sort()).toEqual(['role', 'updated_at'])

  await openProfile(page)
  await roleGroup(page).getByRole('radio', { name: 'Власник' }).click()
  await expect(page.getByText('Мої бази')).toBeVisible({ timeout: 15_000 })
  await expect(page.locator('.tabbar [aria-label="Підбірки"]')).toHaveCount(0)
  expect(patches.map((p) => p.role)).toEqual(['realtor', 'owner'])
})

test('«Гість» пропонується лише тому, кому відкрили обʼєкт', async ({ page }) => {
  await setup(page, 'owner')
  await expect(page.getByText('Мої бази')).toBeVisible({ timeout: 20_000 })
  await openProfile(page)
  await expect(roleGroup(page).getByRole('radio')).toHaveCount(2)
  await expect(roleGroup(page).getByRole('radio', { name: 'Гість' })).toHaveCount(0)
})

test('з гостьовим лінком «Гість» є і веде на екран гостя', async ({ page }) => {
  await setup(page, 'owner', { guestLink: true })
  await expect(page.getByText('Мої бази')).toBeVisible({ timeout: 20_000 })
  await openProfile(page)
  const guest = roleGroup(page).getByRole('radio', { name: 'Гість' })
  await expect(guest).toBeVisible()
  await guest.click()
  await expect(page.locator('.tabbar [aria-label="Обʼєкти"]')).toBeVisible({ timeout: 15_000 })
})

test('сервер відмовив — роль і екран лишаються, користувач бачить помилку', async ({ page }) => {
  const patches = await setup(page, 'realtor', { refuse: true })
  await expect(page.locator('.tabbar [aria-label="Підбірки"]')).toBeVisible({ timeout: 20_000 })
  await openProfile(page)
  await roleGroup(page).getByRole('radio', { name: 'Власник' }).click()
  await expect(page.getByText('Не вдалося змінити роль')).toBeVisible({ timeout: 10_000 })
  expect(patches).toHaveLength(1)
  await expect(roleGroup(page).getByRole('radio', { name: 'Ріелтор' })).toHaveAttribute('aria-checked', 'true')
  await expect(page.getByText('Налаштування')).toBeVisible()
})
