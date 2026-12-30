import { test, expect, type Page } from '@playwright/test'
import { setup, openDb, FREE, OCCUPIED } from './helpers/ownerFixtures'
import { jsonRoute } from './helpers/harness'

/**
 * ЧЕРНЕТКИ ФОРМ ПЕРЕЖИВАЮТЬ ВИВАНТАЖЕННЯ ЗАСТОСУНКУ.
 *
 * Telegram і ОС вивантажують фоновий вебвʼю без жодного питання (дзвінок,
 * камера, перемикання застосунків), і правки обʼєкта, орендар чи текст відгуку
 * зникали. Чернетка була лише у створенні обʼєкта. «Вивантаження» тут —
 * `page.reload()`: памʼять сторінки зникає, localStorage лишається.
 */

const NOTE = 'Чернетку відновлено'

async function openEdit(page: Page) {
  await openDb(page)
  await page.locator('.obj-card', { hasText: FREE.name }).locator('.obj-more').click()
  await page.getByText('Редагувати', { exact: true }).click()
  await expect(page.getByText('Редагування')).toBeVisible({ timeout: 15_000 })
}
async function unload(page: Page) {
  await page.waitForTimeout(900) // дебаунс чернетки — 600 мс
  await page.reload()
}

test('редагування: правки повертаються після вивантаження; збереження прибирає чернетку', async ({ page }) => {
  const patches: Record<string, unknown>[] = []
  await setup(page, null, async (p) => {
    await p.route('**/rest/v1/properties**', (r) => {
      if (r.request().method() === 'PATCH') patches.push(JSON.parse(r.request().postData() ?? '{}'))
      return r.fallback()
    })
  })
  await openEdit(page)
  await page.getByLabel('Назва обʼєкта').fill('Офіс 102-Б')
  await page.getByLabel('Поверх').fill('7')
  await unload(page)
  await openEdit(page)
  await expect(page.getByText(NOTE)).toBeVisible()
  await expect(page.getByLabel('Назва обʼєкта')).toHaveValue('Офіс 102-Б')
  await expect(page.getByLabel('Поверх')).toHaveValue('7')
  await page.getByRole('button', { name: 'Зберегти зміни' }).click()
  await expect.poll(() => patches.length, { timeout: 10_000 }).toBe(1)
  expect(patches[0]).toMatchObject({ name: 'Офіс 102-Б', floor: '7' })
  await expect(page.getByText('Редагування')).toHaveCount(0, { timeout: 10_000 })
  await unload(page)
  await openEdit(page)
  await expect(page.getByText(NOTE), 'збережене не повертається чернеткою').toHaveCount(0)
})

test('редагування: рядок змінили на сервері — стара чернетка НЕ затирає новіші дані', async ({ page }) => {
  const server = { updated: FREE.updated_at }
  await setup(page, null, async (p) => {
    await p.route('**/rest/v1/properties**', (r) => {
      const rq = r.request()
      if (rq.method() !== 'GET') return r.fallback()
      const free = { ...FREE, updated_at: server.updated }
      const one = (rq.headers()['accept'] ?? '').includes('object')
      if (one) return decodeURIComponent(rq.url()).includes(FREE.id) ? jsonRoute(r, free) : r.fallback()
      return jsonRoute(r, [OCCUPIED, free])
    })
  })
  await openEdit(page)
  await page.getByLabel('Поверх').fill('9')
  await unload(page)
  // Інший пристрій зберіг обʼєкт, поки цей спав.
  server.updated = '2026-09-10T12:00:00.000Z'
  await openEdit(page)
  await expect(page.getByText(NOTE)).toHaveCount(0)
  await expect(page.getByLabel('Поверх')).toHaveValue(String(FREE.floor))
})

test('редагування: «Скасувати зміни» повертає серверні значення і прибирає чернетку', async ({ page }) => {
  await setup(page, null)
  await openEdit(page)
  await page.getByLabel('Назва обʼєкта').fill('Тимчасова назва')
  await unload(page)
  await openEdit(page)
  await expect(page.getByText(NOTE)).toBeVisible()
  await page.getByRole('button', { name: 'Скасувати зміни' }).click()
  await expect(page.getByLabel('Назва обʼєкта')).toHaveValue(FREE.name)
  await expect(page.getByText(NOTE)).toHaveCount(0)
  await unload(page)
  await openEdit(page)
  await expect(page.getByText(NOTE)).toHaveCount(0)
})

test('редагування: відновлену чернетку «Назад» не губить мовчки, а «Вийти» її прибирає', async ({ page }) => {
  await setup(page, null)
  await openEdit(page)
  await page.getByLabel('Назва обʼєкта').fill('Майже збережене')
  await unload(page)
  await openEdit(page)
  await expect(page.getByText(NOTE)).toBeVisible()
  await page.locator('.hdr-back').first().click()
  const ask = page.locator('.modal', { hasText: 'Вийти без збереження?' })
  await expect(ask).toBeVisible()
  await ask.getByRole('button', { name: 'Вийти', exact: true }).click()
  await expect(page.getByText('Редагування')).toHaveCount(0, { timeout: 5000 })
  await unload(page)
  await openEdit(page)
  await expect(page.getByText(NOTE)).toHaveCount(0)
  await expect(page.getByLabel('Назва обʼєкта')).toHaveValue(FREE.name)
})

test('оренда: набраний орендар повертається після вивантаження', async ({ page }) => {
  await setup(page, null)
  const toRent = async () => {
    await openDb(page)
    await page.locator('.obj-t', { hasText: FREE.name }).click()
    await page.getByRole('button', { name: 'Здати в оренду' }).click()
    await expect(page.getByLabel('Орендар')).toBeVisible({ timeout: 10_000 })
  }
  await toRent()
  await page.getByLabel('Орендар').fill('ФОП Іваненко')
  await unload(page)
  await toRent()
  await expect(page.getByText(NOTE)).toBeVisible()
  await expect(page.getByLabel('Орендар')).toHaveValue('ФОП Іваненко')
})

test('відгук: текст пишеться в чернетку одразу на згортанні, без чекання дебаунсу', async ({ page }) => {
  await setup(page, null)
  const toFeedback = async () => {
    await page.goto('/')
    await expect(page.getByText('Мої бази')).toBeVisible({ timeout: 20_000 })
    await page.locator('.tabbar [aria-label="Профіль"]').click()
    await page.getByText('Написати нам').click()
    await expect(page.locator('textarea').first()).toBeVisible({ timeout: 10_000 })
  }
  await toFeedback()
  await page.locator('textarea').first().fill('Не працює експорт у PDF')
  await page.evaluate(() => {
    Object.defineProperty(document, 'visibilityState', { configurable: true, get: () => 'hidden' })
    document.dispatchEvent(new Event('visibilitychange'))
  })
  await page.reload()
  await toFeedback()
  await expect(page.locator('textarea').first()).toHaveValue('Не працює експорт у PDF')
})
