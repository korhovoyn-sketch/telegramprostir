import { test, expect, type Page } from '@playwright/test'
import { setup, openDb, FREE } from './helpers/ownerFixtures'
import { jsonRoute } from './helpers/harness'

/**
 * ЗАВАНТАЖЕННЯ ФОТО Й ДОКУМЕНТІВ, ЯКЕ ПЕРЕРВАЛИ.
 *
 * Заміряно зондом до фіксів:
 *  • «Назад» посеред партії знімав екран без питання, а черга жила далі в
 *    замиканні: усі 4 фото вантажились мовчки, без підсумку, і екран обʼєкта,
 *    завантажений раніше, їх не показував — людина додавала їх удруге;
 *  • обірване сховище: екран за 1.5 с сам повертав до обʼєкта, тост встигав
 *    згаснути — невдачу було видно хіба мигцем, і повторити було нічим;
 *  • завислий аплоуд крутив «0%» без кінця (45 с — жодної помилки).
 */

const PNG = Buffer.from('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==', 'base64')
const photos = (n: number) => Array.from({ length: n }, (_, i) => ({ name: `p${i}.png`, mimeType: 'image/png', buffer: PNG }))
const PDF = Buffer.from('%PDF-1.4\n%%EOF\n')
const ASK_PHOTO = 'Фото ще завантажуються'

type Mode = 'slow' | 'abort' | 'hang'
async function photoBackend(page: Page, mode: { value: Mode }) {
  const wire = { puts: 0, inserts: 0 }
  await setup(page, null, async (p) => {
    await p.route('**/storage/v1/object/photos/**', async (r) => {
      wire.puts++
      if (mode.value === 'abort') return r.abort('internetdisconnected')
      if (mode.value === 'hang') return new Promise<void>(() => {})
      await new Promise((res) => setTimeout(res, 1200))
      return jsonRoute(r, { Key: 'photos/x' })
    })
    await p.route('**/rest/v1/property_photos**', (r) => {
      if (r.request().method() === 'POST') { wire.inserts++; return jsonRoute(r, [{ id: `p${wire.inserts}` }], 201) }
      return jsonRoute(r, [])
    })
  })
  return wire
}

async function toDetail(page: Page) {
  await openDb(page)
  await page.locator('.obj-t', { hasText: FREE.name }).click()
  await expect(page.getByRole('button', { name: 'Здати в оренду' })).toBeVisible({ timeout: 15_000 })
}
const sheet = (page: Page, text: string) => page.locator('.modal', { hasText: text })

test('фото: «Назад» посеред партії питає; «Скасувати» — партія доходить до кінця', async ({ page }) => {
  const wire = await photoBackend(page, { value: 'slow' })
  await toDetail(page)
  await page.locator('input[type="file"][accept="image/*"]').setInputFiles(photos(3))
  await expect(page.getByText('Завантаження...')).toBeVisible({ timeout: 10_000 })
  await page.locator('.hdr-back').first().click()
  await expect(sheet(page, ASK_PHOTO)).toBeVisible()
  await sheet(page, ASK_PHOTO).getByRole('button', { name: 'Скасувати' }).click()
  await expect(page.getByText('Завантажено!')).toBeVisible({ timeout: 15_000 })
  expect(wire.inserts).toBe(3)
})

test('фото: «Зупинити» — вихід, і решта партії НЕ вантажиться у фоні', async ({ page }) => {
  const wire = await photoBackend(page, { value: 'slow' })
  await toDetail(page)
  await page.locator('input[type="file"][accept="image/*"]').setInputFiles(photos(4))
  await expect(page.getByText('Завантаження...')).toBeVisible({ timeout: 10_000 })
  await page.locator('.hdr-back').first().click()
  await sheet(page, ASK_PHOTO).getByRole('button', { name: 'Зупинити' }).click()
  await expect(page.getByRole('button', { name: 'Здати в оренду' })).toBeVisible({ timeout: 5000 })
  // Час, за який уся партія встигла б: 4 × 1.2 с.
  await page.waitForTimeout(6000)
  expect(wire.puts, 'черга жила після виходу').toBeLessThan(4)
})

test('фото: обірване сховище — екран лишається з помилкою, «Повторити» дозавантажує', async ({ page }) => {
  const mode = { value: 'abort' as Mode }
  const wire = await photoBackend(page, mode)
  await toDetail(page)
  await page.locator('input[type="file"][accept="image/*"]').setInputFiles(photos(2))
  const retry = page.getByRole('button', { name: 'Повторити (2)' })
  await expect(retry).toBeVisible({ timeout: 10_000 })
  await expect(page.getByText('Помилка завантаження').first()).toBeVisible()
  // Не тікає сам: 1.5 с автоповернення тут уже давно минули.
  await page.waitForTimeout(2500)
  await expect(retry).toBeVisible()
  mode.value = 'slow'
  await retry.click()
  await expect(page.getByText('Завантажено!')).toBeVisible({ timeout: 15_000 })
  expect(wire.inserts).toBe(2)
  await expect(page.getByRole('button', { name: 'Здати в оренду' })).toBeVisible({ timeout: 5000 })
})

test('фото: завислий аплоуд за бюджетом стає помилкою з «Повторити», а не вічним 0%', async ({ page }) => {
  test.setTimeout(90_000)
  await photoBackend(page, { value: 'hang' })
  await toDetail(page)
  await page.locator('input[type="file"][accept="image/*"]').setInputFiles(photos(1))
  await expect(page.getByText('Завантаження...')).toBeVisible({ timeout: 10_000 })
  await page.waitForTimeout(5000)
  await expect(page.getByText('Завантаження...'), 'антивакуум: справді висить').toBeVisible()
  await expect(page.getByRole('button', { name: 'Повторити (1)' })).toBeVisible({ timeout: 30_000 })
})

test('документи: «Назад» посеред завантаження питає; «Зупинити» — решта не вантажиться', async ({ page }) => {
  const wire = { puts: 0, rows: 0 }
  await setup(page, null, async (p) => {
    await p.route('**/functions/v1/validate-upload', (r) => jsonRoute(r, {
      uploadUrl: 'https://stub.local/signed/put', storagePath: `${FREE.id}/170000000${wire.puts}_abc.pdf`,
    }))
    await p.route('https://stub.local/signed/put', async (r) => {
      wire.puts++
      await new Promise((res) => setTimeout(res, 1500))
      return r.fulfill({ status: 200, body: '{}' })
    })
    await p.route('**/rest/v1/property_files**', (r) => {
      if (r.request().method() === 'POST') { wire.rows++; return jsonRoute(r, [{ id: `9000000${wire.rows}-0000-0000-0000-000000000001`, ...JSON.parse(r.request().postData() ?? '{}') }], 201) }
      return jsonRoute(r, [])
    })
  })
  await toDetail(page)
  await page.locator('input[type="file"][accept*=".pdf"]').setInputFiles(
    [1, 2, 3].map((i) => ({ name: `d${i}.pdf`, mimeType: 'application/pdf', buffer: PDF })))
  await expect.poll(() => wire.puts, { timeout: 10_000 }).toBeGreaterThan(0)
  await page.locator('.hdr-back').first().click()
  const ask = sheet(page, 'Файли ще завантажуються')
  await expect(ask).toBeVisible()
  await ask.getByRole('button', { name: 'Зупинити' }).click()
  await expect(page.getByText('Всі (2)')).toBeVisible({ timeout: 5000 })
  await page.waitForTimeout(5000)
  expect(wire.puts, 'партія жила після виходу').toBeLessThan(3)
  await expect(page.getByText('Решта не пройшла')).toHaveCount(0)
})
