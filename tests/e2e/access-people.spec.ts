import { test, expect, type Page } from '@playwright/test'
import { ownerFixtures, atDbList } from './helpers/screens'
import { jsonRoute } from './helpers/harness'

/**
 * «Хто має доступ» на зведенні «Мої бази»: команда й гості власника кластером
 * аватарів, тап — список, тап по людині — керування доступом її бази.
 * Лише АКТИВНІ: очікуване запрошення ще нікого не пустило.
 */
const DB = '10000000-0000-0000-0000-000000000001'

async function withGuests(page: Page, guests: Array<Record<string, unknown>>) {
  await ownerFixtures(page)
  await page.route('**/rest/v1/guest_links**', (r) => {
    const url = r.request().url()
    // Компонент просить лише активних — мок відповідає за фільтром, як PostgREST.
    return jsonRoute(r, url.includes('status=eq.active') ? guests.filter((g) => g.status === 'active') : guests)
  })
}

test('кластер рахує активних людей і відкриває список із переходом у команду', async ({ page }) => {
  await withGuests(page, [
    { id: 'g1', owner_id: 'x', db_id: DB, property_id: null, guest_name: 'Іван Коваль', status: 'active' },
    { id: 'g2', owner_id: 'x', db_id: DB, property_id: null, guest_name: 'Очікує', status: 'pending' },
  ])
  await atDbList(page)
  const btn = page.locator('.dl-card .ap-btn')
  // Оля Петренко (команда, фікстура) + Іван Коваль (активний гість); pending — ні.
  await expect(btn).toHaveAccessibleName('2 людини мають доступ', { timeout: 15_000 })
  // Рішення власника: на картці — лише аватарки, без підпису; число читає
  // читалка з aria-label, а людям воно видно в меню після тапу.
  await expect(btn).not.toContainText('доступ')
  const geo = await btn.evaluate((el) => {
    const b = el.getBoundingClientRect(); const c = el.closest('.dl-card')!.getBoundingClientRect()
    return { right: b.right <= c.right, top: b.top < c.top + 90 }
  })
  expect(geo).toEqual({ right: true, top: true })
  await btn.click()
  const rows = page.locator('.modal .sheet-row')
  await expect(rows).toHaveCount(2)
  await expect(rows.nth(0)).toContainText('Оля Петренко')
  await expect(rows.nth(0)).toContainText('Команда')
  await expect(rows.nth(1)).toContainText('Іван Коваль')
  await expect(page.locator('.modal')).not.toContainText('Очікує')
  await rows.nth(0).click()
  await expect(page.getByText('Команда бази')).toBeVisible({ timeout: 15_000 })
})

test('без людей з доступом кластера немає — і картка не тримає під нього місце', async ({ page }) => {
  await withGuests(page, [])
  await page.route('**/rest/v1/db_members**', (r) => jsonRoute(r, []))
  await atDbList(page)
  await expect(page.locator('.dl-card .ps-price')).toBeVisible({ timeout: 15_000 })
  await page.waitForTimeout(800)
  await expect(page.locator('.ap-btn')).toHaveCount(0)
})

test('гість ОБʼЄКТА (db_id = null) теж має доступ, а одна людина рахується раз', async ({ page }) => {
  await withGuests(page, [
    // Гість одного обʼєкта: так його пише CreateInviteScreen — без db_id.
    { id: 'g1', owner_id: 'x', db_id: null, property_id: '20000000-0000-0000-0000-000000000001', guest_user_id: 'u-ivan', guest_name: 'Іван Коваль', status: 'active' },
    // Той самий Іван з другим посиланням — не друга людина.
    { id: 'g2', owner_id: 'x', db_id: DB, property_id: null, guest_user_id: 'u-ivan', guest_name: 'Іван Коваль', status: 'active' },
    // Оля вже в команді (фікстура, user_id …077) — гостьове посилання її не дублює.
    { id: 'g3', owner_id: 'x', db_id: DB, property_id: null, guest_user_id: '00000000-0000-0000-0000-000000000077', guest_name: 'Оля Петренко', status: 'active' },
  ])
  await atDbList(page)
  await expect(page.locator('.dl-card .ap-btn')).toHaveAccessibleName('2 людини мають доступ', { timeout: 15_000 })
  await page.locator('.dl-card .ap-btn').click()
  const rows = page.locator('.modal .sheet-row')
  await expect(rows).toHaveCount(2)
  await expect(rows.nth(0)).toContainText('Команда')
  await expect(rows.nth(1)).toContainText('Іван Коваль')
  await expect(rows.nth(1)).toContainText('один обʼєкт')
})
