import { test, expect, type Page } from '@playwright/test'
import { ownerFixtures, atDbObjects } from './helpers/screens'
import { jsonRoute } from './helpers/harness'

/**
 * Зведення на екрані обʼєкта (`.ps-*`) — «кожна цифра один раз».
 *
 * До переробки та сама оренда стояла на екрані ТРИЧІ: у сітці характеристик,
 * рядком «Оренда» у «Фінансах» і там же «Разом на місяць», коли
 * експлуатаційних немає. Строк договору — двічі (сітка + окрема смуга з сирими
 * ISO-датами). Ці гарди тримають саме інваріант, а не вигляд: вигляд тримають
 * бейслайни `screenshots.spec.ts`.
 */

const BASE = {
  db_id: '10000000-0000-0000-0000-000000000001', owner_id: '00000000-0000-0000-0000-000000000001', folder_id: null,
  area_basis: 'total', rent_type: 'per_m2', utilities: [], description: null, address: 'Дегтярівська 27-Т',
  sort_order: 100, share_token: 'bb000000000000000000011', share_expires_at: null,
  created_at: '2026-01-01T00:00:00Z', updated_at: '2026-01-01T00:00:00Z', photos: [], _view_count: 3,
  has_parking: false, parking_spaces: 0, parking_type: null, ev_charger: false, sale_price: null,
  tenant_name: null, lease_start_date: null, lease_end_date: null, utilities_rate: null,
}

async function openWith(page: Page, over: Record<string, unknown>) {
  // Дні до кінця договору рахуються від сьогодні — без замороженого часу гард
  // читав би «ще 5 дн.» лише один день на рік.
  await page.clock.setFixedTime(new Date('2026-12-26T10:00:00'))
  await ownerFixtures(page)
  const rows = [1, 2, 3].map((n) => ({
    ...BASE, id: `20000000-0000-0000-0000-00000000000${n}`,
    ...(n === 1 ? over : { name: `Склад ${n}`, status: 'free', area_useful: 10, area_total: 10, rent_rate: 1, floor: '1' }),
  }))
  await page.route('**/rest/v1/properties**', (r) =>
    jsonRoute(r, (r.request().headers()['accept'] ?? '').includes('object') ? rows[0] : rows))
  await atDbObjects(page)
  await page.locator('.obj-card').first().locator('.obj-t').click()
  await expect(page.locator('.ps-card')).toBeVisible({ timeout: 15_000 })
}

test('зайнятий без експлуатаційних: оренда один раз, договір у картці орендаря', async ({ page }) => {
  await openWith(page, {
    name: 'Офіс 1', floor: '1', status: 'occupied', area_useful: 25, area_total: 27.75, rent_rate: 11.8919,
    tenant_name: 'ФОП Фіруз', lease_start_date: '2024-01-01', lease_end_date: '2026-12-31',
  })
  const body = page.locator('.body')
  await expect(page.locator('.ps-price')).toHaveText(/\$330/)
  // Антивакуум: сума справді є на екрані, і саме один раз.
  await expect(body.getByText(/\$330/)).toHaveCount(1)
  await expect(page.getByText('Фінанси')).toHaveCount(0)
  await expect(page.getByText('Разом на місяць')).toHaveCount(0)

  const ten = page.locator('.ps-ten')
  await expect(ten).toContainText('ФОП Фіруз')
  // Обидві дати договору — укладення і кінець, а не лише «до».
  await expect(ten).toContainText('01.01.2024 — 31.12.2026')
  await expect(ten.locator('.soon')).toHaveText(/ще 5 дн\./)
  await expect(page.locator('.ps-avt')).toHaveText('Ф')
  await expect(page.getByText('Договір оренди', { exact: true })).toHaveCount(0)

  await expect(page.locator('.ps-facts')).toContainText('27,75 м²')
  // Статус — лише на героїчному блоці.
  await expect(page.locator('.ps-card .bdg')).toHaveCount(0)
})

test('з експлуатаційними: у картці розкладка оренда + послуги = разом', async ({ page }) => {
  await openWith(page, {
    name: 'Офіс 1204', floor: '12', status: 'free', area_useful: 125, area_total: 132, rent_rate: 18,
    utilities_rate: 2.37, has_parking: true, parking_spaces: 2, parking_type: 'underground', ev_charger: true,
  })
  // З експлуатаційними головна цифра — разом; оренда й послуги — рядками.
  await expect(page.locator('.ps-cap').first()).toHaveText('Разом на місяць')
  await expect(page.locator('.ps-price')).toHaveText(/\$2\s?689/)
  await expect(page.locator('.ps-fin')).toContainText(/Оренда\s*\$2\s?376/)
  await expect(page.locator('.ps-fin')).toContainText(/Експлуатаційні\s*\+\$313/)
  // Антидубль: оренда в картці рівно раз.
  await expect(page.locator('.ps-card').getByText(/\$2\s?376/)).toHaveCount(1)
  // Порожнього рядка «орендаря немає» більше нема: статус «Вільно» вже на героїчному блоці.
  await expect(page.locator('.ps-empty')).toHaveCount(0)
  await expect(page.locator('.ps-chips')).toContainText('2 місця')
  await expect(page.locator('.ps-chips')).toContainText('Зарядка EV')
})

test('адреса, календар і гості — один рядок: адреса тягнеться, дії — іконки 44px', async ({ page }) => {
  await openWith(page, {
    name: 'Офіс 1', floor: '1', status: 'occupied', area_useful: 25, area_total: 27.75, rent_rate: 11.8919,
    tenant_name: 'ФОП Фіруз', lease_start_date: '2024-01-01', lease_end_date: '2026-12-31',
  })
  const acts = page.locator('.ps-acts > button')
  await expect(acts).toHaveCount(3)
  await expect(acts.nth(0)).toContainText('Дегтярівська 27-Т')
  await expect(acts.nth(1)).toHaveAccessibleName('Календар платежів')
  await expect(acts.nth(2)).toHaveAccessibleName('Гості')
  const boxes = await acts.evaluateAll((els) => els.map((e) => e.getBoundingClientRect()).map((b) => ({ top: b.top, w: b.width, h: b.height })))
  for (const b of boxes) expect(b.h).toBeGreaterThanOrEqual(44)
  expect(new Set(boxes.map((b) => Math.round(b.top))).size, 'усі три — в одному рядку').toBe(1)
  expect(boxes[1].w).toBeGreaterThanOrEqual(44)
  expect(boxes[0].w, 'адреса забирає вільну ширину').toBeGreaterThan(boxes[1].w * 3)
  await acts.nth(1).click()
  await expect(page.getByText(/Календар платежів|Платежі —/).first()).toBeVisible({ timeout: 15_000 })
})

test('довга адреса обрізається трикрапкою і не виштовхує дії з рядка', async ({ page }) => {
  await openWith(page, {
    name: 'Офіс 1', floor: '1', status: 'occupied', area_useful: 25, rent_rate: 10,
    address: 'м. Київ, вулиця Дегтярівська, будинок 27-Т, бізнес-центр «Рубін», корпус Б, вхід з двору',
    tenant_name: 'ФОП Фіруз', lease_start_date: '2024-01-01', lease_end_date: '2026-12-31',
  })
  const acts = page.locator('.ps-acts > button')
  await expect(acts).toHaveCount(3)
  const r = await page.evaluate(() => {
    const row = document.querySelector('.ps-acts')!.getBoundingClientRect()
    const span = document.querySelector('.ps-act-addr span') as HTMLElement
    const btns = [...document.querySelectorAll('.ps-acts > button')].map((b) => b.getBoundingClientRect())
    return { clipped: span.scrollWidth > span.clientWidth, inside: btns.every((b) => b.right <= row.right + 0.5), tops: new Set(btns.map((b) => Math.round(b.top))).size }
  })
  expect(r.clipped, 'довга адреса мусить обрізатись, а не переносити рядок').toBe(true)
  expect(r.inside, 'кнопки виїхали за край').toBe(true)
  expect(r.tops).toBe(1)
  await expect(acts.nth(0)).toHaveAccessibleName(/вхід з двору/)
})

test('на продаж: головна цифра — ціна продажу, без «/міс»', async ({ page }) => {
  await openWith(page, {
    name: 'Офіс 310', floor: '3', status: 'for_sale', area_useful: 88, area_total: 95, rent_rate: null, sale_price: 185_000,
  })
  await expect(page.locator('.ps-cap').first()).toHaveText('Ціна продажу')
  await expect(page.locator('.ps-price')).toHaveText(/\$185\s?000$/)
  await expect(page.locator('.ps-ten, .ps-empty')).toHaveCount(0)
})
