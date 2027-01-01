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

  const ten = page.locator('.ps-deal')
  await expect(ten).toContainText('ФОП Фіруз')
  // Обидві дати договору — укладення і кінець, а не лише «до».
  await expect(ten).toContainText('01.01.2024 — 31.12.2026')
  await expect(ten.locator('.soon')).toHaveText(/ще 5 дн\./)
  await expect(page.locator('.ps-party.tenant .ps-avt svg')).toBeVisible()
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
  // З експлуатаційними головна цифра — разом; оренда й послуги — частками під нею.
  await expect(page.locator('.ps-cap').first()).toHaveText('Разом на місяць')
  await expect(page.locator('.ps-price')).toHaveText(/\$2\s?689/)
  await expect(page.locator('.ps-fin')).toContainText(/Оренда\s*\$2\s?376/)
  await expect(page.locator('.ps-fin')).toContainText(/Експлуатаційні\s*\$313/)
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
  for (const b of boxes) expect(Math.round(b.h)).toBeGreaterThanOrEqual(44)
  expect(new Set(boxes.map((b) => Math.round(b.top))).size, 'усі три — в одному рядку').toBe(1)
  expect(Math.round(boxes[1].w)).toBeGreaterThanOrEqual(44)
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
  await expect(page.locator('.ps-party.tenant, .ps-term')).toHaveCount(0)
})

// Варіант картки, який власник вибрав 12/2026: смужка часток і дві сторони
// договору рівними рядками, зʼєднані лінією.
const LONG = 'Товариство з обмеженою відповідальністю «Українська інвестиційно-будівельна компанія Південь»'
const DEAL = {
  name: 'Офіс 1', floor: '1', status: 'occupied', area_useful: 25, area_total: 38, rent_rate: 15, utilities_rate: 20,
  tenant_name: 'Альфашруп', landlord_name: 'Тов марка', lease_start_date: '2026-12-01', lease_end_date: '2027-01-28',
}

for (const [width, over] of [[375, {}], [360, { tenant_name: LONG, landlord_name: LONG }]] as const) {
  test(`сторони договору: рівні рядки, лінія від кружка до кружка (${width})`, async ({ page }) => {
    await page.setViewportSize({ width, height: 740 })
    await page.emulateMedia({ reducedMotion: 'reduce' })
    await openWith(page, { ...DEAL, ...over })
    const m = await page.evaluate(() => {
      const box = (s: string) => document.querySelector(s)!.getBoundingClientRect()
      const split = [...document.querySelectorAll('.ps-split i')].map((e) => e.getBoundingClientRect().width)
      const landlord = document.querySelector('.ps-party.linked')!
      const cs = getComputedStyle(landlord, '::before')
      const p = landlord.getBoundingClientRect()
      const names = [...document.querySelectorAll('.ps-ten-n')].map((e) => { const s = getComputedStyle(e); return `${s.fontSize}/${s.fontWeight}/${s.color}` })
      const card = box('.ps-card')
      return {
        split, names,
        key: box('.ps-avt.key'), user: box('.ps-party.tenant .ps-avt'),
        line: { top: p.top + parseFloat(cs.top), bottom: p.bottom - parseFloat(cs.bottom) },
        texts: [...document.querySelectorAll('.ps-deal *, .ps-fin *')].every((e) => { const b = e.getBoundingClientRect(); return b.right <= card.right - 13 && b.left >= card.left + 13 }),
      }
    })
    // 38 м² × 15 = 570 оренди, 38 × 20 = 760 послуг.
    expect(m.split).toHaveLength(2)
    expect(m.split[1], 'послуги більші за оренду — і смужка довша').toBeGreaterThan(m.split[0])
    expect(m.names).toHaveLength(2)
    expect(m.names[0], 'обидві сторони одним стилем').toBe(m.names[1])
    expect(m.key.left).toBe(m.user.left)
    expect(m.key.width).toBe(m.user.width)
    expect(m.line.top - m.key.bottom).toBeGreaterThan(0)
    expect(m.user.top - m.line.bottom).toBeGreaterThan(0)
    expect(m.line.bottom - m.line.top, 'лінія видима').toBeGreaterThan(8)
    expect(m.user.top - m.line.bottom, 'лінія доходить до орендаря').toBeLessThan(8)
    expect(m.texts, 'вміст у полях картки').toBe(true)
  })
}

test('добова оренда: без смужки часток, оренда на екрані раз', async ({ page }) => {
  await openWith(page, { ...DEAL, rent_type: 'per_day', rent_rate: 80 })
  await expect(page.locator('.ps-price')).toHaveText(/\$80/)
  await expect(page.locator('.ps-split')).toHaveCount(0)
  await expect(page.locator('.ps-legend')).toContainText(/Експлуатаційні\s*\$\d+\/міс/)
  await expect(page.locator('.ps-card').getByText(/\$80/)).toHaveCount(1)
})

test('без орендодавця лінії немає', async ({ page }) => {
  await openWith(page, { ...DEAL, landlord_name: null })
  await expect(page.locator('.ps-party')).toHaveCount(1)
  await expect(page.locator('.ps-party.linked')).toHaveCount(0)
})

test('вільний: лише орендодавець, без строку й лінії', async ({ page }) => {
  await openWith(page, { ...DEAL, status: 'free', tenant_name: null })
  await expect(page.locator('.ps-party')).toHaveCount(1)
  await expect(page.locator('.ps-party')).toContainText('Тов марка')
  await expect(page.locator('.ps-party.linked, .ps-term')).toHaveCount(0)
})

// Власник заповнює не все: орендодавця, послуг, ставки чи дат може не бути.
// Кожне поєднання мусить лишати картку цілою — без порожніх секцій, «висячої»
// лінії, смужки з однієї частини й сміття замість значення.
test('будь-яке незаповнене поле: без порожніх секцій, висячої лінії й сміття', async ({ browser }) => {
  test.setTimeout(240_000)
  let seen = 0
  for (const landlord of [true, false]) for (const utils of [true, false]) for (const rent of [true, false]) for (const who of ['all', 'noTenant', 'noDates', 'none'] as const) {
    const ctx = await browser.newContext({ viewport: { width: 360, height: 740 }, reducedMotion: 'reduce' })
    const page = await ctx.newPage()
    const tenant = who === 'all' || who === 'noDates'
    const dates = who === 'all' || who === 'noTenant'
    await openWith(page, {
      ...DEAL,
      ...(landlord ? {} : { landlord_name: null }), ...(utils ? {} : { utilities_rate: null }), ...(rent ? {} : { rent_rate: null }),
      ...(tenant ? {} : { tenant_name: null }), ...(dates ? {} : { lease_start_date: null, lease_end_date: null }),
    })
    const name = `орендодавець:${landlord} послуги:${utils} оренда:${rent} ${who}`
    const m = await page.evaluate(() => {
      const n = (s: string) => document.querySelectorAll(`.ps-card ${s}`).length
      return {
        text: (document.querySelector('.ps-card') as HTMLElement).innerText,
        empty: [...document.querySelectorAll('.ps-card > *')].filter((e) => !(e as HTMLElement).innerText.trim()).length,
        split: n('.ps-split'), parts: n('.ps-part'), parties: n('.ps-party'), linked: n('.linked'), term: n('.ps-term'), deal: n('.ps-deal'),
      }
    })
    expect(m.empty, `${name}: порожня секція`).toBe(0)
    expect(m.text, name).not.toMatch(/undefined|null|NaN|—\s*$|\$0/)
    expect([m.split, m.parts], `${name}: смужка лише з двох частин`).toEqual(utils && rent ? [1, 2] : [0, 0])
    expect(m.parties, name).toBe(+landlord + +tenant)
    expect(m.linked, `${name}: лінія лише між двома сторонами`).toBe(landlord && tenant ? 1 : 0)
    expect(m.term, name).toBe(dates ? 1 : 0)
    expect(m.deal, name).toBe(landlord || tenant || dates ? 1 : 0)
    expect(m.text, name).toContain(rent && utils ? 'Разом на місяць' : rent ? 'Оренда' : utils ? 'Експлуатаційні' : 'Ціну не вказано')
    seen++
    await ctx.close()
  }
  expect(seen).toBe(32)
})

// Матриця вище знає лише зайнятий обʼєкт. У продажу без ставки оренди внесені послуги не показувались ніде.
for (const rentType of ['per_m2', 'per_day'] as const) {
  test(`кожна внесена сума стоїть на картці рівно раз — усі статуси, ${rentType}`, async ({ browser }) => {
    test.setTimeout(240_000)
    const bad: string[] = []
    let seen = 0
    for (const status of ['free', 'occupied', 'for_sale'] as const) for (const utils of [true, false]) for (const rent of [true, false]) for (const sale of [true, false]) {
      const ctx = await browser.newContext({ viewport: { width: 360, height: 740 }, reducedMotion: 'reduce' })
      const page = await ctx.newPage()
      await openWith(page, {
        ...DEAL, status, rent_type: rentType, rent_rate: rent ? 15 : null, utilities_rate: utils ? 20 : null, sale_price: sale ? 185_000 : null,
      })
      const text = (await page.locator('.ps-card').innerText()).replace(/\s/g, '')
      // 38 м² × 15 = 570 на місяць (добова — сама ставка, 15); 38 × 20 = 760 послуг.
      const sums = { оренда: [rent, rentType === 'per_day' ? '$15/' : '$570'], послуги: [utils, '$760'], продаж: [sale, '$185000'] } as const
      const name = `${status} оренда:${rent} послуги:${utils} продаж:${sale}`
      for (const [what, [set, sum]] of Object.entries(sums)) {
        const n = text.split(sum).length - 1
        if (n !== +set) bad.push(`${name}: «${what}» ${n} раз(и)`)
      }
      if (/undefined|null|NaN|\$0/.test(text)) bad.push(`${name}: сміття`)
      if (text.includes('Ціну не вказано'.replace(/\s/g, '')) && (sale || rent)) bad.push(`${name}: «Ціну не вказано» при внесеній ціні`)
      seen++
      await ctx.close()
    }
    expect(seen).toBe(24)
    expect(bad).toEqual([])
  })
}
