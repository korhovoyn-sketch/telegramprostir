import { test, expect, type Page } from '@playwright/test'
import { setupApp, DEFAULT_USER, jsonRoute } from './helpers/harness'

/**
 * ЗНЯТИ З ПАПКИ, ПЕРЕНЕСТИ МІЖ ПАПКАМИ, ПЕРЕНЕСТИ В ІНШУ БАЗУ — і що бачить
 * людина ОДРАЗУ після повернення до списку.
 *
 * `folders.spec` перевіряв лише «у папку» і лише запит. Пікери (`folder-picker`,
 * `db-picker`) мутують з власного екземпляра `useProperties`, де списку немає,
 * а список, куди вони повертають, перемонтовується і малює спершу КЕШ. Тож тост
 * казав «1 обʼєкт без папки», а картка стояла в старій папці, доки не доїде
 * запит (заміряно кадром: «Перший поверх 2» під цим тостом). Тому повторне
 * завантаження тут свідомо ПОВІЛЬНЕ — інакше свіжі дані сховали б кеш.
 */

const USER = { ...DEFAULT_USER, role: 'owner' as const }
const DB_ID = '10000000-0000-0000-0000-000000000001'
const DB2_ID = '10000000-0000-0000-0000-000000000002'
const FA = '40000000-0000-0000-0000-0000000000a1'
const FB = '40000000-0000-0000-0000-0000000000b2'
const NOW = '2026-12-01T10:00:00.000Z'
const db = (id: string, name: string) => ({ id, owner_id: USER.id, name, address: 'вул. Хрещатик, 1', type: 'business_center', color: 'pink', share_token: `aabbccddeeff00112233445${id.at(-1)}`, share_expires_at: null, created_at: NOW, updated_at: NOW, properties: [] })
const DBS = [db(DB_ID, 'БЦ Рубін'), db(DB2_ID, 'БЦ Сапфір')]
function prop(n: number, over: Record<string, unknown>) {
  return { id: `20000000-0000-0000-0000-00000000000${n}`, db_id: DB_ID, owner_id: USER.id, name: `Офіс ${100 + n}`, floor: String(n + 1), status: 'free', area_useful: 45, area_total: 52, area_basis: 'total', rent_type: 'per_m2', rent_rate: null, utilities_rate: null, has_parking: false, parking_spaces: 0, folder_id: null, utilities: null, description: null, address: null, sale_price: null, tenant_name: null, lease_start_date: null, lease_end_date: null, sort_order: n * 100, share_token: `bb00000000000000000000${n}${n}`, share_expires_at: null, created_at: NOW, updated_at: NOW, photos: [], ...over }
}
const FOLDERS = [
  { id: FA, db_id: DB_ID, owner_id: USER.id, name: 'Перший поверх', sort_order: 100, created_at: NOW, updated_at: NOW },
  { id: FB, db_id: DB_ID, owner_id: USER.id, name: 'Другий поверх', sort_order: 200, created_at: NOW, updated_at: NOW },
]

/** Бекенд зі станом: PATCH справді переносить рядки, а наступний список — повільний. */
async function setup(page: Page, opts: { failPatch?: boolean; lang?: 'en' } = {}) {
  const rows = [prop(1, { folder_id: FA }), prop(2, { folder_id: FA }), prop(3, {})]
  const patches: { ids: string[]; body: Record<string, unknown> }[] = []
  const mutated = { folders: false }
  // Мова на ВХОДІ — з профілю акаунта (див. CLAUDE.md «Мова СТАРТУ»), тож ps_lang мало.
  await setupApp(page, { user: opts.lang ? { ...USER, language_code: opts.lang } : USER })
  await page.route('**/rest/v1/databases**', (r) => {
    const url = decodeURIComponent(r.request().url())
    const one = DBS.find((d) => url.includes(`id=eq.${d.id}`)) ?? DBS[0]
    return jsonRoute(r, (r.request().headers()['accept'] ?? '').includes('object') ? one : DBS)
  })
  await page.route('**/rest/v1/properties**', async (r) => {
    const req = r.request()
    const url = decodeURIComponent(req.url())
    if (req.method() === 'PATCH') {
      if (opts.failPatch) return jsonRoute(r, { message: 'internal failure' }, 500)
      const body = JSON.parse(req.postData() ?? '{}')
      const ids = url.match(/id=in\.\(([^)]*)\)/)?.[1]?.split(',').map((s) => s.replace(/"/g, ''))
        ?? [url.match(/id=eq\.([0-9a-f-]+)/)?.[1] ?? '']
      for (const row of rows) if (ids.includes(row.id)) Object.assign(row, body)
      patches.push({ ids, body })
      return jsonRoute(r, ids.map((id) => ({ id })), 200)
    }
    // Список після мутації — повільний: на екрані мусить бути вже правильний КЕШ.
    if (patches.length || mutated.folders) await new Promise((res) => setTimeout(res, 5000))
    if (url.includes('order=sort_order.desc')) return jsonRoute(r, [])
    const dbId = url.match(/db_id=eq\.([0-9a-f-]+)/)?.[1]
    if ((req.headers()['accept'] ?? '').includes('object')) {
      return jsonRoute(r, rows.find((p) => url.includes(`id=eq.${p.id}`)) ?? rows[0])
    }
    return jsonRoute(r, rows.filter((p) => !dbId || p.db_id === dbId))
  })
  const folders = [...FOLDERS]
  await page.route('**/rest/v1/property_folders**', (r) => {
    const req = r.request()
    if (req.method() === 'DELETE') {
      const id = decodeURIComponent(req.url()).match(/id=eq\.([0-9a-f-]+)/)?.[1]
      const i = folders.findIndex((f) => f.id === id)
      if (i >= 0) folders.splice(i, 1)
      // FK ON DELETE SET NULL — сервер сам відʼєднує обʼєкти.
      for (const row of rows) if (row.folder_id === id) row.folder_id = null
      mutated.folders = true
      return jsonRoute(r, [{ id }])
    }
    return jsonRoute(r, folders)
  })
  await page.addInitScript(() => localStorage.setItem('ob_v1', JSON.stringify(['owner-fab', 'obj-fab', 'realtor-qr', 'col-fab'])))
  return { rows, patches }
}

async function openDb(page: Page) {
  await page.goto('/')
  await expect(page.getByText('Мої бази')).toBeVisible({ timeout: 20_000 })
  await page.getByText('БЦ Рубін').first().click()
  await expect(page.getByText('Всі (3)')).toBeVisible({ timeout: 15_000 })
}

async function select(page: Page, ...names: string[]) {
  await page.getByLabel('Меню бази').click()
  await page.getByText('Виділити обʼєкти', { exact: true }).click()
  for (const n of names) await page.locator('.obj-card', { hasText: n }).locator('.obj-t').click()
  await expect(page.getByText(`${names.length} обрано`)).toBeVisible()
}

/** Назва секції-папки, у якій стоїть картка, — за ГЕОМЕТРІЄЮ: останній заголовок над нею. */
const sectionOf = (page: Page, name: string) => page.evaluate((n) => {
  const card = [...document.querySelectorAll('.obj-card')].find((c) => c.querySelector('.obj-t')?.textContent?.trim() === n)
  if (!card) return null
  const y = card.getBoundingClientRect().top
  const heads = [...document.querySelectorAll('.fold-hd')].filter((h) => h.getBoundingClientRect().top < y)
  return heads.at(-1)?.querySelector('.fold-hd-name')?.textContent?.trim() ?? null
}, name)

const counts = (page: Page) => page.locator('.fold-hd').evaluateAll((hs) => Object.fromEntries(hs.map((h) => [
  h.querySelector('.fold-hd-name')?.textContent?.trim(), Number(h.textContent?.match(/(\d+)\s*$/)?.[1] ?? -1),
])))

test('зняти з папки: після повернення картка ОДРАЗУ в «Без папки», лічильники перераховані', async ({ page }) => {
  const { patches } = await setup(page)
  await openDb(page)
  expect(await sectionOf(page, 'Офіс 101')).toBe('Перший поверх')
  await select(page, 'Офіс 101')
  await page.getByRole('button', { name: /У папку/ }).click()
  await page.locator('.sheet-row', { hasText: 'Без папки' }).click()
  await expect(page.getByText('1 обʼєкт без папки')).toBeVisible({ timeout: 10_000 })
  await expect(page.getByText('Всі (3)')).toBeVisible()

  expect(patches).toHaveLength(1)
  expect(patches[0].body.folder_id).toBeNull()
  expect(patches[0].ids).toEqual(['20000000-0000-0000-0000-000000000001'])
  // Повторний список ще не відповів (5 с) — видно саме кеш.
  await expect.poll(() => sectionOf(page, 'Офіс 101'), { timeout: 2000 }).toBe('Без папки')
  expect(await counts(page)).toEqual({ 'Перший поверх': 1, 'Другий поверх': 0, 'Без папки': 2 })
  // Режим виділення не лишається з мертвим вибором.
  await expect(page.getByText(/\d+ обрано/)).toHaveCount(0)
})

test('між папками: дві картки з «Першого» в «Другий» — одразу, без чекання на мережу', async ({ page }) => {
  const { patches } = await setup(page)
  await openDb(page)
  await select(page, 'Офіс 101', 'Офіс 102')
  await page.getByRole('button', { name: /У папку/ }).click()
  await page.locator('.sheet-row', { hasText: 'Другий поверх' }).click()
  await expect(page.getByText('2 обʼєкти переміщено')).toBeVisible({ timeout: 10_000 })
  expect(patches[0].body.folder_id).toBe(FB)
  expect([...patches[0].ids].sort()).toEqual(['20000000-0000-0000-0000-000000000001', '20000000-0000-0000-0000-000000000002'])
  await expect.poll(() => sectionOf(page, 'Офіс 102'), { timeout: 2000 }).toBe('Другий поверх')
  expect(await sectionOf(page, 'Офіс 101')).toBe('Другий поверх')
  expect(await counts(page)).toEqual({ 'Перший поверх': 0, 'Другий поверх': 2, 'Без папки': 1 })
})

test('збій переміщення: пікер лишається з помилкою, а список — без змін', async ({ page }) => {
  await setup(page, { failPatch: true })
  await openDb(page)
  await select(page, 'Офіс 103')
  await page.getByRole('button', { name: /У папку/ }).click()
  await page.locator('.sheet-row', { hasText: 'Другий поверх' }).click()
  await expect(page.getByText('Не вдалося перемістити')).toBeVisible({ timeout: 10_000 })
  await expect(page.getByText('Оберіть папку або створіть нову')).toBeVisible()
  await page.getByRole('button', { name: 'Назад' }).first().click()
  await expect(page.getByText('Всі (3)')).toBeVisible()
  // Лічильник малюється раніше за секції папок — питаємо, доки список на місці.
  await expect.poll(() => sectionOf(page, 'Офіс 103')).toBe('Без папки')
  expect(await counts(page)).toEqual({ 'Перший поверх': 2, 'Другий поверх': 0, 'Без папки': 1 })
})

test('в іншу базу: картка ОДРАЗУ зникає зі списку джерела, а приймач її має', async ({ page }) => {
  const { patches } = await setup(page)
  await openDb(page)
  // Кеш приймача: інакше при вході в нього нема що доповнювати.
  await page.getByRole('button', { name: 'Бази' }).first().click()
  await page.getByText('БЦ Сапфір').first().click()
  await expect(page.getByText('Всі (0)')).toBeVisible({ timeout: 15_000 })
  await page.getByRole('button', { name: 'Бази' }).first().click()
  await page.getByText('БЦ Рубін').first().click()
  await expect(page.getByText('Всі (3)')).toBeVisible({ timeout: 15_000 })

  await select(page, 'Офіс 103')
  await page.getByRole('button', { name: /В базу/ }).click()
  await page.locator('.sheet-row', { hasText: 'БЦ Сапфір' }).click()
  await expect(page.getByText(/1 обʼєкт у базі «БЦ Сапфір»/)).toBeVisible({ timeout: 10_000 })
  expect(patches[0].body.db_id).toBe(DB2_ID)
  await expect(page.getByText('Всі (2)')).toBeVisible({ timeout: 2000 })
  await expect(page.locator('.obj-t', { hasText: 'Офіс 103' })).toHaveCount(0)

  await page.getByRole('button', { name: 'Бази' }).first().click()
  await page.getByText('БЦ Сапфір').first().click()
  await expect(page.getByText('Всі (1)')).toBeVisible({ timeout: 2000 })
  await expect(page.locator('.obj-t', { hasText: 'Офіс 103' })).toBeVisible()
})

test('форма: «Без папки» знімає обʼєкт з папки — PATCH несе folder_id: null', async ({ page }) => {
  const { patches } = await setup(page)
  await openDb(page)
  await page.locator('.obj-card', { hasText: 'Офіс 101' }).locator('.obj-more').click()
  await page.getByText('Редагувати', { exact: true }).click()
  await expect(page.getByText('Редагування')).toBeVisible()
  await expect(page.locator('.fr-tap', { hasText: 'Папка' }).getByText('Перший поверх')).toBeVisible()
  await page.locator('.fr-tap', { hasText: 'Папка' }).click()
  await page.locator('.fr-sub', { hasText: 'Без папки' }).click()
  await page.getByRole('button', { name: 'Зберегти зміни' }).click()
  await expect.poll(() => patches.length, { timeout: 10_000 }).toBe(1)
  expect(patches[0].body.folder_id).toBeNull()
})

test('видалення папки з обʼєктами: після повернення вони одразу в «Без папки», секції папки немає', async ({ page }) => {
  await setup(page)
  await openDb(page)
  await page.getByLabel('Меню бази').click()
  await page.getByText('Папки', { exact: true }).click()
  await expect(page.getByText('Групуйте обʼєкти бази')).toBeVisible({ timeout: 10_000 })
  await page.locator('.fold-mng-row', { hasText: 'Перший поверх' }).getByRole('button', { name: 'Видалити' }).click()
  const ask = page.locator('.modal', { hasText: 'Видалити папку «Перший поверх»?' })
  await expect(ask).toContainText('2 обʼєкти залишаться в базі, але без папки.')
  await ask.getByRole('button', { name: 'Видалити', exact: true }).click()
  await expect(page.locator('.fold-mng-row', { hasText: 'Перший поверх' })).toHaveCount(0, { timeout: 5000 })
  await page.getByRole('button', { name: 'Назад' }).first().click()
  await expect(page.getByText('Всі (3)')).toBeVisible()
  // Список обʼєктів ще не перезавантажився (5 с): на екрані КЕШ зі старим folder_id.
  await expect.poll(() => counts(page), { timeout: 3000 }).toEqual({ 'Другий поверх': 0, 'Без папки': 3 })
  expect(await sectionOf(page, 'Офіс 101')).toBe('Без папки')
})

test('пошук серед папок: лише секції зі збігом, лічильник — від знайденого, порожні папки сховані', async ({ page }) => {
  await setup(page)
  await openDb(page)
  await page.getByPlaceholder(/Пошук обʼєкта/).fill('101')
  await expect.poll(() => counts(page), { timeout: 3000 }).toEqual({ 'Перший поверх': 1 })
  await page.getByPlaceholder(/Пошук обʼєкта/).fill('')
  await expect.poll(() => counts(page), { timeout: 3000 }).toEqual({ 'Перший поверх': 2, 'Другий поверх': 0, 'Без папки': 1 })
})

test('англійською: зняти з папки — тост і секція перекладені, групування те саме', async ({ page }) => {
  await setup(page, { lang: 'en' })
  await page.goto('/')
  await expect(page.getByText('My databases')).toBeVisible({ timeout: 20_000 })
  await page.getByText('БЦ Рубін').first().click()
  await expect(page.getByText('All (3)')).toBeVisible({ timeout: 15_000 })
  await page.getByLabel('Database menu').click()
  await page.getByText('Select units', { exact: true }).click()
  await page.locator('.obj-card', { hasText: 'Офіс 101' }).locator('.obj-t').click()
  await page.getByRole('button', { name: /To folder/ }).click()
  await page.locator('.sheet-row', { hasText: 'No folder' }).click()
  await expect(page.getByText('1 unit with no folder')).toBeVisible({ timeout: 10_000 })
  await expect.poll(() => sectionOf(page, 'Офіс 101'), { timeout: 2000 }).toBe('No folder')
  const cyr = await page.locator('.fold-hd-name').allTextContents()
  expect(cyr.filter((t) => /Без папки/.test(t))).toEqual([])
})
