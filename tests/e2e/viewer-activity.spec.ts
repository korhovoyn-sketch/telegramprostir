import { test, expect, type Page, type Route } from '@playwright/test'
import { setupApp, DEFAULT_USER, jsonRoute, skipCoachmarks } from './helpers/harness'

/**
 * БЛОК «ХТО ПЕРЕГЛЯДАВ» — іменовані глядачі, згруповані по людині.
 *
 * Дві половини, і друга не менш важлива за першу: власні перегляди мусять
 * ВИПАДАТИ. Вставку на картці робить будь-який автентифікований, включно з
 * власником, тож без фільтра стрічка складалась би переважно з його власних
 * відкриттів — і гард, який перевіряє лише «чужий глядач видно», пройшов би
 * на такому коді не помітивши нічого.
 */

const OWNER = { ...DEFAULT_USER, role: 'owner' as const, first_name: 'Микола' }
const NOW = new Date().toISOString()
const DB_ID = '10000000-0000-0000-0000-000000000001'

const P = (n: number) => `20000000-0000-0000-0000-00000000000${n}`
const prop = (n: number, owner = OWNER.id) => ({ property: { id: P(n), db_id: DB_ID, name: `Офіс 10${n}`, owner_id: owner }, database: null, collection: null })
const base = { property: null, database: { id: DB_ID, name: 'БЦ Рубін', owner_id: OWNER.id, type: 'business_center', color: 'pink' }, collection: null }

const VIEWS = [
  // Рієлтор: дві РІЗНІ картки (одна двічі) + одне відкриття бази.
  { ...prop(1), viewer_id: 'v-realtor', viewer_name: 'Олена Рієлтор', created_at: NOW },
  { ...prop(1), viewer_id: 'v-realtor', viewer_name: 'Олена Рієлтор', created_at: NOW },
  { ...prop(2), viewer_id: 'v-realtor', viewer_name: 'Олена Рієлтор', created_at: NOW },
  { ...base, viewer_id: 'v-realtor', viewer_name: 'Олена Рієлтор', created_at: NOW },
  // Редактор команди — друга категорія, яку просив власник.
  { ...prop(1), viewer_id: 'v-editor', viewer_name: 'Оля Редактор', created_at: NOW },
  // ВЛАСНИК сам: не має зʼявитись у списку жодним рядком.
  { ...prop(1), viewer_id: OWNER.id, viewer_name: 'Микола', created_at: NOW },
  // ЧУЖИЙ обʼєкт: редактор команди бачить перегляди бази власника (RLS), але це не його аудиторія.
  { ...prop(3, 'someone-else'), viewer_id: 'v-x', viewer_name: 'Чужий Глядач', created_at: NOW },
]
const ANON = { ...prop(2), viewer_id: null, viewer_name: 'Веб-перегляд', created_at: NOW }

async function app(page: Page, views: unknown[]) {
  await setupApp(page, { user: OWNER })
  await skipCoachmarks(page)
  await page.route('**/rest/v1/property_views**', (r: Route) => jsonRoute(r, views))
  for (const t of ['databases', 'properties', 'notifications', 'rent_payments',
                   'rent_payment_records', 'collections', 'db_members']) {
    await page.route(`**/rest/v1/${t}**`, (r: Route) => jsonRoute(r, []))
  }
}

async function openNotifications(page: Page) {
  await page.goto('/')
  await expect(page.getByText('Мої бази')).toBeVisible({ timeout: 20_000 })
  await page.locator('.tabbar [aria-label="Сповіщення"]').click()
  await expect(page.getByText('Хто переглядав')).toBeVisible({ timeout: 15_000 })
}

test('глядачі згруповані по людині, власні перегляди виключені', async ({ page }) => {
  await app(page, VIEWS)
  await openNotifications(page)

  const rows = page.locator('.notif-l .notif-i')
  // Рівно двоє: рієлтор і редактор. Шість рядків даних від них — один рядок UI
  // на людину, інакше блок був би стрічкою подій.
  await expect(rows).toHaveCount(2)
  await expect(page.getByText('Олена Рієлтор')).toBeVisible()
  await expect(page.getByText('Оля Редактор')).toBeVisible()

  // АНТИВАКУУМ: власник у списку не зʼявляється, хоч його рядок у даних Є.
  await expect(page.getByText('Микола', { exact: true })).toHaveCount(0)
  await expect(page.getByText('Чужий Глядач')).toHaveCount(0)

  // Дві різні картки + одне відкриття бази — не «3 обʼєкти».
  await expect(page.locator('.notif-i', { hasText: 'Олена Рієлтор' }).locator('.notif-s'))
    .toHaveText('2 обʼєкти · 1 база')
})

/**
 * ВЛАСНІ перегляди відсікає СЕРВЕР, а не лише клієнт.
 *
 * Тест вище доводить, що клієнтський фільтр працює, — і саме тому він був
 * зелений на зламаному коді: мок віддає фікстуру цілком, ігноруючи
 * `.limit(500)`, тож вичерпання вікна відтворити рендером НЕМОЖЛИВО В
 * ПРИНЦИПІ. А в проді `recordPropertyView` пише всіх, включно з власником:
 * його ж відкриття забивали 500 рядків, після чого чужа активність
 * відсіювалась разом із ними, і блок був порожній тим певніше, чим активніше
 * користувач.
 *
 * Отже міряти треба не список, а ЗАПИТ — те саме рішення, що в
 * `collection-analytics` (там лічильник на екрані лишався правильним і зі
 * зламаним фільтром, бо мок віддає той самий масив на будь-який запит).
 */
test('запит виключає власні перегляди на СЕРВЕРІ, а не лише на клієнті', async ({ page }) => {
  const urls: string[] = []
  await setupApp(page, { user: OWNER })
  await skipCoachmarks(page)
  await page.route('**/rest/v1/property_views**', (r: Route) => {
    urls.push(r.request().url())
    return jsonRoute(r, VIEWS)
  })
  for (const t of ['databases', 'properties', 'notifications', 'rent_payments',
                   'rent_payment_records', 'collections', 'db_members']) {
    await page.route(`**/rest/v1/${t}**`, (r: Route) => jsonRoute(r, []))
  }
  await openNotifications(page)

  // АНТИВАКУУМ: без цього «жоден запит не порушив правило» означало б
  // «запитів не було».
  expect(urls.length, 'блок мусив сходити по перегляди').toBeGreaterThan(0)

  const q = decodeURIComponent(urls.join(' '))
  expect(q, 'предикат neq мусить бути в ЗАПИТІ, інакше власні перегляди '
    + 'займають вікно ліміту й витісняють чужі').toContain(`viewer_id.neq.${OWNER.id}`)
  // І без цієї половини `neq` відкинув би анонімів: NULL ні з чим не «не рівний».
  expect(q).toContain('viewer_id.is.null')
})

test('рядок глядача розкриває, ЩО саме відкривали, і веде туди', async ({ page }) => {
  // Доти блок був глухий: «2 обʼєкти» — а які саме, дізнатись було ніде.
  await app(page, VIEWS)
  await openNotifications(page)
  await page.locator('.notif-i', { hasText: 'Олена Рієлтор' }).click()
  const sheet = page.locator('.modal', { hasText: 'Що переглядали за 7 днів' })
  await expect(sheet.locator('.sheet-row')).toHaveCount(3)
  await expect(sheet.locator('.sheet-row', { hasText: 'Офіс 101' })).toContainText('2 перегляди')
  await sheet.locator('.sheet-row', { hasText: 'БЦ Рубін' }).click()
  await expect(page.locator('.modal')).toHaveCount(0)
  await expect(page.locator('.hdr-t')).not.toHaveText('Сповіщення', { timeout: 15_000 })
})

test('відкриття за публічним посиланням — одним рядком, без вигаданого імені', async ({ page }) => {
  // Власник, що розіслав посилання клієнтам, доти бачив «Немає сповіщень».
  await app(page, [ANON, { ...ANON, ...base }])
  await openNotifications(page)
  const rows = page.locator('.notif-l .notif-i')
  await expect(rows).toHaveCount(1)
  await expect(rows.first()).toContainText('За посиланням')
  await expect(rows.first()).toContainText('1 обʼєкт · 1 база')
})

test('вимкнено в Профілі — блоку немає і запиту теж', async ({ page }) => {
  let asked = 0
  await app(page, VIEWS)
  await setupApp(page, { user: { ...OWNER, notification_views: false } as typeof OWNER })
  for (const t of ['databases', 'properties', 'notifications', 'rent_payments']) await page.route(`**/rest/v1/${t}**`, (r: Route) => jsonRoute(r, []))
  await page.route('**/rest/v1/property_views**', (r: Route) => { asked++; return jsonRoute(r, VIEWS) })
  await page.goto('/')
  await page.locator('.tabbar [aria-label="Сповіщення"]').click({ timeout: 20_000 })
  await expect(page.getByText('Немає сповіщень')).toBeVisible({ timeout: 15_000 })
  expect(asked).toBe(0)
})

test('рієлтор бачить, що його підбірку відкрили, і переходить до її статистики', async ({ page }) => {
  const user = { ...OWNER, role: 'realtor' as const }
  await setupApp(page, { user })
  await skipCoachmarks(page)
  for (const t of ['databases', 'properties', 'notifications', 'rent_payments', 'collections', 'realtor_subscriptions']) {
    await page.route(`**/rest/v1/${t}**`, (r: Route) => jsonRoute(r, []))
  }
  await page.route('**/rest/v1/property_views**', (r: Route) => jsonRoute(r, [
    { property: null, database: null, collection: { id: 'c0000000-0000-0000-0000-000000000001', name: 'Офіси для Ірини', realtor_id: user.id },
      viewer_id: null, viewer_name: 'Веб-перегляд', created_at: NOW }]))
  await page.goto('/')
  await page.locator('.tabbar [aria-label="Сповіщення"]').click({ timeout: 20_000 })
  await page.locator('.notif-i', { hasText: '1 підбірка' }).click({ timeout: 15_000 })
  await page.locator('.sheet-row', { hasText: 'Офіси для Ірини' }).click()
  await expect(page.locator('.hdr-t')).toHaveText(/Аналітика|Статистика/, { timeout: 15_000 })
})
