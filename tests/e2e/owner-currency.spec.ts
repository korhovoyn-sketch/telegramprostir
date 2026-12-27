import { test, expect, type Page } from '@playwright/test'
import { setupApp, DEFAULT_USER, jsonRoute, seedSession } from './helpers/harness'
import { GUEST_SCREENS, guestFixtures } from './helpers/screens'

/**
 * ГРОШІ — У ВАЛЮТІ ВЛАСНИКА БАЗИ, А НЕ ГЛЯДАЧА.
 *
 * Суми форматувались `user.currency` глядача. Власник веде облік у доларах, а
 * редактор команди з гривнею в профілі бачив «₴1 066» замість «$1 066» — та
 * сама цифра, хибні гроші; гірше, у формі він вводив ставку під символом ₴, а
 * число лягало в базу, що рахує в $. Рієлтор і гість бачили те саме на екрані
 * обʼєкта. Валюту власника віддає сервер (080, `get_db_currency`), а база
 * рієлтора бере її з превʼю за токеном.
 *
 * У КОЖНОМУ тесті валюта глядача відрізняється від валюти власника: інакше
 * тест проходив би і на старому коді, що брав валюту глядача.
 */

const OWNER_ID = '00000000-0000-0000-0000-000000000001'
const DB_ID = '10000000-0000-0000-0000-000000000001'
const NOW = '2026-01-15T10:00:00.000Z'
const DB = {
  id: DB_ID, owner_id: OWNER_ID, name: 'БЦ Рубін', address: 'вул. Хрещатик, 1',
  type: 'business_center', color: 'pink', share_token: 'aabbccddeeff001122334455',
  share_expires_at: null, created_at: NOW, updated_at: NOW, properties: [],
}
// 52 м² × $18 = $936 оренди + 52 × $2.5 = $130 експлуатаційних → $1 066 разом.
const PROP = {
  id: '20000000-0000-0000-0000-000000000001', db_id: DB_ID, owner_id: OWNER_ID,
  name: 'Офіс 101', floor: '2', status: 'occupied', area_useful: 45, area_total: 52,
  area_basis: 'total', rent_type: 'per_m2', rent_rate: 18, utilities_rate: 2.5,
  has_parking: false, parking_spaces: 0, parking_type: null, ev_charger: false,
  folder_id: null, utilities: null, description: null, address: null, sale_price: null,
  tenant_name: 'ТОВ «Ромашка»', landlord_name: null, lease_start_date: '2025-01-01', lease_end_date: '2026-12-31',
  sort_order: 100, share_token: 'bb00000000000000000001', share_expires_at: null,
  created_at: NOW, updated_at: NOW, photos: [],
}
const TOTAL = /\$1[\s\u00a0\u202f]066/

async function editor(page: Page, rpc: 'USD' | 'missing') {
  const ED = { ...DEFAULT_USER, role: 'realtor' as const, currency: 'UAH',
    id: '00000000-0000-0000-0000-000000000077', tg_id: 777888999, first_name: 'Оля' }
  await setupApp(page, { user: ED })
  await seedSession(page, { ...ED })
  await page.route('**/rest/v1/databases**', (r) =>
    jsonRoute(r, (r.request().headers()['accept'] ?? '').includes('object') ? DB : [DB]))
  await page.route('**/rest/v1/properties**', (r) =>
    jsonRoute(r, (r.request().headers()['accept'] ?? '').includes('object') ? PROP : [PROP]))
  await page.route('**/rest/v1/db_members**', (r) => jsonRoute(r, [{
    id: '40000000-0000-0000-0000-000000000001', db_id: DB_ID, user_id: ED.id, role: 'editor',
    invite_token: 'dd00112233445566778899', label: 'Менеджер', member_name: 'Оля',
    status: 'active', claimed_at: NOW, created_at: NOW, database: DB,
  }]))
  for (const t of ['realtor_subscriptions', 'rent_payments', 'rent_payment_records', 'notifications',
                   'property_views', 'guest_links', 'property_photos', 'property_files',
                   'collections', 'property_folders']) {
    await page.route(`**/rest/v1/${t}**`, (r) => jsonRoute(r, []))
  }
  await page.route('**/rest/v1/rpc/get_db_currency', (r) => rpc === 'USD'
    ? jsonRoute(r, 'USD')
    // Бекенд без 080: PostgREST не знає функції.
    : r.fulfill({ status: 404, contentType: 'application/json',
        body: JSON.stringify({ code: 'PGRST202', message: 'Could not find the function' }) }))
  await page.addInitScript(() =>
    localStorage.setItem('ob_v1', JSON.stringify(['owner-fab', 'obj-fab', 'realtor-qr', 'col-fab'])))
  await page.goto('/')
  await expect(page.getByText('БЦ Рубін').first()).toBeVisible({ timeout: 20_000 })
  await page.getByText('БЦ Рубін').first().click()
  await expect(page.getByText(/Всі \(/)).toBeVisible({ timeout: 15_000 })
}

test('редактор команди: картка, екран обʼєкта і форма — у валюті власника', async ({ page }) => {
  await editor(page, 'USD')
  await expect(page.locator('.obj-card').first()).toContainText(TOTAL)
  await expect(page.locator('.obj-card').first()).not.toContainText('₴')

  await page.locator('.obj-card').first().locator('.obj-t').click()
  await expect(page.locator('.ps-price')).toContainText('$', { timeout: 15_000 })
  await expect(page.locator('.ps-card')).not.toContainText('₴')
  // Пара до тесту рієлтора нижче: редактор команди імʼя орендаря БАЧИТЬ.
  await expect(page.locator('.ps-card')).toContainText('ТОВ «Ромашка»')

  // Форма: символ поруч зі ставкою — той, у якому число ляже в базу.
  await page.getByRole('button', { name: /Редагувати/ }).first().click()
  await expect(page.getByLabel('Орендна ставка за м²')).toBeVisible({ timeout: 15_000 })
  await expect(page.locator('.fr-u', { hasText: '$' }).first()).toBeVisible()
  await expect(page.locator('.fr-u', { hasText: '₴' })).toHaveCount(0)
})

test('без 080 (функції немає) — екран працює у валюті глядача, як до фікса', async ({ page }) => {
  // Фронт деплоїться раніше за міграцію — відсутня функція не сміє ламати екран.
  await editor(page, 'missing')
  await expect(page.locator('.obj-card').first()).toContainText(/₴1[\s\u00a0\u202f]066/)
})

test('рієлтор: валюта власника з превʼю бази доходить і до екрана обʼєкта', async ({ page }) => {
  const R = { ...DEFAULT_USER, role: 'realtor' as const, currency: 'UAH', first_name: 'Олена',
    id: '00000000-0000-0000-0000-000000000088', tg_id: 888999000 }
  const RDB = { ...DB, owner_id: OWNER_ID }
  await setupApp(page, { user: R })
  await seedSession(page, { ...R })
  await page.route('**/rest/v1/realtor_subscriptions**', (r) => jsonRoute(r, [{
    id: '30000000-0000-0000-0000-000000000009', realtor_id: R.id, db_id: DB_ID, created_at: NOW, database: RDB,
  }]))
  await page.route('**/rest/v1/databases**', (r) =>
    jsonRoute(r, (r.request().headers()['accept'] ?? '').includes('object') ? RDB : [RDB]))
  // Сервер після 082: прямо з `properties` рієлтор не отримує нічого, а
  // `properties_realtor` віддає рядок без орендаря. Мок повторює саме це, тож
  // екран, що лишився на старому джерелі, малює порожню базу — і тест падає.
  const MASKED = { ...PROP, tenant_name: null }
  await page.route((u) => u.pathname.endsWith('/rest/v1/properties'), (r) =>
    (r.request().headers()['accept'] ?? '').includes('object')
      ? r.fulfill({ status: 406, contentType: 'application/json', body: JSON.stringify({ code: 'PGRST116', message: 'no rows' }) })
      : jsonRoute(r, []))
  await page.route('**/rest/v1/properties_realtor**', (r) =>
    jsonRoute(r, (r.request().headers()['accept'] ?? '').includes('object') ? MASKED : [MASKED]))
  // `**` у кінці: клієнт кличе з `?limit=1`.
  await page.route('**/rest/v1/rpc/get_public_db_preview**', (r) => jsonRoute(r, [{
    db_id: DB_ID, db_name: 'БЦ Рубін', db_type: 'business_center', db_color: 'pink',
    owner_first_name: 'Микола', owner_currency: 'USD', property_id: PROP.id,
  }]))
  // Параметр переходу — головний шлях; сервер тут навмисно «не знає» нічого,
  // щоб тест не проходив за рахунок 080.
  await page.route('**/rest/v1/rpc/get_db_currency', (r) => jsonRoute(r, null))
  for (const t of ['collections', 'collection_properties', 'db_members', 'property_folders',
                   'property_photos', 'property_views', 'notifications', 'rent_payments',
                   'rent_payment_records', 'property_files']) {
    await page.route(`**/rest/v1/${t}**`, (r) => jsonRoute(r, []))
  }
  await page.addInitScript(() =>
    localStorage.setItem('ob_v1', JSON.stringify(['owner-fab', 'obj-fab', 'realtor-qr', 'col-fab'])))
  await page.goto('/')
  await expect(page.getByText('БЦ Рубін').first()).toBeVisible({ timeout: 20_000 })
  await page.getByText('БЦ Рубін').first().click()
  await expect(page.locator('.obj-card').first()).toContainText(TOTAL, { timeout: 15_000 })
  // Пошук по імені орендаря рієлтору нічого не знаходить, по назві — знаходить.
  const search = page.getByPlaceholder(/Пошук/)
  await search.fill('Ромашка')
  await expect(page.locator('.obj-card')).toHaveCount(0)
  await search.fill('Офіс 101')
  await expect(page.locator('.obj-card')).toHaveCount(1)
  await search.fill('')

  await page.locator('.obj-card').first().locator('.obj-t').click()
  await expect(page.locator('.ps-price')).toContainText('$', { timeout: 15_000 })
  await expect(page.locator('.ps-card')).not.toContainText('₴')
  // Імʼя орендаря рієлтору НЕ показується (рішення власника): лише строк договору.
  await expect(page.locator('.ps-card')).not.toContainText('ТОВ «Ромашка»')
  await expect(page.locator('.ps-card')).toContainText('Договір оренди')
  await expect(page.locator('.ps-card')).toContainText('31.12.2026')
})

test('гість: свої платежі й оренду бачить у валюті власника', async ({ page }) => {
  await guestFixtures(page)
  // Гість із євро в профілі; власник рахує в доларах.
  await page.addInitScript(() => {
    const u = JSON.parse(localStorage.getItem('ps_user') ?? '{}')
    localStorage.setItem('ps_user', JSON.stringify({ ...u, currency: 'EUR' }))
  })
  await page.route('**/rest/v1/rpc/get_db_currency', (r) => jsonRoute(r, 'USD'))
  await GUEST_SCREENS.find((s) => s.label === 'guest-property')!.go(page)
  await expect(page.locator('.ps-price')).toContainText('$', { timeout: 15_000 })
  await expect(page.locator('.ps-card')).not.toContainText('€')
})
