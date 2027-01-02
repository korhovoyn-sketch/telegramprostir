import { expect, type Page, type Route } from '@playwright/test'
import { setupApp, seedSession, DEFAULT_USER, jsonRoute, type HarnessUser } from './harness'
import { filterRows } from './rowFilter'

/**
 * ЄДИНИЙ обхід усіх досяжних екранів — для гардів, які міряють РЕНДЕР.
 *
 * `contrast.spec.ts` і `design-system-runtime.spec.ts` мали власні, майже
 * однакові маршрути з чотирьох екранів: `db-list → db-objects →
 * property-detail → profile`. Тобто **24 екрани з 28** не перевірялись ані на
 * WCAG AA, ані на радіус/шкалу шрифту — і закрити цю прогалину скріншотами
 * НЕМОЖЛИВО принципово: кадр ловить ЗМІНУ проти бейслайна, а дефект, який був
 * там від початку, бейслайн благословляє. Текст, що завжди був нижче AA, і
 * радіус, що завжди був поза шкалою, для нього — норма.
 *
 * Кроки СВІДОМО самодостатні: кожен починається з `page.goto('/')` і сам
 * доходить до свого екрана. Це коштує зайвий перезавантаж, але без цього
 * `contrast` тут узагалі не працює — його замір робить текст прозорим
 * НЕОБОРОТНО, тож наступний екран мусить малюватись із чистого старту.
 * Заодно крок, що впав, не забирає з собою решту черги.
 */

export interface ScreenStep {
  /** Ключ у `FROZEN`/бейслайнах — стабільний, не змінювати без причини. */
  label: string
  go: (page: Page) => Promise<void>
}

const NOW = '2025-09-01T09:00:00.000Z'
// Через `jsonRoute`, а не власний fulfill: він проєктує відповідь по `select=`
// і віддає `Content-Range` для запитів із `count`. Обидва — саме те, чого
// власна копія не вміла, а обхід годує ПʼЯТЬ гардів, тож фікстура тут мусить
// бути найближчою до проду з усіх.
const json = (r: Route, body: unknown) => jsonRoute(r, body)

export const OWNER: HarnessUser = {
  ...DEFAULT_USER, role: 'owner', first_name: 'Микола', last_name: 'К.',
}
const DB_ID = '10000000-0000-0000-0000-000000000001'
const OTHER_OWNER = '00000000-0000-0000-0000-000000000099'

const DB = {
  id: DB_ID, owner_id: OWNER.id, name: 'БЦ Рубін', address: 'вул. Хрещатик, 1',
  type: 'business_center', color: 'pink', share_token: 'aabbccddeeff001122334455',
  share_expires_at: null, created_at: NOW, updated_at: NOW,
  properties: [
    { status: 'occupied', rent_rate: 18, area_useful: 100, rent_type: 'per_m2' },
    { status: 'free', rent_rate: null, area_useful: 45, rent_type: 'per_m2' },
  ],
}

export function prop(n: number, over: Record<string, unknown> = {}) {
  return {
    id: `20000000-0000-0000-0000-00000000000${n}`,
    db_id: DB_ID, owner_id: OWNER.id, name: `Офіс ${100 + n}`, floor: String(n + 1),
    status: 'free', area_useful: 45, area_total: 52, area_basis: 'total',
    rent_type: 'per_m2', rent_rate: 18, utilities_rate: 2.5,
    has_parking: false, parking_spaces: 0, parking_type: null, ev_charger: false,
    folder_id: null, utilities: ['electricity', 'water'],
    description: 'Світлий офіс у центрі міста.', address: 'вул. Хрещатик, 1',
    sale_price: null, tenant_name: null, lease_start_date: null, lease_end_date: null,
    sort_order: n * 100, share_token: `bb0000000000000000000${n}${n}`,
    share_expires_at: null, created_at: NOW, updated_at: NOW, photos: [], _view_count: 3,
    ...over,
  }
}

const PROPERTIES = [
  prop(1, {
    status: 'occupied', tenant_name: 'Фоп Плотко', rent_rate: 12.8,
    area_useful: 175.8, area_total: 195.13,
    lease_start_date: '2025-08-15', lease_end_date: '2026-08-31',
  }),
  prop(2),
  prop(3, { status: 'for_sale', sale_price: 250_000 }),
]

/** День `day` місяця зі зсувом `offset` від СПРАВЖНЬОГО сьогодні (ISO). */
function monthDay(offset: number, day: number): string {
  const n = new Date()
  const d = new Date(n.getFullYear(), n.getMonth() + offset, day)
  return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')}`
}

/**
 * Розклад на зайнятий обʼєкт, заведений МИНУЛОГО місяця: тоді календар має
 * рівно один борг (минулий місяць), сплачений поточний і майбутній наступний.
 * Плюс старий платіж уже звільненого обʼєкта — архів показує й його.
 *
 * Борг — ЧАСТКОВО оплачений (071): $1 000 із $2 250. Без цього картка з
 * рядком «Отримано … з …», пігулка «Доплата» і підпис залишку в архіві не
 * мірялись би ЖОДНИМ гардом контрасту, ширин чи обрізаного тексту.
 */
const PARTIAL_RECORD_ID = '70000000-0000-0000-0000-000000000003'

async function paymentFixtures(page: Page) {
  const schedule = {
    id: '60000000-0000-0000-0000-000000000001', property_id: PROPERTIES[0].id, owner_id: OWNER.id,
    due_day: 5, notify_days_before: 3, is_active: true,
    created_at: `${monthDay(-1, 1)}T09:00:00.000Z`, updated_at: NOW,
  }
  const record = (id: string, propertyId: string, due: string, amount: number, notes: string | null) => ({
    id, property_id: propertyId, owner_id: OWNER.id, due_date: due, paid_at: `${due}T10:00:00.000Z`,
    amount, status: 'paid', notes, created_at: NOW, updated_at: NOW,
  })
  const records = [
    record('70000000-0000-0000-0000-000000000001', PROPERTIES[0].id, monthDay(0, 5), 2250, 'Переказ на рахунок'),
    record('70000000-0000-0000-0000-000000000002', PROPERTIES[1].id, monthDay(-6, 5), 1800, null),
    { ...record(PARTIAL_RECORD_ID, PROPERTIES[0].id, monthDay(-1, 5), 1000, null), status: 'partial', amount_due: 2250 },
  ]
  const wantsObject = (r: Route) => (r.request().headers()['accept'] ?? '').includes('object')
  await page.route('**/rest/v1/rent_payments**', (r) => json(r, wantsObject(r) ? schedule : [schedule]))
  await page.route('**/rest/v1/rent_payment_records**', (r) => {
    const rows = filterRows(r.request().url(), records)
    return json(r, wantsObject(r) ? (rows[0] ?? null) : rows)
  })
}

/** Рядок `property_views` у формі відповіді з вкладеними цілями (`useViewerActivity`). */
export function viewOf(target: number | 'db') {
  const p = target === 'db' ? null : PROPERTIES[target - 1]
  return {
    property: p && { id: p.id, db_id: DB_ID, name: p.name, owner_id: OWNER.id },
    database: p ? null : { id: DB_ID, name: DB.name, owner_id: OWNER.id, type: DB.type, color: DB.color },
    collection: null,
  }
}

/** Усі блоки екрана сповіщень разом. Дати — від справжнього «сьогодні»: обхід годинника не морозить. */
async function filledNotifications(page: Page) {
  const ago = (days: number) => new Date(Date.now() - days * 86400000).toISOString()
  const reminder = (id: number, over: Record<string, unknown>) => ({
    id: `90000000-0000-0000-0000-00000000000${id}`, user_id: OWNER.id, is_read: id > 1, created_at: ago(id), ...over })
  await page.route('**/rest/v1/notifications**', (r) => json(r, r.request().method() !== 'GET' ? [] : [
    reminder(1, { type: 'rent_reminder', title: 'Платіж', body: null, data: {
      property_id: PROPERTIES[0].id, property_name: PROPERTIES[0].name, tenant_name: 'ТОВ «Ромашка»', due_date: ago(0).slice(0, 10) } }),
    reminder(4, { type: 'lease_reminder', title: 'Договір', body: null, data: {
      property_id: PROPERTIES[1].id, property_name: 'Склад на Виставковій 14, корпус Б, другий поверх',
      tenant_name: 'Товариство з обмеженою відповідальністю «Альтаїр-Девелопмент»', lease_end_date: ago(-25).slice(0, 10) } }),
  ]))
  await page.route('**/rest/v1/rent_payments**', (r) => json(r, [{
    property_id: PROPERTIES[0].id, due_day: 1, created_at: ago(40),
    property: { ...PROPERTIES[0], status: 'occupied', lease_start_date: null },
  }]))
  await page.route('**/rest/v1/property_views**', (r) => json(r, [
    { ...viewOf(1), viewer_id: 'v-realtor', viewer_name: 'Олена Рієлтор', created_at: ago(0) },
    { ...viewOf('db'), viewer_id: 'v-realtor', viewer_name: 'Олена Рієлтор', created_at: ago(1) },
    { ...viewOf(2), viewer_id: null, viewer_name: 'Веб-перегляд', created_at: ago(2) },
  ]))
}

const FOLDERS = [{
  id: '40000000-0000-0000-0000-0000000000a1', db_id: DB_ID, owner_id: OWNER.id,
  name: 'Перший поверх', sort_order: 100, created_at: NOW, updated_at: NOW,
}]

/**
 * ФОТО. Усі фікстури обходу тримали `property_photos` порожнім, тож герой
 * картки З ФОТО (зі скримом `.obj-hero::after`), галерея і черга завантаження
 * не міряв ЖОДЕН гард якості — вимірювався лише порожній варіант з орбом.
 * 1×1 PNG: важить нічого, а для геометрії й контрасту зміст кадру не потрібен.
 */
const PNG_1PX = 'data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg=='

function photoRows(propertyId: string, n = 3) {
  return Array.from({ length: n }, (_, i) => ({
    id: `60000000-0000-0000-0000-00000000000${i + 1}`,
    property_id: propertyId, owner_id: OWNER.id,
    storage_path: `${propertyId}/170000000${i}_abc.png`,
    url: PNG_1PX, sort_order: i, created_at: NOW,
  }))
}

/** Ті самі рядки у формі, в якій їх чекає екран деталей (вкладені `photos`). */
async function withPhotos(page: Page) {
  const rows = photoRows(PROPERTIES[0].id)
  await page.route('**/rest/v1/property_photos**', (r) => json(r, rows))
  await page.route('**/rest/v1/properties**', (r) => {
    const accept = r.request().headers()['accept'] ?? ''
    const withPh = PROPERTIES.map((pr) =>
      pr.id === PROPERTIES[0].id ? { ...pr, photos: rows } : pr)
    if (accept.includes('object')) {
      const m = r.request().url().match(/id=eq\.([0-9a-f-]+)/)
      return json(r, withPh.find((pr) => pr.id === m?.[1]) ?? withPh[0])
    }
    return json(r, withPh)
  })
}

/** Один PDF у файлах першого обʼєкта + підписане посилання для перегляду. */
async function withFiles(page: Page) {
  await page.route('**/rest/v1/property_files**', (r) => json(r, [{
    id: '80000000-0000-0000-0000-000000000001', property_id: PROPERTIES[0].id, owner_id: OWNER.id,
    file_name: 'Договір оренди.pdf', storage_path: `${PROPERTIES[0].id}/1700000000_a.pdf`,
    mime_type: 'application/pdf', file_size: 120_000, created_at: NOW,
  }]))
  await page.route('**/storage/v1/object/sign/**', (r) =>
    json(r, { signedURL: '/object/sign/property-files/a.pdf?token=t' }))
}

/** Порожні таблиці, які тягне майже кожен екран. */
async function emptyTables(page: Page, names: string[]) {
  for (const t of names) await page.route(`**/rest/v1/${t}**`, (r) => json(r, []))
}

// ── Власник ───────────────────────────────────────────────────────────────────

export async function ownerFixtures(page: Page, platform?: string) {
  await setupApp(page, { user: OWNER, platform })
  await seedSession(page, OWNER as unknown as Record<string, unknown>)
  await page.route('**/rest/v1/databases**', (r) =>
    json(r, (r.request().headers()['accept'] ?? '').includes('object') ? DB : [DB]))
  await page.route('**/rest/v1/properties**', (r) => {
    const accept = r.request().headers()['accept'] ?? ''
    if (accept.includes('object')) {
      const m = r.request().url().match(/id=eq\.([0-9a-f-]+)/)
      return json(r, PROPERTIES.find((p) => p.id === m?.[1]) ?? PROPERTIES[0])
    }
    return json(r, PROPERTIES)
  })
  await page.route('**/rest/v1/users**', (r) =>
    json(r, (r.request().headers()['accept'] ?? '').includes('object') ? OWNER : [OWNER]))
  await page.route('**/rest/v1/property_folders**', (r) => json(r, FOLDERS))
  await page.route('**/rest/v1/guest_links**', (r) => json(r, [{
    id: '30000000-0000-0000-0000-000000000001', owner_id: OWNER.id, property_id: null,
    db_id: DB_ID, invite_token: 'cc00112233445566778899aa', label: 'Орендар А',
    guest_user_id: null, status: 'pending', claimed_at: null, created_at: NOW,
  }]))
  await page.route('**/rest/v1/db_members**', (r) => {
    // Перший запит `useDatabases` іде по user_id — це ВЛАСНІ членства, не члени бази.
    if (r.request().url().includes('user_id=eq.')) return json(r, [])
    return json(r, [{
      id: '40000000-0000-0000-0000-000000000001', db_id: DB_ID,
      user_id: '00000000-0000-0000-0000-000000000077', role: 'editor',
      invite_token: 'dd00112233445566778899', label: 'Менеджер',
      member_name: 'Оля Петренко', status: 'active', claimed_at: NOW, created_at: NOW,
    }])
  })
  await page.route('**/rest/v1/rpc/manage_share', (r) =>
    json(r, [{ share_token: DB.share_token, share_expires_at: null, error: null }]))
  await emptyTables(page, ['property_files', 'property_photos', 'rent_payments',
    'rent_payment_records', 'property_views', 'notifications', 'collections'])
  await page.addInitScript(() =>
    localStorage.setItem('ob_v1', JSON.stringify(['owner-fab', 'obj-fab', 'realtor-qr', 'col-fab'])))
}

/** Список баз — точка входу власника, з якої стартує кожен крок. */
export async function atDbList(page: Page) {
  await page.goto('/')
  await expect(page.getByText('Мої бази')).toBeVisible({ timeout: 20_000 })
}

/**
 * Обʼєкти бази — у вигляді КАРТОК.
 *
 * Нормалізація виду тут обовʼязкова, і це не перестраховка: перемикач
 * «Картки/Компактно» зберігається в localStorage per user+db, тобто крок
 * `db-objects-compact` міняє стан для ВСІХ наступних кроків. Без цього
 * `property-detail` шукав `.obj-card`, якого вже не було, і чекав до самого
 * таймауту тесту.
 */
export async function atDbObjects(page: Page) {
  await atDbList(page)
  await page.getByText('БЦ Рубін').first().click()
  await expect(page.getByText('Всі 3')).toBeVisible({ timeout: 15_000 })
  if (await page.locator('.obj-card').count() === 0) {
    await page.getByLabel('Картки').click()
    await expect(page.locator('.obj-card').first()).toBeVisible({ timeout: 10_000 })
  }
}

/** Пункт меню бази — усі owner-екрани другого рівня відкриваються звідти. */
export async function viaDbMenu(page: Page, item: string, done: RegExp | string) {
  await atDbObjects(page)
  await page.getByLabel('Меню бази').click()
  await expect(page.locator('.modal')).toBeVisible()
  // Шит виїжджає з-під низу (~320мс): тап по пункту під час руху промахується.
  await page.waitForTimeout(420)
  await page.getByText(item, { exact: true }).click()
  await expect(typeof done === 'string' ? page.getByText(done).first() : page.getByText(done).first())
    .toBeVisible({ timeout: 15_000 })
}

/** Пакетна дія — вхід у режим виділення й тап по пілюлі панелі обраних. */
async function viaBatch(page: Page, pill: string, done: RegExp) {
  await atDbObjects(page)
  await page.getByLabel('Меню бази').click()
  await expect(page.locator('.modal')).toBeVisible()
  await page.waitForTimeout(420)
  await page.getByText("Виділити обʼєкти", { exact: true }).click()
  await page.waitForTimeout(400)
  await page.locator('.obj-card, .row').first().click()
  await page.getByRole('button', { name: new RegExp(pill) }).click()
  await expect(page.getByText(done).first()).toBeVisible({ timeout: 15_000 })
}

export const OWNER_SCREENS: ScreenStep[] = [
  { label: 'db-list', go: atDbList },
  { label: 'db-objects', go: atDbObjects },
  {
    label: 'db-objects-compact',
    go: async (page) => {
      await atDbObjects(page)
      await page.getByLabel('Компактно').click()
      await expect(page.locator('.row').first()).toBeVisible({ timeout: 15_000 })
    },
  },
  // ── СТАНИ всередині екранів, а не лише самі екрани (аудит 12/2026) ──────
  // Режим порядку жив у старій мові дизайну (квадратна «Готово», бейджі,
  // сіра колонка стрілок) і цього не бачив ЖОДЕН гард: обхід знав екрани, але
  // не режими, шити й варіанти картки. Кожен такий стан — окремий крок.
  {
    label: 'db-menu',
    go: async (page) => {
      await atDbObjects(page)
      await page.getByLabel('Меню бази').click()
      await expect(page.locator('.modal')).toBeVisible()
      await page.waitForTimeout(450)
    },
  },
  {
    label: 'obj-actions',
    go: async (page) => {
      await atDbObjects(page)
      await page.locator('.obj-more').first().click()
      await expect(page.getByText('Дублювати', { exact: true })).toBeVisible()
      await page.waitForTimeout(450)
    },
  },
  {
    label: 'select-mode',
    go: async (page) => {
      await atDbObjects(page)
      await page.getByLabel('Меню бази').click()
      await expect(page.locator('.modal')).toBeVisible()
      await page.waitForTimeout(450)
      await page.getByText("Виділити обʼєкти", { exact: true }).click()
      await page.waitForTimeout(400)
      await page.locator('.obj-card').first().click()
      await expect(page.locator('.batchbar')).toBeVisible()
    },
  },
  {
    label: 'reorder-mode',
    go: async (page) => {
      await atDbObjects(page)
      await page.getByLabel('Меню бази').click()
      await expect(page.locator('.modal')).toBeVisible()
      await page.waitForTimeout(450)
      await page.getByText('Змінити порядок', { exact: true }).click()
      await expect(page.locator('.reo-row').first()).toBeVisible()
    },
  },
  {
    label: 'property-detail-free',
    go: async (page) => {
      await atDbObjects(page)
      await page.locator('.obj-card').filter({ hasText: 'Офіс 102' }).locator('.obj-t').click()
      await expect(page.getByRole('button', { name: /Здати в оренду/ })).toBeVisible({ timeout: 15_000 })
    },
  },
  {
    label: 'property-detail-sale',
    go: async (page) => {
      await atDbObjects(page)
      await page.locator('.obj-card').filter({ hasText: 'Офіс 103' }).locator('.obj-t').click()
      await expect(page.getByText('Ціна продажу')).toBeVisible({ timeout: 15_000 })
    },
  },
  {
    label: 'property-detail',
    go: async (page) => {
      await atDbObjects(page)
      await page.locator('.obj-card').first().locator('.obj-t').click()
      await expect(page.getByRole('button', { name: /Звільнити/ })).toBeVisible({ timeout: 15_000 })
    },
  },
  {
    label: 'property-form-new',
    go: async (page) => {
      await atDbObjects(page)
      await page.getByLabel("Додати обʼєкт").click()
      await expect(page.getByText("Новий обʼєкт")).toBeVisible({ timeout: 15_000 })
    },
  },
  {
    // РЕЖИМ РЕДАГУВАННЯ — окремий крок, бо це інший СТАН рендера, а не той
    // самий екран: тут є секція орендаря з власними полями й датами договору,
    // яких у режимі створення немає в DOM узагалі. Доти жоден гард якості
    // (contrast, devices, screen-text-fit, design-system-runtime) сюди не
    // заходив — кадр у screenshots був, а замірів не робив НІХТО.
    label: 'property-form-edit',
    go: async (page) => {
      await atDbObjects(page)
      await page.locator('.obj-card').first().locator('.obj-more').click()
      await expect(page.locator('.modal')).toBeVisible({ timeout: 15_000 })
      await page.getByText('Редагувати', { exact: true }).click()
      await expect(page.getByText('Редагування')).toBeVisible({ timeout: 15_000 })
    },
  },
  {
    label: 'create-db',
    go: async (page) => {
      await atDbList(page)
      await page.getByLabel('Створити базу').click()
      await expect(page.getByText('Нова база')).toBeVisible({ timeout: 15_000 })
    },
  },
  {
    label: 'sharing-analytics',
    go: (page) => viaDbMenu(page, 'Аналітика і поширення', /Аналітика|Поділитись/),
  },
  {
    label: 'payment-calendar',
    go: (page) => viaDbMenu(page, 'Календар платежів', /Календар платежів|Платежі —/),
  },
  {
    // Повноекранний маршрут із фази 2 переробки модалок. Без розкладу в
    // фікстурах календар малює блок «Немає розкладу» з кнопкою «Налаштувати».
    label: 'payment-schedule',
    go: async (page) => {
      await viaDbMenu(page, 'Календар платежів', /Календар платежів|Платежі —/)
      await page.getByRole('button', { name: /Налаштувати/ }).first().click()
      await expect(page.getByText('Налаштувати розклад')).toBeVisible({ timeout: 15_000 })
    },
  },
  {
    // Той самий маршрут, але екран підтвердження платежу — а він досяжний
    // ЛИШЕ коли розклад уже є, інакше в календарі немає жодного платіжного
    // рядка. Тому крок підміняє `rent_payments` ЛОКАЛЬНО: спільні фікстури
    // лишаються порожніми, щоб `payment-calendar` вище міряв свій звичайний
    // стан (Playwright бере обробник, зареєстрований ОСТАННІМ).
    label: 'payment-confirm',
    go: async (page) => {
      await page.route('**/rest/v1/rent_payments**', (r) => {
        const row = {
          id: '60000000-0000-0000-0000-000000000001',
          property_id: PROPERTIES[0].id, owner_id: OWNER.id,
          due_day: 5, notify_days_before: 3, is_active: true,
          created_at: NOW, updated_at: NOW,
        }
        return json(r, (r.request().headers()['accept'] ?? '').includes('object') ? row : [row])
      })
      await viaDbMenu(page, 'Календар платежів', /Календар платежів|Платежі —/)
      await page.getByRole('button', { name: /Отримано/ }).first().click()
      await expect(page.getByText('Підтвердити платіж')).toBeVisible({ timeout: 15_000 })
    },
  },
  {
    label: 'manage-guests',
    go: (page) => viaDbMenu(page, 'Управління гостями', /Гості|Запросити/),
  },
  {
    // Фаза 3: InviteSheet став повноекранним маршрутом. Два кроки одного
    // екрана — форма і показ готового лінка — це РІЗНІ стани рендера, тож
    // міряються обидва.
    label: 'create-invite',
    go: async (page) => {
      await viaDbMenu(page, 'Управління гостями', /Гості|Запросити/)
      await page.getByLabel('Запросити гостя').click()
      await expect(page.getByText('Запросити гостя')).toBeVisible({ timeout: 15_000 })
    },
  },
  {
    label: 'create-invite-created',
    go: async (page) => {
      // POST мусить віддати ОБʼЄКТ: код читає `.select('invite_token').single()`.
      await page.route('**/rest/v1/guest_links**', (r) => {
        if (r.request().method() === 'POST') {
          return json(r, { invite_token: 'ee00112233445566778899bb' })
        }
        return json(r, [])
      })
      await viaDbMenu(page, 'Управління гостями', /Гості|Запросити/)
      await page.getByLabel('Запросити гостя').click()
      await expect(page.getByText('Запросити гостя')).toBeVisible({ timeout: 15_000 })
      await page.getByRole('button', { name: 'Створити' }).click()
      await expect(page.getByText('Посилання створено!')).toBeVisible({ timeout: 15_000 })
    },
  },
  {
    // Оренда — фаза 5. Вхід із картки вільного обʼєкта через плаваючу дію.
    label: 'rent-property',
    go: async (page) => {
      await atDbObjects(page)
      await page.locator('.obj-t').filter({ hasText: 'Офіс 102' }).first().click()
      await expect(page.getByText(/Здати в оренду/).first()).toBeVisible({ timeout: 15_000 })
      await page.getByRole('button', { name: 'Здати в оренду' }).first().click()
      await expect(page.getByLabel('Орендар')).toBeVisible({ timeout: 15_000 })
    },
  },
  {
    // Архів оренд (067). Крок підміняє `tenancies` ЛОКАЛЬНО: спільні фікстури
    // лишаються порожніми, тож інші кроки не бачать цих рядків, а тут екран
    // міряється ЗІ ВМІСТОМ — порожній стан має свої чотири текстові блоки й
    // не показав би ані карток, ані сум (Playwright бере обробник,
    // зареєстрований ОСТАННІМ).
    label: 'tenancy-archive',
    go: async (page) => {
      await page.route('**/rest/v1/tenancies**', (r) => json(r, [
        {
          id: '70000000-0000-0000-0000-000000000001',
          owner_id: OWNER.id, db_id: DB_ID, property_id: PROPERTIES[0].id,
          property_name: 'Офіс 101', tenant_name: 'ТОВ «Альфа Трейд»',
          landlord_name: 'ФОП Коваленко', rent_rate: 18, rent_type: 'per_m2',
          utilities_rate: 2.5, area_basis: 'total', area_useful: 45, area_total: 52,
          currency: 'USD', lease_start_date: '2025-01-10', lease_end_date: '2026-01-10',
          started_at: '2025-01-10T10:00:00.000Z', ended_at: null,
          created_at: NOW, updated_at: NOW,
        },
        {
          id: '70000000-0000-0000-0000-000000000002',
          owner_id: OWNER.id, db_id: DB_ID, property_id: PROPERTIES[1].id,
          property_name: 'Офіс 102', tenant_name: 'Іваненко Олена',
          landlord_name: null, rent_rate: 1200, rent_type: 'fixed',
          utilities_rate: null, area_basis: 'useful', area_useful: 45, area_total: 52,
          currency: 'USD', lease_start_date: null, lease_end_date: null,
          started_at: '2024-03-01T10:00:00.000Z', ended_at: '2024-11-20T10:00:00.000Z',
          created_at: NOW, updated_at: NOW,
        },
      ]))
      await viaDbMenu(page, 'Архів оренд', /Архів оренд/)
      await expect(page.getByText('ТОВ «Альфа Трейд»')).toBeVisible({ timeout: 15_000 })
    },
  },
  { label: 'folder-manage', go: (page) => viaDbMenu(page, 'Папки', /Групуйте|Додати папку/) },
  {
    // Пакетні пікери — окремі екрани з фази 4. Вхід лише через режим виділення,
    // тож крок відтворює його цілком: меню → «Виділити обʼєкти» → тап по картці.
    label: 'folder-picker',
    go: (page) => viaBatch(page, 'У папку', /Оберіть папку|Створити й перемістити/),
  },
  {
    label: 'db-picker',
    go: (page) => viaBatch(page, 'В базу', /буде переміщено|Створити й перенести/),
  },
  { label: 'team', go: (page) => viaDbMenu(page, 'Команда', /Команда|Запросити/) },
  { label: 'export', go: (page) => viaDbMenu(page, 'Експорт', /Формат файлу|Завантажити/) },
  // Імпорт має ДВА стани, але в обхід іде перший (вибір файлу): другий
  // потребує реального файлу, тобто це вже сценарій, а не прохід екранами —
  // він покритий `import-csv.spec.ts`.
  { label: 'import-objects', go: (page) => viaDbMenu(page, 'Імпорт із CSV', 'Обрати файл') },
  {
    label: 'notifications',
    go: async (page) => {
      await atDbList(page)
      await page.locator('.tabbar [aria-label="Сповіщення"]').click()
      await expect(page.locator('.hdr-t')).toHaveText(/^(Сповіщення|Notifications)/, { timeout: 15_000 })
    },
  },
  {
    // Другий СТАН того самого екрана: блок «Хто переглядав» малюється лише за
    // наявності іменованих глядачів, тож у спільній фікстурі (нуль переглядів)
    // його не міряв би ніхто — рівно та прогалина, через яку список переглядів
    // в аналітиці роками лишався поза WCAG-заміром.
    //
    // Крок ОСТАННІЙ у групі: підміна `property_views` живе на сторінці до
    // кінця прогону, тож вище вона забрала б у кроку `notifications` його
    // порожній стан.
    label: 'notifications-viewers',
    go: async (page) => {
      await page.route('**/rest/v1/property_views**', (r) => json(r, [
        { ...viewOf(1), viewer_id: 'v-realtor', viewer_name: 'Олена Рієлтор', created_at: NOW },
        { ...viewOf(2), viewer_id: 'v-realtor', viewer_name: 'Олена Рієлтор', created_at: NOW },
        { ...viewOf('db'), viewer_id: 'v-editor', viewer_name: 'Оля Редактор', created_at: NOW },
      ]))
      await atDbList(page)
      await page.locator('.tabbar [aria-label="Сповіщення"]').click()
      await expect(page.getByText('Хто переглядав')).toBeVisible({ timeout: 15_000 })
    },
  },
  {
    // ЗАПОВНЕНИЙ екран: борг, строк договору, перегляди й самі рядки з хрестиком. Доти обхід знав лише порожній стан
    // і самих глядачів, тож рядок сповіщення — головне на цьому екрані — не міряв жоден гард.
    label: 'notifications-filled',
    go: async (page) => {
      await filledNotifications(page)
      await atDbList(page)
      await page.locator('.tabbar [aria-label="Сповіщення"]').click()
      await expect(page.locator('.notif-del').first()).toBeVisible({ timeout: 15_000 })
    },
  },
  {
    label: 'notifications-viewer-sheet',
    go: async (page) => {
      await filledNotifications(page)
      await atDbList(page)
      await page.locator('.tabbar [aria-label="Сповіщення"]').click()
      await page.locator('.notif-i', { hasText: 'Олена Рієлтор' }).click({ timeout: 15_000 })
      await expect(page.locator('.modal .sheet-row').first()).toBeVisible({ timeout: 15_000 })
      await page.waitForTimeout(450)
    },
  },
  {
    label: 'profile',
    go: async (page) => {
      await atDbList(page)
      await page.locator('.tabbar [aria-label="Профіль"]').click()
      await expect(page.getByText('Налаштування')).toBeVisible({ timeout: 15_000 })
    },
  },
  {
    // Видалення акаунта — фаза 5, останній шит, що став екраном. Вхід лише з
    // Профілю, тож крок повторює його шлях і йде на крок глибше.
    label: 'delete-account',
    go: async (page) => {
      await atDbList(page)
      await page.locator('.tabbar [aria-label="Профіль"]').click()
      await expect(page.getByText('Налаштування')).toBeVisible({ timeout: 15_000 })
      await page.locator('.del-acc').click()
      await expect(page.getByLabel('Підтвердження видалення')).toBeVisible({ timeout: 15_000 })
    },
  },
  {
    // «Написати нам» (083) — форма з полем; вхід лише з Профілю.
    label: 'feedback',
    go: async (page) => {
      await atDbList(page)
      await page.locator('.tabbar [aria-label="Профіль"]').click()
      await expect(page.getByText('Налаштування')).toBeVisible({ timeout: 15_000 })
      await page.getByRole('button', { name: 'Написати нам' }).click()
      await expect(page.getByLabel('Ваше повідомлення')).toBeVisible({ timeout: 15_000 })
    },
  },
  {
    // Форма РЕДАГУВАННЯ бази — вхід лише з меню обʼєктів. Була поза обходом,
    // хоч це форма з полями: ані контрасту, ані обрізаного тексту, ані пʼятьох
    // ширин на ній не міряв ніхто.
    label: 'edit-db',
    go: async (page) => {
      await atDbObjects(page)
      await page.locator('.hdr-a').first().click()
      await page.getByText('Редагувати базу').click()
      await expect(page.getByLabel('Назва бази')).toBeVisible({ timeout: 15_000 })
    },
  },
  {
    // Герой картки З ФОТО — ІНШИЙ стан рендера, ніж порожній орб: зʼявляється
    // скрим `.obj-hero::after`, а на ньому лежать бейдж і назва. Саме заради
    // їхньої читабельності скрим і існує, і саме його ніхто не міряв.
    label: 'property-detail-photo',
    go: async (page) => {
      await withPhotos(page)
      await atDbObjects(page)
      await page.locator('.obj-card').first().locator('.obj-t').click()
      await expect(page.getByRole('button', { name: /Звільнити/ })).toBeVisible({ timeout: 15_000 })
    },
  },
  {
    label: 'photo-gallery',
    go: async (page) => {
      await withPhotos(page)
      await atDbObjects(page)
      await page.locator('.obj-card').first().locator('.obj-t').click()
      await expect(page.getByRole('button', { name: /Звільнити/ })).toBeVisible({ timeout: 15_000 })
      await page.locator('.obj-hero').click()
      await expect(page.getByRole('button', { name: 'Поділитись фото' }))
        .toBeVisible({ timeout: 15_000 })
    },
  },
  {
    // Черга завантаження. Щоб екран не зник, storage-запит ТРИМАЄТЬСЯ: інакше
    // черга добігає і `back()` через 1.5с забирає екран з-під заміру.
    label: 'photo-upload',
    go: async (page) => {
      await withPhotos(page)
      await page.route('**/storage/v1/object/photos/**', () => { /* висить навмисно */ })
      await atDbObjects(page)
      await page.locator('.obj-card').first().locator('.obj-t').click()
      await expect(page.getByRole('button', { name: /Звільнити/ })).toBeVisible({ timeout: 15_000 })
      await page.locator('input[type="file"][accept="image/*"]').setInputFiles([{
        name: 'a.png', mimeType: 'image/png',
        buffer: Buffer.from(PNG_1PX.split(',')[1], 'base64'),
      }])
      await expect(page.getByText('Завантаження фото')).toBeVisible({ timeout: 15_000 })
    },
  },
  {
    // Секція «Інші доступи» — доступ, який людина МАЄ, але її роль на домашньому
    // не показує (тут: власник, що підписаний на чужу базу і сам гість на
    // обʼєкті). Без неї deep link приводив туди рівно один раз, і шлях назад
    // зникав. Інший СТАН рендера «Моїх баз», а отже окремий крок.
    //
    // Підміна ВУЗЬКА: лише запити з фільтром самої секції, решту пропускає
    // `fallback()` до спільних фікстур — інакше `manage-guests` і `team`
    // поїхали б разом із нею.
    label: 'db-list-other-access',
    go: async (page) => {
      const SUB_DB = { ...DB, id: '10000000-0000-0000-0000-000000000003', owner_id: OTHER_OWNER, name: 'БЦ Колеги', color: 'green' }
      await page.route('**/rest/v1/realtor_subscriptions**', (r) => json(r, [{
        id: '30000000-0000-0000-0000-000000000005', realtor_id: OWNER.id, db_id: SUB_DB.id,
        created_at: NOW, database: SUB_DB,
      }]))
      await page.route('**/rest/v1/guest_links**', (r) => {
        if (!r.request().url().includes('guest_user_id=eq.')) return r.fallback()
        return json(r, [{
          id: '30000000-0000-0000-0000-000000000006', property_id: PROPERTIES[0].id, db_id: null,
          label: 'Склад на Подолі', status: 'active', owner_id: OTHER_OWNER, guest_user_id: OWNER.id,
          property: { ...PROPERTIES[0], name: 'Склад 7' }, database: null,
        }])
      })
      await atDbList(page)
      const section = page.getByRole('region', { name: 'Інші доступи' })
      await expect(section.getByText('Склад 7')).toBeVisible({ timeout: 15_000 })
      // Секція стоїть під списком баз, тобто на першому кадрі — під плаваючою
      // «Створити базу». Це «ще не доскролено», а не вкрадений тап, тож міряємо
      // те, що бачить людина, яка до секції догорнула.
      await page.locator('.body').evaluate((b) => { b.scrollTop = b.scrollHeight })
      await page.waitForTimeout(400)
    },
  },
  {
    // ПЛАТІЖНІ КАРТКИ. Крок `payment-calendar` вище міряє календар БЕЗ розкладу
    // (блок «Немає розкладу»), тобто саме те, заради чого екран існує, —
    // картки платежів із діями, борг, сплачений платіж із кнопкою скасування —
    // не міряв ЖОДЕН гард контрасту, зони дотику, ширин чи обрізаного тексту.
    // Дати рахуються від СПРАВЖНЬОГО сьогодні: обхід годинника не морозить, а
    // календар будує місяці від нього (Node і браузер тут ділять один час).
    label: 'payment-calendar-items',
    go: async (page) => {
      await paymentFixtures(page)
      await viaDbMenu(page, 'Календар платежів', /Календар платежів|Платежі —/)
      await expect(page.locator('.over', { hasText: 'Заборгованість' })).toBeVisible({ timeout: 15_000 })
    },
  },
  {
    // Архів — інший СТАН рендера того самого екрана, і в ньому власні дії
    // (редагувати й скасувати платіж), яких на вкладці «Поточні» може не бути.
    label: 'payment-calendar-archive',
    go: async (page) => {
      await paymentFixtures(page)
      await viaDbMenu(page, 'Календар платежів', /Календар платежів|Платежі —/)
      await page.locator('.seg-b', { hasText: 'Архів' }).click()
      await expect(page.getByText('Всього отримано за весь час')).toBeVisible({ timeout: 15_000 })
    },
  },
  {
    // ДОПЛАТА (071) — інший стан форми підтвердження: підсумок «очікується /
    // отримано / залишок», рядки надходжень із кнопкою видалення і підказка
    // про залишок під сумою. Таблицю надходжень харнес за замовчуванням
    // вважає відсутньою (стан проду до 071), тож крок вмикає її сам.
    label: 'payment-confirm-partial',
    go: async (page) => {
      await paymentFixtures(page)
      await page.route('**/rest/v1/rent_payment_parts**', (r) => json(r, [{
        id: '72000000-0000-0000-0000-000000000001', record_id: PARTIAL_RECORD_ID,
        amount: 1000, paid_at: `${monthDay(-1, 6)}T10:00:00.000Z`, notes: 'Готівка', created_at: NOW,
      }]))
      await viaDbMenu(page, 'Календар платежів', /Календар платежів|Платежі —/)
      await page.getByRole('button', { name: /Доплата/ }).first().click()
      await expect(page.getByLabel('Підсумок платежу')).toBeVisible({ timeout: 15_000 })
      // Менша сума — щоб на екрані була й підказка «залишиться …»: її колір
      // теж треба міряти. Без фокуса — див. пастку `kbFallback` у docs/history/modal-era-keyboard.md.
      const amount = page.getByLabel('Сума отриманого платежу')
      await amount.fill('500')
      await amount.blur()
      await expect(page.locator('.pay-hint')).toBeVisible()
    },
  },
  {
    // СУМА ЗА ПЕРІОД і АВТОР надходження (072/073) — ще один стан форми:
    // клітинка «Очікується» стає кнопкою, а надходження, вписане редактором,
    // несе його імʼя. Обидві таблиці харнес вважає відсутніми (стан проду до
    // накату), тож крок вмикає їх сам.
    label: 'payment-confirm-due',
    go: async (page) => {
      await paymentFixtures(page)
      await page.route('**/rest/v1/rent_payment_parts**', (r) => json(r, [{
        id: '72000000-0000-0000-0000-000000000001', record_id: PARTIAL_RECORD_ID,
        amount: 1000, paid_at: `${monthDay(-1, 6)}T10:00:00.000Z`, notes: 'Готівка', created_at: NOW,
        created_by: '00000000-0000-0000-0000-0000000000e1', created_by_name: 'Оля Редакторка',
      }]))
      await page.route('**/rest/v1/property_rent_terms**', (r) => json(r, []))
      await viaDbMenu(page, 'Календар платежів', /Календар платежів|Платежі —/)
      await page.getByRole('button', { name: /Доплата/ }).first().click()
      await expect(page.getByRole('button', { name: /Змінити суму за період/ })).toBeVisible({ timeout: 15_000 })
      await expect(page.locator('.part-who')).toContainText('Оля Редакторка')
    },
  },
  {
    // Сам екран суми за період; менша за отримане сума показує наслідок
    // («період стане оплаченим») — його колір теж треба міряти.
    label: 'payment-due',
    go: async (page) => {
      await paymentFixtures(page)
      await page.route('**/rest/v1/rent_payment_parts**', (r) => json(r, []))
      await page.route('**/rest/v1/property_rent_terms**', (r) => json(r, []))
      await viaDbMenu(page, 'Календар платежів', /Календар платежів|Платежі —/)
      await page.getByRole('button', { name: /Доплата/ }).first().click()
      await page.getByRole('button', { name: /Змінити суму за період/ }).click({ timeout: 15_000 })
      const field = page.getByLabel('Сума до сплати за період')
      await expect(field).toBeVisible({ timeout: 15_000 })
      await field.fill('900')
      await field.blur()
      await expect(page.locator('.pay-hint')).toBeVisible()
    },
  },
  {
    // ЖУРНАЛ ЗМІН (073) — зі вмістом: порожній стан не показав би ані рядків
    // подій, ані груп днів. Час — від справжнього сьогодні (обхід годинника
    // не морозить), тож групи «Сьогодні» і «Вчора» існують завжди.
    label: 'db-activity',
    go: async (page) => {
      const at = (hoursAgo: number) => new Date(Date.now() - hoursAgo * 3_600_000).toISOString()
      const ev = (i: number, kind: string, details: Record<string, unknown>, hoursAgo: number, actor: string | null, actorName: string | null) => ({
        id: `75000000-0000-0000-0000-00000000000${i}`, db_id: DB_ID, property_id: PROPERTIES[0].id,
        property_name: 'Офіс 101', actor_id: actor, actor_name: actorName, kind, details, created_at: at(hoursAgo),
      })
      await page.route('**/rest/v1/db_activity**', (r) => json(r, [
        ev(1, 'payment_received', { due_date: monthDay(-1, 5), amount: 1000 }, 1, '00000000-0000-0000-0000-0000000000e1', 'Оля Редакторка'),
        ev(2, 'terms_changed', { from: { rent_rate: 16, rent_type: 'per_m2' }, to: { rent_rate: 18, rent_type: 'per_m2' } }, 2, OWNER.id, 'Микола'),
        ev(3, 'property_rented', { tenant: 'ТОВ «Альфа Трейд»' }, 30, '00000000-0000-0000-0000-0000000000e1', 'Оля Редакторка'),
        ev(4, 'file_deleted', { name: 'Договір оренди 2025.pdf' }, 31, OWNER.id, 'Микола'),
      ]))
      await viaDbMenu(page, 'Журнал змін', /Журнал змін/)
      await expect(page.locator('.act-row').first()).toBeVisible({ timeout: 15_000 })
    },
  },
  {
    // ФОРМА З ВІДНОВЛЕНОЮ ЧЕРНЕТКОЮ — інший стан рендера: над полями стоїть
    // рядок «Чернетку відновлено» з дією «Очистити», і він зсуває всю форму
    // вниз, тобто в світлішу частину градієнта. Доти це був тост, що 5с
    // накривав поле назви (тап по назві стирав чернетку). Крок передостанній:
    // чернетка лишається в сховищі, тож форма, відкрита пізніше, малювала б і
    // цей рядок — а після `empty-state` бази вже немає.
    label: 'property-form-draft',
    go: async (page) => {
      await atDbObjects(page)
      await page.evaluate((k) => localStorage.setItem(k, JSON.stringify({ name: 'Офіс 205', floor: '2' })),
        `draft_v1:${OWNER.id}:prop-new:${DB_ID}`)
      await page.getByLabel('Додати обʼєкт').click()
      await expect(page.getByText('Чернетку відновлено')).toBeVisible({ timeout: 15_000 })
    },
  },
  {
    // ФАЙЛИ ОБʼЄКТА. Усі фікстури тримали `property_files` порожнім, тож рядок
    // файлу (іконкові «переглянути»/«видалити») не міряв жоден гард — і обидві
    // кнопки були БЕЗ доступної назви, із зоною дотику 32px (12/2026).
    label: 'property-files',
    go: async (page) => {
      await withFiles(page)
      await atDbObjects(page)
      await page.locator('.obj-card').first().locator('.obj-t').click()
      const row = page.locator('.ps-file').first()
      await row.scrollIntoViewIfNeeded()
      await expect(row).toContainText('Договір оренди.pdf', { timeout: 15_000 })
    },
  },
  {
    // Перегляд документа — портал поверх екрана; до 12/2026 його не відкривав
    // ЖОДЕН тест, тож врізи Telegram і семантику діалогу ніхто не перевіряв.
    label: 'file-preview',
    go: async (page) => {
      await withFiles(page)
      await atDbObjects(page)
      await page.locator('.obj-card').first().locator('.obj-t').click()
      await page.getByRole('button', { name: 'Переглянути «Договір оренди.pdf»' }).click()
      await expect(page.getByRole('dialog', { name: 'Договір оренди.pdf' })).toBeVisible({ timeout: 15_000 })
      // Чекаємо кінця появи (fpmSlideUp .22s): посеред неї фон напівпрозорий.
      await page.waitForTimeout(400)
    },
  },
  {
    // Екран ЗБОЮ (ErrorBoundary) зʼявляється лише на винятку в рендері, тож жоден
    // обхід його не бачив — і він роками жив поза системою: суцільний фон,
    // радіус 14, власний градієнт кнопки. Битий рядок (назва-обʼєкт) — найпростіший
    // детермінований виняток рендера.
    label: 'error-boundary',
    go: async (page) => {
      await page.route('**/rest/v1/properties**', (r) => json(r, [prop(1, { name: { broken: true } })]))
      await atDbList(page)
      await page.getByText('БЦ Рубін').first().click()
      await expect(page.getByText('Щось пішло не так')).toBeVisible({ timeout: 15_000 })
    },
  },
  {
    // ПЕРШИЙ екран нового власника, і доти поза обходом. Крок ОСТАННІЙ у групі
    // свідомо: він підміняє `databases` порожнім списком, а роути живуть на
    // сторінці до кінця прогону — вище він забрав би дані в усіх сусідів.
    label: 'empty-state',
    go: async (page) => {
      await page.route('**/rest/v1/databases**', (r) => json(r, []))
      // Новий власник НЕ має нічого — і чужих доступів теж: підміни кроку
      // `db-list-other-access` живуть на сторінці далі й інакше домалювали б
      // сюди секцію «Інші доступи».
      await page.route('**/rest/v1/realtor_subscriptions**', (r) => json(r, []))
      await page.route('**/rest/v1/guest_links**', (r) =>
        r.request().url().includes('guest_user_id=eq.') ? json(r, []) : r.fallback())
      await page.goto('/')
      await expect(page.getByText(/Створити.*базу/).first()).toBeVisible({ timeout: 20_000 })
    },
  },
]

// ── Рієлтор ───────────────────────────────────────────────────────────────────

export const REALTOR: HarnessUser = { ...DEFAULT_USER, role: 'realtor', first_name: 'Олена' }
const COL_ID = '70000000-0000-0000-0000-000000000001'

export async function realtorFixtures(page: Page, platform?: string) {
  const RDB = { ...DB, owner_id: OTHER_OWNER }
  await setupApp(page, { user: REALTOR, platform })
  await seedSession(page, REALTOR as unknown as Record<string, unknown>)
  await page.route('**/rest/v1/realtor_subscriptions**', (r) => json(r, [{
    id: '30000000-0000-0000-0000-000000000009', realtor_id: REALTOR.id,
    db_id: DB_ID, created_at: NOW, database: RDB,
  }]))
  await page.route('**/rest/v1/databases**', (r) =>
    json(r, (r.request().headers()['accept'] ?? '').includes('object') ? RDB : [RDB]))
  await page.route('**/rest/v1/properties**', (r) =>
    json(r, (r.request().headers()['accept'] ?? '').includes('object') ? PROPERTIES[0] : PROPERTIES))
  await emptyTables(page, ['collections', 'collection_properties', 'db_members',
    'property_folders', 'property_photos', 'property_views', 'notifications',
    'rent_payments', 'rent_payment_records', 'property_files'])
  await page.addInitScript(() =>
    localStorage.setItem('ob_v1', JSON.stringify(['owner-fab', 'obj-fab', 'realtor-qr', 'col-fab'])))
}

async function atRealtorHome(page: Page) {
  await page.goto('/')
  await expect(page.getByText('Робочі бази')).toBeVisible({ timeout: 20_000 })
}

export const REALTOR_SCREENS: ScreenStep[] = [
  { label: 'realtor-dashboard', go: atRealtorHome },
  {
    label: 'realtor-database',
    go: async (page) => {
      await atRealtorHome(page)
      await page.getByText('БЦ Рубін').first().click()
      await expect(page.getByText(/Всі \d/).first()).toBeVisible({ timeout: 15_000 })
    },
  },
  {
    label: 'qr-scanner',
    go: async (page) => {
      await atRealtorHome(page)
      await page.getByRole('button', { name: 'Додати базу за QR' }).click()
      await expect(page.getByText('Відскануйте QR-код')).toBeVisible({ timeout: 15_000 })
    },
  },
  {
    label: 'collections',
    go: async (page) => {
      await atRealtorHome(page)
      await page.locator('.tabbar [aria-label="Підбірки"]').click()
      // Шапка, а не текст десь на екрані: загальне слово могло б збігтись і на
      // домашньому екрані — так крок `guest-database` проходив, не дійшовши.
      await expect(page.locator('.hdr-t')).toHaveText(/^(Підбірки|Collections)$/, { timeout: 15_000 })
    },
  },
  {
    // Ріелтор: вкладок немає, є лише відкриття його підбірок.
    label: 'realtor-notifications',
    go: async (page) => {
      await page.route('**/rest/v1/property_views**', (r) => json(r, [{
        property: null, database: null, collection: { id: COL_ID, name: 'Для клієнта А', realtor_id: REALTOR.id },
        viewer_id: null, viewer_name: 'Веб-перегляд підбірки', created_at: NOW,
      }]))
      await atRealtorHome(page)
      await page.locator('.tabbar [aria-label="Сповіщення"]').click()
      await expect(page.getByText('Хто переглядав')).toBeVisible({ timeout: 15_000 })
    },
  },
  {
    // Аналітика ПІДБІРКИ — той самий екран, що `sharing-analytics` власника,
    // але інший стан рендера (інша роль, інше джерело даних, інші підписи), а
    // отже окремий крок: розходження між двома станами одного екрана — рівно
    // той дрейф, заради якого обхід і заведено.
    //
    // Крок ОСТАННІЙ у групі свідомо: він підміняє `collections` локально, а
    // роути живуть на сторінці до кінця прогону — стоячи вище, він забрав би
    // у кроку `collections` його порожній стан.
    label: 'collection-analytics',
    go: async (page) => {
      await page.route('**/rest/v1/collections**', (r) => json(r, [{
        id: COL_ID, realtor_id: REALTOR.id, name: 'Для клієнта А', is_draft: false,
        share_token: 'ff00112233445566778899aa', share_expires_at: null,
        created_at: NOW, updated_at: NOW,
      }]))
      await page.route('**/rest/v1/property_views**', (r) => json(r, [
        { id: 'cv1', property_id: null, viewer_id: null, viewer_name: 'Веб-перегляд підбірки', action: 'view', created_at: NOW },
        { id: 'cv2', property_id: null, viewer_id: null, viewer_name: 'Веб-перегляд підбірки', action: 'view', created_at: NOW },
      ]))
      await atRealtorHome(page)
      await page.locator('.tabbar [aria-label="Підбірки"]').click()
      await page.getByText('Для клієнта А').first().click()
      await page.getByText('Аналітика підбірки').click()
      await expect(page.locator('.hdr-t')).toHaveText(/Аналітика підбірки|Collection analytics/, { timeout: 15_000 })
    },
  },
  {
    // Базу, на яку рієлтор був підписаний, у нього забрали (ротація чи
    // відкликання знімають підписку — 069). Доти екран казав «Перевір
    // підключення», тобто відправляв лагодити звʼязок там, де повтор не
    // допоможе ніколи. Інший стан рендера того самого екрана.
    //
    // Відмова лише ОДИНИЧНОГО рядка бази: спискові запити йдуть далі до
    // спільних фікстур, тож сусідні кроки не зачеплені.
    label: 'realtor-database-gone',
    go: async (page) => {
      await page.route('**/rest/v1/databases**', (r) => {
        if (!(r.request().headers()['accept'] ?? '').includes('object')) return r.fallback()
        return r.fulfill({
          status: 406, contentType: 'application/json',
          body: JSON.stringify({ code: 'PGRST116', details: 'The result contains 0 rows', hint: null,
            message: 'JSON object requested, multiple (or no) rows returned' }),
        })
      })
      await atRealtorHome(page)
      await page.getByText('БЦ Рубін').first().click()
      await expect(page.getByText('Доступу до бази більше немає')).toBeVisible({ timeout: 15_000 })
    },
  },
  {
    // ЄДИНА зовнішня поверхня рієлтора: те, що бачить його КЛІЄНТ за лінком.
    // Доти фікстура `col_` у deeplinks мала ПОРОЖНЮ підбірку («0 обʼєктів»),
    // тобто вміст, заради якого екран існує, не рендерився в жодному тесті —
    // рівно той клас, що вже давав дефекти в галереї на `/v`.
    //
    // Крок ОСТАННІЙ у групі: він патчить `start_param` власним init-скриптом,
    // а той лишається на всі наступні `goto`.
    label: 'shared-collection',
    go: async (page) => {
      const row = (n: number, over: Record<string, unknown> = {}) => ({
        collection_name: 'Для клієнта А', owner_currency: 'USD',
        property_id: `20000000-0000-0000-0000-00000000000${n}`,
        property_name: `Офіс ${100 + n}`, property_status: 'free',
        property_floor: String(n + 1), property_area_useful: 45,
        property_area_total: 52, property_area_basis: 'total',
        property_rent_type: 'per_m2', property_rent_rate: 18,
        first_photo: PNG_1PX, ...over,
      })
      // Ланцюг ДВОЕТАПНИЙ: `useDeepLink` спершу резолвить токен у id, і лише
      // потім екран тягне вміст. `realtor_id` мусить бути ЧУЖИЙ — інакше
      // застосунок відкриє власну підбірку в режимі редагування.
      await page.route('**/rest/v1/rpc/lookup_shared_collection', (r) => json(r, [
        { id: COL_ID, realtor_id: OTHER_OWNER },
      ]))
      await page.route('**/rest/v1/rpc/get_public_collection_preview', (r) => json(r, [
        row(1, { property_name: 'Офіс 101 у бізнес-центрі', property_area_useful: 175.8 }),
        row(2),
        row(3, { property_status: 'for_sale', property_rent_rate: null, first_photo: null }),
      ]))
      await page.addInitScript(() => {
        // eslint-disable-next-line @typescript-eslint/no-explicit-any
        const tg = (window as any).Telegram?.WebApp
        if (tg?.initDataUnsafe) tg.initDataUnsafe.start_param = 'col_cc00112233445566778899dd'
      })
      await page.goto('/')
      await expect(page.getByText('Для клієнта А').first()).toBeVisible({ timeout: 20_000 })
    },
  },
  {
    // `prop_` від СТОРОННЬОГО — найчастіший шлях цього лінка (головна кнопка
    // публічної /v). Картка обʼєкта для нього порожня за RLS, тож він бачить
    // оголошення, авторизоване токеном, з контактом власника. Той самий екран,
    // що `shared-collection`, але інший стан рендера: опис і картка власника є
    // лише тут.
    //
    // Крок ОСТАННІЙ: його init-скрипт перекриває `start_param` попереднього, а
    // сам лишається на всі наступні `goto`.
    label: 'shared-property',
    go: async (page) => {
      await page.route('**/rest/v1/rpc/lookup_shared_property', (r) => json(r, [
        { id: PROPERTIES[0].id, db_id: DB_ID },
      ]))
      // Видимість обʼєкта (`maybeSingle` за id): RLS чужого не віддає.
      await page.route('**/rest/v1/properties**', (r) =>
        r.request().url().includes('id=eq.') ? json(r, []) : r.fallback())
      await page.route('**/rest/v1/rpc/get_public_property_preview', (r) => json(r, [{
        property_id: PROPERTIES[0].id, property_name: 'Офіс 101', property_status: 'free',
        property_floor: '2', property_area_useful: 45, property_area_total: 52,
        property_area_basis: 'total', property_rent_type: 'per_m2', property_rent_rate: 18,
        property_sale_price: null, property_description: 'Світлий офіс з вікнами на дві сторони, поруч метро.',
        db_name: 'БЦ Рубін', owner_first_name: 'Микола', owner_last_name: 'К.',
        owner_tg_username: 'mykola', owner_phone: null, owner_currency: 'USD', photos: [PNG_1PX],
        property_utilities: ['electricity', 'water', 'heating'],
      }]))
      await page.addInitScript(() => {
        // eslint-disable-next-line @typescript-eslint/no-explicit-any
        const tg = (window as any).Telegram?.WebApp
        if (tg?.initDataUnsafe) tg.initDataUnsafe.start_param = 'prop_bb0000000000000000000011'
      })
      await page.goto('/')
      await expect(page.getByRole('button', { name: 'Написати' })).toBeVisible({ timeout: 20_000 })
      // Комунікації (081) — той самий рядок, що на /v.
      await expect(page.locator('.shared-utils span')).toHaveCount(3)
    },
  },
  {
    // Превʼю бази за `db_`-лінком для незнайомця БЕЗ сесії — перше, що бачить
    // рієлтор, якому скинули базу. До аудиту станів (12/2026) його не було в
    // обході взагалі: лише один кадр у `screenshots-states`. Тому і стара
    // розмітка карток, і невалідний колір іконки бази в сусідній гілці жили тут
    // непоміченими. Крок знімає кешований профіль: з сесією лінк іде в
    // `useDeepLink` (підписка), а не сюди. ОСТАННІЙ — з тієї ж причини, що й
    // попередній: init-скрипт лишається на всі наступні `goto`.
    label: 'db-preview',
    go: async (page) => {
      const row = {
        db_id: DB_ID, db_name: 'БЦ Рубін', db_type: 'business_center', db_color: 'pink',
        property_floor: '2', owner_currency: 'USD',
        property_area_useful: 45, property_area_total: 52, property_rent_type: 'per_m2',
      }
      await page.route('**/rest/v1/rpc/get_public_db_preview', (r) => json(r, [
        { ...row, property_id: PROPERTIES[0].id, property_name: 'Офіс 101', property_status: 'occupied', property_rent_rate: 18, property_sale_price: null },
        { ...row, property_id: PROPERTIES[1].id, property_name: 'Офіс 102', property_status: 'free', property_rent_rate: 20, property_sale_price: null },
        { ...row, property_id: PROPERTIES[2].id, property_name: 'Офіс 103', property_status: 'for_sale', property_rent_rate: null, property_sale_price: 250000 },
      ]))
      await page.addInitScript(() => {
        // eslint-disable-next-line @typescript-eslint/no-explicit-any
        const tg = (window as any).Telegram?.WebApp
        if (tg?.initDataUnsafe) tg.initDataUnsafe.start_param = 'db_cc00112233445566778899aa'
        localStorage.removeItem('ps_user')
      })
      await page.goto('/')
      await expect(page.getByText('Публічний перегляд')).toBeVisible({ timeout: 20_000 })
      await expect(page.getByText('Офіс 103')).toBeVisible()
      // Обʼєкт на продаж — з ЦІНОЮ продажу, а не без суми (064 її віддає).
      await expect(page.getByText(/\$250[\s,]000/)).toBeVisible()  // en: «$250,000»
    },
  },
]

// ── Гість ─────────────────────────────────────────────────────────────────────

export async function guestFixtures(page: Page, platform?: string) {
  const GUEST = { ...DEFAULT_USER, first_name: 'Гість' } as unknown as HarnessUser
  ;(GUEST as unknown as { role: string }).role = 'guest'
  const PROPERTY = { ...PROPERTIES[0], owner_id: OTHER_OWNER }
  await setupApp(page, { user: GUEST, platform })
  await seedSession(page, GUEST as unknown as Record<string, unknown>)
  await page.route('**/rest/v1/guest_links**', (r) => json(r, [{
    id: '50000000-0000-0000-0000-000000000001', owner_id: PROPERTY.owner_id,
    property_id: PROPERTY.id, db_id: null, invite_token: 'gg000000000000000000001',
    label: 'Мій орендар', guest_user_id: GUEST.id, status: 'active', claimed_at: NOW,
    created_at: NOW, property: PROPERTY, database: null,
  }]))
  await page.route('**/rest/v1/properties**', (r) =>
    // `.single()` детальної чекає ОБʼЄКТ — масив лишає екран на спінері назавжди.
    json(r, (r.request().headers()['accept'] ?? '').includes('object') ? PROPERTY : [PROPERTY]))
  await emptyTables(page, ['property_photos', 'property_files', 'rent_payments',
    'rent_payment_records', 'notifications', 'databases', 'db_members'])
}

export const GUEST_SCREENS: ScreenStep[] = [
  {
    label: 'guest-home',
    go: async (page) => {
      await page.goto('/')
      await expect(page.getByText("Мої обʼєкти")).toBeVisible({ timeout: 20_000 })
    },
  },
  {
    label: 'guest-property',
    go: async (page) => {
      await page.goto('/')
      await expect(page.getByText("Мої обʼєкти")).toBeVisible({ timeout: 20_000 })
      await page.getByText('Офіс 101').first().click()
      await expect(page.getByText('Корисна', { exact: true })).toBeVisible({ timeout: 15_000 })
    },
  },
  {
    // Календар платежів очима гостя: ті самі картки, але БЕЗ дій — вести платежі він не може.
    label: 'guest-payment-calendar',
    go: async (page) => {
      await paymentFixtures(page)
      await page.route('**/rest/v1/notifications**', (r) => json(r, [{
        id: '90000000-0000-0000-0000-000000000001', user_id: DEFAULT_USER.id, type: 'rent_reminder', is_read: true,
        title: 'Платіж', body: null, created_at: NOW,
        data: { property_id: PROPERTIES[0].id, property_name: PROPERTIES[0].name, due_date: '2025-09-05' },
      }]))
      await page.goto('/')
      await expect(page.getByText("Мої обʼєкти")).toBeVisible({ timeout: 20_000 })
      await page.locator('.tabbar [aria-label="Сповіщення"]').click()
      await page.locator('.notif-go').click({ timeout: 15_000 })
      await expect(page.locator('.hdr-t')).toHaveText(/Платежі|Календар платежів|Payment/, { timeout: 15_000 })
    },
  },
  {
    // Гість, якого водночас взяли в КОМАНДУ: база команди стоїть у «Інших
    // доступах», бо таббар гостя веде лише на гостьові обʼєкти. Інший стан
    // рендера домашнього гостя.
    label: 'guest-home-other-access',
    go: async (page) => {
      const TEAM_DB = { ...DB, id: '10000000-0000-0000-0000-000000000004', owner_id: OTHER_OWNER, name: 'БЦ Команди', color: 'green' }
      await page.route('**/rest/v1/db_members**', (r) => json(r, [{ db_id: TEAM_DB.id, database: TEAM_DB }]))
      await page.goto('/')
      await expect(page.getByRole('region', { name: 'Інші доступи' }).getByText('БЦ Команди'))
        .toBeVisible({ timeout: 20_000 })
    },
  },
  {
    // ПЕРША точка контакту запрошеного: екран, де він приймає гостьовий лінк.
    // Досяжний ЛИШЕ через deep link, тож крок патчить `start_param` власним
    // init-скриптом (вони біжать у порядку реєстрації, тож цей перекриває
    // харнесний). Через це крок ОСТАННІЙ у групі: init-скрипт лишається
    // зареєстрованим на всі наступні `goto`, і сусіди поїхали б у цей же екран.
    //
    // Превʼю запрошення показується лише БЕЗ сесії (сплеш, гілка «немає
    // сесії»); з сесією той самий лінк іде в `useDeepLink` і клеймиться одразу.
    // Тож крок знімає кешований профіль, який посадив `guestFixtures`. Доти він
    // цього не робив і чекав на «Офіс 101» — текст, що є і на домашньому
    // екрані гостя: крок проходив на тості «Запрошення не знайдено», а сам
    // екран запрошення не міряв жоден гард (аудит станів, 12/2026).
    label: 'guest-database',
    go: async (page) => {
      await page.route('**/rest/v1/rpc/get_guest_property_preview', (r) => json(r, // Форма — РІВНО та, що віддає `get_guest_property_preview` (050):
      // вкладений `property`. Доти тут стояла плоска, і превʼю рендерилось
      // порожнім квадратом без назви — а крок цього не помічав.
      {
        type: 'property', status: 'pending', owner_first: 'Богдан',
        property: {
          id: '20000000-0000-0000-0000-000000000001', name: 'Офіс 101', status: 'free',
          floor: '2', area_useful: 45, area_total: 52, description: null,
          db_name: 'БЦ Рубін', db_type: 'business_center', db_color: 'pink',
        },
      }))
      await page.addInitScript(() => {
        // eslint-disable-next-line @typescript-eslint/no-explicit-any
        const tg = (window as any).Telegram?.WebApp
        if (tg?.initDataUnsafe) tg.initDataUnsafe.start_param = 'guest_gg000000000000000000001'
        localStorage.removeItem('ps_user')
      })
      await page.goto('/')
      await expect(page.getByRole('button', { name: 'Прийняти запрошення' }))
        .toBeVisible({ timeout: 20_000 })
      await expect(page.getByText('Офіс 101').first()).toBeVisible()
      await expect(page.getByText(/БЦ Рубін · (Бізнес-центр|Business centre)/)).toBeVisible()
    },
  },
]

// ── Онбординг ─────────────────────────────────────────────────────────────────
// Екрани, які користувач бачить РАНІШЕ за все інше, і які теж не міряв ніхто.

export async function onboardingFixtures(page: Page, platform?: string) {
  await setupApp(page, { user: { ...DEFAULT_USER, role: null }, platform })
}

export const ONBOARDING_SCREENS: ScreenStep[] = [
  {
    /**
     * ПЕРШИЙ ЕКРАН, ЯКИЙ БАЧИТЬ КОЖЕН НОВИЙ КОРИСТУВАЧ — і до цього кроку
     * його не міряв ЖОДЕН гард якості.
     *
     * Кадр у `screenshots` він мав, тобто «чи не змінився» перевірялось; а
     * контраст, зона дотику, пʼять ширин, шкала радіуса/шрифту, обрізаний
     * текст і десктопна колонка — ні, бо всі вони ходять САМЕ цим списком.
     * Разом із `splash` це були єдині два екрани поза обходом, і якщо splash
     * транзитний, то welcome — той, на якому людина ухвалює рішення ввійти.
     *
     * `#fromLogout` — документований шлях повз відновлення сесії
     * (`SplashScreen` дивиться саме на хеш). Наступні кроки роблять
     * `goto('/')` без хеша, тож стан сюди не протікає.
     */
    label: 'welcome',
    go: async (page) => {
      await page.goto('/#fromLogout')
      await expect(page.getByRole('button', { name: /Увійти через Telegram/ }))
        .toBeVisible({ timeout: 20_000 })
    },
  },
  {
    label: 'role-select',
    go: async (page) => {
      await page.goto('/')
      await expect(page.getByText('Власник').first()).toBeVisible({ timeout: 20_000 })
    },
  },
  {
    label: 'profile-setup',
    go: async (page) => {
      await page.goto('/')
      await expect(page.getByText('Власник').first()).toBeVisible({ timeout: 20_000 })
      await page.getByText('Власник').first().click()
      await page.getByText('Продовжити →').click()
      await expect(page.getByPlaceholder('you@email.com')).toBeVisible({ timeout: 15_000 })
    },
  },
  {
    // «Немає жодної бази» — куди веде «Почати роботу» нового власника. Крок
    // `empty-state` власника показує ПОРОЖНІ «Мої бази», тобто інший екран: цей
    // до 12/2026 не міряв жоден гард обходу.
    label: 'owner-empty-state',
    go: async (page) => {
      // Попередній крок зберіг роль у кеші профілю (localStorage) — без чистки
      // теплий старт веде одразу на «Мої бази», повз онбординг.
      await page.evaluate(() => { localStorage.clear(); sessionStorage.clear() })
      await page.goto('/')
      const owner = page.getByText('Власник').first()
      const start = page.getByRole('button', { name: /Почати роботу/ })
      await expect(owner.or(start)).toBeVisible({ timeout: 20_000 })
      if (!(await start.isVisible())) {
        await owner.click()
        await page.getByText('Продовжити →').click()
      }
      await start.click()
      await expect(page.getByText('Немає жодної бази')).toBeVisible({ timeout: 15_000 })
    },
  },
]

/** Усі групи разом — для гардів, яким байдуже до ролі. */
export const ALL_GROUPS: { role: string; fixtures: (p: Page, platform?: string) => Promise<void>; screens: ScreenStep[] }[] = [
  { role: 'owner', fixtures: ownerFixtures, screens: OWNER_SCREENS },
  { role: 'realtor', fixtures: realtorFixtures, screens: REALTOR_SCREENS },
  { role: 'guest', fixtures: guestFixtures, screens: GUEST_SCREENS },
  { role: 'onboarding', fixtures: onboardingFixtures, screens: ONBOARDING_SCREENS },
]
