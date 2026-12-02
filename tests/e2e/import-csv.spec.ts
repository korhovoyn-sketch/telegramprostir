import { test, expect, type Page } from '@playwright/test'
import { setupApp, DEFAULT_USER, jsonRoute, skipCoachmarks } from './helpers/harness'

/**
 * ІМПОРТ ІЗ CSV — зворотний бік експорту, якого не було.
 *
 * Найважливіше тут не «файл прочитався», а що САМЕ доїхало в INSERT: імпорт
 * створює десятки рядків одним махом, тож помилка зіставлення колонок — це не
 * одне зіпсоване поле, а вся база.
 */

const USER = { ...DEFAULT_USER, role: 'owner' as const }
const DB_ID = '10000000-0000-0000-0000-000000000001'
const NOW = new Date().toISOString()

const DB = {
  id: DB_ID, owner_id: USER.id, name: 'БЦ Рубін', address: 'вул. Хрещатик, 1',
  type: 'business_center', color: 'pink', share_token: 'aabbccddeeff001122334455',
  share_expires_at: null, created_at: NOW, updated_at: NOW, properties: [],
}

const EXISTING = {
  id: '20000000-0000-0000-0000-000000000001', db_id: DB_ID, owner_id: USER.id,
  name: 'Офіс 101', floor: '1', status: 'free', area_useful: 45, area_total: 52,
  area_basis: 'total', rent_type: 'per_m2', rent_rate: 18, utilities_rate: 2.5,
  has_parking: false, parking_spaces: 0, parking_type: null, ev_charger: false,
  folder_id: null, utilities: null, description: null, address: null, sale_price: null,
  tenant_name: null, landlord_name: null, lease_start_date: null, lease_end_date: null,
  sort_order: 100, share_token: 'bb00000000000000000001', share_expires_at: null,
  created_at: NOW, updated_at: NOW, photos: [],
}

interface Wire { inserts: Record<string, unknown>[][] }

interface Opts { dbType?: string; existingSortOrder?: number; seed?: Record<string, unknown>[] }

async function openImport(page: Page, wire: Wire, opts: Opts = {}) {
  await setupApp(page, { user: USER })
  await skipCoachmarks(page)
  const db = { ...DB, type: opts.dbType ?? DB.type }
  await page.route('**/rest/v1/databases**', (r) =>
    jsonRoute(r, (r.request().headers()['accept'] ?? '').includes('object') ? db : [db]))
  await page.route('**/rest/v1/properties**', (r) => {
    const rq = r.request()
    if (rq.method() === 'POST') {
      const body = JSON.parse(rq.postData() ?? '[]')
      wire.inserts.push(Array.isArray(body) ? body : [body])
      return jsonRoute(r, Array.isArray(body) ? body : [body])
    }
    return jsonRoute(r, opts.seed
      ?? [{ ...EXISTING, sort_order: opts.existingSortOrder ?? EXISTING.sort_order }])
  })
  for (const t of ['db_members', 'rent_payments', 'rent_payment_records', 'property_views',
                   'property_folders', 'guest_links', 'notifications', 'property_photos', 'property_files']) {
    await page.route(`**/rest/v1/${t}**`, (r) => jsonRoute(r, []))
  }
  await page.goto('/')
  await expect(page.getByText('Мої бази')).toBeVisible({ timeout: 20_000 })
  await page.getByText('БЦ Рубін').first().click()
  await expect(page.getByText(/Всі \(/)).toBeVisible({ timeout: 15_000 })
  await page.getByLabel('Меню бази').click()
  await expect(page.locator('.modal')).toBeVisible()
  await page.waitForTimeout(420)
  await page.getByText('Імпорт із CSV', { exact: true }).click()
  await expect(page.getByText('Обрати файл')).toBeVisible({ timeout: 15_000 })
}

async function upload(page: Page, name: string, content: string) {
  await page.locator('input[type="file"]').setInputFiles({
    name, mimeType: 'text/csv', buffer: Buffer.from(content, 'utf-8'),
  })
}

test('колонки зіставляються самі, і в INSERT їде саме те, що в файлі', async ({ page }) => {
  const wire: Wire = { inserts: [] }
  await openImport(page, wire)

  await upload(page, 'obj.csv',
    'Назва,Поверх,Статус,Орендар,Площа корисна (м²),Ставка оренди\n' +
    'Офіс 201,2,Зайнято,ТОВ «Ромашка»,45.5,18\n' +
    'Офіс 202,3,Вільно,,60,20\n')

  await expect(page.getByText('2 обʼєкти')).toBeVisible({ timeout: 10_000 })
  await page.getByRole('button', { name: 'Імпортувати' }).click()
  await expect.poll(() => wire.inserts.length, { timeout: 15_000 }).toBe(1)

  const rows = wire.inserts[0]
  expect(rows).toHaveLength(2)
  expect(rows[0].name).toBe('Офіс 201')
  expect(rows[0].floor).toBe('2')
  expect(rows[0].status).toBe('occupied')
  expect(rows[0].tenant_name).toBe('ТОВ «Ромашка»')
  expect(rows[0].area_useful).toBe(45.5)
  expect(rows[0].rent_rate).toBe(18)
  expect(rows[1].status).toBe('free')
  // sort_order мусить бути ЗРОСТАЮЧИЙ і не збігатись: інакше порядок у списку
  // визначався б випадково, а ручне «Змінити порядок» не мало б за що взятись.
  expect(Number(rows[1].sort_order)).toBeGreaterThan(Number(rows[0].sort_order))
})

/**
 * Орендар на ВІЛЬНОМУ обʼєкті — суміш, яка вже одного разу їхала в експорт і на
 * публічну /v. Імпорт не має бути другим шляхом її створити.
 */
test('орендар не пишеться вільному обʼєкту', async ({ page }) => {
  const wire: Wire = { inserts: [] }
  await openImport(page, wire)
  await upload(page, 'obj.csv', 'Назва,Статус,Орендар\nОфіс 301,Вільно,ТОВ «Зайве»\n')

  await expect(page.getByText('1 обʼєкт', { exact: false })).toBeVisible({ timeout: 10_000 })
  await page.getByRole('button', { name: 'Імпортувати' }).click()
  await expect.poll(() => wire.inserts.length, { timeout: 15_000 }).toBe(1)
  expect(wire.inserts[0][0].tenant_name).toBeNull()
})

/**
 * Назва, що вже є в базі, ПРОПУСКАЄТЬСЯ. Мовчазне затирання наявного обʼєкта —
 * найдорожча з можливих інтерпретацій «імпортувати», і користувач мусить
 * бачити ПОІМЕННО, що не заїхало.
 */
test('наявні назви пропускаються і названі поіменно', async ({ page }) => {
  const wire: Wire = { inserts: [] }
  await openImport(page, wire)
  await upload(page, 'obj.csv', 'Назва,Поверх\nОфіс 101,9\nОфіс 202,3\n')

  await expect(page.getByText('1 обʼєкт', { exact: false })).toBeVisible({ timeout: 10_000 })
  await expect(page.getByText(/Пропущено.*Офіс 101/)).toBeVisible()

  await page.getByRole('button', { name: 'Імпортувати' }).click()
  await expect.poll(() => wire.inserts.length, { timeout: 15_000 }).toBe(1)
  expect(wire.inserts[0]).toHaveLength(1)
  expect(wire.inserts[0][0].name).toBe('Офіс 202')
})

/**
 * ДВІ ПЛОЩІ ОДНОГО ОБʼЄКТА — те саме правило, що у формі.
 *
 * Форма відхиляє «корисна більша за розрахункову» (і одиночне, і масове
 * створення), а імпорт брав такий рядок мовчки: переставлені колонки чи
 * описка в одній клітинці давали обʼєкт, у якого частина більша за ціле, а
 * ставка за м² множилась на хибну базу. Рядок не заїжджає і названий поіменно —
 * як і інші пропуски.
 */
test('корисна площа більша за розрахункову — рядок пропускається поіменно', async ({ page }) => {
  const wire: Wire = { inserts: [] }
  await openImport(page, wire)
  await upload(page, 'obj.csv',
    'Назва,Площа корисна (м²),Площа розрахункова (м²)\n' +
    'Кімната 1,40,50\n' +
    'Кімната 2,60,50\n' +
    'Кімната 3,30,\n')

  await expect(page.getByText('2 обʼєкти')).toBeVisible({ timeout: 10_000 })
  await expect(page.getByText(/Пропущено \(корисна площа більша за розрахункову\).*Кімната 2/)).toBeVisible()

  await page.getByRole('button', { name: 'Імпортувати' }).click()
  await expect.poll(() => wire.inserts.length, { timeout: 15_000 }).toBe(1)
  // Антивакуум: рядок БЕЗ розрахункової і рядок із коректною парою заїхали — тобто
  // відхиляється саме порушення, а не будь-який рядок із площею.
  expect(wire.inserts[0].map((r) => r.name)).toEqual(['Кімната 1', 'Кімната 3'])
})

/** Українська локаль Excel зберігає з `;` — без автовизначення це один стовпець. */
test('крапка з комою читається як роздільник', async ({ page }) => {
  const wire: Wire = { inserts: [] }
  await openImport(page, wire)
  await upload(page, 'excel.csv', 'Назва;Поверх;Площа корисна (м²)\nОфіс 401;5;33\n')

  await expect(page.getByText('1 обʼєкт', { exact: false })).toBeVisible({ timeout: 10_000 })
  await page.getByRole('button', { name: 'Імпортувати' }).click()
  await expect.poll(() => wire.inserts.length, { timeout: 15_000 }).toBe(1)
  expect(wire.inserts[0][0].name).toBe('Офіс 401')
  expect(wire.inserts[0][0].area_useful).toBe(33)
})

/** Без колонки назви імпортувати нічого — кнопка мусить бути мертвою. */
test('без колонки «Назва» імпорт заблокований', async ({ page }) => {
  const wire: Wire = { inserts: [] }
  await openImport(page, wire)
  await upload(page, 'obj.csv', 'Поверх,Площа корисна (м²)\n2,45\n')

  await expect(page.getByText('Вкажіть, яка колонка містить назву')).toBeVisible({ timeout: 10_000 })
  await expect(page.getByRole('button', { name: 'Імпортувати' })).toBeDisabled()
  expect(wire.inserts).toHaveLength(0)
})


/**
 * КРУГОВИЙ РЕЙС — головний гард розділу.
 *
 * Обіцянка «вивантажив із застосунку → завантажив назад» коштує рівно стільки,
 * скільки полів переживає дорогу. Перша редакція імпорту форсила
 * `area_basis:'total'` і `rent_type:'per_m2'` — тобто обʼєкт повертався з
 * ІНШОЮ базою розрахунку, а отже з іншою сумою на кожній поверхні (той самий
 * клас, що вже дав $1 800 на екрані проти $2 160 у PDF).
 */
test('експортовані база розрахунку, тип ставки й дати повертаються без змін', async ({ page }) => {
  const wire: Wire = { inserts: [] }
  await openImport(page, wire)

  // Рядок у ТОЧНО тому вигляді, який пише `propertyRow` (lib/export/table.ts).
  await upload(page, 'export.csv',
    '№,Назва,Поверх,Статус,Орендар,Орендодавець,Договір з,Договір до,' +
    'Площа корисна (м²),Площа розрахункова (м²),База розрахунку,Ставка оренди,Тип ставки,Місць паркінгу\n' +
    '1,Офіс 501,7,Зайнято,ТОВ «Ромашка»,ФОП Кравець,01.02.2025,31.01.2026,50,100,корисна,18,$/м²/міс,3\n')

  await expect(page.getByText(/1 обʼєкт/)).toBeVisible({ timeout: 10_000 })
  await page.getByRole('button', { name: 'Імпортувати' }).click()
  await expect.poll(() => wire.inserts.length, { timeout: 15_000 }).toBe(1)

  const r = wire.inserts[0][0]
  expect(r.area_basis, 'база розрахунку — це ГРОШІ: інша база = інша сума').toBe('useful')
  expect(r.rent_type).toBe('per_m2')
  expect(r.lease_start_date).toBe('2025-02-01')
  expect(r.lease_end_date).toBe('2026-01-31')
  expect(r.landlord_name).toBe('ФОП Кравець')
  expect(r.parking_spaces).toBe(3)
  expect(r.has_parking).toBe(true)
})

/**
 * У паркінг-базі ставка ПЛАСКА. Порожня колонка «Тип ставки» не сміє мовчки
 * стати $/м²: 15 м² × 30 дало б $450 замість $30 — той самий клас, що вже
 * лікували гейтом `flatUtilities` у calcRentUtils.
 */
test('порожній тип ставки в паркінг-базі НЕ стає $/м²', async ({ page }) => {
  const wire: Wire = { inserts: [] }
  await openImport(page, wire, { dbType: 'parking' })
  await upload(page, 'p.csv', 'Назва,Ставка оренди\nМісце 12,30\n')

  await expect(page.getByText(/1 обʼєкт/)).toBeVisible({ timeout: 10_000 })
  await page.getByRole('button', { name: 'Імпортувати' }).click()
  await expect.poll(() => wire.inserts.length, { timeout: 15_000 }).toBe(1)
  expect(wire.inserts[0][0].rent_type).toBe('fixed')
})

/**
 * `sort_order` рахується від МАКСИМУМУ наявних, а не від їхньої кількості:
 * після ручного «Змінити порядок» довжина списку не має спільного з
 * значеннями, і рахунок від неї вклинив би імпортовані в середину.
 */
test('імпортовані стають ПІСЛЯ наявних, навіть коли порядок розріджений', async ({ page }) => {
  const wire: Wire = { inserts: [] }
  await openImport(page, wire, { existingSortOrder: 9000 })
  await upload(page, 'obj.csv', 'Назва\nОфіс 601\n')

  await expect(page.getByText(/1 обʼєкт/)).toBeVisible({ timeout: 10_000 })
  await page.getByRole('button', { name: 'Імпортувати' }).click()
  await expect.poll(() => wire.inserts.length, { timeout: 15_000 }).toBe(1)
  expect(Number(wire.inserts[0][0].sort_order),
    'новий рядок мусить лягти ЗА наявним 9000, а не між ним і 100').toBeGreaterThan(9000)
})

/**
 * СПРАВЖНІЙ КРУГОВИЙ РЕЙС: байти, які віддав ЕКСПОРТ, заходять в ІМПОРТ.
 *
 * Тест «повний рядок експорту» вище (і саме він робив цю обіцянку) пише
 * список заголовків РУКАМИ — і грошові колонки з нього просто випустив. Через
 * це він лишався зеленим, поки `Ціна продажу ($)` не зіставлялась ЖОДНОЮ з
 * трьох валют: заголовок експорту параметризований валютою, а `autoMap`
 * порівнював точно. Рукописний список за побудовою не може впіймати
 * розходження з реальним експортером.
 *
 * Тому тут не переказ заголовків, а самі байти: беремо файл через той самий
 * `navigator.share`, яким його отримує користувач, і подаємо в імпорт.
 */
test('круговий рейс: байти експорту заходять назад, гроші не губляться', async ({ page }) => {
  const wire: Wire = { inserts: [] }

  // Стаб share ЧИТАЄ ВМІСТ, а не лише імʼя й MIME (як у export-run): саме
  // вміст тут і є предметом перевірки.
  await page.addInitScript(() => {
    const w = window as unknown as { __csv: string[] }
    w.__csv = []
    Object.defineProperty(navigator, 'canShare', { value: () => true, configurable: true })
    Object.defineProperty(navigator, 'share', {
      configurable: true,
      value: async (data: { files?: File[] }) => {
        for (const f of data.files ?? []) w.__csv.push(await f.text())
      },
    })
  })

  // Обʼєкт із ЦІНОЮ ПРОДАЖУ і ставкою експлуатаційних — саме ті два поля, що
  // круговий рейс губив.
  const SRC = { ...EXISTING, sale_price: 250000, utilities_rate: 2.5, rent_rate: 18 }
  await openImport(page, wire, { seed: [SRC] })

  // ── Експорт ──────────────────────────────────────────────────────────────
  await page.locator('.hdr-back').click()
  await expect(page.getByText(/Всі \(/)).toBeVisible({ timeout: 15_000 })
  await page.getByLabel('Меню бази').click()
  await expect(page.locator('.modal')).toBeVisible()
  await page.waitForTimeout(420)
  await page.getByText('Експорт', { exact: true }).click()
  await page.getByText('CSV таблиця').click()
  await page.getByRole('button', { name: /Завантажити CSV/ }).click()
  await expect.poll(
    async () => (await page.evaluate(() => (window as unknown as { __csv: string[] }).__csv)).length,
    { timeout: 20_000 },
  ).toBe(1)
  const [csv] = await page.evaluate(() => (window as unknown as { __csv: string[] }).__csv)

  // Імʼя міняємо, і лише його: інакше імпорт СПРАВЕДЛИВО пропустить рядок як
  // уже наявний. Решта байтів — рівно те, що віддав експортер.
  const reimport = csv.replace('Офіс 101', 'Офіс 777')

  // ── Імпорт тих самих байтів ──────────────────────────────────────────────
  await page.locator('.hdr-back').click()
  await expect(page.getByText(/Всі \(/)).toBeVisible({ timeout: 15_000 })
  await page.getByLabel('Меню бази').click()
  await expect(page.locator('.modal')).toBeVisible()
  await page.waitForTimeout(420)
  await page.getByText('Імпорт із CSV', { exact: true }).click()
  await expect(page.getByText('Обрати файл')).toBeVisible({ timeout: 15_000 })
  await upload(page, 'roundtrip.csv', reimport)

  await page.getByRole('button', { name: /Імпортувати/ }).click()
  await expect.poll(() => wire.inserts.length, { timeout: 15_000 }).toBeGreaterThan(0)

  const row = wire.inserts.flat()[0] as Record<string, unknown>
  expect(row.name).toBe('Офіс 777')
  // Ті самі два поля, що губились. `sale_price` — через хвостову дужку у
  // заголовку, `utilities_rate` — бо його взагалі не було в експорті.
  expect(row.sale_price, 'ціна продажу мусить пережити круговий рейс').toBe(250000)
  expect(row.utilities_rate, 'ставка експлуатаційних мусить пережити круговий рейс').toBe(2.5)
  // Антивакуум: рейс справді ніс дані, а не порожній шаблон.
  expect(row.rent_rate).toBe(18)
  expect(row.area_useful).toBe(45)
})

// ── Межі імпорту ───────────────────────────────────────────────────────────
//
// Імпорт лишався ЄДИНИМ входом файлу без межі: фото обмежені 20, документи 10,
// а тут `file.text()` тягнув усе в памʼять webview, `parseCsv` будував повну
// матрицю, і `createProperties` слав це ОДНИМ insert-ом. Відмова виглядала б
// як зависання екрана, а не як «файл завеликий».
test('забагато рядків — відмова з числом, а не мовчазне зависання', async ({ page }) => {
  const wire: Wire = { inserts: [] }
  await openImport(page, wire)

  const rows = ['Назва,Поверх']
  for (let i = 1; i <= 501; i++) rows.push(`Офіс ${i},${i % 9}`)
  await upload(page, 'big.csv', rows.join('\n'))

  await expect(page.locator('.toast')).toContainText('Максимум 500')
  // Головне: до превʼю справа не дійшла, тобто матриця не пішла далі.
  await expect(page.getByText('Обрати файл')).toBeVisible()
  expect(wire.inserts, 'жодного запису').toHaveLength(0)
})

test('межа НЕ зачіпає звичайний файл (антивакуум)', async ({ page }) => {
  const wire: Wire = { inserts: [] }
  await openImport(page, wire)

  const rows = ['Назва,Поверх']
  for (let i = 1; i <= 500; i++) rows.push(`Офіс ${i},${i % 9}`)
  await upload(page, 'ok.csv', rows.join('\n'))

  // Рівно на межі — проходить і показує превʼю.
  await expect(page.getByText(/Готово до імпорту|обʼєкт/i).first()).toBeVisible({ timeout: 15_000 })
})
