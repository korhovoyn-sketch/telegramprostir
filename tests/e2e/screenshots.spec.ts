import { test, expect, type Page, type Route, type Locator } from '@playwright/test'
import { setupApp, DEFAULT_USER, type HarnessUser, jsonRoute as json } from './helpers/harness'
import { IN_SANDBOX } from './helpers/env'
import { filterRows } from './helpers/rowFilter'

// ─── Візуальний бейслайн кожного досяжного екрана ─────────────────────────────
//
// Раніше це був ТУР: робив 20+ PNG у gitignored-теку і нічого не перевіряв. Тобто
// «зсунулось на 3px», «зник градієнт», «текст поїхав під іконку» ловило лише
// людське око. Гірше — `tryShot` глушив помилки навігації через catch, тож
// зламаний перехід виглядав як пропущений кадр, а не як падіння.
//
// Тепер кожен кадр порівнюється з бейслайном у `screenshots.spec.ts-snapshots/`.
//
// БЕЙСЛАЙНОМ ВОЛОДІЄ CI, І ЦЕ НЕ ОРГАНІЗАЦІЙНА УМОВНІСТЬ. Пісочниця Claude Code
// ганяє ЗАМОРОЖЕНИЙ предвстановлений Chromium (141), CI ставить свій (148) — сім
// мажорів різниці в растеризації тексту. Кадр, знятий тут, на раннері дає ratio
// 0.02 при порозі 0.01 БЕЗ жодного зсуву геометрії, тобто виглядає як «дизайн
// поїхав», хоч CSS ніхто не чіпав. Саме так main простояв червоним три мерджі.
// Бейслайни іменуються по ПЛАТФОРМІ (`…-iphone-se-linux.png`), а не по збірці
// браузера, тож розбіжність невидима, доки не побіжить CI.
//
// Тому: `--update-snapshots` ЛОКАЛЬНО НЕ ЗАПУСКАТИ. Після свідомої зміни дизайну —
// dispatch воркфлоу `.github/workflows/update-snapshots.yml` на своїй гілці; він
// перезніме кадри на раннері й закомітить їх туди ж.
//
test.skip(IN_SANDBOX, 'Візуальний бейслайн знімає й перевіряє CI: тутешній Chromium (141, з листопада 2026 — 153) растеризує текст інакше за раннерівський 148 (див. helpers/env.ts)')
//
// Три джерела нестабільності знято:
//  • анімації — `reducedMotion: 'reduce'` (застосунок має цей блок у globals.css)
//    плюс `animations: 'disabled'` у конфігу;
//  • час — `clock.setFixedTime`, інакше `formatDate` дає «щойно / 2 дні тому», а
//    бейджі протермінування рахуються від справжнього «сьогодні» і поїдуть за
//    місяць;
//  • прогрес-смуга заповненості — маскується.
//
// deviceScaleFactor: 1 — бейслайни легші вчетверо (4.3 МБ проти 10.1 МБ на 22
// екрани). Для ВИЯВЛЕННЯ регресії масштаб не важить: порівнюється однакове з
// однаковим, а зсув чи зниклий градієнт видно однаково.
test.use({ deviceScaleFactor: 1 })

// Фікстурні дати теж фіксовані: `new Date()` у Node не підпадає під clock
// сторінки, тож «живі» дати мігрували б щодня і валили бейслайн.
const NOW = '2025-09-01T09:00:00.000Z'
/** Оренда фікстур активна на цю дату (2025-01-01 → 2026-01-01). */
const FROZEN = new Date('2025-09-15T09:00:00.000Z')

async function determinism(page: Page) {
  await page.clock.setFixedTime(FROZEN)
  await page.emulateMedia({ reducedMotion: 'reduce' })
}

/** Крок туру: навігація + порівняння з бейслайном. Падає, а не логує. */
async function snap(page: Page, name: string, nav: () => Promise<void>, extraMask: Locator[] = []) {
  await nav()
  // Шит меню бази виходить ~320мс уже ПОВЕРХ нового екрана, і його
  // `backdrop-filter` приглушує ВЕСЬ кадр. Два прогони стабілізувались на різних
  // станах цього затухання: діф `team.png` показував рівномірну різницю по всьому
  // тексту без жодного зсуву геометрії — 0.02 при порозі 0.01.
  await expect(page.locator('.modal-overlay.closing')).toHaveCount(0, { timeout: 6_000 })
  // Скелетон мусить ЗНИКНУТИ до кадру. Умова навігації часто слабша за
  // «екран домальовано»: `realtor-database` чекав лише на сегмент «Всі (»,
  // який зʼявляється РАНІШЕ за картки, тож кадр ловив частково відрендерений
  // список — і стан цієї частковості залежить від швидкості машини.
  await expect(page.locator('.skel')).toHaveCount(0, { timeout: 15_000 })
  await expect(page).toHaveScreenshot(`${name}.png`, {
    // Смуга заповненості — єдиний елемент, чия ширина залежить від даних, які
    // цей екран рахує наживо.
    mask: [page.locator('.dash-seg'), ...extraMask],
  })
}

// ── Owner fixtures ────────────────────────────────────────────────────────────
const OWNER = { ...DEFAULT_USER, role: 'owner' as const, first_name: 'Микола', last_name: 'К.', phone: '+380670000000' }
const DB_ID = '10000000-0000-0000-0000-000000000001'
const DB = {
  id: DB_ID, owner_id: OWNER.id, name: 'БЦ Рубін', address: 'вул. Хрещатик, 1',
  type: 'business_center', color: 'pink', share_token: 'aabbccddeeff001122334455',
  share_expires_at: null, created_at: NOW, updated_at: NOW,
  properties: [
    { status: 'occupied', rent_rate: 18, area_useful: 100, rent_type: 'per_m2' },
    { status: 'occupied', rent_rate: 2500, area_useful: 80, rent_type: 'fixed' },
    { status: 'free', rent_rate: null, area_useful: 45, rent_type: 'per_m2' },
  ],
}
function prop(i: number, over: Record<string, unknown>) {
  return {
    id: `20000000-0000-0000-0000-00000000000${i}`, db_id: DB_ID, owner_id: OWNER.id,
    name: `Офіс ${100 + i}`, floor: String(i + 1), status: 'free', area_useful: 45,
    area_total: 52, rent_type: 'per_m2', rent_rate: null, utilities_rate: null,
    has_parking: false, parking_spaces: 0, parking_type: null, ev_charger: false,
    utilities: null, description: 'Світлий офіс у центрі міста.', address: null,
    sale_price: null, tenant_name: null, lease_start_date: null, lease_end_date: null,
    sort_order: i, share_token: `bb0000000000000000000000${i}`, share_expires_at: null,
    created_at: NOW, updated_at: NOW, photos: [], ...over,
  }
}
const PROPERTIES = [
  prop(1, { status: 'occupied', tenant_name: 'ТОВ «Ромашка»', rent_rate: 18, area_useful: 100, area_total: 120, utilities_rate: 2.5, lease_start_date: '2025-01-01', lease_end_date: '2026-01-01' }),
  prop(2, { status: 'occupied', tenant_name: 'ФОП Іванов', rent_type: 'fixed', rent_rate: 2500, area_useful: 80, area_total: 90 }),
  prop(3, { status: 'free', sale_price: null }),
]

async function ownerRoutes(page: Page) {
  await page.route('**/rest/v1/databases**', (r) => {
    const accept = r.request().headers()['accept'] ?? ''
    return json(r, accept.includes('object') ? DB : [DB])
  })
  await page.route('**/rest/v1/properties**', (r) => {
    const accept = r.request().headers()['accept'] ?? ''
    if (accept.includes('object')) {
      const m = r.request().url().match(/id=eq\.([0-9a-f-]+)/)
      return json(r, PROPERTIES.find(p => p.id === m?.[1]) ?? PROPERTIES[0])
    }
    return json(r, PROPERTIES)
  })
  // Архів оренд (067): одна відкрита й одна закрита — картка «Триває» і картка
  // «Завершено» виглядають по-різному, тож бейслайн мусить нести обидві.
  await page.route('**/rest/v1/tenancies**', (r) => json(r, [
    {
      id: '70000000-0000-0000-0000-000000000001', owner_id: OWNER.id, db_id: DB_ID,
      property_id: PROPERTIES[0].id, property_name: 'Офіс 101', tenant_name: 'ТОВ «Ромашка»',
      landlord_name: 'ФОП Коваленко', rent_rate: 18, rent_type: 'per_m2', utilities_rate: 2.5,
      area_basis: 'total', area_useful: 100, area_total: 120, currency: 'USD',
      lease_start_date: '2025-01-01', lease_end_date: '2026-01-01',
      started_at: '2025-01-01T10:00:00.000Z', ended_at: null, created_at: NOW, updated_at: NOW,
    },
    {
      id: '70000000-0000-0000-0000-000000000002', owner_id: OWNER.id, db_id: DB_ID,
      property_id: PROPERTIES[1].id, property_name: 'Офіс 102', tenant_name: 'Іваненко Олена',
      landlord_name: null, rent_rate: 1200, rent_type: 'fixed', utilities_rate: null,
      area_basis: 'useful', area_useful: 80, area_total: 90, currency: 'USD',
      lease_start_date: null, lease_end_date: null,
      started_at: '2024-03-01T10:00:00.000Z', ended_at: '2024-11-20T10:00:00.000Z',
      created_at: NOW, updated_at: NOW,
    },
  ]))
  await page.route('**/rest/v1/guest_links**', (r) => json(r, [{
    id: '30000000-0000-0000-0000-000000000001', owner_id: OWNER.id, property_id: null,
    db_id: DB_ID, invite_token: 'cc00112233445566778899aa', label: 'Орендар А',
    guest_user_id: null, status: 'pending', claimed_at: null, created_at: NOW,
  }]))
  await page.route('**/rest/v1/db_members**', (r) => {
    // Список членів для TeamScreen; перший запит useDatabases по user_id
    // теж сюди влучає — йому байдуже, зайві поля він ігнорує
    if (r.request().url().includes('user_id=eq.')) return json(r, [])
    return json(r, [
      { id: '40000000-0000-0000-0000-000000000001', db_id: DB_ID, user_id: '00000000-0000-0000-0000-000000000077', role: 'editor', invite_token: 'dd00112233445566778899', label: 'Менеджер', member_name: 'Оля Петренко', status: 'active', claimed_at: NOW, created_at: NOW },
      { id: '40000000-0000-0000-0000-000000000002', db_id: DB_ID, user_id: null, role: 'editor', invite_token: 'ee00112233445566778899', label: 'Бухгалтер', member_name: null, status: 'pending', claimed_at: null, created_at: NOW },
    ])
  })
  // `.maybeSingle()` у повноекранних платіжних формах: Accept вирішує форму
  // відповіді, масив замість обʼєкта лишає екран у RetryState.
  await page.route('**/rest/v1/rent_payments**', (r) =>
    json(r, (r.request().headers()['accept'] ?? '').includes('object') ? null : []))
  await page.route('**/rest/v1/rent_payment_records**', (r) =>
    json(r, (r.request().headers()['accept'] ?? '').includes('object') ? null : []))
  await page.route('**/rest/v1/property_views**', (r) => json(r, []))
  await page.route('**/rest/v1/rpc/manage_share', (r) => json(r, [{ share_token: DB.share_token, share_expires_at: null, error: null }]))
  await page.addInitScript(() => localStorage.setItem('ob_v1', JSON.stringify(['owner-fab', 'obj-fab', 'realtor-qr', 'col-fab'])))
}

test('screens · owner journey', async ({ page }) => {
  await determinism(page)
  test.setTimeout(120_000)
  await setupApp(page, { user: OWNER })
  await ownerRoutes(page)

  await snap(page, 'db-list', async () => {
    await page.goto('/')
    await page.getByText('Мої бази').waitFor({ timeout: 20_000 })
  })
  await snap(page, 'db-objects', async () => {
    await page.getByText('БЦ Рубін').first().click()
    await page.getByText('Всі 3').waitFor()
  })
  // Компактний вигляд — окремий рендер картки, який card-view не покриває.
  // Саме тут живе плитка іконки 22×22, чий інлайновий радіус був поза шкалою.
  await snap(page, 'db-objects-compact', async () => {
    await page.getByLabel('Компактно').click()
    await page.locator('.row').first().waitFor()
  })
  await snap(page, 'db-objects', async () => {
    await page.getByLabel('Картки').click()
    await page.locator('.obj-card').first().waitFor()
  })
  await snap(page, 'property-detail', async () => {
    await page.locator('.obj-card', { hasText: 'Офіс 101' }).click()
    await page.getByText('Назад', { exact: true }).first().waitFor()
  })
  await snap(page, 'property-form-edit', async () => {
    await page.getByLabel(/Редагувати|Змінити/).first().click().catch(() => page.getByText('Редагувати').first().click())
    await page.getByText(/Редагування|Зберегти зміни/).first().waitFor()
  })
  // back to objects for the menu-driven screens
  await page.goto('/'); await page.getByText('Мої бази').waitFor()
  await page.getByText('БЦ Рубін').first().click(); await page.getByText('Всі 3').waitFor()

  // Оренда — фаза 5. Вхід лише з картки ВІЛЬНОГО обʼєкта (у зайнятого те саме
  // місце займає «Звільнити обʼєкт»), тож крок іде саме на «Офіс 103».
  await snap(page, 'rent-property', async () => {
    await page.locator('.obj-card', { hasText: 'Офіс 103' }).click()
    await page.getByRole('button', { name: 'Здати в оренду' }).first().click()
    await page.getByLabel('Орендар').waitFor()
  })
  await page.goto('/'); await page.getByText('Мої бази').waitFor()
  await page.getByText('БЦ Рубін').first().click(); await page.getByText('Всі 3').waitFor()

  await snap(page, 'property-form-new', async () => {
    await page.getByLabel("Додати обʼєкт").click()
    await page.getByText("Новий обʼєкт").waitFor()
  })
  await page.goto('/'); await page.getByText('Мої бази').waitFor()
  await page.getByText('БЦ Рубін').first().click(); await page.getByText('Всі 3').waitFor()

  // Повернення до недописаної форми: чернетка — рядком у формі, а не тостом,
  // що накривав поле назви. Після кадру чернетку прибрано, щоб наступні кадри
  // форми не малювали цей рядок.
  const draftKey = `draft_v1:${OWNER.id}:prop-new:${DB_ID}`
  await page.evaluate((k) => localStorage.setItem(k, JSON.stringify({ name: 'Офіс 205', floor: '2' })), draftKey)
  await snap(page, 'property-form-draft', async () => {
    await page.getByLabel("Додати обʼєкт").click()
    await page.getByText('Чернетку відновлено').waitFor()
  })
  await page.evaluate((k) => localStorage.removeItem(k), draftKey)
  await page.goto('/'); await page.getByText('Мої бази').waitFor()
  await page.getByText('БЦ Рубін').first().click(); await page.getByText('Всі 3').waitFor()

  await snap(page, 'sharing-analytics', async () => {
    await page.getByLabel('Меню бази').click()
    await page.getByText('Аналітика і поширення').click()
    await page.getByText(/Аналітика|Поділитись/).first().waitFor()
  })
  await snap(page, 'share-sheet', async () => {
    await page.getByRole('button', { name: /Поділитися/ }).click()
    await page.getByText('Поділитися').first().waitFor()
    // QR приходить ПІСЛЯ підпису шита і змінює його висоту (шит привʼязаний до
    // низу екрана, тож увесь вміст їде вгору). Без цього очікування кадр залежав
    // від того, чи встиг намалюватись код — саме тут dev і прод-білд дали різні
    // бейслайни на ~8px.
    await page.locator('.qr-wrap svg').first().waitFor({ timeout: 15_000 })
  })
  await page.goto('/'); await page.getByText('Мої бази').waitFor()
  await page.getByText('БЦ Рубін').first().click(); await page.getByText('Всі 3').waitFor()

  await snap(page, 'payment-calendar', async () => {
    await page.getByLabel('Меню бази').click()
    await page.getByText('Календар платежів').click()
    await page.getByText(/Календар платежів|Прострочено/).first().waitFor()
  })
  await page.goto('/'); await page.getByText('Мої бази').waitFor()
  await page.getByText('БЦ Рубін').first().click(); await page.getByText('Всі 3').waitFor()

  // Повноекранні маршрути з фаз 2-3 переробки модалок. Кадру не мав жоден із
  // них, тобто вигляд трьох нових екранів не був зафіксований ніде.
  await snap(page, 'payment-schedule', async () => {
    await page.getByLabel('Меню бази').click()
    await page.getByText('Календар платежів').click()
    await page.getByText(/Календар платежів|Прострочено/).first().waitFor()
    await page.getByRole('button', { name: /Налаштувати/ }).first().click()
    await page.getByText('Налаштувати розклад').waitFor()
  })
  await page.goto('/'); await page.getByText('Мої бази').waitFor()
  await page.getByText('БЦ Рубін').first().click(); await page.getByText('Всі 3').waitFor()

  // Форма РЕДАГУВАННЯ бази — існує давно, а візуального бейслайна не мала
  // жодного разу: зміни в ній не бачив ніхто.
  await snap(page, 'edit-db', async () => {
    await page.getByLabel('Меню бази').click()
    await page.getByText('Редагувати базу', { exact: true }).click()
    await page.getByLabel('Назва бази').waitFor()
  })
  await page.goto('/'); await page.getByText('Мої бази').waitFor()
  await page.getByText('БЦ Рубін').first().click(); await page.getByText('Всі 3').waitFor()

  // Повноекранні маршрути з фази 4 (три колишні пікери). Той самий обовʼязок,
  // що для фаз 2-3: новий екран = новий кадр тим самим дифом.
  await snap(page, 'tenancy-archive', async () => {
    await page.getByLabel('Меню бази').click()
    await page.getByText('Архів оренд', { exact: true }).click()
    await page.getByText('Іваненко Олена').waitFor()
  })
  await page.goto('/'); await page.getByText('Мої бази').waitFor()
  await page.getByText('БЦ Рубін').first().click(); await page.getByText('Всі 3').waitFor()

  await snap(page, 'folder-manage', async () => {
    await page.getByLabel('Меню бази').click()
    await page.getByText('Папки', { exact: true }).click()
    await page.getByRole('button', { name: 'Додати папку' }).waitFor()
  })
  await page.goto('/'); await page.getByText('Мої бази').waitFor()
  await page.getByText('БЦ Рубін').first().click(); await page.getByText('Всі 3').waitFor()

  await snap(page, 'folder-picker', async () => {
    await page.getByLabel('Меню бази').click()
    await page.getByText("Виділити обʼєкти", { exact: true }).click()
    await page.locator('.obj-card').first().click()
    await page.getByRole('button', { name: /У папку/ }).click()
    await page.getByRole('button', { name: 'Створити й перемістити' }).waitFor()
  })
  await page.goto('/'); await page.getByText('Мої бази').waitFor()
  await page.getByText('БЦ Рубін').first().click(); await page.getByText('Всі 3').waitFor()

  await snap(page, 'db-picker', async () => {
    await page.getByLabel('Меню бази').click()
    await page.getByText("Виділити обʼєкти", { exact: true }).click()
    await page.locator('.obj-card').first().click()
    await page.getByRole('button', { name: /В базу/ }).click()
    await page.getByRole('button', { name: 'Створити й перенести' }).waitFor()
  })
  await page.goto('/'); await page.getByText('Мої бази').waitFor()
  await page.getByText('БЦ Рубін').first().click(); await page.getByText('Всі 3').waitFor()

  // Режими всередині екрана — окремі рендери (аудит станів, 12/2026): режим
  // порядку жив у старій мові дизайну, і жоден кадр цього не бачив.
  await snap(page, 'select-mode', async () => {
    await page.getByLabel('Меню бази').click()
    await page.getByText("Виділити обʼєкти", { exact: true }).click()
    await page.locator('.obj-card').first().click()
    await page.locator('.batchbar').waitFor()
  })
  await page.goto('/'); await page.getByText('Мої бази').waitFor()
  await page.getByText('БЦ Рубін').first().click(); await page.getByText('Всі 3').waitFor()

  await snap(page, 'reorder-mode', async () => {
    await page.getByLabel('Меню бази').click()
    await page.getByText('Змінити порядок', { exact: true }).click()
    await page.locator('.reo-row').first().waitFor()
  })
  await page.goto('/'); await page.getByText('Мої бази').waitFor()
  await page.getByText('БЦ Рубін').first().click(); await page.getByText('Всі 3').waitFor()

  await snap(page, 'manage-guests', async () => {
    await page.getByLabel('Меню бази').click()
    await page.getByText('Управління гостями').click()
    await page.getByLabel('Запросити гостя').waitFor()
  })
  await page.goto('/'); await page.getByText('Мої бази').waitFor()
  await page.getByText('БЦ Рубін').first().click(); await page.getByText('Всі 3').waitFor()

  await snap(page, 'create-invite', async () => {
    await page.getByLabel('Меню бази').click()
    await page.getByText('Управління гостями').click()
    await page.getByLabel('Запросити гостя').click()
    await page.getByRole('button', { name: 'Створити' }).waitFor()
  })
  await page.goto('/'); await page.getByText('Мої бази').waitFor()
  await page.getByText('БЦ Рубін').first().click(); await page.getByText('Всі 3').waitFor()

  await snap(page, 'team', async () => {
    await page.getByLabel('Меню бази').click()
    await page.getByText('Команда', { exact: true }).click()
    await page.getByLabel('Запросити в команду').waitFor()
  })
  await page.goto('/'); await page.getByText('Мої бази').waitFor()
  await page.getByText('БЦ Рубін').first().click(); await page.getByText('Всі 3').waitFor()

  await snap(page, 'export', async () => {
    await page.getByLabel('Меню бази').click()
    await page.getByText('Експорт').click()
    await page.getByText(/Формат файлу|Завантажити/).first().waitFor()
  })
  await snap(page, 'import-objects', async () => {
    await page.goto('/'); await page.getByText('Мої бази').waitFor()
    await page.getByText('БЦ Рубін').first().click(); await page.getByText('Всі 3').waitFor()
    await page.getByLabel('Меню бази').click()
    await page.getByText('Імпорт із CSV').click()
    await page.getByText('Обрати файл').waitFor()
  })
  await snap(page, 'create-db', async () => {
    await page.goto('/'); await page.getByText('Мої бази').waitFor()
    await page.getByLabel('Створити базу').click()
    await page.getByText('Нова база').waitFor()
  })
  await snap(page, 'notifications', async () => {
    await page.goto('/'); await page.getByText('Мої бази').waitFor()
    await page.locator('.tabbar [aria-label="Сповіщення"]').click()
    await page.getByText(/Сповіщення|Немає сповіщень/).first().waitFor()
  })
  await snap(page, 'profile', async () => {
    await page.locator('.tabbar [aria-label="Профіль"]').click()
    await page.getByText('Налаштування').waitFor()
  })
  // Видалення акаунта — фаза 5. Незворотна дія з набором слова, тобто єдиний
  // екран, чия кнопка СВІДОМО лишається неактивною на кадрі: саме так його й
  // бачить користувач, доки не вписав підтвердження.
  // «Написати нам» (083): форма з полем, кнопка неактивна, доки поле порожнє.
  await snap(page, 'feedback', async () => {
    await page.getByRole('button', { name: 'Написати нам' }).click()
    await page.getByLabel('Ваше повідомлення').waitFor()
  })
  await snap(page, 'delete-account', async () => {
    await page.locator('.hdr-back').click()
    await page.getByText('Налаштування').waitFor()
    await page.locator('.del-acc').click()
    await page.getByLabel('Підтвердження видалення').waitFor()
  })

  // Блок «Хто переглядав» — другий СТАН екрана сповіщень. Підміна
  // `property_views` іде ПІСЛЯ кадру `notifications`, інакше той втратив би
  // свій порожній стан; сам блок малюється лише за іменованих глядачів.
  await page.route('**/rest/v1/property_views**', (r) => json(r, [
    { property: { id: PROPERTIES[0].id, db_id: DB_ID, name: PROPERTIES[0].name, owner_id: OWNER.id }, database: null, collection: null, viewer_id: 'v-realtor', viewer_name: 'Олена Рієлтор', created_at: '2025-09-14T10:00:00.000Z' },
    { property: { id: PROPERTIES[1].id, db_id: DB_ID, name: PROPERTIES[1].name, owner_id: OWNER.id }, database: null, collection: null, viewer_id: 'v-realtor', viewer_name: 'Олена Рієлтор', created_at: '2025-09-14T09:00:00.000Z' },
    { property: null, database: { id: DB_ID, name: 'БЦ Рубін', owner_id: OWNER.id }, collection: null, viewer_id: 'v-editor', viewer_name: 'Оля Редактор', created_at: '2025-09-12T18:30:00.000Z' },
  ]))
  await snap(page, 'notifications-viewers', async () => {
    await page.goto('/'); await page.getByText('Мої бази').waitFor()
    await page.locator('.tabbar [aria-label="Сповіщення"]').click()
    await page.getByText('Хто переглядав').waitFor()
  })

  // Підтвердження платежу — СВІДОМО останнім кадром власника. Екран досяжний
  // лише коли розклад уже є, а підміна `rent_payments` живого розкладу зачепила
  // б і «Сповіщення» (useUpcomingPayments рахує найближчий платіж саме звідти),
  // тобто перемалювала б чужий бейслайн. Останнім кроком підміняти безпечно.
  await page.route('**/rest/v1/rent_payments**', (r) => {
    const row = {
      id: '60000000-0000-0000-0000-000000000001', property_id: PROPERTIES[0].id,
      owner_id: OWNER.id, due_day: 5, notify_days_before: 3, is_active: true,
      created_at: NOW, updated_at: NOW,
    }
    return json(r, (r.request().headers()['accept'] ?? '').includes('object') ? row : [row])
  })
  await snap(page, 'payment-confirm', async () => {
    await page.goto('/'); await page.getByText('Мої бази').waitFor()
    await page.getByText('БЦ Рубін').first().click(); await page.getByText('Всі 3').waitFor()
    await page.getByLabel('Меню бази').click()
    await page.getByText('Календар платежів').click()
    await page.getByText(/Календар платежів|Прострочено/).first().waitFor()
    await page.getByRole('button', { name: /Отримано/ }).first().click()
    await page.getByText('Підтвердити платіж').waitFor()
  })

  // Календар із ДАНИМИ і його архів. Кадр `payment-calendar` вище — це стан
  // «розкладу немає», тобто картки платежів, заборгованість і архів не мав
  // жоден бейслайн. Розклад заведено в серпні, тож серпень — борг, вересень
  // сплачено, жовтень попереду. Старий платіж Офісу 102 лежить у закритій
  // оренді — архів мусить підписати його ТОДІШНІМ орендарем, а не нинішнім.
  await page.route('**/rest/v1/rent_payments**', (r) => {
    const row = {
      id: '60000000-0000-0000-0000-000000000001', property_id: PROPERTIES[0].id,
      owner_id: OWNER.id, due_day: 5, notify_days_before: 3, is_active: true,
      created_at: '2025-08-01T09:00:00.000Z', updated_at: NOW,
    }
    return json(r, (r.request().headers()['accept'] ?? '').includes('object') ? row : [row])
  })
  const paid = (id: string, propertyId: string, due: string, amount: number, notes: string | null) => ({
    id, property_id: propertyId, owner_id: OWNER.id, due_date: due, paid_at: `${due}T10:00:00.000Z`,
    amount, status: 'paid', notes, created_at: NOW, updated_at: NOW,
  })
  const RECORDS = [
    paid('71000000-0000-0000-0000-000000000001', PROPERTIES[0].id, '2025-09-05', 2250, 'Переказ на рахунок'),
    paid('71000000-0000-0000-0000-000000000002', PROPERTIES[1].id, '2024-06-05', 1200, null),
  ]
  await page.route('**/rest/v1/rent_payment_records**', (r) => {
    const rows = filterRows(r.request().url(), RECORDS)
    return json(r, (r.request().headers()['accept'] ?? '').includes('object') ? (rows[0] ?? null) : rows)
  })
  await snap(page, 'payment-calendar-items', async () => {
    await page.goto('/'); await page.getByText('Мої бази').waitFor()
    await page.getByText('БЦ Рубін').first().click(); await page.getByText('Всі 3').waitFor()
    await page.getByLabel('Меню бази').click()
    await page.getByText('Календар платежів').click()
    await page.locator('.over', { hasText: 'Заборгованість' }).waitFor({ timeout: 15_000 })
  })
  await snap(page, 'payment-calendar-archive', async () => {
    await page.locator('.seg-b', { hasText: 'Архів' }).click()
    await page.getByText('Всього отримано за весь час').waitFor({ timeout: 15_000 })
  })
  // ДОПЛАТА (071): серпневий борг частково оплачено — картка з рядком
  // «Отримано … з …» і пігулкою «Доплата», а форма з підсумком і рядком
  // надходження. Таблицю надходжень харнес за замовчуванням вважає відсутньою,
  // тож вона вмикається тут, після кадрів «без 071».
  const PARTIAL_AUG = { ...paid('71000000-0000-0000-0000-000000000003', PROPERTIES[0].id, '2025-08-05', 1000, null),
    status: 'partial', amount_due: 2250, paid_at: '2025-08-07T10:00:00.000Z' }
  await page.route('**/rest/v1/rent_payment_records**', (r) => {
    const rows = filterRows(r.request().url(), [...RECORDS, PARTIAL_AUG])
    return json(r, (r.request().headers()['accept'] ?? '').includes('object') ? (rows[0] ?? null) : rows)
  })
  await page.route('**/rest/v1/rent_payment_parts**', (r) => json(r, [{
    id: '72000000-0000-0000-0000-000000000001', record_id: PARTIAL_AUG.id, amount: 1000,
    paid_at: PARTIAL_AUG.paid_at, notes: 'Готівка', created_at: NOW,
  }]))
  await snap(page, 'payment-calendar-partial', async () => {
    await page.goto('/'); await page.getByText('Мої бази').waitFor()
    await page.getByText('БЦ Рубін').first().click(); await page.getByText('Всі 3').waitFor()
    await page.getByLabel('Меню бази').click()
    await page.getByText('Календар платежів').click()
    await page.getByRole('button', { name: /Доплата/ }).first().waitFor({ timeout: 15_000 })
  })
  await snap(page, 'payment-confirm-partial', async () => {
    await page.getByRole('button', { name: /Доплата/ }).first().click()
    await page.getByLabel('Підсумок платежу').waitFor({ timeout: 15_000 })
  })
  // СУМА ЗА ПЕРІОД і АВТОР надходження (072/073): обидві таблиці вмикаються
  // тут, після кадрів «без них». Надходження вписав редактор — його імʼя видно.
  await page.route('**/rest/v1/property_rent_terms**', (r) => json(r, []))
  await page.route('**/rest/v1/rent_payment_parts**', (r) => json(r, [{
    id: '72000000-0000-0000-0000-000000000001', record_id: PARTIAL_AUG.id, amount: 1000,
    paid_at: PARTIAL_AUG.paid_at, notes: 'Готівка', created_at: NOW,
    created_by: '00000000-0000-0000-0000-0000000000e1', created_by_name: 'Оля Редакторка',
  }]))
  await snap(page, 'payment-confirm-due', async () => {
    await page.goto('/'); await page.getByText('Мої бази').waitFor()
    await page.getByText('БЦ Рубін').first().click(); await page.getByText('Всі 3').waitFor()
    await page.getByLabel('Меню бази').click()
    await page.getByText('Календар платежів').click()
    await page.getByRole('button', { name: /Доплата/ }).first().click({ timeout: 15_000 })
    await page.locator('.part-who').waitFor({ timeout: 15_000 })
  })
  await snap(page, 'payment-due', async () => {
    await page.getByRole('button', { name: /Змінити суму за період/ }).click()
    await page.getByLabel('Сума до сплати за період').waitFor({ timeout: 15_000 })
  })
  // ЖУРНАЛ ЗМІН (073): події двох днів і двох людей — групи й підписи «хто».
  await page.route('**/rest/v1/db_activity**', (r) => json(r, [
    { id: '75000000-0000-0000-0000-000000000001', db_id: DB_ID, property_id: PROPERTIES[0].id, property_name: 'Офіс 101',
      actor_id: '00000000-0000-0000-0000-0000000000e1', actor_name: 'Оля Редакторка', kind: 'payment_received',
      details: { due_date: '2025-08-05', amount: 1000 }, created_at: '2025-09-15T08:10:00.000Z' },
    { id: '75000000-0000-0000-0000-000000000002', db_id: DB_ID, property_id: PROPERTIES[0].id, property_name: 'Офіс 101',
      actor_id: OWNER.id, actor_name: 'Микола', kind: 'terms_changed',
      details: { from: { rent_rate: 16, rent_type: 'per_m2' }, to: { rent_rate: 18, rent_type: 'per_m2' } }, created_at: '2025-09-15T07:40:00.000Z' },
    { id: '75000000-0000-0000-0000-000000000003', db_id: DB_ID, property_id: PROPERTIES[1].id, property_name: 'Офіс 102',
      actor_id: '00000000-0000-0000-0000-0000000000e1', actor_name: 'Оля Редакторка', kind: 'property_rented',
      details: { tenant: 'ФОП Іванов' }, created_at: '2025-09-14T15:20:00.000Z' },
    { id: '75000000-0000-0000-0000-000000000004', db_id: DB_ID, property_id: PROPERTIES[1].id, property_name: 'Офіс 102',
      actor_id: OWNER.id, actor_name: 'Микола', kind: 'file_deleted',
      details: { name: 'Договір оренди 2024.pdf' }, created_at: '2025-09-14T11:05:00.000Z' },
  ]))
  await snap(page, 'db-activity', async () => {
    await page.goto('/'); await page.getByText('Мої бази').waitFor()
    await page.getByText('БЦ Рубін').first().click(); await page.getByText('Всі 3').waitFor()
    await page.getByLabel('Меню бази').click()
    await page.getByText('Журнал змін', { exact: true }).click()
    await page.locator('.act-row').first().waitFor({ timeout: 15_000 })
  })
  // «Інші доступи» — секція, що зʼявляється на «Моїх базах», лише коли власник
  // сам підписаний на чужу базу чи є гостем. ОСТАННІЙ кадр журналу: підміни
  // нижче живуть на сторінці до кінця тесту.
  const SUB_DB = { ...DB, id: '10000000-0000-0000-0000-000000000003', owner_id: '00000000-0000-0000-0000-000000000099', name: 'БЦ Колеги', color: 'green' }
  await page.route('**/rest/v1/realtor_subscriptions**', (r) => json(r, [{
    id: '30000000-0000-0000-0000-000000000005', realtor_id: OWNER.id, db_id: SUB_DB.id, created_at: NOW, database: SUB_DB,
  }]))
  await page.route('**/rest/v1/guest_links**', (r) => {
    if (!r.request().url().includes('guest_user_id=eq.')) return r.fallback()
    return json(r, [{
      id: '30000000-0000-0000-0000-000000000006', property_id: PROPERTIES[0].id, db_id: null,
      label: 'Склад на Подолі', status: 'active', owner_id: SUB_DB.owner_id, guest_user_id: OWNER.id,
      property: { ...PROPERTIES[0], name: 'Склад 7' }, database: null,
    }])
  })
  await snap(page, 'db-list-other-access', async () => {
    await page.goto('/'); await page.getByText('Мої бази').waitFor()
    await page.getByRole('region', { name: 'Інші доступи' }).getByText('Склад 7').waitFor({ timeout: 15_000 })
    await page.locator('.body').evaluate((b) => { b.scrollTop = b.scrollHeight })
    await page.waitForTimeout(400)
  })
})

// ── Realtor ───────────────────────────────────────────────────────────────────
test('screens · realtor', async ({ page }) => {
  await determinism(page)
  const REALTOR = { ...DEFAULT_USER, role: 'realtor' as const, first_name: 'Олена' }
  const RDB = { ...DB, owner_id: '00000000-0000-0000-0000-000000000099' }
  await setupApp(page, { user: REALTOR })
  await page.route('**/rest/v1/realtor_subscriptions**', (r) => json(r, [{
    id: '30000000-0000-0000-0000-000000000009', realtor_id: REALTOR.id, db_id: DB_ID, created_at: NOW, database: RDB,
  }]))
  await page.route('**/rest/v1/properties**', (r) => json(r, PROPERTIES))
  await page.route('**/rest/v1/collections**', (r) => json(r, []))
  await page.addInitScript(() => localStorage.setItem('ob_v1', JSON.stringify(['owner-fab', 'obj-fab', 'realtor-qr', 'col-fab'])))

  await snap(page, 'realtor-dashboard', async () => {
    await page.goto('/'); await page.getByText('Робочі бази').waitFor({ timeout: 20_000 })
  })
  await snap(page, 'realtor-database', async () => {
    await page.getByText('БЦ Рубін').first().click()
    await page.getByText(/Всі \d/).first().waitFor()
    // Останній видимий рядок сідає рівно на межу `--tg-vh` (568px), де
    // стилізований контент бази переходить у чистий чорний фон екрана. `.obj-card`
    // — це `.glass-s` з `backdrop-filter: blur`, і саме на цій різкій межі
    // світло↔чорне його блюр-семпл найчутливіший до GPU/драйвера: на CI й тут дає
    // видимо інший відтінок картки за ідентичного DOM/даних (перевірено —
    // ARIA-дерево й увесь інший кадр збігаються піксель-в-піксель, різниця лежить
    // рівно в межах цього рядка). Не гарди дизайну заради цього — маскуємо
    // ЛИШЕ рядок, що впирається у межу.
  }, [page.locator('.obj-card').last()])
  await snap(page, 'qr-scanner', async () => {
    await page.goto('/'); await page.getByText('Робочі бази').waitFor()
    await page.getByRole('button', { name: 'Додати базу за QR' }).click()
    await page.getByText(/Сканер|Відскануйте/).first().waitFor()
  })
  await snap(page, 'collections', async () => {
    await page.goto('/'); await page.getByText('Робочі бази').waitFor()
    await page.locator('.tabbar [aria-label="Підбірки"]').click()
    await page.getByText(/Підбірки|Немає підбірок/).first().waitFor()
  })
  // Кадр ОСТАННІЙ: підміна `collections` живе на сторінці до кінця прогону, а
  // кадр `collections` вище знімає саме порожній стан.
  await page.route('**/rest/v1/collections**', (r) => json(r, [{
    id: '70000000-0000-0000-0000-000000000001', realtor_id: REALTOR.id,
    name: 'Для клієнта А', is_draft: false, share_token: 'ff00112233445566778899aa',
    share_expires_at: null, created_at: NOW, updated_at: NOW,
  }]))
  await page.route('**/rest/v1/property_views**', (r) => json(r, [
    { id: 'cv1', property_id: null, viewer_id: null, viewer_name: 'Веб-перегляд підбірки', action: 'view', created_at: '2025-09-14T10:00:00.000Z' },
    { id: 'cv2', property_id: null, viewer_id: null, viewer_name: 'Веб-перегляд підбірки', action: 'view', created_at: '2025-09-12T18:30:00.000Z' },
  ]))
  await snap(page, 'collection-analytics', async () => {
    await page.goto('/'); await page.getByText('Робочі бази').waitFor()
    await page.locator('.tabbar [aria-label="Підбірки"]').click()
    await page.getByText('Для клієнта А').first().click()
    await page.getByText('Аналітика підбірки').click()
    await page.locator('.hdr-t').getByText('Аналітика підбірки').waitFor()
  })
  // Рієлтору базу забрали (ротація/відкликання знімають підписку, 069): рядок
  // бази RLS більше не віддає, і екран каже це прямо, без «перевір звʼязок».
  await page.route('**/rest/v1/databases**', (r) => {
    if (!(r.request().headers()['accept'] ?? '').includes('object')) return r.fallback()
    return r.fulfill({ status: 406, contentType: 'application/json', body: JSON.stringify({
      code: 'PGRST116', details: 'The result contains 0 rows', hint: null,
      message: 'JSON object requested, multiple (or no) rows returned' }) })
  })
  await snap(page, 'realtor-database-gone', async () => {
    await page.goto('/'); await page.getByText('Робочі бази').waitFor()
    await page.getByText('БЦ Рубін').first().click()
    await page.getByText('Доступу до бази більше немає').waitFor({ timeout: 15_000 })
  })
  // `prop_` від стороннього: оголошення за токеном замість «Обʼєкт не
  // знайдено». ОСТАННІЙ кадр: init-скрипт підміняє `start_param` назавжди.
  await page.route('**/rest/v1/rpc/lookup_shared_property', (r) => json(r, [
    { id: PROPERTIES[0].id, db_id: DB_ID },
  ]))
  await page.route('**/rest/v1/properties**', (r) =>
    r.request().url().includes('id=eq.') ? json(r, []) : r.fallback())
  await page.route('**/rest/v1/rpc/get_public_property_preview', (r) => json(r, [{
    property_id: PROPERTIES[0].id, property_name: 'Офіс 101', property_status: 'free',
    property_floor: '2', property_area_useful: 45, property_area_total: 52,
    property_area_basis: 'total', property_rent_type: 'per_m2', property_rent_rate: 18,
    property_sale_price: null, property_description: 'Світлий офіс з вікнами на дві сторони, поруч метро.',
    db_name: 'БЦ Рубін', owner_first_name: 'Микола', owner_last_name: 'К.',
    owner_tg_username: 'mykola', owner_phone: null, owner_currency: 'USD', photos: ['p/1.jpg'],
  }]))
  await page.addInitScript(() => {
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    const tg = (window as any).Telegram?.WebApp
    if (tg?.initDataUnsafe) tg.initDataUnsafe.start_param = 'prop_bb0000000000000000000011'
  })
  await snap(page, 'shared-property', async () => {
    await page.goto('/')
    await page.getByRole('button', { name: 'Написати' }).waitFor({ timeout: 20_000 })
  })
})

// ── Guest ─────────────────────────────────────────────────────────────────────
test('screens · guest', async ({ page }) => {
  await determinism(page)
  const GUEST = { ...DEFAULT_USER, first_name: 'Гість' } as unknown as HarnessUser
  ;(GUEST as unknown as { role: string }).role = 'guest'
  const PROPERTY = { ...PROPERTIES[0], owner_id: '00000000-0000-0000-0000-000000000099' }
  await setupApp(page, { user: GUEST })
  await page.route('**/rest/v1/guest_links**', (r) => json(r, [{
    id: '50000000-0000-0000-0000-000000000001', owner_id: PROPERTY.owner_id,
    property_id: PROPERTY.id, db_id: null, invite_token: 'gg000000000000000000001',
    label: 'Мій орендар', guest_user_id: GUEST.id, status: 'active', claimed_at: NOW,
    created_at: NOW, property: PROPERTY, database: null,
  }]))
  await page.route('**/rest/v1/properties**', (r) => {
    // .single() детальної чекає ОБʼЄКТ — масив у відповідь лишає екран на спінері
    const accept = r.request().headers()['accept'] ?? ''
    return json(r, accept.includes('object') ? PROPERTY : [PROPERTY])
  })

  await snap(page, 'guest-home', async () => {
    await page.goto('/'); await page.getByText("Мої обʼєкти").waitFor({ timeout: 20_000 })
  })
  await snap(page, 'guest-property', async () => {
    await page.getByText('Офіс 101').first().click()
    await page.getByText('Корисна', { exact: true }).waitFor({ timeout: 15_000 })
  })
})

// ── Auth / onboarding ─────────────────────────────────────────────────────────
test('screens · welcome', async ({ page }) => {
  await determinism(page)
  await snap(page, 'welcome', async () => {
    await setupApp(page, { user: { ...DEFAULT_USER, role: null }, noAutoLogin: true })
    await page.goto('/?fromLogout=1')
    await page.waitForTimeout(1600)
  })
})

test('screens · onboarding', async ({ page }) => {
  await determinism(page)
  // A role:null user auto-logs-in and lands on role-select (useAuth navigateRoot).
  await setupApp(page, { user: { ...DEFAULT_USER, role: null } })
  await snap(page, 'role-select', async () => {
    await page.goto('/')
    await page.getByText('Власник').first().waitFor({ timeout: 20_000 })
  })
  await snap(page, 'profile-setup', async () => {
    await page.getByText('Власник').first().click()
    await page.getByText('Продовжити →').click()
    await page.getByPlaceholder('you@email.com').waitFor()
  })
})

// ── Public /v viewer ──────────────────────────────────────────────────────────
test('screens · public /v', async ({ page }) => {
  await determinism(page)
  await page.addInitScript(() => {
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    ;(window as any).Telegram = { WebApp: { openTelegramLink() {}, ready() {}, expand() {} } }
  })
  const PROP_PREVIEW = {
    property_id: '2', property_name: 'Офіс 101', property_status: 'free',
    property_floor: '3', property_area_useful: 100, property_area_total: 120,
    property_rent_type: 'per_m2', property_rent_rate: 18, property_utilities_rate: 2.5,
    property_description: 'Світлий офіс у центрі.', property_address: 'вул. Хрещатик, 1',
    property_has_parking: false, property_parking_spaces: 0, property_parking_type: null,
    property_ev_charger: false, property_sale_price: null, share_expires_at: null,
    db_id: '1', db_name: 'БЦ Рубін', db_type: 'business_center', db_color: 'pink',
    owner_first_name: 'Микола', owner_last_name: 'К.', owner_tg_username: 'mykola',
    owner_phone: '+380670000000', owner_currency: 'USD', photos: [],
  }
  const DB_ROWS = [{
    db_id: '1', db_name: 'БЦ Рубін', db_type: 'business_center', db_color: 'pink',
    share_expires_at: null, property_id: '2', property_name: 'Офіс 101',
    property_status: 'free', property_floor: '3', property_area_useful: 100,
    property_area_total: 120, property_rent_type: 'per_m2', property_rent_rate: 18,
    property_sale_price: null,
    property_description: 'Світлий офіс у центрі, панорамні вікна.',
    owner_first_name: 'Микола', owner_last_name: 'К.',
    owner_tg_username: 'mykola', owner_phone: '+380670000000', owner_currency: 'UAH',
    first_photo: null,
  }]
  const COL_ROWS = [{
    collection_id: '4', collection_name: 'Підбірка для клієнта', share_expires_at: null,
    realtor_first_name: 'Олена', realtor_last_name: 'Р.', realtor_tg_username: 'olena',
    realtor_phone: '+380670000001', property_id: '2', property_name: 'Квартира 12',
    property_status: 'free', property_floor: '5', property_area_useful: 60,
    property_area_total: 65, property_rent_type: 'per_m2', property_rent_rate: 15,
    property_description: null, db_id: '1', db_name: 'ЖК Липки', db_type: 'residential',
    db_color: 'blue', first_photo: null,
  }]
  await page.route('**/rest/v1/rpc/get_public_property_preview', (r) => json(r, [PROP_PREVIEW]))
  await page.route('**/rest/v1/rpc/get_public_db_preview', (r) => json(r, DB_ROWS))
  await page.route('**/rest/v1/rpc/get_public_collection_preview', (r) => json(r, COL_ROWS))
  await page.route('**/rest/v1/rpc/record_public_view', (r) => json(r, true))

  await snap(page, 'v-property', async () => {
    await page.goto('/v/?prop=aabbccddeeff001122334455')
    await page.getByText('Офіс 101').first().waitFor({ timeout: 20_000 })
  })
  await snap(page, 'v-database', async () => {
    await page.goto('/v/?db=aabbccddeeff001122334455')
    await page.getByText('БЦ Рубін').first().waitFor({ timeout: 20_000 })
  })
  await snap(page, 'v-collection', async () => {
    await page.goto('/v/?col=aabbccddeeff001122334455')
    await page.getByText('Підбірка для клієнта').first().waitFor({ timeout: 20_000 })
  })
})
