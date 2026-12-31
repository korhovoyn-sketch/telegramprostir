import { test, expect, type Page, type Route } from '@playwright/test'
import { setupApp, DEFAULT_USER, jsonRoute, skipCoachmarks, jsonRoute as json } from './helpers/harness'

/**
 * Оповіщення НАСКРІЗЬ: бейдж непрочитаних у таббарі, автопозначення при вході,
 * «Прочитано», видалення, фільтри вкладок, порожній стан.
 *
 * Раніше екран лише ВІДКРИВАЛИ (скріншот-тур і обхід нативного клієнта), а
 * жодна функція `useNotifications` — markRead / markAllAsRead / deleteNotification
 * і сам лічильник — не перевірялась.
 */

const USER = { ...DEFAULT_USER, role: 'owner' as const, first_name: 'Микола' }
const DB_ID = '10000000-0000-0000-0000-000000000001'
const NOW = new Date()
const iso = (daysAgo: number) => new Date(NOW.getTime() - daysAgo * 86400000).toISOString()

const DB = {
  id: DB_ID, owner_id: USER.id, name: 'БЦ Рубін', address: 'вул. Хрещатик, 1',
  type: 'business_center', color: 'pink', share_token: 'aabbccddeeff001122334455',
  share_expires_at: null, created_at: iso(30), updated_at: iso(1),
}

function notif(n: number, over: Record<string, unknown> = {}) {
  return {
    id: `90000000-0000-0000-0000-00000000000${n}`, user_id: USER.id,
    type: 'view', title: `Перегляд обʼєкта ${n}`, body: 'Гість відкрив картку',
    is_read: false, data: {}, created_at: iso(n), ...over,
  }
}

interface Wire { patches: string[]; deletes: string[] }

/** Розклад платежів для `useUpcomingPayments` (обʼєкт приходить вкладеним). */
function schedule(dueDay: number, over: Record<string, unknown> = {}) {
  return {
    property_id: '20000000-0000-0000-0000-000000000001',
    due_day: dueDay,
    property: {
      id: '20000000-0000-0000-0000-000000000001', db_id: DB_ID, name: 'Офіс 101',
      tenant_name: 'Фоп Плотко', status: 'occupied',
      rent_type: 'per_m2', rent_rate: 18, area_useful: 100,
    },
    ...over,
  }
}

/**
 * Час ЗАМОРОЖУЄТЬСЯ для платіжних гардів, і без цього вони недетерміновані:
 * хук бере день місяця з розкладу, тож «через 3 дні» на 29-те число означало б
 * уже НАСТУПНИЙ місяць, а перша неоплачена дата лишалась би в цьому — тобто
 * той самий тест читав би «прострочено на 28 днів» раз на місяць.
 */
const FROZEN = new Date('2025-09-10T10:00:00.000Z')

async function setup(page: Page, notifications: unknown[], opts: { schedules?: unknown[]; records?: unknown[] } = {}): Promise<Wire> {
  const wire: Wire = { patches: [], deletes: [] }
  await setupApp(page, { user: USER })
  await skipCoachmarks(page)

  await page.route('**/rest/v1/databases**', (r) =>
    json(r, (r.request().headers()['accept'] ?? '').includes('object') ? DB : [DB]))
  await page.route('**/rest/v1/properties**', (r) => json(r, []))
  await page.route('**/rest/v1/notifications**', (r) => {
    const m = r.request().method()
    if (m === 'PATCH') { wire.patches.push(r.request().url()); return json(r, []) }
    if (m === 'DELETE') {
      wire.deletes.push(r.request().url())
      // Віддаємо ВИДАЛЕНІ рядки, а не порожній масив. Порожній — це рівно та
      // форма, якою PostgREST під RLS повідомляє про ВІДМОВУ, і `assertAffected`
      // у масовому видаленні законно вважав би її провалом. Мок, що моделює
      // успіх формою відмови, робить зелений тест доказом нічого.
      const ids = decodeURIComponent(r.request().url()).match(/id=in\.\(([^)]*)\)/)?.[1]
      if (ids) return json(r, ids.split(',').map((id) => ({ id: id.replace(/"/g, '') })))
      return json(r, [])
    }
    return json(r, notifications)
  })
  await page.route('**/rest/v1/rent_payments**', (r) => json(r, opts.schedules ?? []))
  await page.route('**/rest/v1/rent_payment_records**', (r) => json(r, opts.records ?? []))
  for (const t of ['property_folders', 'property_files', 'property_views', 'db_members']) {
    await page.route(`**/rest/v1/${t}**`, (r) => json(r, []))
  }
  return wire
}

async function openApp(page: Page) {
  await page.goto('/')
  await expect(page.getByText('Мої бази')).toBeVisible({ timeout: 20_000 })
}

const badge = (page: Page) => page.locator('.tabbar .tab-badge')

test('бейдж непрочитаних показує кількість і зникає після прочитання', async ({ page }) => {
  const wire = await setup(page, [notif(1), notif(2), notif(3, { is_read: true })])
  await openApp(page)

  // Дві непрочитані з трьох.
  await expect(badge(page)).toHaveText('2', { timeout: 15_000 })

  await page.locator('.tabbar [aria-label="Сповіщення"]').click()
  await expect(page.getByText('Сповіщення').first()).toBeVisible()

  // Вхід на екран сам позначає все прочитаним — PATCH пішов, бейдж зник.
  await expect.poll(() => wire.patches.length, { timeout: 10_000 }).toBeGreaterThan(0)
  await expect(badge(page)).toHaveCount(0)
})

test('«Прочитано» в хедері доступне лише поки є непрочитані', async ({ page }) => {
  await setup(page, [notif(1), notif(2)])
  await openApp(page)
  await page.locator('.tabbar [aria-label="Сповіщення"]').click()

  // Автопозначення на вході вже спрацювало, тож кнопки не має бути:
  // показувати дію, яка нічого не змінить, — обман.
  await expect(page.getByRole('button', { name: 'Прочитано' })).toHaveCount(0)
  await expect(page.getByText('нових')).toHaveCount(0)
})

test('видалення сповіщення прибирає рядок і не відкриває картку', async ({ page }) => {
  const wire = await setup(page, [notif(1), notif(2)])
  await openApp(page)
  await page.locator('.tabbar [aria-label="Сповіщення"]').click()
  await expect(page.getByText('Перегляд обʼєкта 1')).toBeVisible({ timeout: 15_000 })

  await page.locator('.notif-del').first().click()

  await expect.poll(() => wire.deletes.length, { timeout: 10_000 }).toBe(1)
  await expect(page.getByText('Перегляд обʼєкта 1')).toHaveCount(0)
  // stopPropagation: тап по хрестику не мусить навігувати на обʼєкт.
  await expect(page.getByText('Сповіщення').first()).toBeVisible()
})

// Вкладки описують ЛИШЕ те, що застосунок реально створює. Єдиний виробник
// рядків — edge-функція `send-reminders`, і типів у неї два: `rent_reminder`
// (розклад платежів) і `lease_reminder` (кінець договору, міграція 065).
// Вкладки «Перегляди»/«Повідомлення»/«Система» прибрані: у проді вони були
// назавжди порожні, а старий тест цього не бачив, бо сам підсовував `type:'view'`.
/**
 * ОЧИСТИТИ ВСІ — і чому саме з підтвердженням.
 *
 * Раніше список чистився лише по одному хрестику, а `rent_reminder` і
 * `lease_reminder` капають щомісяця. Undo тут НЕМОЖЛИВИЙ у принципі: міграція
 * 035 дає клієнту SELECT/UPDATE/DELETE, але INSERT-політики на `notifications`
 * немає взагалі — повернути видалене RLS не дасть. Тому питаємо ДО.
 */
test('«Очистити всі» питає підтвердження і видаляє весь список', async ({ page }) => {
  const wire = await setup(page, [notif(1), notif(2), notif(3)])
  await openApp(page)
  await page.locator('.tabbar [aria-label="Сповіщення"]').click()
  await expect(page.getByText('Перегляд обʼєкта 1')).toBeVisible({ timeout: 15_000 })

  await page.getByRole('button', { name: /Очистити всі/ }).click()

  // Підтвердження обовʼязкове: дія незворотна, і саме це має бути в тексті.
  const confirm = page.locator('.modal', { hasText: 'Очистити сповіщення' })
  await expect(confirm).toBeVisible({ timeout: 10_000 })
  await expect(confirm).toContainText(/неможливо/)
  await confirm.getByRole('button', { name: /^Очистити$/ }).click()

  await expect.poll(() => wire.deletes.length, { timeout: 10_000 }).toBe(1)
  // Видаляємо ЗА СПИСКОМ ID, а не по user_id: інакше під ніж потрапили б рядки,
  // що приїхали realtime-пушем уже після того, як користувач глянув на список.
  expect(decodeURIComponent(wire.deletes[0])).toContain('id=in.')
  await expect(page.getByText('Перегляд обʼєкта 1')).toHaveCount(0)
})

test('відмова в підтвердженні НЕ видаляє нічого', async ({ page }) => {
  const wire = await setup(page, [notif(1), notif(2)])
  await openApp(page)
  await page.locator('.tabbar [aria-label="Сповіщення"]').click()
  await expect(page.getByText('Перегляд обʼєкта 1')).toBeVisible({ timeout: 15_000 })

  await page.getByRole('button', { name: /Очистити всі/ }).click()
  const confirm = page.locator('.modal', { hasText: 'Очистити сповіщення' })
  await expect(confirm).toBeVisible({ timeout: 10_000 })
  await confirm.getByRole('button', { name: /Скасувати/ }).click()

  await page.waitForTimeout(600)
  expect(wire.deletes, 'скасоване підтвердження не сміє нічого видаляти').toHaveLength(0)
  await expect(page.getByText('Перегляд обʼєкта 1')).toBeVisible()
})

test('вкладка «Платежі» лишає лише нагадування про оплату', async ({ page }) => {
  await setup(page, [
    notif(1, { type: 'rent_reminder', title: 'Платіж за Офіс 101' }),
    notif(2, { type: 'view', title: 'Перегляд обʼєкта 2' }),
  ])
  await openApp(page)
  await page.locator('.tabbar [aria-label="Сповіщення"]').click()
  await expect(page.getByText('Платіж за Офіс 101')).toBeVisible({ timeout: 15_000 })

  await page.locator('.seg-b', { hasText: 'Платежі' }).click()
  await expect(page.getByText('Платіж за Офіс 101')).toBeVisible()
  await expect(page.getByText('Перегляд обʼєкта 2'), 'чужий тип у «Платежах» не місце').toHaveCount(0)
})

test('вкладка «Договори»: свій тип лишається, чужі — ні', async ({ page }) => {
  // Гард на два різні дефекти одразу.
  //
  // Перший, історичний: гілки для `lease` у фільтрі не було взагалі, тож він
  // падав у фінальний `return true` — вкладка показувала ВСІ сповіщення
  // поспіль, тобто не фільтрувала нічого.
  //
  // Другий — рівно дзеркальний, і саме його легко внести, лагодячи перший:
  // гілка `return false` фільтрує «правильно» рівно доти, доки виробника
  // рядків не існує. Відколи 065 його дала, голий `false` ховає САМЕ ті рядки,
  // заради яких вкладка й потрібна. Тому перевіряються ОБИДВІ половини.
  await setup(page, [
    notif(1, { type: 'rent_reminder', title: 'Платіж за Офіс 101' }),
    notif(2, { type: 'view', title: 'Перегляд обʼєкта 2' }),
    notif(3, { type: 'lease_reminder', title: 'Договір: Офіс 103' }),
  ])
  await openApp(page)
  await page.locator('.tabbar [aria-label="Сповіщення"]').click()
  await expect(page.getByText('Платіж за Офіс 101')).toBeVisible({ timeout: 15_000 })

  await page.locator('.seg-b', { hasText: 'Договори' }).click()
  await expect(page.getByText('Договір: Офіс 103'), 'нагадування про договір — це і є ця вкладка').toBeVisible()
  await expect(page.getByText('Платіж за Офіс 101')).toHaveCount(0)
  await expect(page.getByText('Перегляд обʼєкта 2')).toHaveCount(0)
})

test('порожній стан замість пустого екрана', async ({ page }) => {
  await setup(page, [])
  await openApp(page)
  await expect(badge(page), 'без непрочитаних бейджа нема').toHaveCount(0)

  await page.locator('.tabbar [aria-label="Сповіщення"]').click()
  await expect(page.getByText('Немає сповіщень')).toBeVisible({ timeout: 15_000 })
  await expect(page.getByText(/Зʼявляться|зʼявляться/)).toBeVisible()
})

test('падіння запиту сповіщень не валить екран', async ({ page }) => {
  await setupApp(page, { user: USER })
  await skipCoachmarks(page)
  await page.route('**/rest/v1/databases**', (r) => jsonRoute(r, [DB]))
  await page.route('**/rest/v1/properties**', (r) => jsonRoute(r, []))
  await page.route('**/rest/v1/notifications**', (r) =>
    r.fulfill({ status: 500, contentType: 'application/json', body: JSON.stringify({ message: 'boom' }) }))
  for (const t of ['property_folders', 'property_files', 'rent_payments', 'rent_payment_records', 'property_views', 'db_members']) {
    await page.route(`**/rest/v1/${t}**`, (r) => jsonRoute(r, []))
  }

  await openApp(page)
  await page.locator('.tabbar [aria-label="Сповіщення"]').click()
  await expect(page.getByText('Сповіщення').first()).toBeVisible({ timeout: 15_000 })
  await expect(page.getByText('Щось пішло не так'), 'екран мусить вижити').toHaveCount(0)
})

test('повільний GET не оживляє бейдж після позначення прочитаним', async ({ page }) => {
  // Детермінований відтворювач гонки: GET сповіщень відповідає ПОВІЛЬНО, тож
  // якщо екран не дочікується завантаження перед markAllAsRead, серверні рядки
  // (де is_read ще false) перетруть локально прочитаний стан — бейдж повернеться,
  // а рядки намалюються непрочитаними. Саме це й ловив флейк у паралельному
  // прогоні, коли лічильник перевели на requestIdleCallback.
  const wire: Wire = { patches: [], deletes: [] }
  await setupApp(page, { user: USER })
  await skipCoachmarks(page)
  await page.route('**/rest/v1/databases**', (r) => json(r, [DB]))
  await page.route('**/rest/v1/properties**', (r) => json(r, []))
  await page.route('**/rest/v1/notifications**', async (r) => {
    const m = r.request().method()
    if (m === 'PATCH') { wire.patches.push(r.request().url()); return json(r, []) }
    if (m === 'DELETE') { wire.deletes.push(r.request().url()); return json(r, []) }
    await new Promise((res) => setTimeout(res, 500))
    return json(r, [notif(1), notif(2)])
  })
  for (const t of ['property_folders', 'property_files', 'rent_payments', 'rent_payment_records', 'property_views', 'db_members']) {
    await page.route(`**/rest/v1/${t}**`, (r) => json(r, []))
  }

  await openApp(page)
  await page.locator('.tabbar [aria-label="Сповіщення"]').click()
  await expect(page.getByText('Перегляд обʼєкта 1')).toBeVisible({ timeout: 15_000 })
  await expect.poll(() => wire.patches.length, { timeout: 10_000 }).toBeGreaterThan(0)

  // Даємо будь-якій запізнілій відповіді час перетерти стан.
  await page.waitForTimeout(900)
  await expect(badge(page), 'бейдж не мусить оживати').toHaveCount(0)
  await expect(page.getByRole('button', { name: 'Прочитано' }), 'кнопки «Прочитано» теж бути не має').toHaveCount(0)
})

// ── Найближчі платежі: закріплений блок, похідний від РОЗКЛАДУ ───────────────
//
// Скарга власника: «в оповіщенні не відображаються нагадування про платежі».
// Причина була архітектурна, а не в фільтрі: рядки `rent_reminder` пише лише
// edge-функція `send-reminders`, і лише в день нагадування — тобто решту
// місяця вкладка «Платежі» була порожня В ПРИНЦИПІ. Тепер найближчий платіж
// рахується з розкладу на клієнті, як і кінець договору.

async function openNotifications(page: Page) {
  await page.clock.setFixedTime(FROZEN)
  await openApp(page)
  await page.locator('.tabbar [aria-label="Сповіщення"]').click()
  await expect(page.getByText('Сповіщення').first()).toBeVisible({ timeout: 15_000 })
}

test('найближчий платіж видно у «Всі» і у «Платежах» — без жодного рядка в notifications', async ({ page }) => {
  await setup(page, [], { schedules: [schedule(13)] })
  await openNotifications(page)

  await expect(page.getByText('Найближчі платежі')).toBeVisible({ timeout: 15_000 })
  const row = page.locator('.notif-i', { hasText: 'Офіс 101' })
  await expect(row).toBeVisible()
  await expect(row).toContainText('Через 3 дні')
  // Орендар — частина рядка: без нього незрозуміло, з кого питати оплату.
  await expect(row).toContainText('Фоп Плотко')

  await page.locator('.seg-b', { hasText: 'Платежі' }).click()
  await expect(page.locator('.notif-i', { hasText: 'Офіс 101' })).toBeVisible()
})

test('сума — МІСЯЧНА, а не сира ставка за метр', async ({ page }) => {
  // Той самий клас помилки, що вже ловили в календарі: `rent_rate` для per_m2 —
  // це $/м², і показати його як суму до сплати означає показати $18 замість
  // $1 800. Нормалізує `monthlyRent` (100 м² × 18).
  await setup(page, [], { schedules: [schedule(13)] })
  await openNotifications(page)
  const row = page.locator('.notif-i', { hasText: 'Офіс 101' })
  await expect(row).toContainText('1 800')
  await expect(row, 'сира ставка за метр замість місячної суми').not.toContainText(/\$18(?!\d)/)
})

test('прострочений платіж лишається на екрані і позначений рівнем «overdue»', async ({ page }) => {
  await setup(page, [], { schedules: [schedule(5)] })
  await openNotifications(page)
  const row = page.locator('.notif-i', { hasText: 'Офіс 101' })
  await expect(row).toContainText('Прострочено на 5 днів')
  await expect(row).toHaveClass(/lvl-overdue/)
})

test('підтверджений платіж ЗНИКАЄ з блоку — це стан, а не подія', async ({ page }) => {
  // Головна перевага похідного блоку над рядком у `notifications`: він не
  // потребує прибирання. Оплачено 13.09 → найближчий стає 13.10, а це вже поза
  // вікном PAYMENT_ALERT_DAYS.
  await setup(page, [], {
    schedules: [schedule(13)],
    records: [{ property_id: '20000000-0000-0000-0000-000000000001', due_date: '2025-09-13', status: 'paid' }],
  })
  await openNotifications(page)
  await expect(page.getByText('Немає сповіщень')).toBeVisible({ timeout: 15_000 })
  await expect(page.getByText('Найближчі платежі')).toHaveCount(0)
})

test('рядок платежу — СПРАВЖНЯ кнопка, досяжна з клавіатури', async ({ page }) => {
  // Клікабельний <div> не оголошується читалкою і недосяжний Tab-ом — те саме
  // правило, через яке рядки шитів свого часу перевели на <button>.
  await setup(page, [], { schedules: [schedule(13)] })
  await openNotifications(page)
  const row = page.locator('.notif-i', { hasText: 'Офіс 101' })
  await expect(row).toBeVisible({ timeout: 15_000 })
  expect(await row.evaluate((el) => el.tagName.toLowerCase()),
    'рядок лишився <div> — з клавіатури до нього не дійти').toBe('button')
})

test('порожній розклад не малює блок і не ламає порожній стан', async ({ page }) => {
  await setup(page, [], { schedules: [] })
  await openNotifications(page)
  await expect(page.getByText('Найближчі платежі')).toHaveCount(0)
  await expect(page.getByText('Немає сповіщень')).toBeVisible()
})

test('ГЛОБАЛЬНИЙ лічильник, випущений РАНІШЕ, не воскрешає бейдж', async ({ page }) => {
  // Гонка, яку відтворюємо: запитів на `notifications` ДВА і від різних
  // власників — глобальний лічильник бейджа в `page.tsx` (на
  // `requestIdleCallback`) і сам екран (`load().then(markAllAsRead)`). Обидва
  // пишуть у стор УВЕСЬ список, тож виграє той, хто відповів ОСТАННІМ, а не
  // той, чиї дані свіжіші.
  //
  // ПОРЯДОК ТУТ КЕРОВАНИЙ ТЕСТОМ, а не таймерами. Попередня редакція будувала
  // його на снах (2.5с на випуск + 6с утримання + 4.5с на приземлення) і через
  // це падала в ПОВНОМУ паралельному прогоні на CI, лишаючись зеленою локально
  // 3/3: `requestIdleCallback` за специфікацією відкладається під
  // навантаженням, а всі запаси там були вгадані, не гарантовані.
  //
  // Тепер перший запит ВИСИТЬ, доки тест сам його не відпустить — саме тоді,
  // коли вже видно `markAllAsRead` на дроті. Ніяких перегонів із планувальником
  // браузера: послідовність подій та сама, але вона ВИМУШЕНА, а не очікувана.
  const wire: Wire = { patches: [], deletes: [] }
  let gets = 0
  // `!` — виконавець Promise присвоює синхронно, але TS цього не бачить і
  // звузив би тип до `never`.
  let releaseFirst!: () => void
  const firstHeld = new Promise<void>((res) => { releaseFirst = res })

  await setupApp(page, { user: USER })
  await skipCoachmarks(page)
  await page.route('**/rest/v1/databases**', (r) => json(r, [DB]))
  await page.route('**/rest/v1/properties**', (r) => json(r, []))
  await page.route('**/rest/v1/notifications**', async (r) => {
    const m = r.request().method()
    if (m === 'PATCH') { wire.patches.push(r.request().url()); return json(r, []) }
    if (m === 'DELETE') { wire.deletes.push(r.request().url()); return json(r, []) }
    const n = ++gets
    // Перший (глобальний) — тримаємо до явного дозволу. Решта — миттєво.
    if (n === 1) await firstHeld
    return json(r, [notif(1), notif(2)])
  })
  for (const t of ['property_folders', 'property_files', 'rent_payments', 'rent_payment_records', 'property_views', 'db_members']) {
    await page.route(`**/rest/v1/${t}**`, (r) => json(r, []))
  }

  await openApp(page)
  // Антивакуум: глобальний запит МУСИТЬ бути випущений до кліку, інакше першим
  // виявиться запит екрана і гард перевірятиме не ту послідовність.
  await expect.poll(() => gets, {
    message: 'глобальний лічильник не випустив запит — гард був би вакуумним',
    timeout: 15_000,
  }).toBeGreaterThan(0)

  await page.locator('.tabbar [aria-label="Сповіщення"]').click()
  await expect(page.getByText('Перегляд обʼєкта 1')).toBeVisible({ timeout: 15_000 })
  await expect.poll(() => wire.patches.length, { timeout: 15_000 }).toBeGreaterThan(0)

  // Аж ТЕПЕР віддаємо стару відповідь — ту, що везе `is_read:false`.
  releaseFirst()
  await expect(badge(page), 'відповідь на запит, випущений РАНІШЕ, повернула бейдж').toHaveCount(0)
  await expect(page.getByRole('button', { name: 'Прочитано' }),
    'разом із бейджем повернулась і кнопка «Прочитано»').toHaveCount(0)
})

// ── Заборгованість і початок договору ─────────────────────────────────────────
//
// Блок перебирав лише поточний і наступний місяць, тож неоплачений платіж за
// минулий місяць 1-го числа ЗНИКАВ — усупереч обіцянці «лишається, доки не
// підтвердять». А платіж за дату ДО початку договору, навпаки, рахувався боргом.

test('борг за минулий місяць лишається в блоці, доки його не підтвердять', async ({ page }) => {
  // Розклад заведено в липні; липень і серпень не оплачені. Показується
  // НАЙДАВНІШИЙ борг: 10.09 − 05.07 = 67 днів.
  await setup(page, [], { schedules: [schedule(5, { created_at: '2025-07-20T09:00:00.000Z' })] })
  await openNotifications(page)
  const row = page.locator('.notif-i', { hasText: 'Офіс 101' })
  await expect(row).toContainText('Прострочено на 67 днів')
  await expect(row).toHaveClass(/lvl-overdue/)
})

test('оплачений борг поступається наступному неоплаченому', async ({ page }) => {
  // Антивакуум до попереднього: записи на минулі місяці справді читаються.
  // Липень оплачено → найдавніший борг серпневий: 10.09 − 05.08 = 36 днів.
  await setup(page, [], {
    schedules: [schedule(5, { created_at: '2025-07-20T09:00:00.000Z' })],
    records: [{ property_id: '20000000-0000-0000-0000-000000000001', due_date: '2025-07-05', status: 'paid' }],
  })
  await openNotifications(page)
  await expect(page.locator('.notif-i', { hasText: 'Офіс 101' })).toContainText('Прострочено на 36 днів')
})

test('платіж до початку договору боргом не є', async ({ page }) => {
  // Здано 08.09 з оплатою 5-го: вересневого платежу немає, жовтневий — поза
  // вікном 14 днів, тож блоку немає взагалі.
  const s = schedule(5)
  await setup(page, [], {
    schedules: [{ ...s, property: { ...s.property, lease_start_date: '2025-09-08' } }],
  })
  await openNotifications(page)
  await expect(page.getByText('Немає сповіщень')).toBeVisible({ timeout: 15_000 })
  await expect(page.getByText('Найближчі платежі')).toHaveCount(0)
})

test('друге завантаження посеред першого не лишає екран порожнім', async ({ page }) => {
  // Запит екрана ще летить, а тут стартує ще один (повернення з фону; так само — відпалий
  // realtime-канал). Доти перша відповідь викидалась як застаріла, «прочитати все» анулювало
  // другу, і екран казав «Немає сповіщень», хоч вони є. Порядок вимушений, без снів.
  const held: Array<() => void> = []
  let holding = false
  let globalDone = false
  let patched = 0
  await setupApp(page, { user: USER })
  await skipCoachmarks(page)
  await page.route('**/rest/v1/databases**', (r) => json(r, [DB]))
  await page.route('**/rest/v1/properties**', (r) => json(r, []))
  for (const t of ['property_folders', 'property_files', 'rent_payments', 'rent_payment_records', 'property_views', 'db_members']) {
    await page.route(`**/rest/v1/${t}**`, (r) => json(r, []))
  }
  await page.route('**/rest/v1/notifications**', async (r) => {
    const m = r.request().method()
    if (m === 'PATCH') { patched++; return json(r, []) }
    if (m !== 'GET') return json(r, [])
    // Глобальний лічильник бачить ще порожню таблицю: список може прийти лише із запитів екрана.
    if (!holding) { globalDone = true; return json(r, []) }
    await new Promise<void>((res) => { held.push(res) })
    return json(r, [notif(1), notif(2)])
  })

  await openApp(page)
  await expect.poll(() => globalDone, { timeout: 15_000 }).toBe(true)
  holding = true
  await page.locator('.tabbar [aria-label="Сповіщення"]').click()
  await expect.poll(() => held.length, { timeout: 15_000 }).toBeGreaterThan(0)
  const own = held.length
  await page.evaluate(() => { document.dispatchEvent(new Event('visibilitychange')) })
  await expect.poll(() => held.length, { message: 'другий запит не випущено — гард вакуумний' }).toBeGreaterThan(own)

  held.slice(0, own).forEach((go) => go())
  await expect.poll(() => patched, { timeout: 15_000 }).toBeGreaterThan(0)
  held.slice(own).forEach((go) => go())
  await expect(page.getByText('Перегляд обʼєкта 1')).toBeVisible()
  await expect(badge(page)).toHaveCount(0)
})
