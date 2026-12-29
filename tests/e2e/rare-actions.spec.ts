import { test, expect, type Page } from '@playwright/test'
import { ALL_GROUPS, OWNER, prop, ownerFixtures, realtorFixtures, onboardingFixtures, atDbObjects } from './helpers/screens'
import { EXTRA_GROUPS } from './helpers/extraStates'
import { jsonRoute } from './helpers/harness'

// Дії й поведінка, яких до 12/2026 не натискав і не перевіряв ЖОДЕН тест
// (інвентар: 46 підписів дій без жодної згадки в tests/, плюс поведінка без
// підпису — ховання FAB, тост повільного зʼєднання, коучмарк). Пʼять із них
// виявились зламаними або поза системою — кожен такий тест нижче підписаний.
// Нова дія на екрані без тесту = той самий клас; додавай крок сюди.

const GROUPS = [...ALL_GROUPS, ...EXTRA_GROUPS]
async function at(page: Page, label: string) {
  for (const g of GROUPS) {
    const s = g.screens.find((x) => x.label === label)
    if (s) { await g.fixtures(page); await s.go(page); return }
  }
  throw new Error(`немає кроку ${label}`)
}

/** Шпигуни на всі шляхи «назовні»: посилання, завантаження, буфер. */
async function spyOut(page: Page) {
  await page.addInitScript(() => {
    const w = window as unknown as Record<string, unknown>
    const log: string[] = []
    w.__out = log
    window.open = ((u?: string | URL) => { log.push(`open:${String(u)}`); return null }) as typeof window.open
    const iv = setInterval(() => {
      const tg = (window as unknown as { Telegram?: { WebApp?: Record<string, unknown> } }).Telegram?.WebApp
      if (!tg) return
      clearInterval(iv)
      tg.openTelegramLink = (u: string) => log.push(`tglink:${u}`)
      tg.openLink = (u: string) => log.push(`link:${u}`)
    }, 0)
  })
}
const out = (page: Page) => page.evaluate(() => (window as unknown as { __out: string[] }).__out)

const boundary = (page: Page) => expect(page.getByText('Щось пішло не так')).toHaveCount(0)

test.describe.configure({ mode: 'parallel' })

test('FAB ховається при гортанні вниз і вертається вгору', async ({ page }) => {
  await ownerFixtures(page)
  const many = Array.from({ length: 30 }, (_, i) => prop(1, { id: `20000000-0000-0000-0000-0000000001${String(i).padStart(2, '0')}`, name: `Офіс ${i}` }))
  await page.route('**/rest/v1/properties**', (r) => jsonRoute(r, many))
  await page.goto('/')
  await page.getByText('БЦ Рубін').first().click()
  await expect(page.locator('.obj-card').first()).toBeVisible({ timeout: 15_000 })
  const fab = page.locator('.fbtn.fplus')
  await expect(fab).not.toHaveClass(/fab-off/)
  await page.locator('.body').evaluate((el) => { el.scrollTop = 600 })
  await expect(fab).toHaveClass(/fab-off/)
  expect(await fab.getAttribute('aria-hidden')).toBe('true')
  await page.locator('.body').evaluate((el) => { el.scrollTop = 500 })
  await expect(fab).not.toHaveClass(/fab-off/)
})

test('тост повільного зʼєднання на «Моїх базах» (запит > 4с)', async ({ page }) => {
  await ownerFixtures(page)
  await page.route('**/rest/v1/databases**', async (r) => { await new Promise((f) => setTimeout(f, 6000)); return r.fallback() })
  await page.goto('/')
  await expect(page.getByText('Повільне зʼєднання')).toBeVisible({ timeout: 9000 })
})

test('коучмарк: «Зрозуміло» ховає й памʼятає, кільце повторює форму цілі', async ({ page }) => {
  await ownerFixtures(page)
  await page.addInitScript(() => { if (!sessionStorage.getItem('probe')) { localStorage.removeItem('ob_v1'); sessionStorage.setItem('probe', '1') } })
  await page.goto('/')
  await expect(page.locator('.cmark-ok')).toBeVisible({ timeout: 20_000 })
  // ДЕФЕКТ (12/2026): кільце мало фіксований --r-sm — квадрат навколо круглої «+».
  const ring = await page.locator('.cmark-ring').evaluate((el) => {
    const cs = getComputedStyle(el); return { r: cs.borderTopLeftRadius, w: el.getBoundingClientRect().width }
  })
  expect(ring.r === '50%' || parseFloat(ring.r) >= ring.w / 2 - 1, `кільце кругле навколо круглої кнопки: ${ring.r}`).toBe(true)
  await page.locator('.cmark-ok').click()
  await expect(page.locator('.cmark-ok')).toHaveCount(0)
  const ob = await page.evaluate(() => localStorage.getItem('ob_v1'))
  expect(ob).toContain('owner-fab')
  await page.reload()
  await expect(page.getByText('Мої бази')).toBeVisible({ timeout: 20_000 })
  await page.waitForTimeout(1500)
  await expect(page.locator('.cmark-ok')).toHaveCount(0)
})

test('коучмарк: «Пропустити все»', async ({ page }) => {
  await ownerFixtures(page)
  await page.addInitScript(() => { if (!sessionStorage.getItem('probe')) { localStorage.removeItem('ob_v1'); sessionStorage.setItem('probe', '1') } })
  await page.goto('/')
  await expect(page.locator('.cmark-skip')).toBeVisible({ timeout: 20_000 })
  await page.locator('.cmark-skip').click()
  await page.getByText('БЦ Рубін').first().click()
  await expect(page.locator('.obj-card').first()).toBeVisible({ timeout: 15_000 })
  await page.waitForTimeout(1500)
  await expect(page.locator('.cmark-ok')).toHaveCount(0)
})

test('новий власник: «Почати роботу» → EmptyStateScreen → «Створити першу базу»', async ({ page }) => {
  await onboardingFixtures(page)
  await page.goto('/')
  await page.getByText('Власник').first().click()
  await page.getByText('Продовжити →').click()
  await page.getByRole('button', { name: /Почати роботу/ }).click()
  await expect(page.getByText('Немає жодної бази')).toBeVisible({ timeout: 15_000 })
  await page.getByRole('button', { name: 'Створити першу базу' }).click()
  await expect(page.getByText('Нова база')).toBeVisible({ timeout: 15_000 })
})

test('календар: «Редагувати розклад» веде на редагування', async ({ page }) => {
  await at(page, 'payment-calendar-items')
  await page.getByRole('button', { name: /Редагувати розклад/ }).first().click()
  await expect(page.getByText('Редагувати розклад').first()).toBeVisible({ timeout: 15_000 })
  await boundary(page)
})

test('календар: «Видалити розклад» шле DELETE після підтвердження', async ({ page }) => {
  const dels: string[] = []
  await at(page, 'payment-calendar-items')
  await page.route('**/rest/v1/rent_payments**', (r) => {
    if (r.request().method() === 'DELETE') { dels.push(r.request().url()); return jsonRoute(r, [{ id: '60000000-0000-0000-0000-000000000001' }]) }
    return r.fallback()
  })
  await page.getByRole('button', { name: /Видалити розклад/ }).first().click()
  await expect(page.locator('.modal')).toBeVisible()
  await page.locator('.modal').getByRole('button', { name: 'Видалити' }).click()
  await expect.poll(() => dels.length, { timeout: 10_000 }).toBe(1)
  await boundary(page)
})

test('підтвердження платежу: «Змінити суму за період» → екран суми', async ({ page }) => {
  await at(page, 'payment-confirm-due')
  await page.locator('.pay-sum-edit').click()
  await expect(page.locator('.hdr-t')).toHaveText(/Сума за період/, { timeout: 15_000 })
  await boundary(page)
})

// ДЕФЕКТ (12/2026): галерея вмикала downloadFile з 7.10, а метод є лише з 8.0 — тиша.
test('галерея: «Завантажити фото» щось робить (клієнт без 8.0)', async ({ page }) => {
  await spyOut(page)
  await page.addInitScript(() => {
    const iv = setInterval(() => {
      const tg = (window as unknown as { Telegram?: { WebApp?: Record<string, unknown> } }).Telegram?.WebApp
      if (!tg) return
      clearInterval(iv)
      // Клієнт 7.10: версія є, downloadFile — ні (зʼявився в Bot API 8.0).
      tg.version = '7.10'
      tg.isVersionAtLeast = (v: string) => parseFloat(v) <= 7.10
    }, 0)
  })
  await at(page, 'photo-gallery')
  await page.getByRole('button', { name: 'Завантажити фото' }).click()
  await page.waitForTimeout(500)
  expect(await out(page), 'кнопка мусить відкрити/завантажити фото').not.toEqual([])
})

test('«Вказати ставку» на обʼєкті без ставки → форма', async ({ page }) => {
  await ownerFixtures(page)
  const p = prop(2, { rent_rate: null, utilities_rate: null })
  await page.route('**/rest/v1/properties**', (r) =>
    jsonRoute(r, (r.request().headers()['accept'] ?? '').includes('object') ? p : [p]))
  await page.goto('/')
  await page.getByText('БЦ Рубін').first().click()
  await page.locator('.obj-t').first().click()
  await page.getByRole('button', { name: 'Вказати ставку' }).click()
  await expect(page.getByLabel(/Ставка/).first()).toBeVisible({ timeout: 15_000 })
  await boundary(page)
})

test('рієлтор: «Поділитись базою» відкриває шеринг', async ({ page }) => {
  await spyOut(page)
  await at(page, 'realtor-database')
  await page.getByRole('button', { name: /Поділитись базою/ }).click()
  await page.waitForTimeout(500)
  expect(await out(page)).not.toEqual([])
})

test('імпорт: «Інший файл» повертає вибір файлу', async ({ page }) => {
  await at(page, 'import-objects')
  await page.locator('input[type=file]').setInputFiles({
    name: 'a.csv', mimeType: 'text/csv', buffer: Buffer.from('Назва,Статус\nОфіс 9,Вільно\n'),
  })
  await expect(page.getByRole('button', { name: 'Інший файл' })).toBeVisible({ timeout: 15_000 })
  await page.getByRole('button', { name: 'Інший файл' }).click()
  await expect(page.getByText('Обрати файл').first()).toBeVisible()
})

test('пакетне «У папку»: вибір папки шле PATCH folder_id', async ({ page }) => {
  const patches: string[] = []
  await at(page, 'folder-picker')
  await page.route('**/rest/v1/properties**', (r) => {
    if (r.request().method() === 'PATCH') { patches.push(r.request().postData() ?? ''); return jsonRoute(r, [{ id: prop(1).id }]) }
    return r.fallback()
  })
  await page.getByText('Перший поверх').first().click()
  const go = page.getByRole('button', { name: /Перемістити/ })
  if (await go.count()) await go.first().click()
  await expect.poll(() => patches.length, { timeout: 10_000 }).toBeGreaterThan(0)
  expect(patches[0]).toContain('folder_id')
  await boundary(page)
})

// Межа середовища: тестовий білд без NEXT_PUBLIC_TELEGRAM_BOT_USERNAME, тож
// посилання гостя = «#». Самі копіювання/надсилання тут НЕ перевіряються (їх
// тримає unit `share.test.ts` для буфера); перевіряється, що без робочого лінка
// кнопки чесно неактивні, а не мертві тапи з виглядом живих.
test('гості: без робочого лінка «Скопіювати» і «Надіслати» неактивні', async ({ page }) => {
  await at(page, 'manage-guests')
  await expect(page.getByRole('button', { name: 'Скопіювати посилання' }).first()).toBeDisabled()
  await expect(page.getByRole('button', { name: 'Надіслати посилання' }).first()).toBeDisabled()
})

test('нова база типу «Склади» — тип у тілі запису', async ({ page }) => {
  const posts: string[] = []
  await at(page, 'create-db')
  await page.route('**/rest/v1/databases**', (r) => {
    if (r.request().method() === 'POST') {
      posts.push(r.request().postData() ?? '')
      return jsonRoute(r, { id: '10000000-0000-0000-0000-0000000000ff', owner_id: OWNER.id, name: 'С', type: 'warehouse', color: 'blue' })
    }
    return r.fallback()
  })
  await page.getByRole('radio', { name: /Склади/ }).click()
  await page.getByLabel(/Назва/).first().fill('Склад 1')
  await page.getByRole('button', { name: /Створити/ }).last().click()
  await expect.poll(() => posts.length, { timeout: 10_000 }).toBe(1)
  expect(posts[0]).toContain('warehouse')
})

test('масове створення: «Менше обʼєктів» прибирає рядок', async ({ page }) => {
  await at(page, 'form-bulk')
  await expect(page.getByLabel('Назва обʼєкта 3')).toBeVisible()
  await page.getByLabel('Менше обʼєктів').click()
  await expect(page.getByLabel('Назва обʼєкта 3')).toHaveCount(0)
})

// ДЕФЕКТИ (12/2026): кнопки рядка файлу без назви, переглядач на голому env()
// (у Telegram iOS = 0), без role=dialog і без фокуса всередині.
test('перегляд документа: відкривається, кнопки в межах вирізу Telegram, Escape закриває', async ({ page }) => {
  await ownerFixtures(page)
  await page.route('**/rest/v1/property_files**', (r) => jsonRoute(r, [{
    id: '80000000-0000-0000-0000-000000000001', property_id: prop(1).id, owner_id: OWNER.id,
    file_name: 'Договір оренди.pdf', storage_path: `${prop(1).id}/1_a.pdf`, mime_type: 'application/pdf',
    file_size: 120000, created_at: '2025-09-01T09:00:00.000Z',
  }]))
  await page.route('**/storage/v1/object/sign/**', (r) => jsonRoute(r, { signedURL: '/object/sign/property-files/x.pdf?token=t' }))
  await atDbObjects(page)
  await page.locator('.obj-card').first().locator('.obj-t').click()
  await page.evaluate(() => (window as unknown as { __tgSafeArea: (d: object, c?: object) => void }).__tgSafeArea({ top: 47, bottom: 34 }, { top: 46 }))
  await page.getByRole('button', { name: 'Переглянути «Договір оренди.pdf»' }).click()
  const close = page.getByRole('button', { name: 'Закрити' }).last()
  await expect(close).toBeVisible({ timeout: 10_000 })
  await expect(page.getByRole('dialog', { name: 'Договір оренди.pdf' })).toBeVisible()
  await page.waitForTimeout(400)
  const top = (await close.boundingBox())!.y
  expect(top, 'кнопка «Закрити» нижче вирізу+контролів Telegram (93px)').toBeGreaterThanOrEqual(93)
  await expect(close, 'фокус — усередині діалогу').toBeFocused()
  await page.keyboard.press('Escape')
  await expect(page.getByText('PDF документ')).toHaveCount(0)
  await expect(page.getByRole('button', { name: 'Переглянути «Договір оренди.pdf»' }), 'фокус повернувся на опенер').toBeFocused()
})

test('рієлтор: підбірка — «Видалити з підбірки» і «Видалити підбірку»', async ({ page }) => {
  const dels: string[] = []
  await realtorFixtures(page)
  const COL = { id: '70000000-0000-0000-0000-000000000001', realtor_id: '00000000-0000-0000-0000-000000000001', name: 'Для клієнта А', is_draft: false, share_token: 'ff00112233445566778899aa', share_expires_at: null, created_at: '2025-09-01T09:00:00.000Z', updated_at: '2025-09-01T09:00:00.000Z' }
  await page.route('**/rest/v1/collections**', (r) => {
    if (r.request().method() === 'DELETE') { dels.push('col'); return jsonRoute(r, [{ id: COL.id }]) }
    return jsonRoute(r, (r.request().headers()['accept'] ?? '').includes('object') ? COL : [COL])
  })
  await page.route('**/rest/v1/collection_properties**', (r) => {
    if (r.request().method() === 'DELETE') { dels.push('cp'); return jsonRoute(r, [{ id: 'x' }]) }
    return jsonRoute(r, [{ id: '71000000-0000-0000-0000-000000000001', collection_id: COL.id, property_id: prop(1).id, sort_order: 0, created_at: COL.created_at, property: { ...prop(1), tenant_name: null } }])
  })
  await page.goto('/')
  await page.locator('.tabbar [aria-label="Підбірки"]').click()
  await page.getByText('Для клієнта А').first().click()
  await page.getByRole('button', { name: 'Видалити з підбірки' }).first().click()
  await expect.poll(() => dels.includes('cp'), { timeout: 10_000 }).toBe(true)
  await page.getByRole('button', { name: 'Видалити підбірку' }).click()
  await page.locator('.modal').getByRole('button', { name: 'Видалити' }).click()
  await expect.poll(() => dels.includes('col'), { timeout: 10_000 }).toBe(true)
  await boundary(page)
})

test('екран збою: «Перезапустити» справді перезапускає (нова навігація)', async ({ page }) => {
  await ownerFixtures(page)
  await page.route('**/rest/v1/properties**', (r) => jsonRoute(r, [prop(1, { name: { broken: true } })]))
  await page.goto('/')
  await page.getByText('БЦ Рубін').first().click()
  await expect(page.getByText('Щось пішло не так')).toBeVisible({ timeout: 15_000 })
  const nav = page.waitForEvent('framenavigated')
  await page.getByRole('button', { name: 'Перезапустити' }).click()
  await nav
  await expect(page.getByText('Мої бази')).toBeVisible({ timeout: 20_000 })
})

// ── Стани помилок, яких не відкривав жоден тест ──────────────────────────────
const fail500 = (r: import('@playwright/test').Route) =>
  r.fulfill({ status: 500, contentType: 'application/json', body: '{"message":"boom"}' })

test('файли обʼєкта: збій → повтор, і повтор справді довантажує', async ({ page }) => {
  await ownerFixtures(page)
  let fail = true
  await page.route('**/rest/v1/property_files**', (r) => fail ? fail500(r) : jsonRoute(r, []))
  await atDbObjects(page)
  await page.locator('.obj-card').first().locator('.obj-t').click()
  await expect(page.getByText('Не вдалося завантажити документи')).toBeVisible({ timeout: 15_000 })
  fail = false
  await page.getByRole('button', { name: /Спробувати/ }).first().click()
  await expect(page.getByText('Не вдалося завантажити документи')).toHaveCount(0)
  await boundary(page)
})

test('«Інші доступи»: збій → рядок-повтор, тап повторює запит', async ({ page }) => {
  await ownerFixtures(page)
  let n = 0
  await page.route('**/rest/v1/realtor_subscriptions**', (r) => { n++; return n === 1 ? fail500(r) : jsonRoute(r, []) })
  await page.goto('/')
  await page.getByText('Не вдалося завантажити інші доступи').click({ timeout: 15_000 })
  await expect.poll(() => n, { timeout: 10_000 }).toBeGreaterThan(1)
})

// ДЕФЕКТ (12/2026): та сама фраза тричі — тост, заголовок і підзаголовок.
test('архів платежів: збій → стан помилки з повтором, не «Архів порожній», без дублю тостом', async ({ page }) => {
  await at(page, 'payment-calendar-items')
  await page.route('**/rest/v1/rent_payment_records**', fail500)
  await page.getByText('Архів', { exact: true }).click()
  await expect(page.getByText('Не вдалося завантажити архів')).toHaveCount(1, { timeout: 15_000 })
  await expect(page.getByText('Перевірте зʼєднання та спробуйте ще раз.')).toBeVisible()
  await expect(page.getByText('Архів порожній')).toHaveCount(0)
})

test('«Видалити фото»: спершу рядок і доказ, лише потім сховище', async ({ page }) => {
  const order: string[] = []
  await at(page, 'property-detail-photo')
  await page.route('**/rest/v1/property_photos**', (r) => {
    if (r.request().method() === 'DELETE') { order.push('row'); return jsonRoute(r, [{ id: '60000000-0000-0000-0000-000000000001' }]) }
    return r.fallback()
  })
  await page.route('**/storage/v1/object/**', (r) => {
    if (r.request().method() === 'DELETE') order.push('storage')
    return r.fulfill({ status: 200, contentType: 'application/json', body: '[]' })
  })
  await page.getByRole('button', { name: 'Видалити фото' }).first().click()
  await page.locator('.modal').getByRole('button', { name: 'Видалити' }).click()
  await expect.poll(() => order[0], { timeout: 10_000 }).toBe('row')
  await boundary(page)
})

// Справжній шлях до «Базу не знайдено»: гість відкриває базу, до якої вже
// немає доступу (власник відкликав чи видалив), — рядок бази не приходить.
test('гість: база без доступу → «Базу не знайдено» з повтором, не вічний спінер', async ({ page }) => {
  const { guestFixtures } = await import('./helpers/screens')
  await guestFixtures(page)
  await page.route('**/rest/v1/guest_links**', (r) => jsonRoute(r, [{
    id: '50000000-0000-0000-0000-000000000002', owner_id: '00000000-0000-0000-0000-000000000099',
    property_id: null, db_id: '10000000-0000-0000-0000-0000000000dd', invite_token: 'gg000000000000000000002',
    label: 'Склад', guest_user_id: '00000000-0000-0000-0000-000000000001', status: 'active',
    claimed_at: '2025-09-01T09:00:00.000Z', created_at: '2025-09-01T09:00:00.000Z',
    property: null, database: { id: '10000000-0000-0000-0000-0000000000dd', name: 'Склад на Подолі' },
  }]))
  await page.route('**/rest/v1/databases**', (r) =>
    (r.request().headers()['accept'] ?? '').includes('object')
      ? r.fulfill({ status: 406, contentType: 'application/json', body: '{"code":"PGRST116","message":"0 rows"}' })
      : jsonRoute(r, []))
  await page.goto('/')
  await page.getByText('Склад на Подолі').first().click({ timeout: 20_000 })
  await expect(page.getByText('Базу не знайдено')).toBeVisible({ timeout: 15_000 })
  await expect(page.getByRole('button', { name: /Спробувати/ })).toBeVisible()
  await boundary(page)
})
