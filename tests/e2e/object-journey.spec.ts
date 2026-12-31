import { test, expect, type Page } from '@playwright/test'
import { ownerFixtures, atDbObjects, prop, OWNER } from './helpers/screens'

/**
 * НАСКРІЗНИЙ ШЛЯХ ОБʼЄКТА: ФОРМА → ЗАПИС → ЕКРАН.
 *
 * Збереження окремих полів уже покрито (`edit-persistence`, `rate-persistence`,
 * `landlord`…), але жоден тест не проходив ЦІЛИЙ шлях: людина заповнює ВСІ
 * поля → у запит запису лягає кожне з них з правильним значенням → той самий
 * рядок, повернутий сервером, показано на екрані обʼєкта без втрат. Розрив
 * тут — саме той клас, на який скаржаться користувачі: «заповнив, а не
 * зберіглось / не показується».
 *
 * Стан мока — справжній круговий рейс: тіло POST стає рядком, який потім
 * віддають і список, і екран обʼєкта. Числа очікувань рахуються з умови
 * (120 м² × $18 = $2 160), а не списуються з виводу.
 */

const NEW_ID = '20000000-0000-0000-0000-0000000000aa'
const N = '[\\s\\u00a0\\u202f]'

async function roundTrip(page: Page) {
  const sent: Record<string, unknown>[] = []
  let row: Record<string, unknown> | null = null
  await ownerFixtures(page)
  await page.route('**/rest/v1/properties**', (r) => {
    const rq = r.request()
    const accept = rq.headers()['accept'] ?? ''
    if (rq.method() === 'POST') {
      const parsed = JSON.parse(rq.postData() ?? '{}') as Record<string, unknown> | Record<string, unknown>[]
      const body = Array.isArray(parsed) ? parsed[0] : parsed
      sent.push(body)
      row = { ...prop(9), ...body, id: NEW_ID, photos: [], share_token: 'bb00000000000000000aa' }
      return r.fulfill({ status: 201, contentType: 'application/json',
        body: JSON.stringify(accept.includes('object') ? row : [row]) })
    }
    if (!row) return r.fallback()
    if (accept.includes('object')) return r.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify(row) })
    return r.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify([prop(2), row]) })
  })
  await atDbObjects(page)
  await page.getByLabel('Додати обʼєкт').click()
  await expect(page.getByText('Новий обʼєкт')).toBeVisible({ timeout: 15_000 })
  return sent
}

test('зайнятий офіс: КОЖНЕ поле форми лягає в запис і показується на екрані обʼєкта', async ({ page }) => {
  const sent = await roundTrip(page)

  await page.getByLabel('Назва обʼєкта').fill('Офіс 777')
  await page.getByLabel('Поверх').fill('7')
  await page.getByLabel('Адреса').fill('вул. Тестова, 7')
  await page.getByRole('button', { name: 'Зайнято', exact: true }).click()
  await page.getByLabel('Орендодавець').fill('ТОВ «Власник»')
  await page.getByLabel('Орендар').fill('ТОВ «Орендар»')
  await page.getByLabel('Договір від').fill('2026-01-01')
  await page.getByLabel('Договір до').fill('2026-12-31')
  await page.getByLabel('Корисна площа, м²').fill('100')
  await page.getByLabel('Розрахункова площа, м²').fill('120')
  await page.getByRole('button', { name: 'Розрахункової', exact: true }).click()
  await page.getByRole('button', { name: '$ за м²', exact: true }).click()
  await page.getByLabel('Орендна ставка за м²').fill('18')
  await page.getByLabel('Ставка експлуатаційних за м²').fill('2.5')
  await page.getByRole('switch', { name: 'Є паркінг' }).click()
  await page.getByLabel('Кількість місць').fill('2')
  await page.getByRole('button', { name: 'Електропостачання' }).click()
  await page.getByRole('button', { name: 'Водопостачання' }).click()
  await page.getByLabel('Опис обʼєкта').fill('Світлий кутовий офіс, вікна на дві сторони.')
  await page.locator('.mbtn').click()

  // 1. Запис: кожне поле — з тим значенням, яке ввели.
  await expect.poll(() => sent.length, { timeout: 15_000 }).toBe(1)
  expect(sent[0]).toMatchObject({
    name: 'Офіс 777', floor: '7', address: 'вул. Тестова, 7', status: 'occupied',
    landlord_name: 'ТОВ «Власник»', tenant_name: 'ТОВ «Орендар»',
    lease_start_date: '2026-01-01', lease_end_date: '2026-12-31',
    area_useful: 100, area_total: 120, area_basis: 'total',
    rent_type: 'per_m2', rent_rate: 18, utilities_rate: 2.5,
    has_parking: true, parking_spaces: 2,
    utilities: ['electricity', 'water'],
    description: 'Світлий кутовий офіс, вікна на дві сторони.',
    sale_price: null, owner_id: OWNER.id,
  })

  // 2. Той самий рядок — на екрані обʼєкта, без втрат.
  await expect(page.getByPlaceholder('Пошук обʼєкта...')).toBeVisible({ timeout: 15_000 })
  await page.locator('.obj-card', { hasText: 'Офіс 777' }).locator('.obj-t').click()
  const card = page.locator('.ps-card')
  await expect(card).toBeVisible({ timeout: 15_000 })
  // 120 × 18 = 2 160 оренди; 120 × 2.5 = 300 експлуатаційних; разом 2 460.
  await expect(page.locator('.ps-price')).toHaveText(new RegExp(`\\$2${N}460`), { timeout: 5_000 })
  await expect(card).toContainText(new RegExp(`\\$2${N}160`))
  await expect(card).toContainText('Експлуатаційні$300')
  await expect(card).toContainText('100 м²')
  await expect(card).toContainText('120 м²')
  await expect(card).toContainText('ТОВ «Орендар»')
  await expect(card).toContainText('01.01.2026')
  await expect(card).toContainText('31.12.2026')
  await expect(card).toContainText('ТОВ «Власник»')
  await expect(card).toContainText('2 місця')
  await expect(card).toContainText('Електропостачання')
  await expect(card).toContainText('Водопостачання')
  await expect(page.getByRole('button', { name: /Адреса на карті: вул\. Тестова, 7/ })).toBeVisible()
  await expect(page.getByText('Світлий кутовий офіс, вікна на дві сторони.')).toBeVisible()
})

test('продаж: ціна лягає в запис, а орендар і договір — НІ', async ({ page }) => {
  const sent = await roundTrip(page)
  await page.getByLabel('Назва обʼєкта').fill('Офіс 888')
  await page.getByRole('button', { name: 'Зайнято', exact: true }).click()
  await page.getByLabel('Орендар').fill('Залишок від зайнятого')
  await page.getByRole('button', { name: 'Продаж', exact: true }).click()
  await page.getByLabel('Ціна продажу').fill('250000')
  await page.getByLabel('Корисна площа, м²').fill('80')
  await page.locator('.mbtn').click()

  await expect.poll(() => sent.length, { timeout: 15_000 }).toBe(1)
  // Орендар, введений до перемикання статусу, у продажний обʼєкт НЕ протікає.
  expect(sent[0]).toMatchObject({
    name: 'Офіс 888', status: 'for_sale', sale_price: 250000,
    tenant_name: null, lease_start_date: null, lease_end_date: null,
  })

  await expect(page.getByPlaceholder('Пошук обʼєкта...')).toBeVisible({ timeout: 15_000 })
  await page.locator('.obj-card', { hasText: 'Офіс 888' }).locator('.obj-t').click()
  await expect(page.locator('.ps-price')).toHaveText(new RegExp(`\\$250${N}000`), { timeout: 15_000 })
  await expect(page.locator('.ps-card')).not.toContainText('Залишок від зайнятого')
})

test('незнайомець за посиланням /v: бачить оголошення, але НЕ орендаря й договір', async ({ page }) => {
  // Відповідь `get_public_property_preview` — з того самого рядка, що його
  // записала форма вище, за СПРАВЖНІМ списком колонок (064). Стара фікстура /v
  // не мала `property_area_basis`, тож ніщо не перевіряло, що незнайомець
  // бачить ту саму суму, що й власник (120 × 18, а не 100 × 18).
  const row = {
    ...prop(9), name: 'Офіс 777', floor: '7', address: 'вул. Тестова, 7', status: 'occupied',
    landlord_name: 'ТОВ «Власник»', tenant_name: 'ТОВ «Орендар»',
    lease_start_date: '2026-01-01', lease_end_date: '2026-12-31',
    area_useful: 100, area_total: 120, area_basis: 'total', rent_type: 'per_m2',
    rent_rate: 18, utilities_rate: 2.5, has_parking: true, parking_spaces: 2,
    description: 'Світлий кутовий офіс, вікна на дві сторони.',
  }
  const preview = {
    property_id: row.id, property_name: row.name, property_status: row.status, property_floor: row.floor,
    property_area_useful: row.area_useful, property_area_total: row.area_total,
    property_area_basis: row.area_basis, property_rent_type: row.rent_type, property_rent_rate: row.rent_rate,
    property_utilities_rate: row.utilities_rate, property_description: row.description,
    property_address: row.address, property_has_parking: row.has_parking,
    property_parking_spaces: row.parking_spaces, property_parking_type: null, property_ev_charger: false,
    property_sale_price: null, share_expires_at: null, db_id: row.db_id, db_name: 'БЦ Рубін',
    db_type: 'business_center', db_color: 'pink', owner_first_name: 'Микола', owner_last_name: 'К.',
    owner_tg_username: 'mykola', owner_phone: null, owner_currency: 'USD', photos: [],
    property_landlord_name: row.landlord_name,
    property_utilities: ['electricity', 'water'],   // 081
  }
  await page.addInitScript(() => {
    ;(window as unknown as { Telegram: unknown }).Telegram = { WebApp: { openTelegramLink() {}, ready() {}, expand() {} } }
  })
  await page.route('**/rest/v1/rpc/get_public_property_preview', (r) =>
    r.fulfill({ status: 200, contentType: 'application/json', body: JSON.stringify([preview]) }))
  await page.route('**/rest/v1/rpc/record_public_view', (r) =>
    r.fulfill({ status: 200, contentType: 'application/json', body: 'true' }))
  await page.goto('/v/?prop=bb00000000000000000aa0')

  await expect(page.getByText('Офіс 777').first()).toBeVisible({ timeout: 20_000 })
  const body = page.locator('body')
  // /v показує СТАВКИ й разом: 120 × (18 + 2.5) = $2 460 — та сама сума, що в
  // власника (з базою «розрахункова», а не 100 × 20.5 = $2 050).
  await expect(body).toContainText('$18/м²')
  await expect(body).toContainText(new RegExp(`Разом / місяць\\$2${N}460`))
  await expect(body).toContainText('вул. Тестова, 7')
  await expect(body).toContainText('Світлий кутовий офіс, вікна на дві сторони.')
  await expect(body).toContainText('120')
  // Комунікації (081) — ті самі, що власник відмітив у формі, і тими самими
  // чипами, що на екрані обʼєкта (єдність ролі, не власний інлайновий стиль).
  await expect(body).toContainText('Комунікації')
  await expect(page.locator('.ps-chips.v-utils span')).toHaveText(['Електропостачання', 'Водопостачання'])
  // Приватне орендаря незнайомцю не віддається (RPC його не має — і екран не
  // мусить його вигадувати з кешу чи іншого джерела).
  await expect(body).not.toContainText('ТОВ «Орендар»')
  await expect(body).not.toContainText('31.12.2026')
})

// Опис пишуть абзацами: Enter у полі — це перенос, який мусить дожити до екрана.
// `.descr-t` не мав `white-space: pre-wrap`, тож абзаци зливались в один, а
// посилання без пробілів (найчастіше, що вставляють в опис) лізло за екран.
test('опис: абзаци й довге посилання доходять до запису і показуються як введено', async ({ page }) => {
  const sent = await roundTrip(page)
  const URL_ = 'https://example.com/dovge-posylannya-bez-probiliv-0123456789-0123456789-0123456789'
  const text = `Перший абзац — «лапки» й апостроф: пʼять.\n\nДругий абзац.\n${URL_}`
  await page.getByLabel('Назва обʼєкта').fill('Офіс 888')
  await page.getByLabel('Опис обʼєкта').fill(`  ${text}  `)
  await page.locator('.mbtn').click()

  await expect.poll(() => sent.length, { timeout: 15_000 }).toBe(1)
  expect(sent[0].description, 'пробіли на краях обрізано, переноси всередині — ні').toBe(text)

  await expect(page.getByPlaceholder('Пошук обʼєкта...')).toBeVisible({ timeout: 15_000 })
  await page.locator('.obj-card', { hasText: 'Офіс 888' }).locator('.obj-t').click()
  const d = page.locator('.descr-t')
  await expect(d).toBeVisible({ timeout: 15_000 })
  // Екран вʼїжджає збоку (`navRight`): замір посеред переходу бачить його на кілька пікселів правіше.
  await page.waitForFunction(() => document.querySelector('.nav-wrap')!.getAnimations({ subtree: true })
    .every((a) => a.playState !== 'running' || a.effect!.getComputedTiming().iterations === Infinity))
  const m = await d.evaluate((el) => ({
    ws: getComputedStyle(el).whiteSpace,
    lines: Math.round(el.getBoundingClientRect().height / parseFloat(getComputedStyle(el).lineHeight)),
    overflow: el.scrollWidth - el.clientWidth,
    right: el.getBoundingClientRect().right,
    vw: window.innerWidth,
  }))
  expect(m.ws).toBe('pre-wrap')
  // 3 абзацні рядки + порожній між ними + посилання, що переноситься, — щонайменше 5.
  expect(m.lines, 'абзаци не злились в один рядок').toBeGreaterThanOrEqual(5)
  expect(m.overflow, 'посилання не вилазить за блок').toBeLessThanOrEqual(0)
  expect(m.right).toBeLessThanOrEqual(m.vw)
})

// Поле опису було фіксованим на 4 рядки: довгий текст гортали всередині коробки
// 96px на сторінці, що сама гортається, а вставка понад 2000 символів мовчки
// обрізалась. Тепер поле росте до стелі й показує лічильник біля межі.
test('опис: поле росте з текстом до стелі, а біля межі показує лічильник', async ({ page }) => {
  await roundTrip(page)
  const ta = page.getByLabel('Опис обʼєкта')
  const h0 = await ta.evaluate((el) => el.getBoundingClientRect().height)
  await ta.fill(Array.from({ length: 8 }, (_, i) => `Рядок ${i + 1}`).join('\n'))
  const h1 = await ta.evaluate((el) => el.getBoundingClientRect().height)
  expect(h1, 'поле виросло під 8 рядків').toBeGreaterThan(h0 + 40)
  await expect(page.locator('.ta-count')).toHaveCount(0)

  await ta.fill('А'.repeat(1700))
  await expect(page.locator('.ta-count')).toContainText('1 700 з 2 000'.replace(/ /g, '\u00a0'))
  const capped = await ta.evaluate((el) => ({ h: el.getBoundingClientRect().height, vh: window.innerHeight, scroll: el.scrollHeight > el.clientHeight }))
  expect(capped.h, 'стеля — 40% екрана').toBeLessThanOrEqual(capped.vh * 0.4 + 1)
  expect(capped.scroll, 'понад стелю гортається саме поле').toBe(true)

  // Вставка довшого за межу: поле бере 2000, і лічильник це показує, а не мовчить.
  await ta.fill('')
  await ta.focus()
  await page.keyboard.insertText('Б'.repeat(2500))
  await expect(ta).toHaveValue('Б'.repeat(2000))
  await expect(page.locator('.ta-count.full')).toBeVisible()

  // Видалили текст — поле повертається до початкової висоти, а не лишається високим.
  await ta.fill('')
  const h2 = await ta.evaluate((el) => el.getBoundingClientRect().height)
  expect(Math.abs(h2 - h0)).toBeLessThanOrEqual(1)
})
