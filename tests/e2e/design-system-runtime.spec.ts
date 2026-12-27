import { test, expect, type Browser, type Page, type Route } from '@playwright/test'
import { setupApp, DEFAULT_USER, seedSession, jsonRoute as json } from './helpers/harness'
import { ALL_GROUPS } from './helpers/screens'
import { readFileSync } from 'node:fs'

/**
 * Єдність дизайн-системи по РЕНДЕРУ, а не по джерелу.
 *
 * `design-tokens.test.ts` читає CSS/TSX як текст. Він не побачить двох «майже
 * однакових» скляних поверхонь із різним блюром, радіуса, доданого інлайн-стилем
 * у TSX, чи розміру шрифту поза шкалою — бо все це існує лише в computed style.
 * Саме такий дрейф і виглядає як «дизайн розʼїхався», хоч кожен окремий файл
 * проходить перевірку.
 *
 * Джерело правди — `:root` у globals.css: шкали парсяться звідти, а не
 * дублюються тут. Інакше гард сам став би другим джерелом правди.
 */

const CSS = readFileSync('src/app/globals.css', 'utf8')
const stripComments = (src: string) => src.replace(/\/\*[\s\S]*?\*\//g, '')
const root = stripComments(CSS).match(/:root\{([\s\S]*?)\n\}/)![1]

/** Значення токенів зі шкали за префіксом: `--fs-` → {10,11,12,…}. */
function scale(prefix: string): Set<number> {
  const out = new Set<number>()
  for (const m of root.matchAll(new RegExp(`${prefix}[a-z0-9]+\\s*:\\s*([\\d.]+)px`, 'g'))) {
    out.add(Number(m[1]))
  }
  return out
}
const FS = scale('--fs-')
const RADII = scale('--r-')

/**
 * Класи з ПЛАВНИМ розміром шрифту (`clamp(...)` / `vw`): їхнє значення
 * інтерполюється від ширини екрана, тож у шкалу воно не попадає в принципі —
 * `.display` це `clamp(22px,6vw,26px)`, на 375px дає 22.5px. Межі clamp на
 * шкалі, проміжне значення ні, і це навмисно.
 *
 * Перелік виводиться з ДЖЕРЕЛА, не хардкодиться: новий плавний клас пройде
 * автоматично, а новий ФІКСОВАНИЙ розмір поза шкалою — впаде.
 */
const FLUID = new Set(
  [...stripComments(CSS).matchAll(/\.([a-z][a-z0-9-]*)\{[^}]*font-size:\s*(?:clamp\(|[^;}]*vw)/g)]
    .map((m) => m[1]),
)

const USER = { ...DEFAULT_USER, role: 'owner' as const, first_name: 'Микола' }
const DB_ID = '10000000-0000-0000-0000-000000000001'
const NOW = '2025-09-01T09:00:00.000Z'

const DB = {
  id: DB_ID, owner_id: USER.id, name: 'БЦ Рубін', address: 'вул. Хрещатик, 1',
  type: 'business_center', color: 'pink', share_token: 'aabbccddeeff001122334455',
  share_expires_at: null, created_at: NOW, updated_at: NOW,
}
const FOLDER_ID = '50000000-0000-0000-0000-000000000001'
const FOLDERS = [{
  id: FOLDER_ID, db_id: DB_ID, owner_id: USER.id, name: 'Орендарі',
  sort_order: 1, created_at: NOW, updated_at: NOW,
}]
const PROPS = [1, 2].map((i) => ({
  id: `20000000-0000-0000-0000-00000000000${i}`, db_id: DB_ID, owner_id: USER.id,
  name: `Офіс 10${i}`, floor: String(i), status: i === 1 ? 'occupied' : 'free',
  area_useful: 100, area_total: 120, area_basis: 'total', rent_type: 'per_m2',
  rent_rate: 18, utilities_rate: 2.5, has_parking: false, parking_spaces: 0,
  parking_type: null, ev_charger: false, folder_id: i === 1 ? FOLDER_ID : null,
  utilities: null, description: null, address: null, sale_price: null,
  tenant_name: i === 1 ? 'ТОВ «Ромашка»' : null, lease_start_date: '2025-01-01',
  lease_end_date: '2026-01-01', sort_order: i,
  share_token: `bb0000000000000000001${i}`, share_expires_at: null,
  created_at: NOW, updated_at: NOW, photos: [], _view_count: 0,
}))

async function setup(page: Page) {
  await setupApp(page, { user: USER })
  await seedSession(page, USER as unknown as Record<string, unknown>)
  await page.route('**/rest/v1/databases**', (r) =>
    json(r, (r.request().headers()['accept'] ?? '').includes('object') ? DB : [DB]))
  await page.route('**/rest/v1/properties**', (r) =>
    json(r, (r.request().headers()['accept'] ?? '').includes('object') ? PROPS[0] : PROPS))
  await page.route('**/rest/v1/users**', (r) =>
    json(r, (r.request().headers()['accept'] ?? '').includes('object') ? USER : [USER]))
  await page.route('**/rest/v1/property_folders**', (r) => json(r, FOLDERS))
  for (const t of ['property_files', 'property_photos', 'rent_payments', 'rent_payment_records', 'property_views', 'db_members', 'notifications']) {
    await page.route(`**/rest/v1/${t}**`, (r) => json(r, []))
  }
}

/**
 * Обхід УСІХ досяжних екранів у всіх ролях.
 *
 * Раніше тут був власний маршрут із чотирьох екранів — тих самих, якими ходив
 * `contrast.spec.ts`. Тобто дрейф радіуса чи розміру шрифту на будь-якому з
 * решти 24 екранів не бачив ніхто: скріншот ловить ЗМІНУ проти бейслайна, а
 * значення, яке було поза шкалою від початку, для нього норма.
 *
 * Ролі потребують РІЗНИХ фікстур (різні мок-відповіді й `addInitScript`), а
 * зняти вже зареєстровані роути в межах однієї сторінки не можна — тому кожна
 * роль отримує власний контекст. Збірка при цьому лишається СПІЛЬНОЮ: рецепт
 * скла, що розійшовся між екраном власника і екраном рієлтора, — це рівно той
 * дрейф, заради якого гард і писався, і розділивши тести по ролях, ми б його
 * втратили.
 */
async function walkAll(browser: Browser, visit: (page: Page, label: string) => Promise<void>) {
  const visited: string[] = []
  for (const group of ALL_GROUPS) {
    const ctx = await browser.newContext({ viewport: { width: 375, height: 667 } })
    const page = await ctx.newPage()
    page.setDefaultTimeout(20_000)
    try {
      await group.fixtures(page)
      for (const s of group.screens) {
        await s.go(page)
        await visit(page, s.label)
        visited.push(s.label)
      }
    } finally {
      await ctx.close()
    }
  }
  // Антивакуумність: «дрейфу не знайдено» мусить означати «обійшли все».
  expect(visited.length, 'обхід не дійшов до всіх екранів')
    .toBe(ALL_GROUPS.reduce((n, g) => n + g.screens.length, 0))
}

test('РЕЦЕПТ скла однієї родини ідентичний на всіх екранах', async ({ browser }) => {
  test.setTimeout(300_000)
  // Стверджуємо саме `backdrop-filter` — рецепт скла. Він і є тим, що тихо
  // дрейфує: два «майже однакові» блюри виглядають як розʼїхана система, а в
  // джерелі кожен файл окремо валідний.
  //
  // СВІДОМО не змішуємо сюди фон і радіус: фон несе СЕМАНТИКУ (зелена плитка
  // доходу — це `--ok-bg`, не дрейф), а радіус контекстний (16px картка проти
  // 12px рядок налаштувань) і перевіряється окремим тестом проти шкали токенів.
  const seen = new Map<string, Map<string, string[]>>()

  await walkAll(browser, async (page, label) => {
    const found = await page.evaluate(() => {
      const out: { cls: string; sig: string }[] = []
      for (const cls of ['glass-s', 'glass', 'glass-d']) {
        document.querySelectorAll(`.${cls}`).forEach((el) => {
          // Точний клас: `.glass-s` не має потрапляти у вибірку `.glass`.
          if (!el.classList.contains(cls)) return
          if (cls === 'glass' && (el.classList.contains('glass-s') || el.classList.contains('glass-d'))) return
          const cs = getComputedStyle(el)
          out.push({ cls, sig: cs.backdropFilter })
        })
      }
      return out
    })
    for (const { cls, sig } of found) {
      const m = seen.get(cls) ?? new Map<string, string[]>()
      m.set(sig, [...(m.get(sig) ?? []), label])
      seen.set(cls, m)
    }
  })

  for (const [cls, sigs] of seen) {
    const variants = [...sigs.entries()].map(([sig, where]) => `${sig} @ ${[...new Set(where)].join(',')}`)
    expect(variants, `.${cls}: рецепт скла мусить бути один, а варіантів ${variants.length}`)
      .toHaveLength(1)
  }
  expect(seen.size, 'жодної скляної поверхні не знайдено — селектори застаріли').toBeGreaterThan(0)
})

test('скляна поверхня, що не на всю ширину, має заокруглені кути', async ({ browser }) => {
  test.setTimeout(300_000)
  // `.glass` сам радіуса НЕ має — його дає носій. Дві картки екрана
  // запрошення брали голий `.glass` і стояли з гострими кутами поруч із
  // круглими сусідами; побачив власник на кадрі (аудит станів, 12/2026).
  // Тест шкали радіусів цього не ловить: нуль для нього — не «число поза
  // шкалою», а відсутність радіуса. Повноширинні смуги (шапка, таббар, шит)
  // відсіює ширина: кут там упирається в край екрана.
  const bad: string[] = []
  let surfaces = 0
  await walkAll(browser, async (page, label) => {
    const res = await page.evaluate(() => {
      const out: string[] = []
      let n = 0
      for (const el of Array.from(document.querySelectorAll<HTMLElement>('*'))) {
        const cs = getComputedStyle(el)
        const glassy = cs.backdropFilter !== 'none' || /\bglass(-s|-d)?\b/.test(el.getAttribute('class') ?? '')
        if (!glassy) continue
        const r = el.getBoundingClientRect()
        if (r.width < 40 || r.height < 24 || r.width >= window.innerWidth - 4) continue
        if (cs.visibility === 'hidden' || cs.display === 'none') continue
        n++
        const corners = [cs.borderTopLeftRadius, cs.borderTopRightRadius, cs.borderBottomLeftRadius, cs.borderBottomRightRadius]
        if (corners.every((c) => parseFloat(c) === 0)) {
          out.push(`${(el.getAttribute('class') || el.tagName).trim().split(/\s+/).slice(0, 2).join('.')} ${Math.round(r.width)}×${Math.round(r.height)}`)
        }
      }
      return { out, n }
    })
    surfaces += res.n
    for (const o of res.out) bad.push(`${label}: ${o}`)
  })
  expect([...new Set(bad)], 'скло з гострими кутами').toEqual([])
  expect(surfaces, 'жодної скляної поверхні не знайдено — зонд осліп').toBeGreaterThan(100)
})

test('радіуси й розміри шрифту — лише зі шкали токенів', async ({ browser }) => {
  test.setTimeout(300_000)
  const badRadius = new Set<string>()
  const badFont = new Set<string>()

  await walkAll(browser, async (page, label) => {
    const res = await page.evaluate(() => {
      const radii: { v: string; cls: string; parentR: number | null; pad: number | null; meter: boolean }[] = []
      const fonts: { v: number; cls: string; text: string }[] = []
      document.querySelectorAll('*').forEach((el) => {
        const cs = getComputedStyle(el)
        const cls = (el.className?.toString() || el.tagName.toLowerCase()).slice(0, 24)
        // Радіус: беремо лише однорідні (усі кути рівні) — інакше рядок
        // «14px 14px 0 0» не порівняти зі шкалою, а такі форми свідомі.
        const r = cs.borderRadius
        if (r && r !== '0px' && !r.includes(' ') && !r.includes('%')) {
          // Концентричність (Apple, iOS 26): радіус ДИТИНИ законний, якщо він
          // дорівнює радіусу батька мінус відступ між ними — дуги тоді мають
          // спільний центр. Рахуємо очікуване значення тут, бо в тесті батька
          // вже не дістати.
          const par = el.parentElement
          let parentR: number | null = null
          let pad: number | null = null
          if (par) {
            const pcs = getComputedStyle(par)
            if (!pcs.borderRadius.includes(' ')) {
              const pr = parseFloat(pcs.borderRadius)
              const pp = parseFloat(pcs.paddingTop)
              if (Number.isFinite(pr)) parentR = pr
              if (Number.isFinite(pp)) pad = pp
            }
          }
          radii.push({ v: r, cls, parentR, pad, meter: !!el.closest('.dash-seg') })
        }
        const fs = parseFloat(cs.fontSize)
        // Тільки елементи з ВЛАСНИМ текстом: успадкований розмір перевіряти
        // безглуздо, він уже перевірений на батькові.
        const own = [...el.childNodes].some((n) => n.nodeType === 3 && (n.textContent ?? '').trim().length > 1)
        const txt = (el.textContent ?? '').trim()
        // Емодзі-гліф — ІЛЮСТРАЦІЯ, а не текст: «📷» у сканері (48px) і «👁️»/«📋»
        // у порожніх станах масштабуються як малюнок, і типографічна шкала їх не
        // описує в принципі. Перевіряти їх нею означало б завести в `--fs-*`
        // розміри, якими не набирають жодного слова. Розширений обхід знайшов
        // рівно три такі місця — раніше вони просто не траплялись на маршруті.
        const pictogram = txt.length > 0 && !/[\p{L}\p{N}]/u.test(txt)
        if (own && fs && !pictogram) fonts.push({ v: fs, cls, text: txt.slice(0, 18) })
      })
      return { radii, fonts }
    })
    for (const r of res.radii) {
      const px = parseFloat(r.v)
      // ПОХІДНА геометрія: радіус обчислений із розміру елемента, а не обраний зі
      // шкали. `.dash-bar` — 2px на смузі висотою 3px (волосинка); `.view-seg-b` —
      // 9px усередині обгортки з радіусом 11 і падінгом 2 (11−2). Ставити тут
      // токен означало б зламати геометрію, а не вирівняти систему.
      //
      // Превʼю форматів експорту — та сама причина, знайдена вже розширеним
      // обходом: це МІНІАТЮРА документа (смужки тексту 3px заввишки, блок
      // таблиці, кольорова шапка 10px), а не елемент інтерфейсу. Радіус там
      // масштабований разом із макетом сторінки; 12px зі шкали на 3px-смужці
      // перетворив би її на пігулку.
      const exportPreview = /^(tmpl-bar|tmpl-block)/.test(r.cls)
        || (px === 3 && label === 'export')
      // Похідні значення більше НЕ перелічуються поіменно: сегменти, чипи й
      // тайли беруть `--rc-in` (= радіус батька − його відступ), і гард
      // перевіряє саме це РІВНЯННЯ. Батьківський радіус мусить сам бути зі
      // шкали — інакше «концентричністю» можна було б виправдати будь-що.
      const concentric = r.parentR !== null && r.pad !== null
        && RADII.has(r.parentR)
        && Math.abs(px - (r.parentR - r.pad)) < 0.51
      // Сегмент шкали плитки статистики (`.dash-seg i`, ~6×20px) — ПОХІДНА
      // геометрія, як колишня 3px-смуга `.dash-bar`: 2px округлює торці
      // поділки, а будь-яке число зі шкали зробило б із неї пігулку.
      const derived = concentric || exportPreview || r.meter
      if (!RADII.has(px) && !derived) badRadius.add(`${label}: ${r.v} на .${r.cls}`)
    }
    for (const f of res.fonts) {
      const fluid = f.cls.split(/\s+/).some((c) => FLUID.has(c))
      if (!FS.has(f.v) && !fluid) badFont.add(`${label}: ${f.v}px «${f.text}» на .${f.cls}`)
    }
  })

  expect([...badRadius], `радіус поза шкалою --r-* (${[...RADII].sort((a, b) => a - b).join('/')}px)`).toEqual([])
  expect([...badFont], `розмір шрифту поза шкалою --fs-* (${[...FS].sort((a, b) => a - b).join('/')}px)`).toEqual([])
})

test('неактивна кнопка — нейтральне скло, а не привид', async ({ page }) => {
  await setup(page)
  await page.goto('/')
  await expect(page.getByText('Мої бази')).toBeVisible({ timeout: 20_000 })
  await page.getByLabel('Створити базу').click()
  await expect(page.getByText('Нова база')).toBeVisible()

  // Правило проєкту: над темним шитом `opacity:.45` робив кнопку невидимою, тож
  // неактивна лишається повністю непрозорою, змінюючи лише заливку.
  const disabled = await page.evaluate(() => {
    const btns = [...document.querySelectorAll('button')] as HTMLButtonElement[]
    return btns.filter((b) => b.disabled).map((b) => ({
      cls: b.className.slice(0, 28),
      opacity: Number(getComputedStyle(b).opacity),
      label: (b.textContent || '').trim().slice(0, 20),
    }))
  })
  for (const d of disabled) {
    expect(d.opacity, `«${d.label}» (.${d.cls}) неактивна через прозорість — над темним фоном вона зникне`)
      .toBeGreaterThanOrEqual(0.9)
  }
})

test('первинна дія — ОДИН розмір на всіх екранах', async ({ browser }) => {
  test.setTimeout(300_000)
  // Рішення власника: «всі повинні бути в єдиних розмірах». До нього родина
  // жила у двох габаритах — 52px/min-width:200 у плаваючої дії екрана деталі
  // («Звільнити обʼєкт») проти 46px у решти («Створити базу», «Додати обʼєкт»,
  // «Зберегти зміни»). Кожен розмір мав своє пояснення, але поруч, на сусідніх
  // екранах, різниця читалась як недбалість.
  //
  // Міряємо РЕНДЕР, а не CSS: висота приходить із height, padding і line-height
  // разом, тож джерельний гард («у `.fbtn` написано 46px») пропустив би екран,
  // де клас перевизначено інлайном — а саме так екрани й ламали геометрію
  // раніше (див. `.mbtn` і position:absolute в ui-audit).
  const sizes = new Map<string, string[]>()

  await walkAll(browser, async (page, label) => {
    const found = await page.evaluate(() => {
      const out: { sig: string; text: string }[] = []
      // `.fplus` — кругла кнопка «створити» з плюсом (рішення власника,
      // 12/2026): це ІНША форма, не пігулка з підписом, і родину пігулок не
      // розширює. Її геометрію тримає fab-autohide.spec.
      document.querySelectorAll('.mbtn,.fbtn:not(.fplus)').forEach((el) => {
        const r = el.getBoundingClientRect()
        const cs = getComputedStyle(el)
        // Схована кнопка — не варіант розміру. `fab-off` ховає НЕ нульовою
        // висотою (як припускав попередній коментар тут), а `opacity` +
        // `translate` + `scale(.94)`: тобто прихований FAB віддавав 43px замість
        // 46 і читався як другий габарит родини. Проявилось це лише тоді, коли
        // порожній екран уперше почав ховати свою плаваючу дію.
        if (r.height === 0 || Number(cs.opacity) < 0.01 || cs.pointerEvents === 'none') return
        out.push({
          sig: `${Math.round(r.height)}px/${cs.fontSize}/${cs.borderRadius}`,
          text: (el.textContent || '').trim().slice(0, 24),
        })
      })
      return out
    })
    for (const { sig, text } of found) {
      sizes.set(sig, [...(sizes.get(sig) ?? []), `${label}«${text}»`])
    }
  })

  expect(sizes.size, 'первинних дій не знайдено — селектори застаріли').toBeGreaterThan(0)
  const variants = [...sizes.entries()].map(([sig, where]) => `${sig} ← ${[...new Set(where)].join(', ')}`)
  expect(variants, `первинна дія мусить мати ОДИН розмір, а варіантів ${variants.length}`)
    .toHaveLength(1)
})
