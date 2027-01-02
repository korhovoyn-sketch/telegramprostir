import { test, expect, type Page } from '@playwright/test'
import { setupApp, DEFAULT_USER, seedSession, jsonRoute as json } from './helpers/harness'
import { measureContrast, belowAA, smallTargets, TAP_DEBT, settleToasts } from './helpers/contrast'
import { ALL_GROUPS, ownerFixtures, OWNER_SCREENS } from './helpers/screens'

/**
 * Читабельність і досяжність — ГАРД, а не замір.
 *
 * До цього обидві метрики жили в `_contrast.spec.ts`, який не входить у прогін:
 * друкував таблицю і нічого не блокував. Тобто відомий борг міг тихо рости —
 * девʼятого блока нижче AA ніхто б не помітив.
 *
 * Тому база ЗАМОРОЖЕНА: кожен наявний борг перелічений із причиною, а будь-який
 * НОВИЙ блок нижче AA або новий контрол під 44px валить прогін. Кількість на
 * екран теж зафіксована — щоб борг не розростався всередині вже дозволеного
 * класу.
 *
 * ── Обхід ─────────────────────────────────────────────────────────────────
 * Донедавна цей гард ходив ЧОТИРМА екранами (`db-list`, `db-objects`,
 * `property-detail`, `profile`) — тобто 24 екрани з 28 не міряв ніхто, і
 * закрити це скріншотами неможливо: кадр ловить ЗМІНУ проти бейслайна, а текст,
 * який був нижче порогу ЗАВЖДИ, бейслайн благословляє. Тепер маршрут спільний
 * (`helpers/screens.ts`) і покриває 21 екран у чотирьох ролях.
 *
 * Розширення знайшло борг на 13 нових екранах. За рішенням власника він
 * ЗАМОРОЖЕНИЙ, а не виправлений одним заходом: мета фази — зробити його видимим
 * і незростаючим. Два класи потребують окремого рішення і винесені в коментарі
 * до `CONTRAST_DEBT`.
 */

/**
 * Заморожений борг контрасту. Ключ — власний клас блока (або «батько>тег» для
 * безкласового вузла).
 *
 * Рішення власника проєкту: правити ДАНІ, підписи лишити.
 *
 * `obj-t` / `obj-s` / `obj-mt>span` звідси ПРИБРАНО — назва обʼєкта і його
 * метадані в списку РІЄЛТОРА трималися тут «до дизайн-рішення» (4:1 і нижче).
 * Рішення ухвалене й заміряне: щільніший ґрунт самої картки (`.obj-card`,
 * rgba(6,5,14,.52) замість спільного `--glass-card`). Альфою тексту це не
 * лікувалось у принципі — `obj-t` уже `--t1`, тобто чисто білий; лікується
 * тільки ґрунт, як уже було для `.obj-tot-*`. Заміряно на екрані рієлтора:
 * 5 блоків нижче AA → 0.
 *
 * `mbtn` звідси ПРИБРАНО: первинну кнопку виправлено насправді (`--blue-deep` +
 * затемнений backdrop), і тепер вона тримає 4.81–8.02:1 замість 2.35–4.09.
 */
const CONTRAST_DEBT: ReadonlySet<string> = new Set([
  // ── підписи й капшени (рішення власника: лишаються) ──
  // Капшен переваги на екрані входу. Нижче порога лише ТРЕТІЙ із трьох —
  // він стоїть найнижче, а градієнт світлішає донизу.
  'feature-s',
  // Плитки дашборда бази: 11px капшен `--t4` над СВІТЛИМ тонованим блоком.
  'dash-sub',
  // Підпис плитки дашборда, 11px/600 — той самий світлий блок.
  'dash-l',
  // Тонований бейдж «Зайнято»/«Продаж» — foreground на тлі власної заливки.
  'bdg',
  // Оверлайн секції: 11px/600 uppercase, безкласовий <span> у `.over`.
  'over>span',
  // Та сама роль без іконки: назва групи («Вчора») голим текстом у `.over`. Видно лише на нижній, найсвітлішій
  // частині градієнта — заповнений екран сповіщень доти не міряв ніхто.
  'over',
  // Капшен «оренда + експлуатаційні» під сумою картки: темніший ґрунт прибрано
  // за проханням власника (виглядав як зайва плашка). 4.31–4.38 — на волосок
  // нижче AA, сама сума (`.obj-tot-v`) лишається над порогом.
  'obj-tot-sub',
  // Підпис «На місяць» над тією ж сумою — той самий блок, та сама причина.
  'obj-tot-l',
  // Підзаголовок типу бази в майстрі створення («Будинки, ділянки»), 12px/400.
  'type-s',
  // Капшен періоду в аналітиці («за 7 днів»).
  'over-a',
  // Текст порожнього стану аналітики — допоміжна підказка, не дані.
  'empty-s',
  // Монограма аватара, 22px/600 біле на тонованому колі. Формально потребує
  // 4.5 (шкала вважає «великим» лише ≥700), фактично це 22px гліф — межовий
  // випадок самої метрики, а не текст, який читають.
  'profile-av',
  // Другорядні текстові кнопки: «Пропустити →» в онбордингу, «Додати» в
  // сканері, «Налаштувати» в календарі. Приглушеність — навмисна ієрархія
  // поряд із первинною дією.
  'body>button', '?>button', 'glass-s>button',
])

/**
 * Скільки блоків нижче AA дозволено на екран — щоб борг не ріс у своєму класі.
 * Числа зняті заміром, а не вгадані; `property-form-new` тримає 4 при
 * спостережених 3–4, бо «Зайнято» стоїть на 4.45 при порозі 4.5 і перетинає
 * його від найдрібнішого зсуву рендера.
 *
 * Пʼять екранів опустились після виправлення первинної кнопки:
 * realtor-dashboard 1→0, realtor-database 6→5, sharing-analytics 3→2,
 * export 2→1, role-select 1→0.
 *
 * Ще чотири — після щільнішого ґрунту картки: realtor-database 5→0,
 * db-objects 6→2, create-db 3→2, property-form-new 4→3. Числа тут ЗНЯТІ
 * ЗАМІРОМ після зміни, а не лишені зі старим запасом: заморозка, щедріша за
 * факт, дозволяє боргу тихо повернутись усередині дозволеного.
 */
const FROZEN: Record<string, number> = {
  // ПЕРШИЙ екран продукту. Один блок заморожено, другий ВИПРАВЛЕНО, і межа
  // між ними не смакова: `.feature-s` — капшен переваги («Три кроки до першої
  // бази»), а рядок згоди з Умовами й Політикою — текст, на який користувач
  // ДАЄ ЗГОДУ самим натисканням кнопки, тобто не підпис (той самий критерій,
  // за яким підняли «Пропустити →»). Йому дали `--t3`; капшен лишається.
  //
  // Показово, що з трьох `.feature-s` нижче порога лише ТРЕТІЙ: градієнт
  // світлішає донизу, тож це рівно той ефект «вертикальне положення — бюджет
  // контрасту», що вже описаний у CLAUDE.md.
  'welcome': 1,
  'property-detail-photo': 0,
  'photo-gallery': 0,
  'photo-upload': 0,
  'guest-database': 0,
  'shared-collection': 0,
  'shared-property': 0,
  'db-preview': 0,
  'realtor-database-gone': 0,
  'db-list-other-access': 0,
  'guest-home-other-access': 0,
  // Форма редагування бази несе РІВНО ті самі два блоки, що й create-db (це та
  // сама форма): оверлайн «Колір мітки» і підзаголовок типу «Будинки, ділянки».
  // Обидва — уже прийняті класи, тож крок не знайшов нового дефекту; він зробив
  // наявний борг видимим і незростаючим ще на одному екрані.
  'edit-db': 2,
  'empty-state': 0,
  'db-list': 0,
  // ТРИ, а не два, і це число З CI, а не з локального прогону.
  //
  // Пісочниця міряє тут 2 (`dash-sub` ×2), раннер — 3, і третій належить уже
  // ПРИЙНЯТОМУ класу: перевірка «НОВИЙ текст нижче AA» на CI проходить, падає
  // лише лічильник. Причина та сама, що в бейслайнів: контраст рахується по
  // РЕАЛЬНОМУ рендеру (знімок + семпл пікселів), а Chromium 141 у пісочниці й
  // 148 на раннері растеризують текст по-різному — значення на волосині від
  // 4.5 перевертається.
  //
  // Тобто `FROZEN` має ту саму сліпоту, що й локальне перезняття кадрів:
  // ЛОКАЛЬНИЙ ПРОГІН НЕ Є АВТОРИТЕТОМ. Я вже подав «348 passed, 0 failed» як
  // готовність — це було правдою про машину і неправдою про CI.
  'db-objects': 3,
  'db-objects-compact': 0,
  'db-menu': 0,
  'obj-actions': 0,
  'select-mode': 0,
  'reorder-mode': 0,
  'property-detail-free': 0,
  'property-detail-sale': 0,
  'property-detail': 0,
  'property-form-new': 3,
  // Оверлайн секції «Площа» (11px/600 uppercase) — той самий вже прийнятий
  // клас `over>span`, заміряно 2.93. Режим редагування довший за створення,
  // тож секція лежить нижче в градієнті, який світлішає донизу.
  'property-form-edit': 1,
  // Рядок «Чернетку відновлено» зсуває форму на ~70px униз, тобто в світлішу
  // частину градієнта. Лишається оверлайн «Площа» (`over>span`); три сегменти
  // статусу вийшли з боргу разом із новим перемикачем. Два ДАНІ, що впали тим
  // самим зсувом («м²» і значення «Без папки»), підняті, а не заморожені.
  'property-form-draft': 1,
  'create-db': 2,
  'sharing-analytics': 2,
  // Було 3, поки календар брав у «Немає розкладу» ВСІ обʼєкти (мок ігнорував
  // фільтр статусу, а клієнт йому довіряв). Тепер зайняті відбирає сам екран.
  'payment-calendar': 0,
  'payment-schedule': 0,
  'payment-confirm': 0,
  // Підпис ДРУГОГО місяця («жовтень 2026 р.», 2.99) — вже прийнятий клас
  // `over>span`: секція стоїть нижче за борг і поточний місяць, тобто на
  // найсвітлішій частині `.bg-teal`. Самі картки — ЦИФРИ й дії — вище AA.
  'payment-calendar-items': 1,
  // Підпис місяця групи («квітень 2026 р.», 2.87) — той самий прийнятий
  // `over>span`; сума групи поруч — ЦИФРА, і вона вище AA на темній пігулці.
  'payment-calendar-archive': 1,
  // Оверлайн «Надходження» (3.26) — прийнятий клас `over>span`: історія
  // свідомо стоїть ПІД кнопкою, на найсвітлішому низу `.bg-teal`. Над формою
  // вона зсувала вниз первинну дію, і зелена «Додати оплату» падала до 3.81 —
  // тобто ціною підпису ми тримаємо над порогом ДІЮ. Цифри й дати надходжень
  // лежать на темному `.pay-card` і поріг беруть.
  'payment-confirm-partial': 1,
  // Сума за період і автор надходження (072/073): той самий оверлайн
  // «Надходження» (3.89, прийнятий клас `over>span`), що й на кроці вище.
  // Нова кнопка «Очікується» і рядок автора лежать на темному `.pay-card` і
  // поріг беруть.
  'payment-confirm-due': 1,
  // Заміряно: нуль — обидва екрани на темному `.pay-card`.
  'payment-due': 0,
  'db-activity': 0,
  'manage-guests': 0,
  'create-invite': 0,
  'create-invite-created': 0,
  'tenancy-archive': 0,
  'folder-manage': 0,
  'rent-property': 0,
  'folder-picker': 0,
  'db-picker': 0,
  team: 0,
  export: 1,
  'import-objects': 0,
  notifications: 0,
  'notifications-filled': 3, 'notifications-viewer-sheet': 0, 'realtor-notifications': 0, 'guest-payment-calendar': 1,
  'notifications-viewers': 0,
  profile: 7,
  'realtor-dashboard': 0,
  'realtor-database': 0,
  'qr-scanner': 1,
  collections: 0,
  'collection-analytics': 1,
  'guest-home': 0,
  'guest-property': 0,
  'role-select': 0,
  'profile-setup': 1,
  'delete-account': 0,
  'feedback': 0,
  // Кроки 12/2026 (екрани, яких до того не міряв ніхто). Значення — заміряні,
  // ПЕРЕВІРИТИ НА CI: контраст залежить від збірки Chromium.
  'property-files': 0,
  'file-preview': 0,
  'error-boundary': 0,
  'owner-empty-state': 0,
}

/**
 * Скільки текстових блоків МІНІМАЛЬНО має знайти зонд. Це перевірка на
 * застарілий селектор («нічого не знайшлось — отже вибірка зламалась»), а не
 * вимога до наповненості екрана, тож свідомо мінімальний екран отримує власне
 * число з причиною, а не послаблює поріг для всіх 25 кроків.
 */
const MIN_ROWS_DEFAULT = 6
const MIN_ROWS: Record<string, number> = {
  // Екран збою: заголовок, пояснення, кнопка — більше тексту там немає.
  'error-boundary': 3,
  // Хедер + підзаголовок + підпис поля + кнопка = 5. Плейсхолдер текстовим
  // вузлом не є, тож більше тут і не буде: екран — одне поле й одна дія.
  'create-invite': 5,
  // Галерея — переглядач ФОТО: увесь її вміст це знімки й іконкові кнопки, а
  // тексту рівно один блок — лічильник «1 / 3». Він при цьому і є тим, що варто
  // міряти: біле поверх ДОВІЛЬНОГО знімка. Решту екрана тримають `devices` і
  // `screen-text-fit`, яким текст не потрібен.
  'photo-gallery': 1,
  // Порожній стан «Доступу до бази більше немає»: хедер, «Назад», заголовок і
  // пояснення. Дії тут немає свідомо — повтор не допоможе, доступ дає власник.
  'realtor-database-gone': 4,
  // «Написати нам»: «Назад», заголовок, пояснення й кнопка. Саме поле —
  // плейсхолдер, текстовим вузлом не є (той самий випадок, що create-invite).
  'feedback': 4,
}

async function auditScreen(page: Page, label: string) {
  const rows = await measureContrast(page)
  const min = MIN_ROWS[label] ?? MIN_ROWS_DEFAULT
  expect(rows.length, `${label}: текстових блоків не знайдено — вибірка застаріла`)
    .toBeGreaterThanOrEqual(min)
  const bad = belowAA(rows)

  const unexpected = bad
    .filter((b) => !CONTRAST_DEBT.has(b.key))
    .map((b) => `${b.ratio}:1 (треба ${b.need}) ${b.size}px/${b.weight} «${b.text}» .${b.cls} [${b.key}]`)
  expect([...new Set(unexpected)],
    `${label}: НОВИЙ текст нижче WCAG AA — або підніми контраст, або додай у CONTRAST_DEBT із причиною`)
    .toEqual([])

  expect(bad.length,
    `${label}: блоків нижче AA стало ${bad.length}, заморожено ${FROZEN[label]} — борг виріс усередині дозволеного класу`)
    .toBeLessThanOrEqual(FROZEN[label])
}

for (const group of ALL_GROUPS) {
  test(`контраст тексту: ${group.role}`, async ({ page }) => {
    test.setTimeout(300_000)
    page.setDefaultTimeout(20_000)
    await group.fixtures(page)

    const visited: string[] = []
    for (const s of group.screens) {
      // Кожен крок самодостатній від `/`: замір робить текст прозорим
      // НЕОБОРОТНО, тож наступний екран мусить малюватись із чистого старту.
      await s.go(page)
      await page.waitForTimeout(800)
      expect(FROZEN, `${s.label}: екран не має запису у FROZEN`).toHaveProperty(s.label)
      await auditScreen(page, s.label)
      visited.push(s.label)
    }
    // Антивакуумність: «нових знахідок нема» мусить означати «поміряли все», а
    // не «маршрут тихо обірвався на другому екрані».
    expect(visited, `${group.role}: обхід не дійшов до всіх екранів`)
      .toEqual(group.screens.map((s) => s.label))
  })
}

test('фактична зона дотику — 44px (Apple HIG)', async ({ page }) => {
  test.setTimeout(300_000)
  page.setDefaultTimeout(20_000)
  await ownerFixtures(page)
  for (const s of OWNER_SCREENS) {
    await s.go(page)
    await page.waitForTimeout(500)
    await settleToasts(page)
    const small = await smallTargets(page, 44)
    const unexpected = [...new Set(small
      .filter((t) => !TAP_DEBT.has(t.key))
      .map((t) => `.${t.cls} «${t.label}» ${t.w}×${t.h}`))]
    expect(unexpected,
      `${s.label}: контрол під 44px по ФАКТИЧНІЙ зоні дотику — розшир зону через ::after або додай у TAP_DEBT`)
      .toEqual([])
  }
})

// ── Далі — перевірки, що вимагають ОДНОГО екрана й власної геометрії ─────────

const USER = { ...DEFAULT_USER, role: 'owner' as const, first_name: 'Микола' }
const DB_ID = '10000000-0000-0000-0000-000000000001'
const NOW = '2025-09-01T09:00:00.000Z'
const DB = {
  id: DB_ID, owner_id: USER.id, name: 'БЦ Рубін', address: 'вул. Хрещатик, 1',
  type: 'business_center', color: 'pink', share_token: 'aabbccddeeff001122334455',
  share_expires_at: null, created_at: NOW, updated_at: NOW,
}
const PROP = {
  id: '20000000-0000-0000-0000-000000000001', db_id: DB_ID, owner_id: USER.id,
  name: 'Офіс 10 поверху ( мале крило )', floor: '10', status: 'occupied',
  area_useful: 175.8, area_total: 195.13, area_basis: 'total', rent_type: 'per_m2',
  rent_rate: 12.8, utilities_rate: 2.5, has_parking: false, parking_spaces: 0,
  parking_type: null, ev_charger: false, folder_id: null,
  utilities: ['electricity', 'water', 'heating', 'gas'], description: 'Світлий офіс.',
  address: 'Дегтярівська 27-Т', sale_price: null, tenant_name: 'Фоп Плотко',
  lease_start_date: '2025-08-15', lease_end_date: '2026-08-31',
  sort_order: 1, share_token: 'bb00000000000000000011', share_expires_at: null,
  created_at: NOW, updated_at: NOW, photos: [], _view_count: 3,
}

async function singleDbFixtures(page: Page) {
  await setupApp(page, { user: USER })
  await seedSession(page, USER as unknown as Record<string, unknown>)
  await page.route('**/rest/v1/databases**', (r) =>
    json(r, (r.request().headers()['accept'] ?? '').includes('object') ? DB : [DB]))
  await page.route('**/rest/v1/properties**', (r) =>
    json(r, (r.request().headers()['accept'] ?? '').includes('object') ? PROP : [PROP]))
  await page.route('**/rest/v1/users**', (r) =>
    json(r, (r.request().headers()['accept'] ?? '').includes('object') ? USER : [USER]))
  for (const t of ['property_folders', 'property_files', 'property_photos', 'rent_payments',
                   'rent_payment_records', 'property_views', 'db_members', 'notifications']) {
    await page.route(`**/rest/v1/${t}**`, (r) => json(r, []))
  }
  await page.addInitScript(() =>
    localStorage.setItem('ob_v1', JSON.stringify(['owner-fab', 'obj-fab', 'realtor-qr', 'col-fab'])))
}

test('розширена зона дотику нікому не краде тапи', async ({ page }) => {
  test.setTimeout(120_000)
  await singleDbFixtures(page)
  // Невидимий `::after` на 44px — компроміс: вигляд рядка лишається, зона росте.
  // Ціна помилки — вкрадений тап у сусідній контрол, тож промацуємо центр і краї
  // розширеної зони і дивимось, у ЩО фактично влучає палець.
  const steps: [string, () => Promise<void>][] = [
    ['db-objects', async () => {
      await page.goto('/')
      await expect(page.getByText('БЦ Рубін').first()).toBeVisible({ timeout: 20_000 })
      await page.getByText('БЦ Рубін').first().click()
      await expect(page.getByText('Всі 1')).toBeVisible({ timeout: 15_000 })
    }],
    ['profile', async () => {
      await page.goto('/')
      await expect(page.getByText('Мої бази')).toBeVisible({ timeout: 20_000 })
      await page.locator('.tabbar [aria-label="Профіль"]').click()
      await expect(page.getByText('Налаштування')).toBeVisible({ timeout: 15_000 })
    }],
    ['notifications', async () => {
      await page.locator('.tabbar [aria-label="Сповіщення"]').click()
      await expect(page.getByText('Сповіщення').first()).toBeVisible({ timeout: 15_000 })
    }],
  ]
  for (const [label, go] of steps) {
    await go()
    await page.waitForTimeout(500)
    const stolen = await page.evaluate(() => {
      const bad: string[] = []
      const bar = document.querySelector('.tabbar') as HTMLElement | null
      const fold = bar ? bar.getBoundingClientRect().top : window.innerHeight
      const targets = [...document.querySelectorAll('.seg-b,.hdr-back')] as HTMLElement[]
      for (const t of targets) {
        const r = t.getBoundingClientRect()
        if (r.width < 4 || r.top < 0 || r.bottom > fold) continue
        for (const dy of [-20, 0, 20]) {
          const x = Math.round(r.left + r.width / 2)
          const y = Math.round(r.top + r.height / 2 + dy)
          if (y < 1 || y > fold - 1) continue
          const hit = document.elementFromPoint(x, y)
          if (!hit) continue
          const ownTarget = hit === t || t.contains(hit) || hit.contains(t)
          const other = (hit as HTMLElement).closest('button,[role="button"],a,.sheet-row,.obj-card,.row,.notif-row')
          if (!ownTarget && other && !t.contains(other)) {
            bad.push(`${(t.className || '').toString().slice(0, 18)} @${dy > 0 ? '+' : ''}${dy} → ${(other.className || other.tagName).toString().slice(0, 24)}`)
          }
        }
      }
      return bad
    })
    expect([...new Set(stolen)], `${label}: розширена зона краде тап у сусідній контрол`).toEqual([])
  }
})

test('дії останньої картки не ховаються під таббаром', async ({ page }) => {
  await singleDbFixtures(page)
  await page.goto('/')
  await expect(page.getByText('БЦ Рубін').first()).toBeVisible({ timeout: 20_000 })
  await page.getByText('БЦ Рубін').first().click()
  await expect(page.getByText('Всі 1')).toBeVisible({ timeout: 15_000 })
  // Саме в самому низу дії останньої картки зустрічаються з таббаром.
  await page.evaluate(() => {
    const b = document.querySelector('.body') as HTMLElement
    b.scrollTop = b.scrollHeight
  })
  await page.waitForTimeout(600)

  const res = await page.evaluate(() => {
    const bar = document.querySelector('.tabbar') as HTMLElement
    const barTop = bar.getBoundingClientRect().top
    const acts = [...document.querySelectorAll('.obj-more')] as HTMLElement[]
    const last = acts[acts.length - 1]
    const r = last?.getBoundingClientRect()
    const cx = r ? Math.round(r.left + r.width / 2) : 0
    const cy = r ? Math.round(r.top + r.height / 2) : 0
    const hit = r ? document.elementFromPoint(cx, cy) : null
    return {
      found: !!r,
      overlap: r ? Math.round(r.bottom - barTop) : -1,
      hitClass: hit ? (hit.className?.toString().slice(0, 30) || hit.tagName) : 'нічого',
      hitIsAction: !!hit?.closest('.obj-more'),
    }
  })
  expect(res.found, 'дій картки не знайдено — селектор застарів').toBe(true)
  expect(res.overlap, `остання дія залазить під таббар на ${res.overlap}px`).toBeLessThanOrEqual(0)
  expect(res.hitIsAction, `тап у центр останньої дії влучає в ${res.hitClass}, а не в кнопку`).toBe(true)
})
