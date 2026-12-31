import { test, expect, type Browser, type Page } from '@playwright/test'
import { ALL_GROUPS, ownerFixtures, atDbObjects } from './helpers/screens'
import { smallTargetsWhole, TAP_DEBT, settleToasts } from './helpers/contrast'
import { EXTRA_GROUPS } from './helpers/extraStates'
import { controlFit } from './helpers/controlFit'
import { DEVICES, deviceContext, IPAD } from './helpers/devices'

/**
 * ОБХІД УСІХ ЕКРАНІВ НА ПʼЯТИ ГЕОМЕТРІЯХ ПРИСТРОЇВ.
 *
 * Увесь інший набір ганяється на ОДНІЙ геометрії — iPhone SE (375×667), і це
 * не примха: вона найвужча серед поширених iOS, тож «влізло тут — влізе
 * всюди» здається безпечним припущенням. Воно хибне у двох напрямках:
 *
 *  • **вужче за 375 буває.** Galaxy S8/S10e і ціла родина бюджетних Android —
 *    це 360 CSS-пікселів. Пʼятнадцять пікселів різниці — рівно та смуга, на
 *    якій ламаються підписи кнопок і рядки з іконкою+числом;
 *  • **ширше теж ламає.** Планшет розтягує мобільний лейаут: смуги, розраховані
 *    на «в екран», на 744px поводяться інакше, а горизонтальні скролери
 *    перестають скролитись і починають рвати сторінку.
 *
 * ЩО САМЕ ТУТ МІРЯЄТЬСЯ, і чому це три різні речі:
 *  1. горизонтальне переповнення — симптом читається ПРЯМО (`scrollWidth`
 *     контейнера більший за `clientWidth`), тож гард не залежить від того, який
 *     саме елемент виліз;
 *  2. підпис первинної дії не вилазить за свою кнопку — `scrollWidth` тут
 *     БРЕХЛИВИЙ, бо в `.mbtn`/`.fbtn` немає ellipsis: текст не клiпається, а
 *     просто лізе за край. Міряти треба `Range` по вмісту (той самий прийом, що
 *     в `modal-sweep`, де на 375px спалились шість підписів);
 *  3. зона дотику 44px, по ВСІЙ прокрутці екрана — база заморожена СПІЛЬНИМ
 *     `TAP_DEBT` із гардом контрасту. Спільним навмисно: власна копія списку
 *     розійшлась би з ним за два раунди, і «нових порушень немає» перестало б
 *     щось означати.
 *
 * ЧОГО ЦЕЙ ГАРД НЕ ДОВОДИТЬ. Що застосунок працює на iOS. Тут Chromium
 * емулює ГЕОМЕТРІЮ і тач — не рушій: `backdrop-filter`, каретка під склом і
 * поведінка клавіатури в WebKit лишаються поза досяжністю (у пісочниці
 * `playwright install` заборонений, тож WebKit узяти нізвідки). Все, що
 * доводиться, — верстка тримається на цих ширинах.
 */

/**
 * ВИСОТУ ТУТ СВІДОМО НЕ ПІДМІНЮЄМО, хоч спокуса є: базовий стаб харнеса зашив
 * `viewportHeight: 568` (iPhone SE мінус хром клієнта), і на екрані 932px це
 * виглядає неправдою. Підміна нічого не дала б: оболонка стоїть на
 * `max(var(--tg-vh), 100svh)` — саме той фікс, яким лікували чорну смугу під
 * клавіатурою, — тож на будь-якому пристрої висота виходить із вікна, а
 * телеграмне значення бере гору лише коли воно БІЛЬШЕ.
 *
 * Перша версія цього гарда таки підміняла — і напоролась на власну помилку
 * заміру: `window.innerHeight`, прочитаний в `addInitScript`, віддає вікно
 * браузера ДО застосування емуляції (2015 замість 740), тож `--tg-vh` став
 * 1713px, оболонка виросла вдвічі, а FAB і таббар поїхали за нижній край. Гард
 * повідомляв би про «дефект», якого в застосунку немає.
 */

interface Overflow { sel: string; scroll: number; client: number; worst: string }

/**
 * Горизонтальне переповнення міряється на КОНТЕЙНЕРАХ, а не на кожному
 * елементі: чіп, що виїхав за край свого `overflow-x:auto` скролера, — це
 * «ще не доскролено», а не дефект (та сама пастка вже описана в зонді
 * тап-таргетів). Скролер клiпає вміст, тож на `scrollWidth` предка він не
 * впливає — і перевірка предків сама відкидає легальні випадки.
 *
 * `worst` — найдальший праворуч видимий елемент: він не є частиною критерію,
 * а лише підказкою в повідомленні, з чого починати розбір.
 */
const horizontalOverflow = (page: Page) => page.evaluate((): Overflow[] => {
  const out: Overflow[] = []
  const name = (e: Element) => {
    const cls = e.className?.toString().trim().split(/\s+/)[0]
    return cls ? `${e.tagName.toLowerCase()}.${cls}` : e.tagName.toLowerCase()
  }
  const roots = [
    document.documentElement,
    document.body,
    ...Array.from(document.querySelectorAll('#app-root, .scr, .body')),
  ]
  for (const el of roots as HTMLElement[]) {
    if (!el.isConnected) continue
    const cs = getComputedStyle(el)
    // Контейнер, якому скрол дозволений за задумом, переповненим не вважається.
    if (cs.overflowX === 'auto' || cs.overflowX === 'scroll') continue
    if (el.scrollWidth <= el.clientWidth + 1) continue
    let worst = '—'
    let max = -Infinity
    el.querySelectorAll('*').forEach((c) => {
      const r = c.getBoundingClientRect()
      if (r.width < 1 || r.height < 1) return
      if (r.right > max) { max = r.right; worst = `${name(c)} → ${Math.round(r.right)}px` }
    })
    out.push({ sel: name(el), scroll: el.scrollWidth, client: el.clientWidth, worst })
  }
  return out
})

interface Spill { cls: string; label: string; text: number; box: number }

/**
 * Підпис вилазить за свою кнопку.
 *
 * `scrollWidth` тут не працює: у первинних кнопок немає `text-overflow`, тож
 * довгий підпис не клiпається — він просто виходить за край, і scrollWidth
 * лишається рівним clientWidth. Єдиний надійний вимір — реальний бокс ВМІСТУ
 * через `Range`, проти ширини кнопки мінус її горизонтальні падінги.
 */
const labelSpill = (page: Page) => page.evaluate((): Spill[] => {
  const out: Spill[] = []
  const flowWidth = (box: Element) => {
    // Ширина ВМІСТУ в потоці. Декорація з position:absolute (відблиск, що
    // оббігає контур `.fb-line`) лейаут підпису не штовхає, але Range по
    // selectNodeContents рахує її бокс — і гард «бачив» вилазіння, якого немає.
    let l = Infinity, r = -Infinity
    for (const n of Array.from(box.childNodes)) {
      if (n instanceof Element && /^(absolute|fixed)$/.test(getComputedStyle(n).position)) continue
      const rg = document.createRange()
      rg.selectNode(n)
      const b = rg.getBoundingClientRect()
      if (!b.width && !b.height) continue
      l = Math.min(l, b.left); r = Math.max(r, b.right)
    }
    return r > l ? r - l : 0
  }
  // `.acc-act` доданий після реального пропуску: три текстові підписи в рядку
  // доступів вилазили за свої кнопки на 22–31px при 375px, і жоден гард цього
  // не бачив — перевірка стояла лише на трьох селекторах вище. Знайшлось оком
  // на перезнятому бейслайні, тобто найдорожчим способом.
  document.querySelectorAll('.mbtn, .fbtn, .modal-btn, .acc-act').forEach((el) => {
    const e = el as HTMLElement
    const r = e.getBoundingClientRect()
    if (r.width < 4 || r.height < 4) return
    const cs = getComputedStyle(e)
    if (cs.visibility === 'hidden' || cs.display === 'none') return
    const tr = { width: flowWidth(e) }
    // Обидві величини — у ЛЕЙАУТНИХ пікселях. Схована плаваюча кнопка
    // (`fab-off`) стоїть зі `scale:.94`, а Range і бокс віддають ВІЗУАЛЬНІ
    // розміри, тоді як падінги — лейаутні. Віднімати одне від другого
    // означало б «вилазить на 1px», якого немає: так гард упав на збірці
    // Chromium, що малює текст на піксель ширше (153 проти 148).
    const k = e.offsetWidth ? r.width / e.offsetWidth : 1
    const inner = e.clientWidth - parseFloat(cs.paddingLeft) - parseFloat(cs.paddingRight)
    const text = tr.width / k
    // 1px — на субпіксельне округлення, не «майже влізло».
    if (text > inner + 1) {
      out.push({
        cls: e.className.toString().slice(0, 24),
        label: (e.textContent || '').trim().slice(0, 28),
        text: Math.round(text), box: Math.round(inner),
      })
    }
  })
  return out
})

/**
 * ПОЛЕ ВВОДУ: чи ВИДНО те, що в ньому написано.
 *
 * Ширина поля — не про верстку, а про те, чи бачить людина свої цифри.
 * У формі масового створення поле площі було 62px: «1250.75» показувалось як
 * «50.75» — текст обрізався ЗЛІВА (поле вирівняне праворуч), і помилка в
 * площі лишалась непомітною. Жоден гард цього не бачив: переповнення поля
 * клiпає саме поле, тож на `scrollWidth` контейнерів воно не впливає.
 *
 * Тому для кожного видимого поля: (1) реалістичне ДОВГЕ значення свого типу
 * (`decimal` — «9999.99», чотири цифри й копійки; `numeric` — «1250000»;
 * з урахуванням `maxLength`)
 * мусить влазити — `scrollWidth ≤ clientWidth`; значення ставиться напряму
 * в DOM і одразу повертається, React про це не дізнається; (2) плейсхолдер
 * мусить влазити — інакше підказку обрізано; (3) шрифт ≥16px (iOS зумить).
 *
 * ПАСТКА ЗАМІРУ, вже наступана: `clientWidth` інпута в Chromium — це вже
 * бокс БЕЗ падінгів (поле редагування — внутрішній елемент). Зонд, що
 * віднімав падінги вдруге, «знайшов» обрізаний плейсхолдер у сканері QR,
 * якого там немає (167 з 173px на 360). Ширину вмісту беремо з `offsetWidth`.
 */
const fieldFit = (page: Page) => page.evaluate((): string[] => {
  const out: string[] = []
  const ctx = document.createElement('canvas').getContext('2d')!
  const setter = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value')!.set!
  document.querySelectorAll('input, textarea').forEach((node) => {
    const el = node as HTMLInputElement
    if (['hidden', 'file', 'checkbox', 'radio', 'date', 'range'].includes(el.type)) return
    const r = el.getBoundingClientRect()
    if (r.width < 4 || r.height < 4) return
    const cs = getComputedStyle(el)
    if (cs.visibility === 'hidden' || cs.display === 'none') return
    const name = el.getAttribute('aria-label') || el.placeholder || el.name || el.tagName
    if (parseFloat(cs.fontSize) < 16) out.push(`«${name}»: шрифт ${cs.fontSize} (iOS зумить)`)
    const inner = el.offsetWidth - parseFloat(cs.borderLeftWidth) - parseFloat(cs.borderRightWidth)
      - parseFloat(cs.paddingLeft) - parseFloat(cs.paddingRight)
    if (el.tagName === 'INPUT' && el.placeholder && !el.value) {
      ctx.font = `${cs.fontStyle} ${cs.fontWeight} ${cs.fontSize} ${cs.fontFamily}`
      const w = ctx.measureText(el.placeholder).width
      if (w > inner + 1) out.push(`«${name}»: плейсхолдер «${el.placeholder}» ${Math.round(w)}px у ${Math.round(inner)}px`)
    }
    const mode = el.getAttribute('inputmode')
    if (el.tagName !== 'INPUT' || (mode !== 'decimal' && mode !== 'numeric')) return
    let sample = mode === 'decimal' ? '9999.99' : '1250000'
    if (el.maxLength > 0) sample = sample.slice(0, el.maxLength)
    const prev = el.value
    setter.call(el, sample)
    if (el.scrollWidth > el.clientWidth + 1) {
      out.push(`«${name}»: «${sample}» не влазить — ${el.scrollWidth}px у ${el.clientWidth}px`)
    }
    setter.call(el, prev)
  })
  return out
})

/**
 * Обхід + стани, яких він не відкриває (`EXTRA_GROUPS`): профілі рієлтора й
 * гостя, профіль із гостьовим доступом, режими форми, паркінг. Саме там жили
 * перемикач приватності за краєм екрана і обрізаний сегмент типу паркінгу.
 *
 * `controlFit` — п'ятий інваріант: КОЖЕН контрол цілком на екрані, не
 * обрізаний контейнером і без обрізаного тексту. Він потрібен окремо від
 * `horizontalOverflow`: картка з `overflow:hidden` сама клiпає те, що з неї
 * вилазить, тож перемикач, виштовхнутий за край, контейнерної перевірки не
 * зачіпав — і проходив непоміченим на всіх п'яти ширинах.
 */
const WALK = [...ALL_GROUPS, ...EXTRA_GROUPS]

for (const dev of DEVICES) {
  test(`${dev.name}: верстка тримається на всіх екранах`, async ({ browser }: { browser: Browser }) => {
    test.setTimeout(600_000)
    const problems: string[] = []
    const visited: string[] = []
    let branchChecked = false

    for (const group of WALK) {
      // Роль = власний контекст: `page.route` реєструється на сторінку, і
      // повторний `setupApp` мовчки лишив би фікстури попередньої ролі.
      const ctx = await browser.newContext(deviceContext(dev))
      const page = await ctx.newPage()
      page.setDefaultTimeout(25_000)
      try {
        // `platform` ОБОВ'ЯЗКОВИЙ, і це не косметика: без нього `data-tg-client`
        // не виставляється, тож 744px іде в десктопну рамку — див. `Device.platform`.
        await group.fixtures(page, dev.platform)
        for (const s of group.screens) {
          await s.go(page)
          // Екрани виїжджають анімацією; замір посеред неї — це замір руху.
          await page.waitForTimeout(450)
          visited.push(s.label)

          // АНТИВАКУУМ ГІЛКИ: доводить, що обхід міряє ТЕ САМЕ, що побачить
          // користувач. Поки `platform` не передавався, 744px мовчки йшов у
          // десктопну рамку — тобто всі виміри нижче стосувались плаваючої
          // картки 664×1000, а не повноекранного планшета. Без цієї перевірки
          // повернення `fixtures(page)` відкотило б обхід назад так само тихо.
          if (dev.width >= 680 && !branchChecked) {
            branchChecked = true
            const rootW = await page.evaluate(
              () => document.getElementById('app-root')?.getBoundingClientRect().width ?? 0)
            expect(Math.round(rootW),
              `${dev.name}: оболонка ${rootW}px при вікні ${dev.width}px — обхід міряє ДЕСКТОПНУ рамку, `
              + 'а не мобільну гілку клієнта (platform не доїхав у фікстури)').toBe(dev.width)
          }

          for (const o of await horizontalOverflow(page)) {
            problems.push(
              `${s.label}: ${o.sel} переповнений по горизонталі — ${o.scroll}px у ${o.client}px (найдалі: ${o.worst})`)
          }
          for (const sp of await labelSpill(page)) {
            problems.push(
              `${s.label}: підпис «${sp.label}» ${sp.text}px не влазить у кнопку .${sp.cls} (${sp.box}px)`)
          }
          for (const f of await fieldFit(page)) problems.push(`${s.label}: поле ${f}`)
          for (const f of (await controlFit(page)).problems) problems.push(`${s.label}: ${f}`)
          // Тост зʼявляється асинхронно і виїжджає зі `scale(.95)` — пауза
          // вище його не покриває (див. settleToasts).
          await settleToasts(page)
          for (const t of await smallTargetsWhole(page, 44)) {
            // Саме `key`, а не перший клас із `cls`: той обрізаний до 24
            // символів, тож довге імʼя тихо перестало б збігатись із боргом.
            if (TAP_DEBT.has(t.key)) continue
            problems.push(`${s.label}: .${t.cls} «${t.label}» ${t.w}×${t.h} — зона дотику під 44px`)
          }
        }
      } finally {
        await ctx.close()
      }
    }

    // Антивакуумність: «проблем не знайдено» мусить означати «обійшли все».
    const expected = WALK.reduce((n, g) => n + g.screens.length, 0)
    expect(visited.length, `обхід обірвався: ${visited.length} із ${expected} екранів`).toBe(expected)
    expect([...new Set(problems)], `${dev.name} (${dev.width}×${dev.height})`).toEqual([])
  })
}

/** Антивакуум: обхід вище зелений лише тоді, коли зонд справді бачить малий контрол НИЖЧЕ згину — там він був сліпий. */
test('зонд зони дотику бачить малий контрол нижче згину', async ({ browser }: { browser: Browser }) => {
  const ctx = await browser.newContext(deviceContext(DEVICES[0]))
  const page = await ctx.newPage()
  try {
    await ownerFixtures(page, DEVICES[0].platform)
    await atDbObjects(page)
    await page.getByLabel('Додати обʼєкт').click()
    await expect(page.locator('.util-tag').first()).toBeAttached()
    await page.addStyleTag({ content: '.util-tag::after{content:none!important}' })
    const small = (await smallTargetsWhole(page, 44)).filter((t) => t.key === 'util-tag')
    expect(small.length, 'чипи без розширеної зони мали впасти всі').toBe(await page.locator('.util-tag').count())
  } finally {
    await ctx.close()
  }
})

/**
 * Масове створення — РЕЖИМ форми, якого обхід не відкриває: рядки зʼявляються
 * лише після «+» у «Кількість». Саме там поле площі обрізало «1250.75» до
 * «50.75». Найвужча ширина, бо там рядку найтісніше.
 */
test(`${DEVICES[0].name}: рядки масового створення показують площу цілком`, async ({ browser }: { browser: Browser }) => {
  const ctx = await browser.newContext(deviceContext(DEVICES[0]))
  const page = await ctx.newPage()
  try {
    await ownerFixtures(page, DEVICES[0].platform)
    await atDbObjects(page)
    await page.getByLabel('Додати обʼєкт').click()
    await page.getByLabel('Назва обʼєкта', { exact: true }).fill('Офіс 1')
    await page.getByLabel('Більше обʼєктів').click()
    await expect(page.getByLabel('Корисна площа обʼєкта 2')).toBeVisible()
    // Антивакуум: перевірка нижче мусить справді бачити поля площі рядків.
    expect(await page.locator('input[aria-label^="Корисна площа обʼєкта"]').count()).toBe(2)
    expect(await fieldFit(page)).toEqual([])
  } finally {
    await ctx.close()
  }
})

/**
 * ПЛАНШЕТ ЗАПОВНЮЄ ЕКРАН, А ДЕСКТОП — НІ.
 *
 * Десктопна рамка вмикалась по ОДНІЙ ширині (≥680px), а iPad у портреті це
 * 744px — тобто планшет, де Mini App і так на весь екран, отримував плаваючу
 * картку `100vw − 80` зі скругленням і ЧОРНИМИ ПОЛЯМИ по краях, а в ландшафті
 * рамка ще й різала висоту (`min(100vh − 48px, 1000px)`) і обрізала нижні
 * картки. Жоден гард цього не бачив: `devices` міряв лише переповнення,
 * підпис CTA і зону дотику, а `desktop-layout` починається з 1280.
 *
 * ОБИДВІ ПОЛОВИНИ ОБОВʼЯЗКОВІ. Сама лише перевірка «планшет без рамки»
 * проходила б і тоді, коли десктопні правила не застосовуються НІДЕ (напр.
 * хтось прибрав медіазапит цілком) — тобто доводила б відсутність, а не
 * правильність. Тому поруч стоїть позитивний контроль: та сама ширина БЕЗ
 * тач-вказівника мусить рамку мати.
 */
test('рамка: планшет заповнює екран, десктоп тієї ж ширини — ні', async ({ browser }: { browser: Browser }) => {
  const W = 900, H = 1200

  const frameOf = async (platform: string | undefined) => {
    const ctx = await browser.newContext({
      viewport: { width: W, height: H },
      deviceScaleFactor: 1, isMobile: !!platform, hasTouch: !!platform,
      userAgent: platform ? IPAD : undefined,
    })
    const page = await ctx.newPage()
    // Клієнт рапортується ЯВНО. Спроба вгадати його з `pointer: coarse`
    // провалилась на замірі: headless Chromium віддає `coarse` навіть у
    // звичайному десктопному контексті, тож правило матчилось усюди й
    // забирало рамку в десктопа.
    const owner = ALL_GROUPS.find((g) => g.role === 'owner')!
    await owner.fixtures(page, platform)
    await owner.screens.find((x) => x.label === 'db-objects')!.go(page)
    const shell = await page.locator('#app-root').evaluate((el) => {
      const r = el.getBoundingClientRect()
      const cs = getComputedStyle(el)
      return { w: Math.round(r.width), h: Math.round(r.height), radius: cs.borderTopLeftRadius }
    })
    // ПІДПИС-БРЕНДУВАННЯ під рамкою: його умова (`min-width:900 and
    // min-height:1010`) матчить iPad Pro 12.9" портретно, а сам він стоїть
    // `fixed; bottom:22px` — тобто на повноекранному клієнті лягав би просто
    // на таббар.
    const caption = await page.evaluate(() =>
      getComputedStyle(document.body, '::after').content)
    // ПОРТАЛ ШИТА — окремий носій, і саме тому дефект пережив гард: оболонку
    // розтягнули, а `.modal-overlay` лишився приколотий до `--frame-w/h/r`
    // десктопною гілкою, яка матчить від 680px, тобто на БУДЬ-ЯКОМУ планшеті.
    await page.getByLabel('Меню бази').click()
    await expect(page.locator('.modal')).toBeVisible()
    await page.waitForTimeout(420)
    const overlay = await page.locator('.modal-overlay').first().evaluate((el) => {
      const r = el.getBoundingClientRect()
      return {
        w: Math.round(r.width), h: Math.round(r.height),
        left: Math.round(r.left), top: Math.round(r.top),
        radius: getComputedStyle(el).borderTopLeftRadius,
      }
    })
    await ctx.close()
    return { ...shell, caption, overlay }
  }

  const tablet = await frameOf('ios')
  expect(tablet.w, `планшет: оболонка ${tablet.w}px замість ${W} — це чорні поля по краях`).toBe(W)
  expect(tablet.h, `планшет: оболонка ${tablet.h}px замість ${H} — вміст обріжеться`).toBe(H)
  expect(parseFloat(tablet.radius), 'планшет: скруглення рамки — на весь екран воно зайве').toBe(0)
  expect(tablet.caption, 'планшет: підпис-брендування ляже просто на таббар').toBe('none')
  // Заміряно фальсифікацією ЦЬОГО гарда: зі знятим правилом оверлей на
  // 900×1200 — це 820×1000 у точці (40,100) з радіусом 44, тобто плаваюча
  // картка, що лишає НЕЗАТЕМНЕНИЙ живий інтерфейс обабіч і висить на 100px
  // над низом екрана.
  expect(tablet.overlay, 'планшет: шит — плаваюча картка, а не повний оверлей')
    .toEqual({ w: W, h: H, left: 0, top: 0, radius: '0px' })

  // ПОЗИТИВНИЙ КОНТРОЛЬ: без тачу та сама ширина — це десктоп, і рамка МУСИТЬ бути.
  const desktop = await frameOf(undefined)
  expect(desktop.w, 'десктоп: рамка зникла — правило зламане, а не звужене').toBeLessThan(W)
  expect(parseFloat(desktop.radius), 'десктоп: рамка без скруглення').toBeGreaterThan(0)
  expect(desktop.overlay.w, 'десктоп: оверлей розлився на весь екран — правило зламане, а не звужене')
    .toBeLessThan(W)
  expect(parseFloat(desktop.overlay.radius), 'десктоп: оверлей без скруглення рамки')
    .toBeGreaterThan(0)
})
