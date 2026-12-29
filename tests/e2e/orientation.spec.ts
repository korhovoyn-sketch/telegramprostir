import { test, expect, type Browser, type Page } from '@playwright/test'
import { ALL_GROUPS, OWNER_SCREENS, ownerFixtures, atDbObjects, prop } from './helpers/screens'
import { jsonRoute } from './helpers/harness'
import { IOS } from './helpers/devices'

/**
 * АЛЬБОМНА ОРІЄНТАЦІЯ І ПОВОРОТ ТЕЛЕФОНА.
 *
 * Решта набору знає лише портрет (`devices.spec` — пʼять ширин, усі стоячі).
 * Альбом — окрема гілка верстки: від 680px ширини вмикається колонка читання,
 * а `@media (orientation: landscape) and (max-height: 500px)` прибирає
 * десктопну рамку. Висоту оболонки мобільного клієнта там задає ЛИШЕ
 * `--tg-vh`: портретне `max(var(--tg-vh), 100svh)` у WebKit-вебвʼю Telegram
 * тримало протухлий портретний svh. Chromium svh перераховує, тож
 * це видно лише через тест «оболонка йде за --tg-vh» нижче.
 *
 * Три класи, кожен уже знайдений заміром (грудень 2026):
 *  1. **поворот без viewportChanged** — Telegram не зобовʼязаний звітувати
 *     висоту на поворот, а `applyViewportHeight` довіряв його
 *     `viewportStableHeight` ще з ПОРТРЕТА: оболонка 844px у вікні 390,
 *     таббар і кнопка «створити» за нижнім краєм;
 *  2. **бокові врізи** — у портреті виріз камери вгорі, в альбомі збоку, а
 *     кругла «створити» стоїть у КУТІ. Бокових `--safe-*` не було взагалі;
 *  3. **верстка на низькому екрані** — переповнення, хром поза вікном.
 *
 * Висоту стаба тут ВИСТАВЛЯЄМО (на відміну від `devices.spec`): у альбомній
 * гілці оболонка стоїть на самому `--tg-vh`, а базовий стаб віддає 568 —
 * висоту, якої в альбомі не буває. Без цього гард міряв би фікстуру, а не
 * застосунок.
 */

const ctxOpts = (width: number, height: number) => ({
  viewport: { width, height }, deviceScaleFactor: 1, isMobile: true, hasTouch: true, userAgent: IOS,
})

/** Telegram звітує висоту вікна — так, як це робить справжній клієнт. */
const reportHeight = (page: Page, h: number) => page.addInitScript((hh: number) => {
  const set = () => {
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    const tg = (window as any).Telegram?.WebApp
    if (!tg) return false
    tg.viewportHeight = hh
    tg.viewportStableHeight = hh
    return true
  }
  if (!set()) { const t = setInterval(() => { if (set()) clearInterval(t) }, 0) }
}, h)

/** Анімації входу (таббар пружинить) мусять осісти — інакше міряємо кадр руху. */
const settle = (page: Page) => page.evaluate(() => Promise.all(document.getAnimations()
  .filter((a) => a.effect?.getComputedTiming().iterations !== Infinity)
  .map((a) => a.finished.catch(() => undefined))))

/** Хром поза вікном і горизонтальне переповнення — те, що ламається на повороті. */
const chromeProblems = (page: Page) => page.evaluate(() => {
  const out: string[] = []
  const H = window.innerHeight
  const W = window.innerWidth
  const shown = (e: Element) => {
    const r = e.getBoundingClientRect()
    const cs = getComputedStyle(e)
    return r.width >= 1 && cs.display !== 'none' && cs.visibility !== 'hidden' && +cs.opacity > 0 ? r : null
  }
  for (const el of [document.documentElement, document.body, ...document.querySelectorAll('#app-root,.scr,.body')] as HTMLElement[]) {
    const cs = getComputedStyle(el)
    if (cs.overflowX === 'auto' || cs.overflowX === 'scroll') continue
    if (el.scrollWidth > el.clientWidth + 1) out.push(`переповнення ${el.id || el.className.toString().split(' ')[0] || el.tagName}: ${el.scrollWidth} у ${el.clientWidth}`)
  }
  for (const sel of ['#app-root', '.tabbar', '.fbtn:not(.fab-off)', '.mbtn:not(.mbtn-flow)', '.hdr']) {
    document.querySelectorAll(sel).forEach((e) => {
      const r = shown(e)
      if (r && (r.bottom > H + 1 || r.top < -1 || r.right > W + 1 || r.left < -1)) {
        out.push(`${sel} поза вікном ${W}×${H}: ${Math.round(r.left)},${Math.round(r.top)} → ${Math.round(r.right)},${Math.round(r.bottom)}`)
      }
    })
  }
  return out
})

for (const tgReports of [false, true]) {
  test(`поворот туди й назад (${tgReports ? 'Telegram звітує висоту' : 'Telegram МОВЧИТЬ'}): хром лишається в екрані`, async ({ browser }) => {
    const ctx = await browser.newContext(ctxOpts(390, 844))
    const page = await ctx.newPage()
    const errors: string[] = []
    page.on('pageerror', (e) => errors.push(e.message))
    await ownerFixtures(page, 'ios')
    await reportHeight(page, 844)
    await atDbObjects(page)
    await expect(page.locator('.fbtn.fplus')).toBeVisible()

    for (const [w, h] of [[844, 390], [390, 844], [844, 390]]) {
      await page.setViewportSize({ width: w, height: h })
      // eslint-disable-next-line @typescript-eslint/no-explicit-any
      if (tgReports) await page.evaluate((hh) => (window as any).__tgViewportStable(hh), h)
      await page.waitForTimeout(400)
      await settle(page)
      expect(await chromeProblems(page), `${w}×${h}`).toEqual([])
      // Антивакуум: міряли справжній хром, а не порожній кадр.
      await expect(page.locator('.tabbar')).toBeVisible()
      await expect(page.locator('.fbtn.fplus')).toBeInViewport({ ratio: 1 })
    }
    // Картка лишається робочою: тап по сумі розкладає її, ErrorBoundary немає.
    await page.locator('button.obj-price').first().click()
    await expect(page.locator('.obj-tip')).toBeVisible()
    expect(errors).toEqual([])
    await ctx.close()
  })
}

test('бокові врізи в альбомі: «створити», підказка, тост і таббар відступають від вирізу', async ({ browser }) => {
  const ctx = await browser.newContext(ctxOpts(844, 390))
  const page = await ctx.newPage()
  await ownerFixtures(page, 'ios')
  await reportHeight(page, 390)
  await atDbObjects(page)
  const fab = page.locator('.fbtn.fplus')
  const before = (await fab.boundingBox())!
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  await page.evaluate(() => (window as any).__tgSafeArea({ left: 47, right: 47 }))
  await page.waitForTimeout(450)
  const after = (await fab.boundingBox())!
  // 844 − 47 вирізу − 16 поля = 781: правий край кнопки не далі.
  expect(Math.round(after.x + after.width)).toBeLessThanOrEqual(781)
  expect(Math.round(before.x - after.x), 'кнопка мусить зсунутись рівно на вріз').toBe(47)
  const pads = await page.evaluate(() => {
    const px = (sel: string, prop: 'paddingLeft' | 'paddingRight' | 'left' | 'right') => {
      const e = document.querySelector(sel)
      return e ? parseFloat(getComputedStyle(e)[prop]) : NaN
    }
    return {
      tabL: px('.tabbar', 'paddingLeft'), tabR: px('.tabbar', 'paddingRight'),
      hdrL: px('.hdr', 'paddingLeft'), hdrR: px('.hdr', 'paddingRight'),
      tipR: px('.fplus-tip', 'right'),
    }
  })
  expect(pads.tabL).toBeGreaterThanOrEqual(47 + 10)
  expect(pads.tabR).toBeGreaterThanOrEqual(47 + 10)
  expect(pads.hdrL).toBeGreaterThanOrEqual(47 + 12)
  expect(pads.hdrR).toBeGreaterThanOrEqual(47 + 12)
  expect(pads.tipR).toBeGreaterThanOrEqual(47 + 16 + 62)
  await ctx.close()
})

test('бокові врізи: галерея фото — шапка, стрілки й мініатюри відступають від вирізу', async ({ browser }) => {
  const ctx = await browser.newContext(ctxOpts(844, 390))
  const page = await ctx.newPage()
  await ownerFixtures(page, 'ios')
  await reportHeight(page, 390)
  await OWNER_SCREENS.find((s) => s.label === 'photo-gallery')!.go(page)
  const close = page.getByRole('button', { name: 'Закрити' })
  const next = page.getByRole('button', { name: 'Наступне фото' })
  const prev = page.getByRole('button', { name: 'Попереднє фото' })
  const thumb = page.getByRole('button', { name: /^Фото 1 з/ })
  // Антивакуум: фікстура дає кілька фото, тож стрілки й мініатюри на екрані.
  await expect(next).toBeVisible()
  await expect(thumb).toBeVisible()
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  await page.evaluate(() => (window as any).__tgSafeArea({ left: 47, right: 47 }))
  await page.waitForTimeout(300)
  const W = 844
  const c = (await close.boundingBox())!
  const n = (await next.boundingBox())!
  const p = (await prev.boundingBox())!
  const t = (await thumb.boundingBox())!
  expect(Math.round(c.x), '«Закрити» під вирізом').toBeGreaterThanOrEqual(47 + 16)
  expect(Math.round(p.x), 'стрілка «назад» під вирізом').toBeGreaterThanOrEqual(47 + 16)
  expect(Math.round(W - n.x - n.width), 'стрілка «вперед» під вирізом').toBeGreaterThanOrEqual(47 + 16)
  expect(Math.round(t.x), 'перша мініатюра під вирізом').toBeGreaterThanOrEqual(47 + 16)
  await ctx.close()
})

test('рядок фактів картки: крапка-розділювач лише МІЖ фактами', async ({ page }) => {
  await ownerFixtures(page)
  // Обʼєкти з неповними даними — саме на них умовні «·» висіли зайві.
  await page.route('**/rest/v1/properties**', (r) => jsonRoute(r, [
    prop(1, { floor: null, area_useful: null, area_total: null, has_parking: true, parking_spaces: 2 }),
    prop(2, { floor: null, area_useful: null, area_total: null }),
    prop(3, { status: 'occupied', tenant_name: 'ФОП Іванов', floor: null, area_useful: null, area_total: null }),
  ]))
  await page.goto('/')
  await page.getByText('БЦ Рубін').first().click()
  await expect(page.locator('.obj-card')).toHaveCount(3, { timeout: 15_000 })
  const facts = await page.locator('.obj-card').evaluateAll((cards) => cards.map((c) => {
    const s = c.querySelector('.obj-s')
    return s ? (s.textContent ?? '').replace(/\s+/g, ' ').trim() : null
  }))
  // Вільний з паркінгом: статус · паркінг. Вільний без нічого: лише статус.
  // Зайнятий з орендарем і без фактів: рядка фактів немає взагалі.
  expect(facts[0]).toMatch(/^Вільно\s*·\s*2 місця$/)
  expect(facts[1]).toBe('Вільно')
  expect(facts[2]).toBeNull()
})

/**
 * Chromium перераховує `100svh` на повороті, а вебвʼю Telegram на iOS — ні, тож
 * «хром у вікні» тут проходив би й тоді, коли на телефоні оболонка лишається
 * портретною. Перевіряємо механізм напряму: в альбомі мобільного клієнта висота
 * мусить іти за `--tg-vh` навіть тоді, коли той МЕНШИЙ за svh. Якби діяло
 * `max(--tg-vh, 100svh)`, оболонка лишилась би висотою вікна.
 */
for (const [w, h] of [[844, 390], [667, 375]]) {
  test(`альбом ${w}×${h}, мобільний клієнт: оболонка йде за --tg-vh, а не за 100svh`, async ({ browser }) => {
    const ctx = await browser.newContext(ctxOpts(w, h))
    const page = await ctx.newPage()
    await ownerFixtures(page, 'ios')
    await reportHeight(page, h)
    await atDbObjects(page)
    expect(await page.evaluate(() => document.documentElement.dataset.tgClient)).toBe('mobile')
    const got = await page.evaluate(() => {
      document.documentElement.style.setProperty('--tg-vh', '300px')
      return document.getElementById('app-root')!.getBoundingClientRect().height
    })
    expect(Math.round(got)).toBe(300)
    await ctx.close()
  })
}

const SWEEP = [
  { name: 'iPhone 13/14 альбом (844×390)', width: 844, height: 390, groups: ALL_GROUPS },
  // Нижче 680 — без колонки читання: SE в альбомі лишається мобільною версткою.
  { name: 'iPhone SE альбом (667×375)', width: 667, height: 375, groups: ALL_GROUPS.filter((g) => g.role === 'owner') },
]

for (const dev of SWEEP) {
  test(`${dev.name}: усі екрани без переповнення, хром у вікні`, async ({ browser }: { browser: Browser }) => {
    test.setTimeout(600_000)
    const problems: string[] = []
    let visited = 0
    for (const group of dev.groups) {
      const ctx = await browser.newContext(ctxOpts(dev.width, dev.height))
      const page = await ctx.newPage()
      page.setDefaultTimeout(25_000)
      await group.fixtures(page, 'ios')
      await reportHeight(page, dev.height)
      for (const s of group.screens) {
        await s.go(page)
        await page.waitForTimeout(350)
        await settle(page)
        visited++
        for (const p of await chromeProblems(page)) problems.push(`${s.label}: ${p}`)
      }
      await ctx.close()
    }
    expect(visited, 'обхід обірвався — «проблем немає» нічого б не означало').toBe(
      dev.groups.reduce((n, g) => n + g.screens.length, 0))
    expect(problems).toEqual([])
  })
}

// Телефон перетинає поріг колонки читання (680): 390 → 844. Планшет — ні (744 ↔ 1133),
// але форма теж перебудовується, і поле так само втікало б.
for (const dev of [{ name: 'телефон', w: 390, h: 844 }, { name: 'планшет', w: 744, h: 1133 }]) {
test(`${dev.name}: поворот посеред введення — значення цілі, а поле з кареткою лишається в кадрі`, async ({ browser }) => {
  // Прокрутка `.body` лишалась тим самим числом пікселів, а форма
  // перебудовувалась під нову ширину: ставка оренди, в яку людина друкувала,
  // опинялась на y=454 у вікні висотою 390 (заміряно кадром).
  const ctx = await browser.newContext(ctxOpts(dev.w, dev.h))
  const page = await ctx.newPage()
  const errors: string[] = []
  page.on('pageerror', (e) => errors.push(e.message))
  await ownerFixtures(page, 'ios')
  await atDbObjects(page)
  await page.locator('.obj-card').first().locator('.obj-more').click()
  await page.getByText('Редагувати', { exact: true }).click()
  await expect(page.getByText('Редагування')).toBeVisible({ timeout: 15_000 })
  const name = page.getByLabel('Назва обʼєкта')
  await name.fill('Змінена назва')
  const rate = page.getByLabel(/Орендна ставка за м²|Сума оренди/)
  await rate.fill('33')
  await rate.focus()
  await expect(rate).toBeInViewport({ ratio: 1 })

  for (const [w, h] of [[dev.h, dev.w], [dev.w, dev.h], [dev.h, dev.w]]) {
    await page.setViewportSize({ width: w, height: h })
    await page.waitForTimeout(500)
    // Геометрією, а не toBeInViewport: той на старому коді проходив, хоч кадр
    // показував поле за нижнім краєм (фальсифіковано).
    const box = await page.evaluate(() => {
      const r = (document.activeElement as HTMLElement).getBoundingClientRect()
      return { top: r.top, bottom: r.bottom, H: window.innerHeight }
    })
    expect(box.top >= 0 && box.bottom <= box.H, `${w}×${h}: поле з фокусом у кадрі ${JSON.stringify(box)}`).toBe(true)
    await expect(rate).toBeFocused()
    await expect(name).toHaveValue('Змінена назва')
    await expect(rate).toHaveValue('33')
  }
  expect(errors).toEqual([])
  await ctx.close()
})
}


test('поворот посеред завантаження фото: черга не скидається і доходить до кінця', async ({ browser }) => {
  const ctx = await browser.newContext(ctxOpts(390, 844))
  const page = await ctx.newPage()
  let inserts = 0
  await ownerFixtures(page, 'ios')
  await page.route('**/storage/v1/object/photos/**', async (r) => {
    await new Promise((res) => setTimeout(res, 900))
    return jsonRoute(r, { Key: 'photos/x' })
  })
  await page.route('**/rest/v1/property_photos**', (r) => {
    if (r.request().method() === 'POST') { inserts++; return jsonRoute(r, [{ id: `p${inserts}` }], 201) }
    return jsonRoute(r, [])
  })
  await atDbObjects(page)
  await page.locator('.obj-card .obj-t').first().click()
  const png = Buffer.from('iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==', 'base64')
  await page.locator('input[type="file"][accept="image/*"]').setInputFiles(
    [0, 1, 2].map((i) => ({ name: `p${i}.png`, mimeType: 'image/png', buffer: png })))
  await expect(page.getByText('Завантаження...')).toBeVisible({ timeout: 10_000 })
  await page.setViewportSize({ width: 844, height: 390 })
  await page.waitForTimeout(400)
  await page.setViewportSize({ width: 390, height: 844 })
  await expect(page.getByText('Завантажено!')).toBeVisible({ timeout: 15_000 })
  expect(inserts, 'кожне фото рівно раз — поворот не перезапустив чергу').toBe(3)
  await ctx.close()
})
