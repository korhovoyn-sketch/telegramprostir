import { test, expect, type Page } from '@playwright/test'
import { OWNER_SCREENS, ownerFixtures } from './helpers/screens'
import { installKeyboardSim, IosKeyboard, keyboardState, KB_IOS27, KB_IOS26, KB_IOS18 } from './helpers/keyboardSim'

/**
 * КЛАВІАТУРА iOS — послідовність подій, записана зі справжнього WebKit (`helpers/keyboardSim.ts`).
 *
 * Три фікси поспіль (12/2026) лікували не те, бо тести моделювали неможливе: вікно й `visualViewport`
 * мінялись разом. На пристрої вони розходяться на пів секунди при КОЖНОМУ закритті, і саме в цю щілину
 * наш перерахунок малював чорну плиту на 335px. Усі тести нижче падають на тому коді.
 *
 * Межа: Chromium не вміє того, що робить сам WebKit (нативний зсув вебвʼю, каретка UIKit). Це міряє
 * установка на симуляторах iPhone — `tests/ios`, воркфлоу `ios-keyboard.yml`. Тут — наша половина:
 * що ми робимо у відповідь на ті самі події.
 */

const step = (label: string) => OWNER_SCREENS.find((s) => s.label === label)!

async function at(page: Page, label: string) {
  await ownerFixtures(page, 'ios')
  await installKeyboardSim(page)
  await step(label).go(page)
  const kb = new IosKeyboard(page)
  await kb.ready()
  await page.waitForTimeout(400) // вхідна анімація екрана
  return kb
}

test('закриття: жодної смуги знизу, поки visualViewport ще показує клавіатуру, якої немає', async ({ page }) => {
  const kb = await at(page, 'rent-property')
  await page.addStyleTag({ content: '*{caret-color:transparent!important}' })
  const before = await page.screenshot()

  await page.getByLabel('Орендар').click()
  await kb.open(KB_IOS26.text)
  const open = await keyboardState(page)
  expect(open, 'клавіатура не «відкрилась» — тест нічого не перевіряє').toMatchObject({ open: true, docked: true, shell: kb.full, cover: KB_IOS26.text })

  await kb.close() // visualViewport лишається з клавіатурою
  const closing = await keyboardState(page)
  expect(closing.cover, 'під клавіатурою, якої вже немає, лишився відступ — це й була чорна плита').toBe(0)
  expect(closing.shell, 'оболонка не повернула висоту одразу').toBe(kb.full)
  await page.waitForTimeout(450)
  const during = await page.screenshot()
  expect(during.equals(before), 'поки visualViewport відстає, екран не такий, як до клавіатури').toBe(true)

  await kb.settled()
  expect(await keyboardState(page)).toMatchObject({ cover: 0, shell: kb.full, open: false })
})

test('відкриття: видима частина правильна зі ЗВІТУ, а не через 0.4 с, і Telegram не мусить прокручувати сам', async ({ page }) => {
  const kb = await at(page, 'property-form-new')
  const field = await lowField(page, 'Розрахункова площа, м²')
  const low = (await field.boundingBox())!
  expect(low.y, 'поле й так над клавіатурою — тест порожній').toBeGreaterThan(kb.full - KB_IOS26.numeric)

  await field.click()
  await kb.rise(KB_IOS26.numeric)
  expect(await keyboardState(page), 'відступ під клавіатуру мусить бути одразу зі звітом').toMatchObject({ open: true, shell: kb.full, cover: KB_IOS26.numeric })
  await page.waitForTimeout(390)
  expect(await kb.nativeScroll(), 'поле ще під клавіатурою — Telegram прокрутив би вебвʼю нативно, ривком').toBeNull()

  // Стиснення вебвʼю через 0.4 с не міняє НІЧОГО: ні висоти екрана, ні положення. Доти весь екран у цю мить
  // перерозкладався вдруге, а на закритті його нову ділянку WebKit не встигав домалювати — і там чорніло.
  await page.addStyleTag({ content: '*{caret-color:transparent!important}' })
  const clip = { x: 0, y: 0, width: page.viewportSize()!.width, height: kb.full - KB_IOS26.numeric - 24 }
  const lifted = await page.screenshot({ clip })
  await kb.dock()
  const docked = await keyboardState(page)
  expect(docked).toMatchObject({ docked: true, cover: KB_IOS26.numeric, shell: kb.full })
  expect((await page.screenshot({ clip })).equals(lifted), 'на стисненні вебвʼю екран змінився').toBe(true)
  expect(docked.field!.top).toBeGreaterThanOrEqual(docked.header)
  expect(docked.field!.bottom).toBeLessThan(docked.visible)
})

/** Поле внизу екрана — там, де його накриє клавіатура. */
async function lowField(page: Page, label: string) {
  const field = page.getByLabel(label)
  await field.evaluate((el) => {
    const box = el.closest('.body')!
    box.scrollTop += el.getBoundingClientRect().bottom - (window.innerHeight - 40)
  })
  return field
}

/**
 * ТЕЛЕФОН ЗАЙНЯТИЙ саме тоді, коли виїжджає клавіатура. Обидва випадки зняті в симуляторі, і обидва лишали поле
 * під клавіатурою на 3–6 секунд (iPhone 17e і 17 Pro Max, iOS 26.5) — на швидкому раннері їх не видно.
 */
test('рушій не дає кадрів: поле все одно над клавіатурою раніше, ніж Telegram візьметься прокручувати сам', async ({ page }) => {
  const kb = await at(page, 'property-form-new')
  const field = await lowField(page, 'Розрахункова площа, м²')
  await field.click()
  await page.evaluate(() => {
    const w = window as unknown as { __raf: typeof requestAnimationFrame }
    w.__raf = window.requestAnimationFrame
    window.requestAnimationFrame = () => 0
  })
  await kb.rise(KB_IOS26.numeric)
  expect(await kb.nativeScroll(), 'поле видно й без показу — тест порожній').not.toBeNull()
  await page.waitForTimeout(370)
  expect(await kb.nativeScroll(), 'без кадрів поле лишилось під клавіатурою').toBeNull()
  await page.evaluate(() => { window.requestAnimationFrame = (window as unknown as { __raf: typeof requestAnimationFrame }).__raf })
})

test('Telegram таки прокрутив вебвʼю посеред показу: поле лишається видимим і після його повернення', async ({ page }) => {
  const kb = await at(page, 'property-form-new')
  const field = await lowField(page, 'Розрахункова площа, м²')
  await field.click()
  await kb.rise(KB_IOS26.numeric)
  // Нативна прокрутка піднімає всю сторінку разом з оболонкою, а WebKit за мить повертає її на місце.
  const lift = (px: number) => page.evaluate((v) => { document.getElementById('app-root')!.style.top = `${-v}px` }, px)
  await lift(149)
  await page.waitForTimeout(340)
  await lift(0)
  await kb.dock()
  const s = await keyboardState(page)
  expect(s.field!.bottom, 'показ зупинився зарано: поле рахувалось від зсунутого вебвʼю').toBeLessThan(s.visible)
  expect(s.field!.top).toBeGreaterThanOrEqual(s.header)
})

test('друге поле посеред показу першого: екран їде до нового, а не доїжджає до старого', async ({ page }) => {
  const kb = await at(page, 'property-form-new')
  await (await lowField(page, 'Розрахункова площа, м²')).click()
  await kb.rise(KB_IOS26.numeric)
  await page.waitForTimeout(60)
  const next = page.getByLabel('Орендодавець')
  expect((await next.boundingBox())!.y, 'друге поле не видно вже тепер — тест порожній').toBeGreaterThan(60)
  // Відстань між полями більша за видиму частину: доїхавши до першого, екран сховав би друге під шапку.
  await page.evaluate(() => { document.querySelectorAll('.over').forEach((e) => { (e as HTMLElement).style.paddingTop = '300px' }) })
  await next.evaluate((el: HTMLElement) => el.focus({ preventScroll: true }))
  await page.waitForTimeout(400)
  const s = await keyboardState(page)
  expect(s.label).toBe('Орендодавець')
  expect(s.field!.top, 'поле, у якому стоїть курсор, під шапкою').toBeGreaterThanOrEqual(s.header)
  expect(s.field!.bottom).toBeLessThan(s.visible)
})

test('літерна ↔ цифрова клавіатура: відступ іде слідом, поле лишається видимим', async ({ page }) => {
  const kb = await at(page, 'property-form-new')
  await page.getByLabel('Адреса').click()
  await kb.open(KB_IOS18.text)
  for (const [label, px] of [['Корисна площа, м²', KB_IOS18.numeric], ['Адреса', KB_IOS18.text], ['Розрахункова площа, м²', KB_IOS18.numeric]] as const) {
    await page.getByLabel(label).evaluate((el: HTMLElement) => el.focus({ preventScroll: true }))
    await kb.switchTo(px)
    await page.waitForTimeout(320)
    const s = await keyboardState(page)
    expect(s, label).toMatchObject({ open: true, docked: true, cover: px, shell: kb.full, docScroll: 0, rootScroll: 0 })
    expect(s.field!.top, `${label}: під шапкою`).toBeGreaterThanOrEqual(s.header)
    expect(s.field!.bottom, `${label}: під клавіатурою`).toBeLessThan(s.visible)
  }
})

/**
 * Головний фікс зсуву екрана на 26px. WebKit на кожній зміні клавіатури центрує поле у ВСЬОМУ вебвʼю;
 * вимикає це лише `focus({ preventScroll: true })` — і саме той виклик, що ПЕРШИЙ (iOS 18–26) і ОСТАННІЙ
 * (iOS 27). Сам зсув у Chromium не відтворюється, тож тут — порядок викликів, а наслідок міряє tests/ios.
 */
test('тап фокусує поле без нативної прокрутки: перший і останній focus — з preventScroll', async ({ page }) => {
  await at(page, 'property-form-new')
  await page.evaluate(() => {
    const w = window as unknown as { __focus: string[] }
    w.__focus = []
    const orig = HTMLElement.prototype.focus
    HTMLElement.prototype.focus = function (o?: FocusOptions) { w.__focus.push(o?.preventScroll ? 'тихий' : 'звичайний'); return orig.call(this, o) }
    document.addEventListener('focusin', () => w.__focus.push('focusin'), true)
  })
  await page.getByLabel('Адреса').click()
  const log = await page.evaluate(() => (window as unknown as { __focus: string[] }).__focus)
  expect(log.filter((x) => x === 'focusin'), 'фокус мав прийти рівно раз').toHaveLength(1)
  expect(log[0], 'першим фокусує не наш обробник, а сам браузер — iOS 18–26 прокрутить вебвʼю').toBe('тихий')
  expect(log.at(-1), 'після дії браузера фокус не повторено — iOS 27 прокрутить вебвʼю').toBe('тихий')
  expect(log).not.toContain('звичайний')

  // Тап по підпису рядка — той самий шлях.
  await page.evaluate(() => { (window as unknown as { __focus: string[] }).__focus.length = 0 })
  await page.locator('.fr', { has: page.getByLabel('Поверх') }).locator('.fr-l').click()
  await expect(page.getByLabel('Поверх')).toBeFocused()
  expect(await page.evaluate(() => (window as unknown as { __focus: string[] }).__focus)).not.toContain('звичайний')
})

/**
 * Поле опису міряє свою висоту, на мить скидаючи її в `auto`. Сторінка тієї миті коротшає, і рушій зрізав
 * прокрутку: внизу форми екран стрибав на 120px угору від ПЕРШОЇ ж літери й плавно вертався.
 */
test('довгий опис унизу форми: набір не смикає екран', async ({ page }) => {
  const kb = await at(page, 'feedback')
  const text = page.locator('textarea')
  await text.fill(Array.from({ length: 11 }, (_, i) => `Рядок номер ${i + 1}`).join('\n'))
  await text.evaluate((el: HTMLTextAreaElement) => { el.focus({ preventScroll: true }); el.setSelectionRange(el.value.length, el.value.length) })
  await kb.open(KB_IOS27.text)
  await page.waitForTimeout(350)
  const start = await page.evaluate(() => {
    const box = document.querySelector('.body')!
    box.scrollTop = box.scrollHeight
    const w = window as unknown as { __pos: number[] }
    w.__pos = []
    box.addEventListener('scroll', () => w.__pos.push(Math.round(box.scrollTop)))
    return Math.round(box.scrollTop)
  })
  expect(start, 'форма не прокручується — стрибати нема куди').toBeGreaterThan(100)
  await page.waitForTimeout(100)
  await page.evaluate(() => { (window as unknown as { __pos: number[] }).__pos.length = 0 })
  await page.keyboard.type('абв', { delay: 120 })
  await page.waitForTimeout(350)
  const moved = await page.evaluate(() => (window as unknown as { __pos: number[] }).__pos)
  expect(moved.filter((y) => Math.abs(y - start) > 2), 'екран рухався під час набору').toEqual([])
})

/**
 * Закриття припадає на мить, коли рушій домальовує екран з-під клавіатури, тож кожна зайва перерозкладка тут — це
 * довша порожня смуга. Плавний відступ коштує їх 25, а видно його лише там, де людина в ньому стоїть.
 */
test('закриття: відступ зникає плавно тільки коли сторінка прокручена в нього, інакше — одразу', async ({ page }) => {
  const kb = await at(page, 'property-form-edit')
  const gliding = () => page.evaluate(() => document.getAnimations().filter((a) => (a as CSSTransition).transitionProperty === 'padding-bottom').length)

  await page.getByLabel('Назва обʼєкта', { exact: true }).click()
  await kb.open(KB_IOS26.text)
  await kb.close()
  expect(await gliding(), 'сторінка вгорі, відступу не видно, а він перерозкладає екран щокадру').toBe(0)
  await kb.settled()

  await page.getByLabel('Назва обʼєкта', { exact: true }).click()
  await kb.open(KB_IOS26.text)
  await page.waitForTimeout(300)
  await page.evaluate(() => {
    const box = document.querySelector('.body')!
    box.scrollTop = box.scrollHeight
    const w = window as unknown as { __pos: number[] }
    w.__pos = [box.scrollTop]
    const tick = () => { w.__pos.push(box.scrollTop); requestAnimationFrame(tick) }
    requestAnimationFrame(tick)
  })
  await kb.close()
  expect(await gliding(), 'форма, прокручена до кінця, впаде вниз одним кадром').toBe(1)
  await page.waitForTimeout(450)
  const pos = await page.evaluate(() => (window as unknown as { __pos: number[] }).__pos)
  const total = pos[0] - pos.at(-1)!
  expect(total, 'прокручувати було нікуди — перевіряти нема чого').toBeGreaterThan(200)
  expect(Math.max(...pos.slice(1).map((v, i) => pos[i] - v)), 'стрибок замість руху').toBeLessThan(total * 0.6)
})

// Застосунок масштаб вимикає (`head-tags.spec.ts`), але останнє слово за клієнтом. Доти щипок читався як поворот:
// `--tg-vh` стискався з 667 до 371, а посеред набору губилась повна висота — і вже не поверталась.
test('сторінку збільшили двома пальцями: ні висота екрана, ні клавіатура від цього не міняються', async ({ page }) => {
  const kb = await at(page, 'rent-property')
  const seen = async () => {
    const { shell, cover, open, docked } = await keyboardState(page)
    // `--tg-vh` окремо: у портреті оболонку знизу підпирає ще й 100svh, і стискання видно не завжди.
    return { shell, cover, open, docked, vh: await page.evaluate(() => document.documentElement.style.getPropertyValue('--tg-vh')) }
  }
  const closed = { shell: kb.full, cover: 0, open: false, docked: false, vh: `${kb.full}px` }
  await kb.pinch(1.8)
  expect(await page.evaluate(() => window.innerHeight), 'масштаб не діє — тест нічого не перевіряє').toBeLessThan(kb.full * 0.6)
  expect(await seen(), 'щипок читається як поворот').toEqual(closed)
  // Поле у фокусі, а звіту Telegram ще немає: менший visualViewport — це масштаб, а не клавіатура.
  await page.getByLabel('Орендар').focus()
  expect(await seen(), 'масштаб читається як клавіатура').toEqual(closed)
  await kb.pinch(0.89)
  expect(await seen(), 'пальці зводять: вікно на мить більше за себе').toEqual(closed)
  await kb.pinch(1)

  await kb.open(KB_IOS27.text)
  const open = { shell: kb.full, cover: KB_IOS27.text, open: true, docked: true, vh: `${kb.full}px` }
  expect(await seen()).toEqual(open)
  // 1.003 — найперший кадр щипка: вікно вже 374 із 375.
  for (const k of [1.003, 1.1]) {
    await kb.pinch(k)
    expect(await seen(), `щипок посеред набору змінив екран (×${k})`).toEqual(open)
  }
  await kb.pinch(0.89)
  expect(await seen(), 'пальці зводять посеред набору').toEqual(open)
  await kb.pinch(1)
  expect(await seen(), 'після щипка повна висота не повернулась').toEqual(open)
  await kb.close()
  await kb.settled()
  expect(await seen()).toEqual(closed)
})

// Доти через 0.9 с після закриття код викидав навіть звіт, що вже прийшов, і вірив вікну — ще стиснутому.
test('клавіатуру змінив календар, а вебвʼю забарилось: екран не стискається до половини', async ({ page }) => {
  const kb = await at(page, 'rent-property')
  await page.getByLabel('Орендар').click()
  await kb.open(KB_IOS27.text)
  expect(await keyboardState(page)).toMatchObject({ shell: kb.full, cover: KB_IOS27.text, open: true })
  await page.getByLabel('Договір від').focus()
  const full = { shell: kb.full, cover: 0, open: false }
  await page.waitForTimeout(1300)
  expect(await keyboardState(page), 'ні звіту, ні вікна — а екран уже стиснуто').toMatchObject(full)
  await kb.stall()
  await page.waitForTimeout(1300)
  expect(await keyboardState(page), 'звіт є, вікно ще стиснуте').toMatchObject(full)
  expect(await page.evaluate(() => window.innerHeight), 'вікно вже виросло — тест нічого не перевіряє').toBe(kb.full - KB_IOS27.text)
  await kb.grow()
  await page.waitForTimeout(1300)
  expect(await keyboardState(page)).toMatchObject(full)
})

test('поки людина друкує, нижнього хрому немає — і він повертається разом із висотою', async ({ page }) => {
  const kb = await at(page, 'db-objects')
  const chrome = page.locator('.tabbar, .fbtn')
  const shown = () => chrome.evaluateAll((els) => els.filter((e) => getComputedStyle(e).visibility !== 'hidden').length)
  const total = await shown()
  expect(total, 'на екрані немає нижнього хрому — перевіряти нема чого').toBeGreaterThan(0)
  await page.getByPlaceholder(/Пошук обʼєкта/).click()
  await kb.open(KB_IOS26.text)
  expect(await shown(), 'таббар і «створити» стоять над клавіатурою й забирають видиме').toBe(0)
  await kb.close()
  expect(await shown()).toBe(total)
})

test('SDK Telegram прийшов ПІЗНІШЕ за застосунок: висота, клавіатура й «Назад» працюють', async ({ page }) => {
  await ownerFixtures(page, 'ios')
  await installKeyboardSim(page)
  // telegram-web-app.js — окремий `defer`-скрипт із telegram.org, наші чанки — `async`: на повільному звʼязку
  // застосунок монтується першим. Доти в такому сеансі не вмикалось нічого.
  await page.addInitScript(() => {
    const w = window as unknown as { Telegram?: unknown; __late?: unknown }
    w.__late = w.Telegram
    delete w.Telegram
    setTimeout(() => { w.Telegram = w.__late }, 1200)
  })
  await page.goto('/')
  await expect(page.getByText('Мої бази')).toBeVisible({ timeout: 20_000 })
  await expect.poll(() => page.evaluate(() => document.documentElement.style.getPropertyValue('--tg-vh')), { timeout: 5_000 }).not.toBe('')
  const kb = new IosKeyboard(page)
  await kb.ready()
  await page.getByPlaceholder(/Пошук бази/).click()
  await kb.open(KB_IOS26.text)
  expect(await keyboardState(page)).toMatchObject({ open: true, docked: true, cover: KB_IOS26.text })
  await kb.close()
  await kb.settled()
  await page.getByText('БЦ Рубін').first().click()
  await expect.poll(() => page.evaluate(() => (window as unknown as { Telegram: { WebApp: { BackButton: { isVisible: boolean } } } }).Telegram.WebApp.BackButton.isVisible)).toBe(true)
})

test('колір під клавіатурою стоїть із ФОКУСА, а не зі звіту, — і лишається, доки вона не зʼїде', async ({ page }) => {
  const kb = await at(page, 'rent-property')
  const colour = () => page.evaluate(() => (window as unknown as { __tgBgColor: string }).__tgBgColor)
  const token = await page.evaluate(() => {
    const cs = getComputedStyle(document.querySelector('#app-root .scr[class*="bg-"]')!)
    return { kb: cs.getPropertyValue('--bg-kb').trim(), end: cs.getPropertyValue('--bg-end').trim() }
  })
  expect(token.kb, 'обидва кольори однакові — перевіряти нема чого').not.toBe(token.end)
  expect(await colour()).toBe(token.end)

  await page.getByLabel('Орендар').click()
  // Звіту ще немає. Telegram Android стискає вебвʼю одразу, а клавіатура ще їде — у цю мить видно голий фон.
  await expect.poll(colour, { message: 'фон світлий, доки не прийде звіт', timeout: 1_000 }).toBe(token.kb)
  await kb.open(KB_IOS26.text)
  await kb.close()
  expect(await colour(), 'колір зник раніше, ніж зʼїхала клавіатура').toBe(token.kb)
  await expect.poll(colour, { timeout: 2_000 }).toBe(token.end)
})

/** Колір під клавіатурою (фон Telegram) мусить бути кольором екрана НА ЦІЙ ЛІНІЇ — інакше кути світяться або чорніють. */
test('`--bg-kb` кожного фону збігається з тим, що намальовано на лінії клавіатури', async ({ page }) => {
  await ownerFixtures(page, 'ios')
  await page.setViewportSize({ width: 390, height: 719 })
  await page.goto('/')
  await expect(page.getByText('Мої бази')).toBeVisible({ timeout: 20_000 })
  const classes = await page.evaluate(() => [...document.styleSheets].flatMap((s) => [...s.cssRules])
    .map((r) => (r as CSSStyleRule)).filter((r) => /^\.bg-[a-z]+$/.test(r.selectorText ?? '') && r.style.getPropertyValue('--bg-kb')).map((r) => r.selectorText.slice(1)))
  expect(classes.length, 'не знайшли фонів — перевіряти нема чого').toBeGreaterThanOrEqual(10)
  await page.evaluate(() => {
    const d = document.createElement('div')
    d.id = 'probe'
    d.style.cssText = 'position:fixed;inset:0 0 auto 0;height:719px;z-index:99999'
    document.body.append(d)
  })
  const bad: string[] = []
  for (const cls of classes) {
    const want = await page.evaluate((c) => { const d = document.getElementById('probe')!; d.className = `scr ${c}`; return getComputedStyle(d).getPropertyValue('--bg-kb').trim() }, cls)
    const y = 397 // між літерною (384) і цифровою (411)
    const png = await page.screenshot({ clip: { x: 0, y: y - 8, width: 390, height: 16 }, scale: 'css' })
    const got = await page.evaluate(async (b64) => {
      const img = new Image(); img.src = `data:image/png;base64,${b64}`; await img.decode()
      const c = document.createElement('canvas'); c.width = img.width; c.height = img.height
      const g = c.getContext('2d')!; g.drawImage(img, 0, 0)
      const d = g.getImageData(0, 0, c.width, c.height).data
      const s = [0, 0, 0]; for (let i = 0; i < d.length; i += 4) { s[0] += d[i]; s[1] += d[i + 1]; s[2] += d[i + 2] }
      return s.map((v) => Math.round(v / (d.length / 4)))
    }, png.toString('base64'))
    const hex = [1, 3, 5].map((i) => parseInt(want.slice(i, i + 2), 16))
    const off = Math.max(...hex.map((v, i) => Math.abs(v - got[i])))
    if (off > 14) bad.push(`${cls}: токен ${want}, намальовано rgb(${got.join(', ')})`)
  }
  expect(bad, 'градієнт змінили, а колір під клавіатурою — ні').toEqual([])
})
