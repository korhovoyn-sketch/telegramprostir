import { test, expect, type Page } from '@playwright/test'
import { OWNER_SCREENS, ownerFixtures } from './helpers/screens'

/**
 * Поле вводу в iOS-клієнті Telegram (знімок власника, 12/2026) — `lib/keyboardAssist.ts`
 * і `.kb-veil`:
 *  1. цифрова клавіатура без «Готово», панелі над клавіатурою немає — тап повз
 *     поле мусить знімати фокус, інакше клавіатуру не сховати;
 *  2. поле `.fr-i` має ~22px у рядку 48px — тап по підпису фокусує поле;
 *  3. каретка після програмної прокрутки висіла на старому місці — після
 *     зупинки прокрутки виділення перевиставляється;
 *  4. під клавіатурою світився низ градієнта — темна підкладка рівно на її висоту.
 *
 * Межа, названа чесно: сам WebKit-дефект каретки в Chromium не відтворюється —
 * тест 3 доводить МЕХАНІЗМ (перевиставлення після прокрутки, без зсуву
 * виділення), а не те, що iOS після нього малює каретку правильно.
 */

async function atNewObject(page: Page) {
  await ownerFixtures(page)
  await OWNER_SCREENS.find((s) => s.label === 'property-form-new')!.go(page)
}

const activeLabel = (page: Page) => page.evaluate(() => document.activeElement?.getAttribute('aria-label') ?? document.activeElement?.tagName)

test('тап по підпису рядка фокусує його поле', async ({ page }) => {
  await atNewObject(page)
  const field = page.getByLabel('Корисна площа, м²')
  await page.locator('.fr', { has: field }).locator('.fr-l').click()
  await expect.poll(() => activeLabel(page)).toBe('Корисна площа, м²')
  // Сусідній рядок фокусує СВОЄ поле, а не перше в картці.
  await page.locator('.fr', { has: page.getByLabel('Розрахункова площа, м²') }).locator('.fr-l').click()
  await expect.poll(() => activeLabel(page)).toBe('Розрахункова площа, м²')
})

test('тап повз поле знімає фокус — клавіатура ховається', async ({ page }) => {
  await atNewObject(page)
  const field = page.getByLabel('Корисна площа, м²')
  await field.click()
  await expect.poll(() => activeLabel(page)).toBe('Корисна площа, м²')
  // Chromium знімає фокус на mousedown сам, а WKWebView — ні: тап по порожньому
  // місцю лишає поле у фокусі. Голий `click` без mousedown відтворює саме iOS —
  // інакше тест проходив би й без обробника (фальсифіковано: так і було).
  await page.evaluate(() => {
    const w = window as unknown as { __hk: number, Telegram: { WebApp: Record<string, unknown> } }
    w.__hk = 0
    w.Telegram.WebApp.hideKeyboard = () => { w.__hk++ }
    w.Telegram.WebApp.isVersionAtLeast = (v: string) => parseFloat(v) <= 9.1
  })
  await page.locator('.over', { hasText: 'Площа' }).first().dispatchEvent('click')
  await expect.poll(() => activeLabel(page)).toBe('BODY')
  // Клієнт 9.1+ ховає клавіатуру ОФІЦІЙНИМ методом (нативне endEditing у Telegram iOS).
  expect(await page.evaluate(() => (window as unknown as { __hk: number }).__hk)).toBe(1)
  // Тап по самому полю фокус НЕ знімає (антивакуум: обробник не глушить усе підряд).
  await field.click()
  await page.waitForTimeout(150)
  await expect.poll(() => activeLabel(page)).toBe('Корисна площа, м²')
})

test('після прокрутки каретку перевиставлено на те саме місце', async ({ page }) => {
  await atNewObject(page)
  const field = page.getByLabel('Корисна площа, м²')
  await field.click()
  await field.pressSequentially('123')
  await page.evaluate(() => {
    const el = document.activeElement as HTMLInputElement
    el.setSelectionRange(1, 1)
    const w = window as unknown as { __sel: [number, number][] }
    w.__sel = []
    const orig = HTMLInputElement.prototype.setSelectionRange
    HTMLInputElement.prototype.setSelectionRange = function (s: number | null, e: number | null, d?: 'forward' | 'backward' | 'none') {
      w.__sel.push([s ?? -1, e ?? -1])
      return orig.call(this, s, e, d)
    }
  })
  await page.evaluate(() => { document.querySelector('.body')!.scrollBy({ top: 40 }) })
  await page.waitForTimeout(400)
  const res = await page.evaluate(() => {
    const el = document.activeElement as HTMLInputElement
    return { calls: (window as unknown as { __sel: [number, number][] }).__sel, start: el.selectionStart, end: el.selectionEnd, value: el.value }
  })
  expect(res.calls.length, 'після прокрутки каретку не перевиставили').toBeGreaterThan(0)
  expect(res.calls.at(-1)).toEqual([1, 1])
  expect([res.start, res.end, res.value]).toEqual([1, 1, '123'])
})

test('підкладка під клавіатурою — рівно на її висоту, без неї нульова', async ({ page }) => {
  await atNewObject(page)
  const veil = page.locator('.kb-veil')
  const geo = () => page.evaluate(() => {
    const v = document.querySelector('.kb-veil')!.getBoundingClientRect()
    const r = document.getElementById('app-root')!.getBoundingClientRect()
    return { top: Math.round(v.top), rootBottom: Math.round(r.bottom), bg: getComputedStyle(document.querySelector('.kb-veil')!).backgroundColor }
  })
  await expect(veil).toHaveCount(1)
  let g = await geo()
  expect(g.top, 'без клавіатури підкладка мусить бути нульової висоти').toBe(g.rootBottom)
  // Оболонка має overflow:hidden: шар, що виходить за її край, дає ПРИХОВАНУ прокрутку, і
  // scrollIntoView прокручує всю оболонку разом із шапкою (спіймано orientation.spec).
  const overflow = () => page.evaluate(() => {
    const r = document.getElementById('app-root')!
    return r.scrollHeight - r.clientHeight
  })
  expect(await overflow(), 'оболонка дістала приховану прокрутку').toBe(0)
  await page.evaluate(() => document.documentElement.style.setProperty('--keyboard-h', '300px'))
  await page.waitForTimeout(400)
  g = await geo()
  expect(g.top).toBe(g.rootBottom - 300)
  expect(g.bg).toBe('rgb(6, 5, 14)')
  expect(await overflow(), 'з клавіатурою оболонка дістала приховану прокрутку').toBe(0)
  // Плаваюча первинна дія лишається НАД підкладкою (вона піднімається над клавіатурою).
  const z = await page.evaluate(() => {
    const zi = (sel: string) => { const el = document.querySelector(sel); return el ? Number(getComputedStyle(el).zIndex) : NaN }
    return { veil: zi('.kb-veil'), mbtn: zi('.mbtn') }
  })
  if (!Number.isNaN(z.mbtn)) expect(z.mbtn).toBeGreaterThan(z.veil)
})

test('діагностика клавіатури — рівно один запис за сесію, лише числа', async ({ page }) => {
  const sent: { p_name?: string; p_context?: Record<string, unknown> }[] = []
  await atNewObject(page)
  await page.route('**/rest/v1/rpc/log_app_event', async (route) => {
    sent.push(route.request().postDataJSON())
    await route.fulfill({ status: 200, contentType: 'application/json', body: 'true' })
  })
  const field = page.getByLabel('Корисна площа, м²')
  await field.click()
  await field.pressSequentially('47')
  await page.waitForTimeout(1500)
  await page.getByLabel('Розрахункова площа, м²').click()
  await page.waitForTimeout(1500)
  const diag = sent.filter((b) => b.p_name === 'kb_geometry')
  expect(diag).toHaveLength(1)
  const ctx = JSON.stringify(diag[0].p_context)
  expect(ctx).toContain('"ih"')
  // Введене значення в діагностику не потрапляє.
  expect(ctx).not.toContain('47')
})

/**
 * Telegram iOS 9.6 СТИСКАЄ webview і міняє stable/current висоту РАЗОМ (заміряно `kb_geometry`
 * на пристрої: 719 → 391 обидва), а `visualViewport` змінюється РАНІШЕ за `innerHeight`. У ту
 * мить `innerHeight − vv.height` давав 328, і ця цифра застрягала: оболонка вже стиснута, а
 * `--keyboard-h` ще 328 — підкладка й відступ зʼїдали весь видимий екран (запис власника).
 * Послідовність подій відтворено рівно в тому порядку, що на пристрої.
 */
test('стиснення webview (iOS 9.6): клавіатура не рахується вдруге, екран не чорніє', async ({ page }) => {
  await atNewObject(page)
  const vhBefore = await page.evaluate(() => getComputedStyle(document.documentElement).getPropertyValue('--tg-vh').trim())
  await page.getByLabel('Корисна площа, м²').focus()
  const KB = 300
  await page.evaluate(() => {
    const w = window as unknown as Record<string, unknown>
    let vvh = window.innerHeight
    let ih = window.innerHeight
    Object.defineProperty(window.visualViewport!, 'height', { configurable: true, get: () => vvh })
    Object.defineProperty(window, 'innerHeight', { configurable: true, get: () => ih })
    w.__kbSim = (v: number, i: number) => { vvh = v; ih = i }
  })
  // 1) клавіатура їде: visualViewport уже менший, innerHeight ще повний.
  await page.evaluate((kb) => {
    const sim = (window as unknown as { __kbSim: (v: number, i: number) => void }).__kbSim
    sim(window.innerHeight - kb, window.innerHeight)
    window.visualViewport!.dispatchEvent(new Event('resize'))
  }, KB)
  // 2) webview стиснувся: innerHeight і висота від Telegram — обидві на новій висоті.
  await page.evaluate((kb) => {
    const w = window as unknown as { __kbSim: (v: number, i: number) => void, __tgViewportStable: (h: number) => void }
    const h = window.innerHeight - kb
    w.__kbSim(h, h)
    w.__tgViewportStable(h)
    window.dispatchEvent(new Event('resize'))
  }, KB)
  await page.waitForTimeout(400)
  const st = await page.evaluate(() => {
    const cs = getComputedStyle(document.documentElement)
    const veil = document.querySelector('.kb-veil')!.getBoundingClientRect()
    return {
      kb: cs.getPropertyValue('--keyboard-h').trim(),
      shrunk: document.documentElement.classList.contains('kb-shrunk'),
      veilH: Math.round(veil.height),
      bg: (window as unknown as { __tgBgColor?: string }).__tgBgColor,
    }
  })
  expect(st.kb, 'клавіатуру вже віддав лейаут — віднімати її вдруге не можна').toBe('0px')
  expect(st.shrunk).toBe(true)
  expect(st.veilH, 'підкладка накриває вміст — лише затухання низу').toBeLessThanOrEqual(28)
  expect(st.bg, 'під кутами клавіатури — темний фон, а не світлий низ градієнта').toBe('#06050e')
  // Клавіатура ховається: клієнт розтягує webview одразу, а звіт про висоту запізнюється — оболонка
  // мусить повернути повну висоту САМА, інакше під нею ~0.4 с світиться чорний фон (запис власника).
  await page.evaluate(() => { (document.activeElement as HTMLElement).blur() })
  await page.waitForTimeout(60)
  const vhNow = await page.evaluate(() => getComputedStyle(document.documentElement).getPropertyValue('--tg-vh').trim())
  expect(vhNow, 'до звіту Telegram оболонка лишилась стиснутою').toBe(vhBefore)
  // Тепер доходить звіт — і колір низу екрана повертається.
  await page.evaluate((kb) => {
    const w = window as unknown as { __kbSim: (v: number, i: number) => void, __tgViewportStable: (h: number) => void }
    const h = window.innerHeight + kb
    w.__kbSim(h, h)
    w.__tgViewportStable(h)
    window.dispatchEvent(new Event('resize'))
  }, KB)
  await page.waitForTimeout(500)
  const after = await page.evaluate(() => ({
    shrunk: document.documentElement.classList.contains('kb-shrunk'),
    bg: (window as unknown as { __tgBgColor?: string }).__tgBgColor,
  }))
  expect(after.shrunk).toBe(false)
  expect(after.bg).not.toBe('#06050e')
  // Режим запамʼятовано: наступний фокус не підіймає з кешу (кеш у такого клієнта хибний).
  const mode = await page.evaluate(() => localStorage.getItem('kb_mode_v1'))
  expect(mode).toContain('shrink')
})
