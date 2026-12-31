import type { Page } from '@playwright/test'

/**
 * КЛАВІАТУРА TELEGRAM У CHROMIUM — стрічки подій, ЗНЯТІ зі справжніх клієнтів, а не вигадані.
 *
 * Доти тести міняли вікно й `visualViewport` разом і «відкривали» клавіатуру без поля у фокусі — такого
 * на пристрої не буває, тож вони були зелені на коді, що малював чорну плиту на кожному закритті.
 *
 * iOS (симулятори iPhone, `tests/ios`; той самий порядок в iOS 18, 26 і 27):
 *   відкриття  поле у фокусі → звіт Telegram (висота вже без клавіатури, stable = current) → 400 мс клавіатура
 *              НАКРИВАЄ сторінку → Telegram прокручує вебвʼю до поля, якщо воно ще під клавіатурою, і
 *              стискає вебвʼю → вікно й visualViewport міняються разом
 *   зміна      літерна ↔ цифрова: звіт → вебвʼю міняється ОДРАЗУ
 *   закриття   фокус знято → звіт про повну висоту → вікно виросло → visualViewport ЩЕ ~0.5 с показує
 *              клавіатуру, якої вже немає → аж тоді оновлюється
 *
 *   масштаб    сторінку збільшено двома пальцями: МЕНШАЮТЬ і visualViewport, і innerWidth/innerHeight (WebKit рахує їх
 *              у координатах сторінки — LocalDOMWindow::innerHeight), `resize` приходить лише від visualViewport.
 *              Пальці зводять — вікно на мить БІЛЬШЕ за себе (806 із 719), а `scale` уже чесно каже 1
 *
 *   календар   поле дати замість текстового: iOS створює календар у головному потоці, і той стоїть — звіт і вікно
 *              запізнюються (iOS 27.2 на раннері: звіт через 0.7 с, вікно через 4)
 *
 * Android (вихідний код клієнта: SOFT_INPUT_ADJUST_RESIZE і відступ вікна на висоту клавіатури):
 *   відкриття  вікно стискається ОДРАЗУ → звіт із тією самою висотою
 *   «Назад»    ховає клавіатуру, а поле ЛИШАЄТЬСЯ у фокусі; тап по ньому піднімає її знову без focusin
 */

/** Висоти клавіатур, заміряні в симуляторах (літерна з рядком підказок / цифрова). iOS 27 — як на пристрої власника. */
export const KB_IOS27 = { text: 328, numeric: 302 }
export const KB_IOS26 = { text: 335, numeric: 308 }
export const KB_IOS18 = { text: 336, numeric: 291 }

type W = {
  __vvHold: (h: number | null) => void
  __pinch: (scale: number) => void
  __tgViewportStable: (h: number) => void
}

/**
 * Кликати ДО `goto` і ПІСЛЯ фікстур: справжня висота від клієнта (харнес каже 568 будь-якому екрану) і
 * `visualViewport.height`, який можна притримати. Висоту передаємо з Node: `innerHeight` у цю мить — вікно
 * браузера ДО емуляції.
 */
export async function installKeyboardSim(page: Page) {
  await page.addInitScript((h) => {
    const tg = (window as unknown as { Telegram: { WebApp: { viewportHeight: number; viewportStableHeight: number } } }).Telegram.WebApp
    tg.viewportHeight = h
    tg.viewportStableHeight = h
    const vv = window.visualViewport
    const get = Object.getOwnPropertyDescriptor(VisualViewport.prototype, 'height')?.get
    if (!vv || !get) return
    let held: number | null = null
    let zoom = 1
    Object.defineProperty(vv, 'height', { configurable: true, get: () => (held ?? get.call(vv)) / zoom })
    Object.defineProperty(vv, 'scale', { configurable: true, get: () => Math.max(1, zoom) })
    for (const name of ['innerWidth', 'innerHeight'] as const) {
      const real = Object.getOwnPropertyDescriptor(window, name)!.get!
      Object.defineProperty(window, name, { configurable: true, get: () => Math.round(real.call(window) / zoom) })
    }
    const w = window as unknown as { __vvHold: (h: number | null) => void; __pinch: (scale: number) => void }
    w.__vvHold = (h) => {
      held = h
      if (h === null) vv.dispatchEvent(new Event('resize'))
    }
    w.__pinch = (scale) => { zoom = scale; vv.dispatchEvent(new Event('resize')) }
  }, page.viewportSize()!.height)
}

export class IosKeyboard {
  private readonly width: number
  readonly full: number
  private kb = 0

  constructor(private readonly page: Page) {
    const s = page.viewportSize()!
    this.width = s.width
    this.full = s.height
  }

  private report(h: number) {
    return this.page.evaluate((v) => (window as unknown as W).__tgViewportStable(v), h)
  }

  private async frame(h: number) {
    await this.page.setViewportSize({ width: this.width, height: h })
    // `resize` доходить до сторінки наступним кадром, а не разом із відповіддю Playwright.
    await this.page.evaluate(() => new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(() => r(null)))))
  }

  /** Старт сеансу: клієнт повідомив повну висоту. */
  async ready() {
    await this.report(this.full)
  }

  /** Сторінку збільшено двома пальцями; менше за 1 — пружний відскік, коли пальці зводять; `1` — спокій. */
  async pinch(scale: number) {
    await this.page.evaluate((k) => (window as unknown as W).__pinch(k), scale)
  }

  /** Клавіатура рушила: звіт уже є, вебвʼю ще ціле. Поле мусить бути у фокусі. */
  async rise(kb: number) {
    this.kb = kb
    await this.report(this.full - kb)
  }

  /**
   * Те, що Telegram робить через 0.4 с (WebAppWebView.swift, `scrollToActiveElement`): поле вище екрана
   * або ближче 44px до клавіатури — і він прокручує ВЕСЬ вебвʼю нативно. Це ривок із чорними смугами,
   * тож мусить повертатись `null`: наш код мав підвести поле раніше.
   */
  nativeScroll() {
    return this.page.evaluate((visible) => {
      const el = document.activeElement
      if (!el || el === document.body) return null
      const top = el.getBoundingClientRect().top + window.scrollY
      return top < 0 || top + 44 > visible ? Math.round(top) : null
    }, this.full - this.kb)
  }

  /** Telegram стиснув вебвʼю до клавіатури. */
  async dock() {
    await this.frame(this.full - this.kb)
  }

  /** Уся послідовність відкриття; повертає позицію поля, якби Telegram узявся прокручувати сам. */
  async open(kb: number) {
    await this.rise(kb)
    await this.page.waitForTimeout(400)
    const native = await this.nativeScroll()
    await this.dock()
    return native
  }

  /** Літерна ↔ цифрова: звіт і вебвʼю — одразу. */
  async switchTo(kb: number) {
    this.kb = kb
    await this.report(this.full - kb)
    await this.dock()
  }

  /** Фокус знято → звіт → вікно виросло, а visualViewport відстає. `settled()` відпускає його. */
  async close() {
    await this.page.evaluate((h) => (window as unknown as W).__vvHold(h), this.full - this.kb)
    await this.page.evaluate(() => (document.activeElement as HTMLElement | null)?.blur())
    await this.report(this.full)
    await this.frame(this.full)
  }

  /** Клавіатури вже немає, звіт про повну висоту є, а вебвʼю ще стиснуте: головний потік клієнта стоїть. */
  async stall() {
    await this.report(this.full)
  }

  /** …і нарешті виросло. */
  async grow() {
    await this.frame(this.full)
    this.kb = 0
  }

  async settled() {
    await this.page.waitForTimeout(500)
    await this.page.evaluate(() => (window as unknown as W).__vvHold(null))
    await this.page.waitForTimeout(100)
    this.kb = 0
  }
}

export class AndroidKeyboard {
  private readonly width: number
  readonly full: number

  constructor(private readonly page: Page) {
    const s = page.viewportSize()!
    this.width = s.width
    this.full = s.height
  }

  /** Вебвʼю стискається чи росте разом із клавіатурою, звіт — слідом. */
  private async resize(h: number) {
    await this.page.setViewportSize({ width: this.width, height: h })
    await this.page.evaluate(() => new Promise((r) => requestAnimationFrame(() => requestAnimationFrame(() => r(null)))))
    await this.page.evaluate((v) => (window as unknown as W).__tgViewportStable(v), h)
  }

  async ready() { await this.page.evaluate((v) => (window as unknown as W).__tgViewportStable(v), this.full) }
  async open(kb: number) { await this.resize(this.full - kb) }
  /** Системна «Назад»: клавіатури немає, фокус на місці. */
  async back() { await this.resize(this.full) }
  async close() {
    await this.page.evaluate(() => (document.activeElement as HTMLElement | null)?.blur())
    await this.resize(this.full)
  }
}

/** Що бачить людина: висота екрана, скільки його під клавіатурою, поле у фокусі. */
export function keyboardState(page: Page) {
  return page.evaluate(() => {
    const de = document.documentElement
    const cs = getComputedStyle(de)
    const root = document.getElementById('app-root')!.getBoundingClientRect()
    const hdr = document.querySelector('.hdr')?.getBoundingClientRect()
    const el = document.activeElement as HTMLElement | null
    const f = el && el !== document.body ? el.getBoundingClientRect() : null
    const shell = Math.round(root.height)
    const cover = Math.round(parseFloat(cs.getPropertyValue('--keyboard-h')) || 0)
    return {
      shell,
      cover,
      visible: shell - cover,
      open: de.classList.contains('kb-open'),
      docked: de.classList.contains('kb-docked'),
      header: hdr ? Math.round(hdr.bottom) : 0,
      field: f ? { top: Math.round(f.top), bottom: Math.round(f.bottom) } : null,
      label: el?.getAttribute('aria-label') ?? el?.tagName ?? null,
      docScroll: Math.round(window.scrollY),
      rootScroll: document.getElementById('app-root')!.scrollTop,
    }
  })
}
