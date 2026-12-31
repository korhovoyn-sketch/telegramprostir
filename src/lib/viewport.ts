import { ViewportModel, type ViewportSignals, type ViewportView } from '@/lib/viewportModel'

/**
 * Привʼязка моделі (`viewportModel.ts`) до сторінки. Одна на застосунок: екрани з полями нічого про
 * клавіатуру не знають і нічого для неї не роблять.
 *
 * Що бачить CSS:
 *   --tg-vh       висота екрана; під клавіатуру НЕ змінюється, хоч клієнт і стискає вебвʼю
 *   --keyboard-h  скільки екрана знизу під клавіатурою — рівно на стільки росте відступ під вмістом
 *   --vis-h       скільки екрана видно над клавіатурою — стеля багаторядкового поля
 *   --kb-tint     колір, що лежить під клавіатурою (`--bg-kb` поточного екрана)
 *   .kb-open      клавіатура відкрита · .kb-docked — вебвʼю вже закінчується рівно над нею
 *   .kb-glide     закривається, а сторінка стоїть у самому відступі: він зникає плавно
 */

export interface TelegramViewport {
  viewportHeight?: number
  viewportStableHeight?: number
  expand?: () => void
  onEvent?: (name: string, cb: () => void) => void
  offEvent?: (name: string, cb: () => void) => void
  setBackgroundColor?: (color: string) => void
  setBottomBarColor?: (color: string) => void
}

/** Просвіт між полем і клавіатурою. */
const GAP = 16
/**
 * Telegram iOS через 400 мс перевіряє поле сам (`scrollToActiveElement`): якщо від його ВЕРХУ до клавіатури
 * менше 44px, він прокручує весь вебвʼю нативно, ривком. Тож показуємо раніше й за його ж міркою.
 */
const TG_CLEARANCE = 44
const REVEAL_MS = 240
/** Коли поле мусить стояти на місці, навіть якщо рушій не дав жодного кадру. */
const REVEAL_BY_MS = 300
/** Скільки зʼїжджає клавіатура (iOS 26 — 383 мс, 18 — 500) і скільки після неї чекати звіту про висоту. */
const LEAVE_MS = 420
const SETTLE_MS = 900

const NO_KEYBOARD = ['button', 'submit', 'reset', 'checkbox', 'radio', 'file', 'range', 'color', 'image',
  'date', 'time', 'datetime-local', 'month', 'week']

/** Поле, яке піднімає САМЕ клавіатуру: `date`/`time` відкривають барабан, а він іншої висоти. */
export const TEXT_ENTRY = `input${NO_KEYBOARD.map((t) => `:not([type=${t}])`).join('')},textarea,[contenteditable=""],[contenteditable="true"]`

export function raisesKeyboard(el: Element | null): el is HTMLElement {
  return el instanceof HTMLElement && el.matches(TEXT_ENTRY)
    && !(el as HTMLInputElement).disabled && !(el as HTMLInputElement).readOnly
}

/**
 * Фокус без нативної прокрутки (чому — `onPress` нижче) і з підписом клавіші вводу. Підпис мусить стояти ДО
 * фокуса: WebKit iOS 18–26 зчитує його раніше, ніж приходить `focusin`, і поставлене там запізнюється.
 *
 * Telegram Web у браузері телефона тримає застосунок в <iframe>: про клавіатуру там не скаже ні клієнт, ні
 * `visualViewport`, тож показати поле може лише сам браузер — не заважаємо йому.
 */
export function focusQuietly(el: HTMLElement) {
  if (el instanceof HTMLInputElement && !el.enterKeyHint) el.enterKeyHint = 'done'
  el.focus({ preventScroll: window.parent === window })
}

/** `ref` замість `autoFocus`: той фокусує з нативною прокруткою. */
export function focusOnMount(el: HTMLElement | null) {
  if (el) focusQuietly(el)
}

/** Предки, що прокручуються, — від найближчого. За стилем, а не за класом: не кожен екран має `.body`. */
function scrollersOf(el: HTMLElement): HTMLElement[] {
  const out: HTMLElement[] = []
  // Лише всередині застосунку: `<body>` теж має overflow-y:auto (сторінки /v, /privacy), але тут прокручується не він.
  for (let p = el.parentElement; p && p !== document.body; p = p.parentElement) {
    if (/auto|scroll/.test(getComputedStyle(p).overflowY)) out.push(p)
  }
  return out
}

const currentScreen = () => document.querySelector<HTMLElement>('#app-root .scr[class*="bg-"]:not(.scr-wait)')

let telegram: TelegramViewport | null = null
/** Клавіатура ще зʼїжджає. */
let leaving = false

/**
 * Сторінка прокручена в сам відступ під клавіатуру — без нього вона впала б униз одним кадром. Лише тоді він
 * зникає плавно: це 25 перерозкладок за 0.4 с, і припадають вони саме на мить, коли рушій домальовує екран
 * з-під клавіатури (заміряно: 200 мс роботи головного потоку проти 75).
 */
const standsInGap = (gap: number) => [...document.querySelectorAll<HTMLElement>('#app-root .body')]
  .some((b) => b.scrollTop > Math.max(0, b.scrollHeight - b.clientHeight - gap))

/**
 * Клавіатура відкрита, ще зʼїжджає або от-от зʼявиться (поле вже у фокусі). «От-от» — не дрібниця: Telegram
 * Android стискає вебвʼю одразу, а клавіатура ще їде, і в цю мить видно голий фон.
 */
function keyboardNear(): boolean {
  const { classList, dataset } = document.documentElement
  return dataset.tgClient === 'mobile'
    && (raisesKeyboard(document.activeElement) || classList.contains('kb-open') || leaving)
}

/**
 * Колір фону Telegram — те, що видно ПІД вебвʼю.
 *
 * Без клавіатури це низ аркуша, тож колір кінця градієнта (`--bg-end`). З клавіатурою — смуга під її
 * заокругленими кутами й крізь неї саму (iOS 26 — напівпрозора). Обидві крайнощі власник забракував:
 * світлий низ градієнта світився синіми кутами, а майже чорний читався плитою. Тому — колір самого екрана
 * на лінії клавіатури (`--bg-kb`), і останні пікселі оболонки сходяться в нього ж (`.kb-fade`).
 *
 * Повертає false, коли екран із фоном ще не намальований.
 */
export function paintTelegramChrome(): boolean {
  const el = currentScreen()
  if (!el) return false
  const cs = getComputedStyle(el)
  const end = cs.getPropertyValue('--bg-end').trim()
  if (!end) return false
  const under = cs.getPropertyValue('--bg-kb').trim() || end
  document.documentElement.style.setProperty('--kb-tint', under)
  try {
    telegram?.setBackgroundColor?.(keyboardNear() ? under : end)
    telegram?.setBottomBarColor?.(end)
  } catch { /* старий клієнт — лишається типовий колір */ }
  return true
}

export function installViewport(tg: TelegramViewport): () => void {
  const root = document.documentElement
  const model = new ViewportModel()
  let view: ViewportView = { shellH: 0, visibleH: 0, coverH: 0, open: false, docked: false }
  let leaveTimer = 0
  let settleTimer = 0
  let blurTimer = 0
  let raf = 0
  let landTimer = 0
  telegram = tg

  const px = (v: number | undefined) => (typeof v === 'number' && v > 0 ? Math.round(v) : 0)
  /**
   * Розміри — у пікселях НЕзбільшеної сторінки. Масштаб застосунок вимикає (`app/layout.tsx`), але вирішує клієнт, а
   * у WebKit iOS під щипком міняються й innerWidth/innerHeight: він читався як поворот, і повна висота з відкритою
   * клавіатурою губилась. Ознака — ширина вікна не та, що в сторінки: `scale` мовчить, коли пальці зводять.
   */
  const read = (): ViewportSignals => {
    const vv = window.visualViewport
    const width = root.clientWidth
    return {
      width,
      layoutH: window.innerWidth === width ? window.innerHeight : root.clientHeight,
      visualH: Math.round((vv?.height ?? window.innerHeight) * (vv?.scale ?? 1)),
      tgH: px(tg.viewportHeight),
      tgStableH: px(tg.viewportStableHeight),
      typing: raisesKeyboard(document.activeElement),
    }
  }

  /**
   * Прокрутка своїми кадрами, а не `behavior: 'smooth'`: тривалість того задає рушій, а нам треба встигнути.
   * `left()` — скільки ще лишилось — міряється ЩОКАДРУ: екран міг не доїхати на місце (вхідна анімація),
   * і ціль, порахована раз на старті, схибила б рівно на його зсув.
   *
   * Кадрів може й не бути: телефон зайнятий саме тоді, коли виїжджає клавіатура. Telegram чекати не стане —
   * тож до граничного терміну доїжджаємо таймером, одним рухом.
   */
  function glide(box: HTMLElement, left: () => number) {
    stopGlide()
    const from = box.scrollTop
    const t0 = performance.now()
    const still = window.matchMedia?.('(prefers-reduced-motion: reduce)').matches
    const step = (t: number) => {
      const k = still ? 1 : Math.min(1, Math.max(0, (t - t0) / REVEAL_MS))
      const to = box.scrollTop + left()
      box.scrollTop = from + (to - from) * (1 - (1 - k) ** 3)
      if (k < 1) raf = requestAnimationFrame(step)
      else clearTimeout(landTimer)
    }
    raf = requestAnimationFrame(step)
    landTimer = window.setTimeout(() => { cancelAnimationFrame(raf); box.scrollTop += left() }, REVEAL_BY_MS)
  }
  function stopGlide() { cancelAnimationFrame(raf); clearTimeout(landTimer) }

  /**
   * Поле у фокусі — над клавіатурою й нижче шапки. Мінімальним рухом: видиме не чіпаємо.
   * Під час набору (`typing`) — лише над клавіатурою: людина сама прокрутила опис угору, і повертати її не можна.
   */
  function reveal(typing = false) {
    const el = document.activeElement
    if (!view.open || !raisesKeyboard(el)) return
    // Попередній показ міг ще їхати — до поля, в якому людини вже немає.
    stopGlide()
    const boxes = scrollersOf(el)
    const page = boxes.pop()
    if (!page) return
    // Рядок із підписом, а не саме поле: людина має бачити, ЩО вводить. Велике поле — саме собою.
    const row = el.closest<HTMLElement>('.fr, .fld')
    const target = row && row.offsetHeight <= 120 ? row : el
    // Вкладена прокрутка (рядки масового створення) — одразу: спершу поле мусить бути видне у своїй коробці.
    for (const box of boxes) {
      const b = box.getBoundingClientRect()
      const r = target.getBoundingClientRect()
      box.scrollTop += r.bottom > b.bottom ? r.bottom - b.bottom : Math.min(0, r.top - b.top)
    }
    const headroom = parseFloat(getComputedStyle(page).scrollPaddingTop) || 0
    // Міряємо від ОБОЛОНКИ, а не від вебвʼю. Якщо сторінка забарилась довше за 400 мс, Telegram прокручує вебвʼю
    // сам, і на ту мить усе в ньому «вище»: прокрутка зупинялась зарано, вебвʼю поверталось, а поле лишалось
    // під клавіатурою (tests/ios, iPhone 17 Pro Max).
    const shell = document.getElementById('app-root')
    const shellTop = () => shell?.getBoundingClientRect().top ?? 0
    /** Скільки поля під клавіатурою (> 0) і скільки над шапкою (< 0). */
    const below = () => Math.max(target.getBoundingClientRect().bottom + GAP, el.getBoundingClientRect().top + TG_CLEARANCE + 2) - shellTop() - view.visibleH
    const above = () => target.getBoundingClientRect().top - page.getBoundingClientRect().top - headroom
    if (below() < 1 && (typing || above() > -1)) return
    // Вище за все видиме (опис на малому екрані) — показуємо верх: там каретка.
    const left = below() >= 1 && above() >= below() ? below : above
    glide(page, () => (el.isConnected ? left() : 0))
  }

  function gone() { leaving = false; root.classList.remove('kb-glide') }

  function apply(next: ViewportView) {
    const prev = view
    view = next
    const opened = next.open && !prev.open
    if (prev.open && !next.open) {
      leaving = true
      root.classList.toggle('kb-glide', standsInGap(prev.coverH))
      clearTimeout(leaveTimer)
      leaveTimer = window.setTimeout(() => { gone(); paintTelegramChrome() }, LEAVE_MS)
      settleLater()
    } else if (opened) {
      clearTimeout(leaveTimer)
      clearTimeout(settleTimer)
      gone()
    }
    const st = root.style
    st.setProperty('--tg-vh', `${next.shellH}px`)
    st.setProperty('--vis-h', `${next.visibleH}px`)
    st.setProperty('--keyboard-h', `${next.coverH}px`)
    root.classList.toggle('kb-open', next.open)
    root.classList.toggle('kb-docked', next.docked)
    if (opened) paintTelegramChrome()
    if (next.open && (!prev.open || next.visibleH !== prev.visibleH)) reveal()
  }

  /**
   * Звіт про повну висоту так і не прийшов — далі віримо самому вікну. Стиснутому — не одразу: коли клавіатуру
   * змінює календар, головний потік iOS стоїть, і вікно запізнюється на секунди, а пів екрана тим часом зникало.
   */
  function settleLater(tries = 8) {
    clearTimeout(settleTimer)
    settleTimer = window.setTimeout(() => {
      if (raisesKeyboard(document.activeElement)) return
      if (tries > 0 && model.squeezed(read())) { settleLater(tries - 1); return }
      model.settle()
      sync()
    }, SETTLE_MS)
  }

  function sync() { apply(model.resolve(read())) }

  /**
   * ФОКУС БЕЗ НАТИВНОЇ ПРОКРУТКИ — інакше поле показує сам WebKit, і робить це хибно.
   *
   * На кожній зміні клавіатури (літерна ↔ цифрова) він примусово центрує поле у ВСЬОМУ вебвʼю
   * (`_zoomToRevealFocusedElement`, forceScroll). Документ у нас рівно на висоту вікна, прокручувати нема
   * куди, а вебвʼю тієї миті вже виросло — тож межа прокрутки стає відʼємною: увесь екран разом із шапкою
   * зʼїжджав на 26px, на iOS 27 так і лишався, а каретка висіла між рядками. `preventScroll` вимикає це
   * повністю (WKContentViewInteraction.mm — однаково в iOS 18, 26 і 27); показує поле `reveal()` нижче.
   *
   * Двічі, бо клік фокусує поле ще й сам, уже без `preventScroll`: iOS 18–26 тримається ПЕРШОГО фокусу
   * (наш — на `mousedown`, до дії браузера), iOS 27 — ОСТАННЬОГО (наш — на `click`, після неї).
   */
  function onPress(e: MouseEvent) {
    const field = e.target instanceof Element ? e.target.closest(TEXT_ENTRY) : null
    if (raisesKeyboard(field) && (e.type === 'mousedown' || document.activeElement === field)) focusQuietly(field)
  }

  function onReport() { const s = read(); model.reported(s); apply(model.resolve(s)) }
  function onActivated() { tg.expand?.(); sync() }
  function onFocusIn() { clearTimeout(blurTimer); paintTelegramChrome(); sync(); reveal() }
  // Через тік: перехід між полями — це focusout+focusin поспіль, клавіатура при цьому не ховається.
  function onFocusOut() {
    clearTimeout(blurTimer)
    blurTimer = window.setTimeout(() => { sync(); paintTelegramChrome() }, 0)
  }
  // Багаторядкове поле росте вниз разом із текстом — тримаємо його низ над клавіатурою.
  function onInput(e: Event) { if (e.target instanceof HTMLTextAreaElement) requestAnimationFrame(() => reveal(true)) }

  onReport()
  tg.onEvent?.('viewportChanged', onReport)
  tg.onEvent?.('activated', onActivated)
  window.addEventListener('resize', sync)
  window.visualViewport?.addEventListener('resize', sync)
  document.addEventListener('mousedown', onPress, true)
  document.addEventListener('click', onPress, true)
  document.addEventListener('focusin', onFocusIn)
  document.addEventListener('focusout', onFocusOut)
  document.addEventListener('input', onInput)
  document.addEventListener('touchstart', stopGlide, { passive: true })

  return () => {
    tg.offEvent?.('viewportChanged', onReport)
    tg.offEvent?.('activated', onActivated)
    window.removeEventListener('resize', sync)
    window.visualViewport?.removeEventListener('resize', sync)
    document.removeEventListener('mousedown', onPress, true)
    document.removeEventListener('click', onPress, true)
    document.removeEventListener('focusin', onFocusIn)
    document.removeEventListener('focusout', onFocusOut)
    document.removeEventListener('input', onInput)
    document.removeEventListener('touchstart', stopGlide)
    clearTimeout(leaveTimer); clearTimeout(settleTimer); clearTimeout(blurTimer)
    stopGlide()
    gone()
    root.classList.remove('kb-open', 'kb-docked')
    telegram = null
  }
}
