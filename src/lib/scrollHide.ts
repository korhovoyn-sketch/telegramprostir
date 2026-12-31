/**
 * «Гортаєш вниз — хром ховається, потягнув угору — повертається». Одне правило на шапку й круглу кнопку
 * «створити»: з різними порогами вони зникали б нарізно.
 *
 * Пороги НЕсиметричні свідомо. Ховати треба ЛІНИВО: з 8px усе «відстрілювало» на першому ж русі пальця, і це
 * читалось як ривок. Показувати — ОХОЧЕ: щойно людина повела вгору, кнопки потрібні їй негайно.
 */
const DOWN_THRESHOLD = 40
const UP_THRESHOLD = 10
/** Біля верху хром завжди на місці. */
const TOP_ZONE = 28
/** Нижче цього під шапкою вже нічого немає: вміст стоїть на стартовому місці. */
const REST_ZONE = 8

type Scroller = Pick<HTMLElement, 'scrollTop' | 'scrollHeight' | 'clientHeight'>

export class ScrollHide {
  hidden = false
  private anchor: number

  constructor(el: Scroller) { this.anchor = ScrollHide.position(el) }

  /** Пружина iOS вертає сторінку від краю назад — це не жест «угору», тож за межі вмісту позиція не виходить. */
  private static position(el: Scroller): number {
    return Math.min(Math.max(0, el.scrollTop), Math.max(0, el.scrollHeight - el.clientHeight))
  }

  /** `keep` — ховати зараз не можна (показати можна завжди). */
  update(el: Scroller, keep = false): boolean {
    const y = ScrollHide.position(el)
    const dy = y - this.anchor
    // Рухи в межах порога якір НЕ зсувають: дельта накопичується, інакше повільне гортання не набрало б порога.
    if (y <= TOP_ZONE || dy < -UP_THRESHOLD) { this.hidden = false; this.anchor = y }
    else if (dy > DOWN_THRESHOLD) { this.hidden = this.hidden || !keep; this.anchor = y }
    return this.hidden
  }
}

/**
 * Шапка кожного екрана. Один слухач на застосунок: екрани нічого для цього не роблять. Стан — атрибут на самій
 * шапці, тож новий екран завжди відкривається з видимою.
 *
 * `data-under` — під шапкою лежить прокручений вміст: тоді, і лише тоді, за нею зʼявляється легке затемнення, інакше
 * її напис зливався з текстом картки. Дві межі, щоб воно не блимало на місці й не зникало раніше, ніж вміст розійшовся.
 *
 * Під відкритою клавіатурою не ховаємо: сторінку тоді прокручує показ поля, а не людина. У режимах вибору й
 * порядку шапка лишається теж (там єдиний вихід із них) — це вирішує CSS, бо в режим входять і зі схованою шапкою.
 */
export function installHeaderAutoHide(): () => void {
  const known = new WeakMap<HTMLElement, ScrollHide>()

  function onScroll(e: Event) {
    const body = e.target
    if (!(body instanceof HTMLElement) || !body.classList.contains('body')) return
    const hdr = body.previousElementSibling
    if (!hdr?.classList.contains('hdr')) return
    let state = known.get(body)
    if (!state) {
      // Перша подія приходить уже ПІСЛЯ зсуву: якір — верх, з якого екран відкрився.
      state = new ScrollHide({ scrollTop: 0, scrollHeight: 0, clientHeight: 0 })
      known.set(body, state)
    }
    hdr.toggleAttribute('data-off', state.update(body, document.documentElement.classList.contains('kb-open')))
    hdr.toggleAttribute('data-under', body.scrollTop > (hdr.hasAttribute('data-under') ? REST_ZONE : TOP_ZONE))
  }

  // Клавіатура й читалка доходять до «Назад» і в схованій шапці — тоді вона мусить бути видна.
  function onFocusIn(e: FocusEvent) {
    if (e.target instanceof Element && e.target.matches(':focus-visible')) e.target.closest('.hdr')?.removeAttribute('data-off')
  }

  document.addEventListener('scroll', onScroll, { capture: true, passive: true })
  document.addEventListener('focusin', onFocusIn)
  return () => {
    document.removeEventListener('scroll', onScroll, { capture: true })
    document.removeEventListener('focusin', onFocusIn)
  }
}
