/**
 * ВИСОТА ЕКРАНА І КЛАВІАТУРА — одна чиста модель на всі клієнти Telegram.
 *
 * Клавіатуру видно з трьох джерел, і вони НЕ збігаються в часі. Знято зі справжнього WebKit
 * (tests/ios, iPhone 390×844, iOS 26.5; числа — висота вебвʼю):
 *
 *   ВІДКРИТТЯ    0 мс  Telegram звітує 384 · вікно ще 719 · visualViewport 719
 *              400 мс  Telegram стискає вебвʼю → вікно 384 · visualViewport 384
 *   ЗАКРИТТЯ     0 мс  Telegram звітує 719 · вікно ще 384
 *              180 мс  вікно 719 · visualViewport ЩЕ 384 (WebKit оновить його аж наприкінці руху)
 *              700 мс  visualViewport 719
 *
 * Звідси правило, порушення якого тричі поспіль давало «чорне за клавіатурою»: різниця
 * `innerHeight − visualViewport.height` НЕ Є висотою клавіатури. На закритті вона ~0.5 с дорівнює
 * клавіатурі, якої вже немає. Тому:
 *   1. немає поля у фокусі — немає клавіатури, хоч що показують цифри;
 *   2. звіт Telegram головний: він приходить ПЕРШИМ і в обидва боки;
 *   3. `visualViewport` — лише для клієнта, що накриває сторінку й нічого не звітує.
 *
 * І ГОЛОВНЕ ПРО ЛЕЙАУТ: екран під клавіатуру НЕ ЗМІНЮЄ ВИСОТИ, хоч клієнт і стискає вебвʼю. Змінюється лише
 * відступ під вмістом (`coverH`). Поки оболонка стискалась разом із вікном, на закритті вебвʼю виростало
 * швидше, ніж WebKit домальовував екран, і знизу до 0.2 с світилась чорна сторінка; а на відкритті через
 * 0.4 с весь екран перерозкладався ще раз. Тепер у ці дві миті не міняється нічого.
 *
 * Стан рахується щоразу наново із сигналів, а не накопичується з подій: поле могло зникнути разом з
 * екраном, а WebKit на це `focusout` не шле.
 */

/** Менша різниця висот — не клавіатура: рядок підказок (≤45), панель апаратної клавіатури iPad (≤69). */
export const KB_MIN = 120

export interface ViewportSignals {
  width: number
  /** `window.innerHeight` — висота вебвʼю, як її бачить лейаут. */
  layoutH: number
  /** `visualViewport.height`, а без нього — та сама `layoutH`. */
  visualH: number
  /** `WebApp.viewportHeight` / `viewportStableHeight`; 0 — клієнт висоти не звітує. */
  tgH: number
  tgStableH: number
  /** У фокусі поле, яке піднімає клавіатуру. */
  typing: boolean
}

export interface ViewportView {
  /** `--tg-vh` — висота екрана. Від клавіатури не залежить. */
  shellH: number
  /** `--vis-h` — скільки екрана видно над клавіатурою. */
  visibleH: number
  /** `--keyboard-h` — скільки екрана знизу під клавіатурою: `shellH − visibleH`. */
  coverH: number
  /** Клавіатура відкрита — байдуже, накриває вона сторінку чи стискає вебвʼю. */
  open: boolean
  /** Вебвʼю вже закінчується над клавіатурою (клієнт його стиснув), а не лежить під нею. */
  docked: boolean
}

export class ViewportModel {
  private width = 0
  private fullH = 0
  private open = false
  /** Останній звіт Telegram: для якої ширини, чи друкувала тоді людина, і найнижчий лейаут відтоді. */
  private reportW = 0
  private reportTyping = false
  private minLayoutH = 0
  /** Клієнт хоч раз сам сказав про клавіатуру — відтоді `visualViewport` не питаємо ніколи. */
  private tgTellsKeyboard = false

  /** Прийшов `viewportChanged`. */
  reported(s: ViewportSignals): void {
    this.reportW = s.width
    this.reportTyping = s.typing
    this.minLayoutH = s.layoutH
    if (s.typing && this.fullH - s.tgH > KB_MIN) this.tgTellsKeyboard = true
  }

  /**
   * Клавіатура мала закритись, а нового звіту так і немає — далі віримо самому вікну. Інакше оболонка
   * чекала б на звіт, якого не буде. Звіт, що вже прийшов без поля у фокусі, лишається: він новіший за вікно.
   */
  settle(): void {
    if (this.reportTyping) this.reportW = 0
  }

  /** Вебвʼю ще стиснуте під клавіатуру, якої вже немає: клієнт забарився, і повірити вікну — показати пів екрана. */
  squeezed(s: ViewportSignals): boolean {
    return this.fullH - s.layoutH > KB_MIN
  }

  resolve(s: ViewportSignals): ViewportView {
    // Поворот: звіт і повна висота стосуються ІНШОЇ орієнтації (клієнт не зобовʼязаний надіслати новий).
    const turned = s.width !== this.width
    if (turned) { this.width = s.width; this.fullH = 0 }
    this.minLayoutH = Math.min(this.minLayoutH, s.layoutH)
    const fresh = s.tgH > 0 && this.reportW === s.width

    if (!s.typing) {
      // Звіт ще «з клавіатурою» — новий у дорозі (на пристрої ~15–40 мс). Повна висота вже відома, тож
      // повертаємо її одразу: клавіатура, що зʼїжджає, відкриває готовий екран, а не порожнечу.
      const waiting = fresh && this.reportTyping && this.fullH - s.tgH > KB_MIN
      // Більша з двох: на закритті звіт випереджає вікно, а деякі клієнти висоту НЕДОрапортовують — і під
      // оболонкою лишалась смуга голого фону.
      const shellH = waiting ? this.fullH : Math.max(s.layoutH, fresh ? s.tgStableH || s.tgH : 0)
      if (!waiting) this.fullH = shellH
      this.open = false
      return { shellH, visibleH: shellH, coverH: 0, open: false, docked: false }
    }

    // Видиме — не більше за саме вікно: на Android воно стискається раніше, ніж приходить звіт. А вікно, що
    // ВИРОСЛО відтоді, як звіт прийшов, означає, що звіт застарів («Назад» ховає клавіатуру, фокус лишається).
    // Відкриття на iOS сюди не потрапляє: там звіт нижчий за вікно, яке ще НЕ МІНЯЛОСЬ.
    // Звіт, що прийшов ДО фокуса, про клавіатуру не знає: деякі клієнти висоту недорапортовують, і сам фокус поля
    // тоді читався б як відкрита клавіатура.
    const outgrown = s.layoutH - this.minLayoutH > KB_MIN && s.layoutH > s.tgH
    let visibleH = fresh && this.reportTyping && !outgrown ? Math.min(s.tgH, s.layoutH) : s.layoutH
    const full = this.fullH || Math.max(s.layoutH, visibleH)
    // Клієнт, що накриває сторінку й мовчить. Там, де Telegram звітує сам, visualViewport не питаємо
    // зовсім: він відстає і на закритті, і під час зміни літерної клавіатури на цифрову.
    if (!this.tgTellsKeyboard && full - visibleH <= KB_MIN && s.layoutH - s.visualH > KB_MIN) visibleH = s.visualH

    // Після повороту повна висота невідома, а клавіатура нікуди не ділась — тримаємо попередній стан.
    const open = this.fullH > 0 ? full - visibleH > KB_MIN : this.open || full - visibleH > KB_MIN
    this.open = open
    if (!open) {
      // Поле у фокусі, а клавіатури немає (апаратна, «Назад» на Android): висота могла лише вирости.
      this.fullH = Math.max(full, s.layoutH, visibleH)
      return { shellH: this.fullH, visibleH: this.fullH, coverH: 0, open, docked: false }
    }
    return { shellH: full, visibleH, coverH: full - visibleH, open, docked: s.layoutH - visibleH < KB_MIN }
  }
}
