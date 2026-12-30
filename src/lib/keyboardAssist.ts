/**
 * Три речі, яких iOS-клієнт Telegram не дає полям вводу сам (знімок власника, 12/2026):
 *
 * 1. ЗАКРИТИ КЛАВІАТУРУ. Цифрова клавіатура (`inputMode="decimal|numeric"`) не має
 *    клавіші «Готово», а панель над клавіатурою зі стрілками й «Готово» Telegram
 *    прибирає. Тап по порожньому місцю в WKWebView фокус не знімає, тож людина
 *    лишалась із клавіатурою на пів екрана, доки не влучить у якусь кнопку.
 *    Тепер тап по НЕінтерактивному місцю знімає фокус.
 * 2. ЦІЛИЙ РЯДОК — ЗОНА ДОТИКУ ПОЛЯ. Поле `.fr-i` має висоту рядка тексту (~22px)
 *    посеред рядка 48px, тож тап по підпису «Корисна» не робив нічого. Тап по
 *    рядку `.fr` з одним текстовим полем фокусує це поле.
 * 3. КАРЕТКА ВІДІРВАНА ВІД ПОЛЯ. Поки клавіатура виїжджає, WebKit прокручує
 *    екран до поля, а каретку малює на старому місці — до першого символу вона
 *    висіла між рядками. Після того, як прокрутка чи клавіатура зупинились,
 *    виділення перевиставляється тим самим значенням: WebKit перераховує
 *    позицію каретки рівно так, як після натискання клавіші.
 *
 * Обробник — на `click` у фазі спливання: дія самого елемента вже відбулась, тож
 * зміна лейауту від схованої клавіатури не зсуває ціль під пальцем.
 */

import { logAppEvent } from '@/lib/appEvents'

const TEXT_ENTRY = 'input:not([type=checkbox]):not([type=radio]):not([type=file]):not([type=date]):not([type=range]):not([type=button]):not([type=submit]),textarea,[contenteditable=""],[contenteditable="true"]'
const INTERACTIVE = 'button,a[href],select,label,summary,[role=button],[role=radio],[role=tab],[role=switch],[role=checkbox],[role=option],[role=menuitem],[tabindex]:not([tabindex="-1"])'

function isTextEntry(el: Element | null): el is HTMLInputElement | HTMLTextAreaElement | HTMLElement {
  return !!el && el instanceof HTMLElement && el.matches(TEXT_ENTRY)
}

function placeCaretAtEnd(el: Element) {
  if (!(el instanceof HTMLInputElement || el instanceof HTMLTextAreaElement)) return
  try {
    const end = el.value.length
    el.setSelectionRange(end, end)
  } catch { /* email/number тощо не мають виділення — фокус лишається */ }
}

/** Перевиставити поточне виділення — WebKit перераховує позицію каретки. */
export function resyncCaret(el: Element | null) {
  if (!(el instanceof HTMLInputElement || el instanceof HTMLTextAreaElement)) return
  const { selectionStart: s, selectionEnd: e, selectionDirection: d } = el
  if (s === null || e === null) return
  try { el.setSelectionRange(s, e, d ?? undefined) } catch { /* без виділення — нема чого */ }
}

/**
 * ДІАГНОСТИКА ГЕОМЕТРІЇ КЛАВІАТУРИ — раз за сесію, лише числа, без тексту полів.
 * Підкладка `.kb-veil` і відступ `.body` стоять на `--keyboard-h`, а чи звітує
 * iOS-клієнт Telegram висоту клавіатури (через `visualViewport` чи
 * `viewportChanged`), з пісочниці не перевірити: WebKit тут немає, а нотатки в
 * коді суперечать одна одній. Запис іде в `app_events` (kind `error`, бо інших
 * видів 083 не приймає; name `kb_geometry`) — прибрати, щойно відповідь є.
 */
const KB_DIAG_KEY = 'ps_kb_diag'
let kbDiagArmed = true
function recordKeyboardGeometry() {
  if (!kbDiagArmed) return
  kbDiagArmed = false
  try { if (sessionStorage.getItem(KB_DIAG_KEY)) return; sessionStorage.setItem(KB_DIAG_KEY, '1') } catch { return }
  if (!window.matchMedia?.('(pointer: coarse)').matches) return
  const snap = () => {
    const vv = window.visualViewport
    const tg = (window as unknown as { Telegram?: { WebApp?: Record<string, unknown> } }).Telegram?.WebApp
    const root = document.getElementById('app-root')
    return {
      iw: window.innerWidth, ih: window.innerHeight,
      ch: document.documentElement.clientHeight,
      vvh: vv ? Math.round(vv.height) : null, vvw: vv ? Math.round(vv.width) : null,
      vvt: vv ? Math.round(vv.offsetTop) : null,
      tgh: tg?.viewportHeight ?? null, tgs: tg?.viewportStableHeight ?? null,
      kbh: getComputedStyle(document.documentElement).getPropertyValue('--keyboard-h').trim(),
      tgvh: getComputedStyle(document.documentElement).getPropertyValue('--tg-vh').trim(),
      root: root ? Math.round(root.getBoundingClientRect().height) : null,
      sh: window.screen?.height ?? null, dpr: window.devicePixelRatio,
    }
  }
  const before = snap()
  window.setTimeout(() => {
    void logAppEvent('error', 'kb_geometry', 'keyboard geometry probe', {
      platform: (window as unknown as { Telegram?: { WebApp?: { platform?: string; version?: string } } }).Telegram?.WebApp?.platform ?? null,
      version: (window as unknown as { Telegram?: { WebApp?: { version?: string } } }).Telegram?.WebApp?.version ?? null,
      before, after: snap(),
    })
  }, 1200)
}

export function installKeyboardAssist(): () => void {
  function onFocusIn(e: FocusEvent) {
    const t = e.target
    if (t instanceof HTMLElement && t.matches(TEXT_ENTRY)) recordKeyboardGeometry()
  }

  function onClick(e: MouseEvent) {
    const target = e.target
    if (!(target instanceof Element)) return
    if (target.closest(TEXT_ENTRY)) return
    if (target.closest(INTERACTIVE)) return

    const row = target.closest('.fr')
    if (row && !row.classList.contains('fr-tap')) {
      const fields = row.querySelectorAll(TEXT_ENTRY)
      if (fields.length === 1) {
        const f = fields[0] as HTMLElement
        if (!(f as HTMLInputElement).disabled && !(f as HTMLInputElement).readOnly) {
          f.focus()
          placeCaretAtEnd(f)
          return
        }
      }
    }

    const active = document.activeElement
    if (!isTextEntry(active)) return
    active.blur()
    // Офіційний шлях — `hideKeyboard()` (Bot API 9.1): клієнт iOS на `web_app_hide_keyboard`
    // робить нативне `endEditing(true)` (Telegram-iOS, WebAppController.swift). JS-`blur()` у
    // WKWebView клавіатуру ховає не завжди, тож він лишається запасом для старших клієнтів.
    try {
      // eslint-disable-next-line @typescript-eslint/no-explicit-any
      const tg = window.Telegram?.WebApp as any
      if (typeof tg?.hideKeyboard === 'function' && tg.isVersionAtLeast?.('9.1')) tg.hideKeyboard()
    } catch { /* старий клієнт */ }
  }

  let settleTimer = 0
  function scheduleResync() {
    if (!isTextEntry(document.activeElement)) return
    clearTimeout(settleTimer)
    settleTimer = window.setTimeout(() => resyncCaret(document.activeElement), 140)
  }

  document.addEventListener('click', onClick)
  document.addEventListener('focusin', onFocusIn)
  // `scroll` не спливає — ловимо у фазі перехоплення, щоб бачити прокрутку
  // будь-якого `.body`, а не лише документа.
  document.addEventListener('scroll', scheduleResync, { capture: true, passive: true })
  window.visualViewport?.addEventListener('resize', scheduleResync)

  return () => {
    clearTimeout(settleTimer)
    document.removeEventListener('click', onClick)
    document.removeEventListener('focusin', onFocusIn)
    document.removeEventListener('scroll', scheduleResync, { capture: true })
    window.visualViewport?.removeEventListener('resize', scheduleResync)
  }
}
