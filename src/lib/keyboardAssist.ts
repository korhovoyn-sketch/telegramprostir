import { TEXT_ENTRY, raisesKeyboard } from '@/lib/viewport'

/**
 * Три речі, яких iOS-клієнт Telegram не дає полям вводу сам (знімок власника, 12/2026):
 *
 * 1. ЗАКРИТИ КЛАВІАТУРУ ТАПОМ ПОВЗ ПОЛЕ. Цифрова клавіатура (`inputMode="decimal|numeric"`) не має
 *    клавіші «Готово», а панель над клавіатурою зі стрілками й «Готово» Telegram прибирає. Тап по
 *    порожньому місцю в WKWebView фокус не знімає, тож людина лишалась із клавіатурою на пів екрана,
 *    доки не влучить у якусь кнопку.
 * 2. ЗАКРИТИ ЇЇ КЛАВІШЕЮ. Літерна клавіатура клавішу вводу має, але поза `<form>` вона не робила НІЧОГО:
 *    людина тисне «Ввід», а клавіатура стоїть. Тепер клавіша підписана «Готово» і закриває клавіатуру.
 *    Поле, де ввід — це дія (додати папку, відкрити посилання), кличе `preventDefault()` і лишається собою.
 * 3. ЦІЛИЙ РЯДОК — ЗОНА ДОТИКУ ПОЛЯ. Поле `.fr-i` має висоту рядка тексту (~22px) посеред рядка 48px,
 *    тож тап по підпису «Корисна» не робив нічого. Тап по рядку `.fr` з одним полем фокусує це поле.
 *
 * Обробник тапу — на `click` у фазі спливання: дія самого елемента вже відбулась, тож зміна лейауту від
 * схованої клавіатури не зсуває ціль під пальцем. Де поле опиниться над клавіатурою — `lib/viewport.ts`.
 */

const INTERACTIVE = 'button,a[href],select,label,summary,[role=button],[role=radio],[role=tab],[role=switch],[role=checkbox],[role=option],[role=menuitem],[tabindex]:not([tabindex="-1"])'

function placeCaretAtEnd(el: Element) {
  if (!(el instanceof HTMLInputElement || el instanceof HTMLTextAreaElement)) return
  try {
    const end = el.value.length
    el.setSelectionRange(end, end)
  } catch { /* email/number тощо не мають виділення — фокус лишається */ }
}

/**
 * Офіційний шлях — `hideKeyboard()` (Bot API 9.1): клієнт iOS на `web_app_hide_keyboard` робить нативне
 * `endEditing(true)` (Telegram-iOS, WebAppController.swift). JS-`blur()` у WKWebView клавіатуру ховає не
 * завжди, тож він лишається запасом для старших клієнтів.
 */
function closeKeyboard(field: HTMLElement) {
  field.blur()
  try {
    // eslint-disable-next-line @typescript-eslint/no-explicit-any
    const tg = window.Telegram?.WebApp as any
    if (typeof tg?.hideKeyboard === 'function' && tg.isVersionAtLeast?.('9.1')) tg.hideKeyboard()
  } catch { /* старий клієнт */ }
}

export function installKeyboardAssist(): () => void {
  function onClick(e: MouseEvent) {
    const target = e.target
    if (!(target instanceof Element)) return
    if (target.closest(TEXT_ENTRY)) return
    if (target.closest(INTERACTIVE)) return

    const row = target.closest('.fr')
    if (row && !row.classList.contains('fr-tap')) {
      const fields = row.querySelectorAll(TEXT_ENTRY)
      if (fields.length === 1 && raisesKeyboard(fields[0])) {
        fields[0].focus({ preventScroll: true }) // чому без прокрутки — `onPress` у lib/viewport.ts
        placeCaretAtEnd(fields[0])
        return
      }
    }

    const active = document.activeElement
    if (raisesKeyboard(active)) closeKeyboard(active)
  }

  function onKeyDown(e: KeyboardEvent) {
    // `isComposing`: Enter підтверджує варіант у клавіатурі з підбором (японська, китайська), а не «готово».
    if (e.key !== 'Enter' || e.defaultPrevented || e.isComposing) return
    if (e.target instanceof HTMLInputElement && raisesKeyboard(e.target)) closeKeyboard(e.target)
  }

  // Підпис клавіші система читає в мить фокусу — ставимо його тут, а не в кожному з пʼятдесяти полів.
  function onFocusIn(e: FocusEvent) {
    const el = e.target
    if (el instanceof HTMLInputElement && raisesKeyboard(el) && !el.enterKeyHint) el.enterKeyHint = 'done'
  }

  document.addEventListener('click', onClick)
  document.addEventListener('keydown', onKeyDown)
  document.addEventListener('focusin', onFocusIn)
  return () => {
    document.removeEventListener('click', onClick)
    document.removeEventListener('keydown', onKeyDown)
    document.removeEventListener('focusin', onFocusIn)
  }
}
