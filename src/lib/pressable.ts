import type { KeyboardEvent } from 'react'

/**
 * Клавіатурна активація для клікабельного НЕ-<button> (картка з власними
 * кнопками всередині, де кнопка в кнопці була б невалідною розміткою).
 * Разом із `role` і `tabIndex={0}` робить елемент досяжним з клавіатури
 * (Telegram Desktop) і названим для читалки.
 *
 * `target === currentTarget`: Enter на вкладеній кнопці («⋯», «Поділитись»)
 * спливає сюди ж — без перевірки він відкривав би ще й саму картку.
 */
export function onActivateKey(activate: () => void) {
  return (e: KeyboardEvent<HTMLElement>) => {
    if (e.target !== e.currentTarget) return
    if (e.key === 'Enter' || e.key === ' ') {
      e.preventDefault()
      activate()
    }
  }
}
