'use client'

import { useLayoutEffect, useRef } from 'react'
import { tr, locale } from '@/lib/i18n'

type Props = {
  value: string
  onChange: (v: string) => void
  maxLength: number
  placeholder?: string
  ariaLabel: string
  minRows?: number
}

/** Лічильник зʼявляється, коли до межі лишається менше пʼятої частини. */
const COUNTER_FROM = 0.8

/**
 * Багаторядкове поле, що росте разом із текстом.
 *
 * Фіксовані 4 рядки на сторінці, яка сама прокручується, давали вкладений скрол:
 * довгий опис доводилось гортати всередині коробки 96px. Росте до стелі
 * `max-height` з CSS (≈40% екрана), далі прокручується саме поле — так каретка
 * лишається видимою, а поле не виїжджає під клавіатуру цілком.
 *
 * Лічильник — бо `maxLength` обрізає вставлений текст МОВЧКИ: людина вставляла
 * 2 500 символів, бачила початок і не знала, що кінець не потрапив.
 */
export default function AutoTextarea({ value, onChange, maxLength, placeholder, ariaLabel, minRows = 4 }: Props) {
  const ref = useRef<HTMLTextAreaElement>(null)

  // Висота з `scrollHeight` — WebKit не знає `field-sizing: content`, а в
  // Telegram на iOS працює саме він. Скидання в `auto` перед заміром потрібне,
  // інакше поле вміє лише рости, а після видалення тексту лишається високим.
  // Прокрутку екрана повертаємо самі: на мить заміру сторінка коротшає, і внизу форми рушій зрізав
  // `scrollTop` — екран стрибав на 120px від КОЖНОЇ літери в довгому описі.
  useLayoutEffect(() => {
    const el = ref.current
    if (!el) return
    const page = el.closest<HTMLElement>('.body')
    const top = page?.scrollTop ?? 0
    el.style.height = 'auto'
    el.style.height = `${el.scrollHeight}px`
    if (page && page.scrollTop !== top) page.scrollTop = top
  }, [value])

  const near = value.length >= maxLength * COUNTER_FROM
  return (
    <>
      <textarea
        ref={ref}
        className="fr-textarea auto-ta"
        value={value}
        onChange={(e) => onChange(e.target.value)}
        maxLength={maxLength}
        placeholder={placeholder}
        aria-label={ariaLabel}
        rows={minRows}
      />
      {near && (
        <div className={`ta-count${value.length >= maxLength ? ' full' : ''}`} aria-live="polite">
          {tr('{0} з {1}', value.length.toLocaleString(locale()), maxLength.toLocaleString(locale()))}
        </div>
      )}
    </>
  )
}
