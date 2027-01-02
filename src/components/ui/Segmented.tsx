'use client'

import { useCallback, useEffect, useLayoutEffect, useRef, type ReactNode } from 'react'
import { hapticSelection } from '@/lib/telegram'

export interface SegmentedOption<T extends string> {
  value: T
  label: string
  icon?: ReactNode
  /** Скільки всередині; без дужок — з ними чотири фільтри великої бази не вміщались на 360px. */
  count?: number
  /** Лише іконка: підпис лишається для читалки. */
  iconOnly?: boolean
}

interface SegmentedProps<T extends string> {
  options: readonly SegmentedOption<T>[]
  /** Немає серед варіантів — не вибрано жодного. */
  value: T | null
  onChange: (value: T) => void
  /** Про що вибір — для читалки. */
  label: string
  disabled?: boolean
  /** Один із взаємовиключних варіантів налаштування (radiogroup), а не фільтр вигляду. */
  radio?: boolean
  /** Окремий рядок: на всю ширину, сам бере поле й проміжок під собою. */
  bar?: boolean
}

/**
 * Єдиний перемикач застосунку: низька пігулка (рішення власника 12/2026). Доти їх було чотири розмітки з трьома
 * висотами (38 / 44 / 48px). Сам у рядку (`bar`, `.fr-stack`) — на всю ширину, краями з картками під ним: коротша
 * смуга читалась як обірвана. Поруч із підписом чи кнопкою — завширшки з власні підписи.
 *
 * Підсвітка — один шар на всю пігулку, обрізаний `clip-path` під вибраний варіант: так вона ПЕРЕЇЖДЖАЄ між
 * варіантами різної ширини без перерозкладки й без спотворення кутів, яке дав би `scaleX`.
 */
export default function Segmented<T extends string>({ options, value, onChange, label, disabled, radio, bar }: SegmentedProps<T>) {
  const box = useRef<HTMLDivElement>(null)
  const thumb = useRef<HTMLElement>(null)
  const placed = useRef('')

  const place = useCallback((glide: boolean) => {
    const el = thumb.current
    if (!el) return
    const buttons = [...(box.current?.querySelectorAll<HTMLElement>('.seg-b') ?? [])]
    const on = buttons.findIndex((b) => b.classList.contains('on'))
    // Дробові ширини, а не `offsetWidth`: той округлює, і підсвітка стояла повз на піксель. І не
    // `getBoundingClientRect`: кнопка під пальцем саме стиснута натиском.
    const widths = buttons.map((b) => parseFloat(getComputedStyle(b).width) || 0)
    const sum = (part: number[]) => part.reduce((a, b) => a + b, 0)
    const clip = on < 0 ? '' : `inset(0 ${sum(widths.slice(on + 1))}px 0 ${sum(widths.slice(0, on))}px round 999px)`
    el.classList.toggle('none', on < 0)
    // Місце те саме — не чіпати: зняти `glide` посеред руху означало б обірвати його.
    if (clip === placed.current) return
    el.classList.toggle('glide', glide && placed.current !== '')
    el.style.clipPath = clip
    placed.current = clip
  }, [])

  const shown = options.map((o) => `${o.label}${o.count ?? ''}`).join('|')
  useLayoutEffect(() => { place(true) }, [place, value, shown])

  // Ширина міняється й без нас: шрифт доїхав, екран повернули. Тоді підсвітка стає на місце одразу, без руху.
  // Стежити треба й за кнопками: смуга на всю ширину лишається тією самою, а вони всередині перерозподіляються —
  // доїхав шрифт чи (зі «зменшенням руху») вони ще розтягуються на перших кадрах.
  useEffect(() => {
    const el = box.current
    if (!el || typeof ResizeObserver === 'undefined') return
    const ro = new ResizeObserver(() => place(false))
    ro.observe(el)
    el.querySelectorAll('.seg-b').forEach((b) => ro.observe(b))
    return () => ro.disconnect()
  }, [place, shown])

  const seg = (
    <div ref={box} className="seg" role={radio ? 'radiogroup' : 'group'} aria-label={label}>
      <i ref={thumb} className="seg-thumb none" aria-hidden="true" />
      {options.map((o) => {
        const on = o.value === value
        return (
          <button
            key={o.value}
            type="button"
            className={`seg-b${on ? ' on' : ''}${o.iconOnly ? ' ic' : ''}`}
            {...(radio ? { role: 'radio', 'aria-checked': on } : { 'aria-pressed': on })}
            aria-label={o.iconOnly ? o.label : undefined}
            disabled={disabled}
            onClick={() => { if (!on) hapticSelection(); onChange(o.value) }}
          >
            {o.icon}{!o.iconOnly && o.label}{o.count !== undefined && <>{' '}<span className="seg-n">{o.count}</span></>}
          </button>
        )
      })}
    </div>
  )
  return bar ? <div className="seg-bar">{seg}</div> : seg
}
