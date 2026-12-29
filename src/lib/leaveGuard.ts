'use client'

import { useEffect, useRef } from 'react'
import { confirmAction } from '@/lib/confirm'
import { tr } from '@/lib/i18n'

/**
 * «Назад» посеред форми НЕ губить введене мовчки.
 *
 * `useClosingConfirmation` питає лише перед закриттям усього Mini App. А кнопка
 * «Назад» (шапка й нативна Telegram) просто знімала екран: десять правлених
 * полів обʼєкта, орендар, сума платежу чи текст відгуку зникали від одного
 * випадкового дотику, без жодного сліду. Чернетку має лише створення обʼєкта.
 *
 * «Змінено» = значення відрізняються від тих, що були до ПЕРШОЇ дії людини в
 * тілі екрана. Доти знімок іде за значеннями: префіл з кешу, а потім свіжий
 * рядок із мережі — це не зміни, і питати про них було б брехнею. Після першого
 * введення чи тапу знімок завмирає, тож повернене назад значення знову чисте.
 *
 * Питає лише ВИХІД, ініційований людиною (`guardedLeave` у шапці й у
 * BackButton). Програмний `back()` після успішного збереження йде повз — інакше
 * збережена форма питала б «вийти без збереження?». Гард — `leave-guard.spec.ts`.
 */
interface LeaveCopy { title: string; message: string; confirmLabel: string }
let active: { dirty: () => boolean; copy?: () => LeaveCopy } | null = null

/**
 * Те саме питання для ПРОЦЕСУ, а не для введеного: поки `when` істинне (напр.
 * йде завантаження), вихід спершу питає своїми словами.
 */
export function useLeaveConfirm(when: boolean, copy: () => LeaveCopy): void {
  const whenRef = useRef(when)
  whenRef.current = when
  const copyRef = useRef(copy)
  copyRef.current = copy
  useEffect(() => {
    const entry = { dirty: () => whenRef.current, copy: () => copyRef.current() }
    active = entry
    return () => { if (active === entry) active = null }
  }, [])
}

export function useLeaveGuard(values: unknown, enabled = true): void {
  const baseline = useRef<string | null>(null)
  const touched = useRef(false)
  const current = useRef('')
  const serialized = JSON.stringify(values)
  current.current = serialized

  useEffect(() => {
    if (!touched.current) baseline.current = serialized
  })

  useEffect(() => {
    if (!enabled) return
    const touch = (e: Event) => {
      // `.scr`, а не `.body`: сканер QR і вибір ролі будують лейаут без `.body`.
      if ((e.target as Element | null)?.closest?.('.scr')) touched.current = true
    }
    // `drop` — файл, перетягнутий у зону імпорту чи фото, не дає ні кліку, ні input.
    const kinds = ['input', 'click', 'drop'] as const
    for (const k of kinds) document.addEventListener(k, touch, true)
    const entry = { dirty: () => touched.current && baseline.current !== null && current.current !== baseline.current }
    active = entry
    return () => {
      for (const k of kinds) document.removeEventListener(k, touch, true)
      if (active === entry) active = null
    }
  }, [enabled])
}

export function guardedLeave(proceed: () => void): void {
  if (!active?.dirty()) { proceed(); return }
  const copy = active.copy?.() ?? {
    title: tr('Вийти без збереження?'),
    message: tr('Внесені зміни буде втрачено.'),
    confirmLabel: tr('Вийти'),
  }
  void confirmAction({ ...copy, destructive: true }).then((ok) => { if (ok) proceed() })
}
