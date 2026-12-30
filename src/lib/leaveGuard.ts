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
interface Entry { dirty: () => boolean; copy?: () => LeaveCopy; discard?: () => void }
// НАБІР, а не один «активний»: на одному екрані їх буває кілька — форма
// редагування і вкладений у неї список документів зі своїм гардом
// завантаження. Поки гард був один, той, що реєструвався останнім (документи,
// «не вантажимо»), мовчки вимикав гард форми — «Назад» знову губив правки.
const entries = new Set<Entry>()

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
    const entry: Entry = { dirty: () => whenRef.current, copy: () => copyRef.current() }
    entries.add(entry)
    return () => { entries.delete(entry) }
  }, [])
}

/**
 * `opts.forceDirty` — зміни, які людина не вводила в цьому відкритті, але вони
 * не збережені (відновлена чернетка). `opts.onDiscard` — свідомий вихід без
 * збереження: чернетку треба прибрати, інакше покинуте повернулось би знову.
 */
export function useLeaveGuard(values: unknown, enabled = true, opts: { forceDirty?: boolean; onDiscard?: () => void } = {}): void {
  const optsRef = useRef(opts)
  optsRef.current = opts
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
    const entry: Entry = {
      dirty: () => !!optsRef.current.forceDirty
        || (touched.current && baseline.current !== null && current.current !== baseline.current),
      discard: () => optsRef.current.onDiscard?.(),
    }
    entries.add(entry)
    return () => {
      for (const k of kinds) document.removeEventListener(k, touch, true)
      entries.delete(entry)
    }
  }, [enabled])
}

export function guardedLeave(proceed: () => void): void {
  const dirty = [...entries].filter((e) => e.dirty())
  if (dirty.length === 0) { proceed(); return }
  // Процес, що йде (завантаження), важливіший за незбережені поля: його слова — першими.
  const lead = dirty.find((e) => e.copy) ?? dirty[0]
  const copy = lead.copy?.() ?? {
    title: tr('Вийти без збереження?'),
    message: tr('Внесені зміни буде втрачено.'),
    confirmLabel: tr('Вийти'),
  }
  void confirmAction({ ...copy, destructive: true }).then((ok) => {
    if (!ok) return
    for (const e of dirty) e.discard?.()
    proceed()
  })
}
