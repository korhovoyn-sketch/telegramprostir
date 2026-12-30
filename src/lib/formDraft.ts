'use client'

import { useEffect, useRef, useState } from 'react'
import { lsRemove } from '@/lib/localState'

/**
 * ЧЕРНЕТКА ФОРМИ, ЩО ПЕРЕЖИВАЄ ВИВАНТАЖЕННЯ ЗАСТОСУНКУ.
 *
 * `useClosingConfirmation` питає перед свайпом униз, а «Назад» — `useLeaveGuard`.
 * Але Telegram (і сама ОС) вивантажує фоновий вебвʼю без жодного питання:
 * переключився на дзвінок, на камеру, і через хвилину правки обʼєкта, орендар
 * чи текст відгуку зникли. Чернетка досі була лише в СТВОРЕННІ обʼєкта.
 *
 * `base` — версія серверного рядка (`updated_at`), з якого форму заповнено.
 * Чернетка відновлюється ЛИШЕ на тій самій версії: якщо рядок за цей час
 * змінили (інший пристрій, редактор команди), старі правки перезаписали б
 * новіші дані — така чернетка тихо відкидається.
 *
 * Ключ — `draft_v1:…`: його прибирає вихід з акаунта (`localState`).
 * Гард — `form-drafts.spec.ts`.
 */
export function useFormDraft<T>(opts: {
  /** Ідентифікатор без префікса (`${uid}:rent:${id}`); `draft_v1:` додає хук. */
  id: string | null
  values: T
  apply: (v: T) => void
  /** Префіл завершено: до цього моменту знімати «вихідні» значення не можна. */
  ready: boolean
  base?: string | null
}): { restored: boolean; discard: () => void; clear: () => void } {
  const { id, values, apply, ready, base = null } = opts
  const draftKey = id ? `draft_v1:${id}` : null
  const [restored, setRestored] = useState(false)
  // «Вихідні» значення = те, що стояло до ПЕРШОЇ дії людини в екрані (та сама
  // модель, що в `useLeaveGuard`). Знімати їх у момент `ready` не можна: форма
  // відкривається з кешу, свіжий рядок доїжджає пізніше, а людина вже друкує —
  // і набране ставало «вихідним», тобто чернетка вважала, що змін немає.
  const original = useRef<string | null>(null)
  const touched = useRef(false)
  const done = useRef(false)
  const applyRef = useRef(apply)
  applyRef.current = apply
  const serialized = JSON.stringify(values)
  if (!touched.current) original.current = serialized

  useEffect(() => {
    const touch = (e: Event) => { if ((e.target as Element | null)?.closest?.('.scr')) touched.current = true }
    const kinds = ['input', 'click', 'drop'] as const
    for (const k of kinds) document.addEventListener(k, touch, true)
    return () => { for (const k of kinds) document.removeEventListener(k, touch, true) }
  }, [])

  useEffect(() => {
    if (!ready || !draftKey || done.current) return
    done.current = true
    // Людина вже почала друкувати поверх свіжого рядка — її введення важливіше
    // за минулу чернетку; та перезапишеться новою.
    if (touched.current) return
    try {
      const raw = localStorage.getItem(draftKey)
      if (!raw) return
      const d = JSON.parse(raw) as { base: string | null; values: T }
      if (d?.base !== base || JSON.stringify(d.values) === serialized) { localStorage.removeItem(draftKey); return }
      touched.current = true
      applyRef.current(d.values)
      setRestored(true)
    } catch { /* зіпсована чернетка — ігноруємо */ }
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [ready, draftKey])

  const stopped = useRef(false)
  const write = useRef(() => {})
  write.current = () => {
    if (!draftKey || !touched.current || original.current === null || stopped.current) return
    try {
      if (serialized === original.current) localStorage.removeItem(draftKey)
      else localStorage.setItem(draftKey, JSON.stringify({ base, values: JSON.parse(serialized) as T }))
    } catch { /* квота — best-effort */ }
  }
  useEffect(() => {
    const t = setTimeout(() => write.current(), 600)
    return () => clearTimeout(t)
  }, [draftKey, serialized, base])
  // Згортання — останній шанс: вивантажують саме фоновий вебвʼю, і 600 мс
  // дебаунсу після останнього символу інакше губились би.
  useEffect(() => {
    const onHide = () => { if (document.visibilityState === 'hidden') write.current() }
    document.addEventListener('visibilitychange', onHide)
    window.addEventListener('pagehide', onHide)
    return () => {
      document.removeEventListener('visibilitychange', onHide)
      window.removeEventListener('pagehide', onHide)
    }
  }, [])

  /** Після УСПІШНОГО збереження: прибрати й більше не писати (екран ще живий кадр-другий). */
  const clear = () => { stopped.current = true; if (draftKey) lsRemove(draftKey); setRestored(false) }
  /** «Скасувати зміни» / вихід без збереження: прибрати і повернути серверні значення. */
  const discard = () => {
    if (draftKey) lsRemove(draftKey)
    setRestored(false)
    if (original.current !== null) applyRef.current(JSON.parse(original.current) as T)
  }
  return { restored, discard, clear }
}
