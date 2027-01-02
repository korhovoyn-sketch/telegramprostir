'use client'

import { useCallback, useState } from 'react'
import { useAppStore } from '@/store/appStore'

/**
 * Один похідний блок екрана сповіщень (платежі, договори, перегляди).
 *
 * `settled` — перша відповідь є, хоч би яка: доки її немає, екран не знає, скільки місця потрібно блоку, і
 * поява блоків по одному зсувала список під пальцем. `failed` — відповіді НЕ БУЛО: доти збій мовчки ставав
 * порожнім блоком, і поруч із ним екран упевнено казав «Немає сповіщень».
 *
 * Кеш — у памʼяті сеансу, ключований користувачем: повторний вхід на вкладку малює блоки одразу.
 */
const cache = new Map<string, unknown[]>()

/** `fetchRows` — функція рівня модуля (стабільна); на збої мусить КИНУТИ, а не повернути порожнечу. */
export function useFeed<T>(name: string, fetchRows: (userId: string) => Promise<T[]>) {
  const userId = useAppStore((s) => s.user?.id)
  const key = `${name}:${userId}`
  const [items, setItems] = useState<T[]>(() => (cache.get(key) as T[] | undefined) ?? [])
  const [settled, setSettled] = useState(() => cache.has(key))
  const [failed, setFailed] = useState(false)

  const load = useCallback(async () => {
    if (!userId) return
    try {
      const rows = await fetchRows(userId)
      cache.set(key, rows)
      setItems(rows)
      setFailed(false)
    } catch {
      setFailed(true)
    } finally {
      setSettled(true)
    }
  }, [userId, key, fetchRows])

  return { items, settled, failed, load }
}
