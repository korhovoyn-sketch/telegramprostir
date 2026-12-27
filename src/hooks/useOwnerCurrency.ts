'use client'

import { useEffect, useState } from 'react'
import { supabase } from '@/lib/supabase'
import { useAppStore } from '@/store/appStore'

/**
 * ВАЛЮТА ВЛАСНИКА БАЗИ — у ній записані всі суми цієї бази.
 *
 * Суми форматувались валютою ГЛЯДАЧА (`user.currency`), і для будь-кого, крім
 * власника, це хибні гроші: рієлтор бачив оренду доларового власника як
 * «₴2 160», гість — свої платежі в чужій валюті, а редактор команди ВВОДИВ
 * ставку під своїм символом у базу, що рахує в іншій — тобто хибна валюта
 * потрапляла в дані. Чужий рядок `users` RLS не віддає, тож валюту дає сервер
 * (080, `get_db_currency`) — лише тому, хто цю базу і так бачить.
 *
 * Своя база — своя валюта без запиту. `known` — валюта, яку викликач уже знає
 * (база рієлтора отримує її з превʼю за токеном). Без 080 виклик падає, і хук
 * віддає валюту глядача — як було до фікса, не гірше.
 */
const cache = new Map<string, string>()
// Запит у польоті — спільний: рядки однієї бази в списку інакше пішли б
// однаковими паралельними запитами ще до того, як кеш наповниться.
const inflight = new Map<string, Promise<string | null>>()

function fetchCurrency(key: string, dbId: string): Promise<string | null> {
  let p = inflight.get(key)
  if (!p) {
    p = Promise.resolve(supabase.rpc('get_db_currency', { p_db_id: dbId })).then(({ data, error }) => {
      inflight.delete(key)
      if (error || typeof data !== 'string' || !data) return null
      cache.set(key, data)
      return data
    }, () => { inflight.delete(key); return null })
    inflight.set(key, p)
  }
  return p
}

export function useOwnerCurrency(dbId?: string | null, ownerId?: string | null, known?: string): string | undefined {
  const myId = useAppStore((s) => s.user?.id)
  const mine = useAppStore((s) => s.user?.currency)
  const own = !dbId || (!!ownerId && ownerId === myId)
  const key = `${myId}:${dbId}`
  const [fetched, setFetched] = useState<string | undefined>(() => cache.get(key))

  useEffect(() => {
    if (own || known || !dbId || !myId) return
    const hit = cache.get(key)
    if (hit) { setFetched(hit); return }
    let stale = false
    void fetchCurrency(key, dbId).then((c) => { if (c && !stale) setFetched(c) })
    return () => { stale = true }
  }, [own, known, dbId, myId, key])

  if (own) return mine
  return known ?? fetched ?? mine
}
