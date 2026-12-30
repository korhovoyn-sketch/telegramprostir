import { supabase, msSinceRest } from '@/lib/supabase'

/**
 * Тримати зʼєднання PostgREST із базою теплими, поки застосунок відкритий.
 *
 * ЗАМІРЯНО на проді (логи Supabase, 30.12.2026, 243 запити за добу): у робочій сесії запит іде
 * 40–300 мс, а перша пачка після паузи 30+ с — 1.5–3.7 с на КОЖЕН запит, після довгого простою —
 * 5–8 с. Повільний не запит, а нове зʼєднання: PostgREST закриває простійні зʼєднання за ~30 с, а
 * відкрити нове на цьому інстансі коштує 2–3 с. Саме це власник бачив як «лагає»: «Зберегти» на
 * 3.7 с (PATCH сам по собі — 70 мс), далі екран обʼєкта ще 3 с. Тайм-аут простою на хостингу не
 * налаштовується, тож тримаємо зʼєднання самі: коли запитів не було WARM_AFTER_MS, шлемо кілька
 * найлегших (HEAD, без тіла) ПАРАЛЕЛЬНО — один запит гріє одне зʼєднання, а екран зазвичай
 * вантажиться кількома запитами одразу. Лише коли застосунок на екрані й є мережа.
 */
const WARM_AFTER_MS = 20_000
const TICK_MS = 5_000

export function installKeepWarm(userId: string): () => void {
  if (typeof window === 'undefined') return () => {}
  let inFlight = false
  const warm = () => {
    if (inFlight || document.visibilityState !== 'visible' || !navigator.onLine) return
    if (msSinceRest() < WARM_AFTER_MS) return
    inFlight = true
    Promise.allSettled([
      supabase.from('users').select('id', { head: true }).eq('id', userId),
      supabase.from('databases').select('id', { head: true }).eq('owner_id', userId).limit(1),
      supabase.from('notifications').select('id', { head: true }).eq('user_id', userId).limit(1),
      supabase.from('property_folders').select('id', { head: true }).eq('owner_id', userId).limit(1),
    ]).finally(() => { inFlight = false })
  }
  const timer = window.setInterval(warm, TICK_MS)
  const onVisible = () => { if (document.visibilityState === 'visible') warm() }
  document.addEventListener('visibilitychange', onVisible)
  return () => {
    clearInterval(timer)
    document.removeEventListener('visibilitychange', onVisible)
  }
}
