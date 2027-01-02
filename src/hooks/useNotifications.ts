'use client'

import { useState, useCallback, useRef } from 'react'
import { supabase } from '@/lib/supabase'
import { humanizeDbError } from '@/lib/utils'
import { offlineGuard } from '@/lib/offline'
import { assertAffected } from '@/lib/dbWrite'
import { useAppStore, useAppSlice } from '@/store/appStore'
import type { Notification } from '@/types'
import { tr } from '@/lib/i18n'

/**
 * Список вантажать ДВОЄ: лічильник бейджа в `page.tsx` (на idle, тобто в непередбачуваний момент) і сам екран.
 * Обидва пишуть у стор увесь список, тож без захисту виграє той, хто відповів ОСТАННІМ: екран позначив усе
 * прочитаним, а за мить бейдж повернувся — доїхала відповідь на запит, випущений РАНІШЕ.
 *
 * Два правила, обидва модульні (переживають перемонтування):
 *  • старіша за вже показану відповідь викидається (`issued`/`shown`);
 *  • те, що людина вже зробила, накладається на БУДЬ-ЯКУ відповідь (`readIds`/`hiddenIds`). Доти мутація
 *    анулювала всі запити в дорозі, і разом зі старим станом губились нові рядки, які вони везли.
 */
let issued = 0
let shown = 0
const readIds = new Set<string>()
const hiddenIds = new Set<string>()

const withLocal = (rows: Notification[]): Notification[] => rows
  .filter((n) => !hiddenIds.has(n.id))
  .map((n) => (!n.is_read && readIds.has(n.id) ? { ...n, is_read: true } : n))

/** Сторінка списку; «Показати ще» додає ще одну. */
const PAGE = 50

/** Найновіші — першими; рівний час (пачка одного прогону) розводить id, інакше рядки стрибали б. */
const byNewest = (a: Notification, b: Notification) =>
  b.created_at.localeCompare(a.created_at) || b.id.localeCompare(a.id)

export function useNotifications() {
  const [loading, setLoading] = useState(false)
  const [error, setError] = useState<string | null>(null)
  const [hasMore, setHasMore] = useState(false)
  const limit = useRef(PAGE)
  const { setNotifications, notifications, showToast } = useAppSlice('setNotifications', 'notifications', 'showToast')
  const userId = useAppStore((s) => s.user?.id)

  // `silent` — для ФОНОВОГО оновлення бейджа (page.tsx: idle і повернення з фону).
  // Користувач нічого не робив, а стор тримає ОДИН тост: помилка фону
  // затирала тост «Скасувати» сусідньої дії. Стан помилки ставиться й так.
  const loadNotifications = useCallback(async (opts?: { silent?: boolean }): Promise<boolean> => {
    if (!userId) return false
    const ticket = ++issued
    setLoading(true)
    setError(null)
    try {
      const { data, error } = await supabase
        .from('notifications')
        .select('id,user_id,type,title,body,is_read,data,created_at')
        .eq('user_id', userId)
        .is('hidden_at', null)
        .order('created_at', { ascending: false })
        .order('id', { ascending: false })
        .limit(limit.current)

      if (error) throw error
      setHasMore((data ?? []).length >= limit.current)
      // Застарілий у дорозі — мовчки викидаємо: новіше вже на екрані.
      if (ticket < shown) return true
      shown = ticket
      setNotifications(withLocal((data || []) as Notification[]))
      return true
    } catch (e) {
      // Збій мусить мати СТАН, а не лише тост: порожній список без нього
      // читається як впевнена відповідь «сповіщень немає».
      setError(humanizeDbError(e))
      if (opts?.silent !== true) {
        showToast({ type: 'error', title: tr('Помилка'), subtitle: humanizeDbError(e) })
      }
      return false
    } finally {
      setLoading(false)
    }
  }, [userId, setNotifications, showToast])

  const loadMore = useCallback(async () => {
    limit.current += PAGE
    // Невдала догрузка не сміє лишити більший ліміт: «Показати ще» стояла б на місці й просила вже третю сторінку.
    if (!(await loadNotifications())) limit.current -= PAGE
  }, [loadNotifications])

  /**
   * Позначити прочитаним те, що людина ПОБАЧИЛА: рядки, показані зараз, і старші за них. Новіші, яких на екрані ще
   * немає, лишаються непрочитаними. Без тоста: це робить екран, а не людина, і наступне завантаження повторить.
   */
  const markSeen = useCallback(async () => {
    const seen = useAppStore.getState().notifications.filter((n) => !n.is_read)
    if (!userId || seen.length === 0) return
    const newest = seen.reduce((m, n) => (n.created_at > m ? n.created_at : m), seen[0].created_at)
    // rls-ok: похідний стан; відмова видна вже на наступному завантаженні, дані не втрачаються
    const { error } = await supabase.from('notifications')
      .update({ is_read: true }).eq('user_id', userId).eq('is_read', false).lte('created_at', newest)
    if (error) return
    seen.forEach((n) => readIds.add(n.id))
    setNotifications(withLocal(useAppStore.getState().notifications))
  }, [userId, setNotifications])

  /** Повернути рядки на екран: відмова сервера або «Скасувати». Лише ці — не знімок усього списку. */
  const restore = useCallback((rows: Notification[]) => {
    rows.forEach((n) => hiddenIds.delete(n.id))
    const now = useAppStore.getState().notifications
    const back = rows.filter((n) => !now.some((x) => x.id === n.id))
    setNotifications(withLocal([...now, ...back].sort(byNewest)))
  }, [setNotifications])

  /**
   * Прибрати одне нагадування (`target` — його рядки: про один строк бот пише кілька разів) або все, що
   * накопичилось (`target` — типи, `null` — усі).
   *
   * Рядок не видаляється, а ховається (`hidden_at`, 086): він же — позначка для планувальника, що це нагадування
   * вже надіслано. Поки рядок видаляли, те саме нагадування приходило вдруге того ж дня. Тому ж можливе
   * «Скасувати»: повертаємо рівно ту пачку, яку сховали, — за її часом.
   */
  const dismiss = useCallback(async (target: Notification[] | { types: string[] | null }) => {
    if (!userId || offlineGuard()) return
    const one = Array.isArray(target) ? target : null
    const types = Array.isArray(target) ? null : target.types
    const all = useAppStore.getState().notifications
    const rows = one ?? all.filter((n) => !types || types.includes(n.type))
    if (rows.length === 0) return
    const stamp = new Date().toISOString()
    rows.forEach((n) => hiddenIds.add(n.id))
    setNotifications(withLocal(all))
    try {
      // rls-ok: доказ є — `.select('id')` і assertAffected нижче; ланцюг лише збирається за умовами
      const base = supabase.from('notifications').update({ hidden_at: stamp, is_read: true })
        .eq('user_id', userId)
      // «Все» — це й рядки за межею завантажених, але не новіші за показані: їх людина ще не бачила. Уже сховані
      // не чіпаємо: «Скасувати» повертає за часом, і підняло б разом із ними видалене раніше.
      const scoped = one ? base.in('id', one.map((n) => n.id)) : base.is('hidden_at', null).lte('created_at', rows[0].created_at)
      const { data, error } = await (types ? scoped.in('type', types) : scoped).select('id')
      if (error) throw error
      assertAffected(data?.slice(0, 1), 1, tr('видалення сповіщення'))
      showToast({
        type: 'info',
        title: one ? tr('Сповіщення видалено') : tr('Сповіщення очищено'),
        actionLabel: tr('Скасувати'),
        onAction: () => {
          void (async () => {
            const { data: undone, error: undoError } = await supabase.from('notifications')
              .update({ hidden_at: null }).eq('user_id', userId).eq('hidden_at', stamp).select('id')
            if (undoError || !undone?.length) {
              showToast({ type: 'error', title: tr('Не вдалося повернути'), subtitle: undoError ? humanizeDbError(undoError) : undefined })
              return
            }
            restore(rows)
            if (undone.length > rows.length) void loadNotifications({ silent: true })
          })()
        },
      })
      // Сховали й те, чого на екрані не було, — «Показати ще» мусить знати, чи є що показувати.
      if (!one && hasMore) void loadNotifications({ silent: true })
    } catch (e) {
      restore(rows)
      showToast({ type: 'error', title: tr('Помилка'), subtitle: humanizeDbError(e) })
    }
  }, [userId, hasMore, setNotifications, showToast, restore, loadNotifications])

  const subscribeToNotifications = useCallback(() => {
    if (!userId) return () => {}
    const channel = supabase
      .channel('notifications_' + userId)
      .on(
        'postgres_changes',
        {
          event: 'INSERT',
          schema: 'public',
          table: 'notifications',
          filter: `user_id=eq.${userId}`,
        },
        (payload) => {
          const newNotif = payload.new as Notification
          const store = useAppStore.getState()
          const current = store.notifications
          // Дедуп за id: realtime-пуш може прийти, поки летить loadNotifications,
          // і тоді той самий рядок опинявся у списку двічі — React лаявся на
          // повторний key, а лічильник непрочитаних рахував його двічі.
          if (hiddenIds.has(newNotif.id) || current.some((n) => n.id === newNotif.id)) return
          store.setNotifications([newNotif, ...current])
        }
      )
      .subscribe((status) => {
        // Без цього колбека `CHANNEL_ERROR`/`TIMED_OUT`/`CLOSED` глушились
        // повністю: сокет падав, сповіщення переставали приходити, і жодного
        // сліду про це не було. Webview Telegram постійно йде у фон, тож це не
        // рідкісний випадок, а звичайний.
        if (status === 'CHANNEL_ERROR' || status === 'TIMED_OUT') {
          console.warn(tr('[notifications] realtime-канал відпав:'), status)
          // Рефетч замість мовчазної втрати: рядки, вставлені поки сокет був
          // мертвий, realtime уже не догнати — їх дістане звичайний запит.
          //
          // РИЗИК, НАЗВАНИЙ І НЕ ЗАКРИТИЙ: supabase-js перепідключає канал сам
          // і без кінця, тож клієнт, у якого сокет не встає, може крутити
          // «падіння → запит → падіння». Обмежити це легко (рефетч лише після
          // втрати ЖИВОГО каналу + підлога по часу), але звідси цикл ПЕРЕВІРИТИ
          // НЕМОЖЛИВО: у харнесі вебсокета немає, і гілка не виконується
          // жодного разу. Спроба «полагодити наосліп» тут уже відкочена — ціна
          // в неї реальна (пропущені рядки у вікні підлоги), а доказ
          // відсутній. Рішення — за заміром на живому клієнті.
          // Тихо: це робить канал, а не людина, і офлайн він падає раз за разом.
          void loadNotifications({ silent: true })
        }
      })

    return () => {
      supabase.removeChannel(channel)
    }
  }, [userId, loadNotifications])

  return { loading, error, hasMore, notifications, loadNotifications, loadMore, markSeen, dismiss, subscribeToNotifications }
}
