'use client'

import { useEffect, useRef } from 'react'
import { supabase, USER_COLUMNS } from '@/lib/supabase'
import { homeScreenFor } from '@/lib/roles'
import { useAppStore } from '@/store/appStore'
import { hapticNotify, parseStartParam } from '@/lib/telegram'
import type { ScreenName, User } from '@/types'
import { tr } from '@/lib/i18n'
import { lsGet, lsRemove } from '@/lib/localState'

export function useDeepLink() {
  const user = useAppStore((s) => s.user)
  const navigate = useAppStore((s) => s.navigate)
  const showToast = useAppStore((s) => s.showToast)
  const handled = useRef(false)

  useEffect(() => {
    if (!user || handled.current) return

    const startParam = window.Telegram?.WebApp?.initDataUnsafe?.start_param
      ?? lsGet('ps_guest_join_token') ?? undefined
    if (!startParam) return

    handled.current = true

    async function process() {
      // Capture user at hook execution time — prevents race condition if store clears user
      const currentUser = useAppStore.getState().user
      if (!currentUser) {
        console.warn('[useDeepLink] User cleared before deep link processed')
        return
      }
      const role = currentUser.role
      const homeScreen: ScreenName = homeScreenFor(role)

      function navigateFallback() {
        const { screen } = useAppStore.getState()
        if (screen === 'splash' || screen === 'welcome' || screen === 'role-select') {
          useAppStore.getState().navigateRoot(homeScreen)
        }
      }

      try {
        const parsed = parseStartParam(startParam)
        if (!parsed) {
          navigateFallback()
          return
        }

        // ── notif_open — кнопка під нагадуванням бота (send-reminders) ───────
        if (parsed.kind === 'notif') {
          useAppStore.getState().navigateRoot(homeScreen)
          navigate('notifications')
          return
        }

        // ── guest_<invite_token> — guest invite link ────────────────────────
        if (parsed.kind === 'guest') {
          // Consume the stored token up front: whether the claim succeeds or the
          // link is already claimed/revoked, replaying it on every app launch
          // would show the same error toast forever.
          lsRemove('ps_guest_join_token')
          const token = parsed.token
          const { data, error } = await supabase.rpc('claim_guest_link', { p_token: token })
          // claim_guest_link returns either {property_id, db_id} on success or
          // {error: 'revoked'|'already_claimed'|...} on failure — never both keys
          // together, so the guard must accept either shape, not just the success one.
          const result = (data && typeof data === 'object' && ('property_id' in data || 'error' in data)) ? data as { property_id?: string; db_id?: string; error?: string } : null

          if (error || !result || result.error) {
            const msg = result?.error === 'revoked' ? tr('Запрошення відкликано власником')
              : result?.error === 'already_claimed' ? tr('Це запрошення вже використано')
              : result?.error === 'cannot_claim_own_link' ? tr('Не можна прийняти власне запрошення')
              : tr('Запрошення не знайдено або недійсне')
            showToast({ type: 'error', title: tr('Помилка доступу'), subtitle: msg })
            navigateFallback()
            return
          }

          // Refresh user in store — claim_guest_link may have set role='guest' in DB
          const { data: freshUser } = await supabase
            .from('users')
            .select(USER_COLUMNS)
            .eq('id', currentUser.id)
            .single()
          if (freshUser) useAppStore.getState().setUser(freshUser as User)

          hapticNotify('success')
          showToast({ type: 'success', title: tr('Доступ отримано! 🎉') })
          useAppStore.getState().navigateRoot('guest-home')
          if (result.property_id) {
            navigate('property-detail', { propertyId: result.property_id, dbId: result.db_id ?? undefined })
          } else if (result.db_id) {
            navigate('db-objects', { dbId: result.db_id })
          }
          return
        }

        // ── team_<invite_token> — team member (editor) invite ───────────────
        if (parsed.kind === 'team') {
          const token = parsed.token
          const { data, error } = await supabase.rpc('claim_team_invite', { p_token: token })
          // claim_team_invite повертає {db_id} при успіху або {error: 'revoked'|
          // 'already_claimed'|'not_found'|'cannot_claim_own_link'} — ніколи обидва
          // ключі разом (той самий контракт, що й claim_guest_link).
          const result = (data && typeof data === 'object' && ('db_id' in data || 'error' in data)) ? data as { db_id?: string; error?: string } : null

          if (error || !result || result.error) {
            const msg = result?.error === 'revoked' ? tr('Запрошення відкликано власником')
              : result?.error === 'already_claimed' ? tr('Це запрошення вже використано')
              : result?.error === 'cannot_claim_own_link' ? tr('Це ваша власна база')
              : tr('Запрошення не знайдено або недійсне')
            showToast({ type: 'error', title: tr('Помилка доступу'), subtitle: msg })
            navigateFallback()
            return
          }

          hapticNotify('success')
          // Прозорість саме ТУТ, а не на екрані команди: той екран owner-only
          // (`db.owner_id === user?.id`), тобто редактор його не бачить ніколи.
          // Момент клейму — єдина точка, де людина читає повідомлення саме про
          // своє членство, і єдина, де це ще її вибір. Обидва сліди названо:
          // зміни підписуються в журналі бази (073, бачить уся команда),
          // перегляди — лише власнику (063).
          showToast({
            type: 'success',
            title: tr('Ви в команді! 🎉'),
            subtitle: tr('Редагування доступне. Ваші зміни підписуються імʼям у журналі бази, а перегляди бачить власник.'),
          })
          // Членство кладемо в стор ОДРАЗУ: `navigateRoot` + `navigate` йдуть в
          // одному тіку, тож список баз (єдиний, хто наповнює `memberDbIds`)
          // не встигає змонтуватись — і редактор, щойно почувши «Редагування
          // доступне», бачив екран без жодної кнопки редагування.
          if (result.db_id) {
            const st = useAppStore.getState()
            if (!st.memberDbIds.includes(result.db_id)) st.setMemberDbIds([...st.memberDbIds, result.db_id])
          }
          useAppStore.getState().navigateRoot('db-list')
          if (result.db_id) {
            navigate('db-objects', { dbId: result.db_id })
          }
          return
        }

        // ── prop_<share_token> — property share link ────────────────────────
        // Lookup via SECURITY DEFINER RPC — ЛИШЕ share_token (24-char hex).
        // Легасі-гілку «UUID замість токена» прибрала 059: UUID не секрет
        // (`get_public_db_preview` віддає `property_id` кожного обʼєкта бази),
        // тож приймати його як ключ доступу — це правило 2 чеклісту §5 навпаки.
        if (parsed.kind === 'prop') {
          const token = parsed.token
          const { data: rows, error: rpcErr } = await supabase
            .rpc('lookup_shared_property', { p_token: token })
          if (rpcErr) throw rpcErr
          const prop = (Array.isArray(rows) && rows[0] && typeof rows[0] === 'object' && 'id' in rows[0]) ? rows[0] as { id: string; db_id: string } : null

          if (!prop) {
            showToast({ type: 'error', title: tr('Обʼєкт не знайдено'), subtitle: tr('Посилання недійсне або обʼєкт видалено') })
            navigateFallback()
            return
          }

          // Картка обʼєкта — лише для тих, кому RLS його ВІДДАЄ (власник,
          // редактор, підписаний рієлтор, гість). `prop_` же веде з головної
          // кнопки публічної /v, тобто найчастіше його відкриває СТОРОННІЙ — і
          // отримував «Обʼєкт не знайдено» замість оголошення, яке щойно бачив.
          // Йому — те саме оголошення, авторизоване токеном (прецедент `col_`).
          // Збій перевірки веде туди ж: токенний перегляд працює для всіх.
          // Рієлтор бачить обʼєкт лише через представлення без орендаря (082).
          const [{ data: own }, { data: asRealtor }] = await Promise.all([
            supabase.from('properties').select('id').eq('id', prop.id).maybeSingle(),
            supabase.from('properties_realtor').select('id').eq('id', prop.id).maybeSingle(),
          ])
          const visible = own ?? asRealtor
          useAppStore.getState().navigateRoot(homeScreen)
          if (visible) navigate('property-detail', { propertyId: prop.id, dbId: prop.db_id })
          else navigate('shared-collection', { propToken: token })
          return
        }

        // ── col_<share_token> — collection share link ───────────────────────
        if (parsed.kind === 'col') {
          const token = parsed.token
          const { data: rows, error: rpcErr } = await supabase
            .rpc('lookup_shared_collection', { p_token: token })
          if (rpcErr) throw rpcErr
          const col = (Array.isArray(rows) && rows[0] && typeof rows[0] === 'object' && 'id' in rows[0]) ? rows[0] as { id: string; realtor_id: string } : null

          if (!col) {
            showToast({ type: 'error', title: tr('Підбірку не знайдено'), subtitle: tr('Посилання недійсне або підбірку видалено') })
            navigateFallback()
            return
          }

          const collectionId = col.id
          if (col.realtor_id === currentUser.id) {
            // Current user owns this collection — open it directly
            useAppStore.getState().navigateRoot(homeScreen)
            navigate('collections', { collectionId })
          } else {
            // Another user's collection — show read-only view
            useAppStore.getState().navigateRoot(homeScreen)
            // Токен їде РАЗОМ з id: перегляд авторизується ним, а не самим
            // UUID — інакше ротація посилання нікого не відрізає (IDOR, 049).
            navigate('shared-collection', { collectionId, colToken: token })
          }
          return
        }

        // ── db_<shareToken> — database share link ────────────────────────────
        // parseStartParam only yields known kinds, so anything not handled above
        // is 'db' — no redundant prefix re-check needed.
        lsRemove('ps_guest_join_token')
        const token = parsed.token

        if (!useAppStore.getState().isOnline) {
          showToast({ type: 'error', title: tr('Немає інтернету'), subtitle: tr('Підключення до бази недоступне офлайн') })
          navigateFallback()
          return
        }

        // Token-validated SECURITY DEFINER RPC: checks token + expiry and creates
        // the subscription server-side (clients can't INSERT subscriptions — 036).
        const { data: rows, error: dbErr } = await supabase
          .rpc('subscribe_to_shared_db', { p_token: token })
        if (dbErr) {
          showToast({ type: 'error', title: tr('Помилка запиту'), subtitle: tr('Не вдалося перевірити посилання') })
          navigateFallback()
          return
        }
        const sub = (Array.isArray(rows) && rows[0] && typeof rows[0] === 'object') ? rows[0] as { db_id: string | null; db_name: string | null; error: string | null } : null

        if (!sub || sub.error === 'not_found') {
          // 036 filters expired tokens server-side — "not found" covers both cases
          showToast({ type: 'error', title: tr('Базу не знайдено'), subtitle: tr('Посилання невірне або застаріло') })
          navigateFallback()
          return
        }

        // Owner tapped their own share link — reset history to db-list then open objects
        if (sub.error === 'own_db' && sub.db_id) {
          useAppStore.getState().navigateRoot('db-list')
          navigate('db-objects', { dbId: sub.db_id })
          return
        }

        if (sub.error || !sub.db_id) {
          showToast({ type: 'error', title: tr('Помилка підписки'), subtitle: tr('Спробуйте ще раз') })
          navigateFallback()
          return
        }

        // subscribe_to_shared_db may have normalised a default-owner (who never
        // created a database) to 'realtor' server-side — re-fetch so the store's
        // role matches the realtor-dashboard home we're about to land on. Best
        // effort: a failed refresh must not abort the (already succeeded)
        // subscription flow, so swallow its error instead of hitting the catch.
        try {
          const { data: freshUser } = await supabase
            .from('users')
            .select(USER_COLUMNS)
            .eq('id', currentUser.id)
            .single()
          if (freshUser) useAppStore.getState().setUser(freshUser as User)
        } catch { /* role refresh is best-effort */ }

        hapticNotify('success')
        showToast({ type: 'success', title: tr('Базу підключено! 🎉') })
        useAppStore.getState().navigateRoot('realtor-dashboard')
        navigate('realtor-database', { dbId: sub.db_id })
      } catch (e) {
        console.error('[useDeepLink]', e)
        navigateFallback()
      }
    }

    process()
  // user-dep-ok: перезапуск на свіжому профілі тут потрібен (обробник читає роль), а повтор гасить `handled`
  }, [user]) // eslint-disable-line react-hooks/exhaustive-deps
}
