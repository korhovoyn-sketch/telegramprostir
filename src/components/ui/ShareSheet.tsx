'use client'

import { useEffect, useState } from 'react'
import { z } from 'zod'
import QRCode from 'react-qr-code'
import { useAppStore, useAppSlice } from '@/store/appStore'
import { offlineGuard } from '@/lib/offline'
import { confirmAction as confirmDestructive } from '@/lib/confirm'
import { supabase } from '@/lib/supabase'
import ActionSheet, { modalBtnClass } from '@/components/ui/ActionSheet'
import { buildPublicUrl, openTelegramShare , hapticNotify } from '@/lib/telegram'
import { copyLink } from '@/lib/share'
import { formatLeaseDate } from '@/lib/utils'
import { useLatch } from '@/lib/useLatch'
import { IconRefresh, IconBan, IconChevronRight, IconClock } from '@/components/Icons'
import { tr } from '@/lib/i18n'

const ManageShareSchema = z.array(z.object({
  share_token: z.string().nullable(),
  share_expires_at: z.string().nullable(),
  error: z.string().nullable(),
}))

const KIND_TABLE = { db: 'databases', prop: 'properties', col: 'collections' } as const

interface ShareSheetProps {
  /** Керує видимістю; `id`/`name` можуть стати `null` в той самий рендер, що
   *  закриває шит (викликач нулює ціль разом зі станом показу) — латчаться
   *  нижче, інакше вихідна анімація домальовувала б порожній QR. */
  open: boolean
  kind: 'db' | 'prop' | 'col'
  id: string | null
  name: string | null
  shareText: string | null
  onClose: () => void
}

/**
 * Unified share sheet for databases, properties and collections:
 * QR + link + copy + Telegram share, expiry presets (7/30 days/∞),
 * token rotation and revocation via the manage_share RPC.
 */
export default function ShareSheet({ open, kind, id, name, shareText, onClose }: ShareSheetProps) {
  const { showToast } = useAppSlice('showToast')
  const latchedId = useLatch(id) ?? ''
  const latchedName = useLatch(name) ?? ''
  const latchedShareText = useLatch(shareText) ?? ''
  const [token, setToken] = useState<string | null>(null)
  const [expiresAt, setExpiresAt] = useState<string | null>(null)
  const [resolvedName, setResolvedName] = useState<string | null>(null)
  const [loading, setLoading] = useState(true)
  const [busy, setBusy] = useState(false)
  // Збій ЧИТАННЯ мусить мати власний стан, і це не косметика: без нього
  // `data === null` від помилки нерозрізненний з легасі-рядком без токена, а
  // гілка легасі РОТУЄ токен — тобто мережевий збій тихо знищував усі роздані
  // посилання. Ротація тепер лише для ДОВЕДЕНОГО `data && !data.share_token`.
  const [loadErr, setLoadErr] = useState(false)
  const [reloadKey, setReloadKey] = useState(0)

  useEffect(() => {
    // Не тягнути дані, поки шит закритий/закривається — латчена ціль лишається
    // з попереднього відкриття саме для того, щоб анімація мала що показати,
    // а не для того, щоб перезапускати запит.
    if (!open || !latchedId) return
    let cancelled = false
    async function load() {
      setLoading(true)
      setLoadErr(false)
      setToken(null)
      setExpiresAt(null)
      setResolvedName(null)
      try {
        const { data, error } = await supabase
          .from(KIND_TABLE[kind])
          // idor-ok: токен і Є предметом цього шита; сам шит відкривається лише
          // з owner-only маршрутів (аналітика поширення, власні підбірки)
          .select('name,share_token,share_expires_at')
          .eq('id', latchedId)
          .single()
        if (cancelled) return
        if (error || !data) {
          // ЖОДНОЇ мутації на цій гілці. «Читання не вдалось» і «токена немає»
          // на дроті виглядають однаково (`data === null`), тож розрізнити їх
          // можна лише по `error` — а ціна помилки тут незворотна: після 060
          // ротація ЗНИЩУЄ старий токен, тобто кожен розданий лінк і QR.
          setLoadErr(true)
          return
        }
        if (data.name) setResolvedName(data.name)
        if (data.share_token) {
          setToken(data.share_token)
          setExpiresAt(data.share_expires_at)
        } else {
          // Row predates token defaults — generate one now so the link works.
          // silent: тост «Старе посилання більше не діє» тут збив би з пантелику,
          // старого посилання ніколи не існувало.
          await runManage('rotate', undefined, { silent: true })
        }
      } catch {
        if (!cancelled) setLoadErr(true)
      } finally {
        if (!cancelled) setLoading(false)
      }
    }
    load()
    return () => { cancelled = true }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open, kind, latchedId, reloadKey])

  async function runManage(action: 'rotate' | 'set_expiry' | 'clear_expiry' | 'revoke', days?: number, opts?: { silent?: boolean }) {
    // silent-режим (фонове першогенерування при відкритті шита) не має права
    // показувати ЖОДНИХ тостів — ні офлайн-гарда, ні помилки: користувач
    // нічого не робив. Ретрай доступний кнопкою «Створити посилання».
    if (opts?.silent) {
      if (!useAppStore.getState().isOnline) return
    } else if (offlineGuard(tr('Зміни недоступні офлайн'))) {
      return
    }
    setBusy(true)
    try {
      const { data, error } = await supabase.rpc('manage_share', {
        p_kind: kind, p_id: latchedId, p_action: action, p_days: days ?? null,
      })
      if (error) throw new Error(error.message)
      const row = ManageShareSchema.parse(data)[0]
      if (!row || row.error) throw new Error(row?.error ?? 'empty response')
      setToken(row.share_token)
      setExpiresAt(row.share_expires_at)
      if (!opts?.silent) {
        hapticNotify('success')
        if (action === 'rotate') showToast({ type: 'success', title: tr('Посилання оновлено'), subtitle: tr('Старе посилання більше не діє') })
        if (action === 'revoke') showToast({ type: 'success', title: tr('Доступ відкликано') })
      }
    } catch {
      if (!opts?.silent) showToast({ type: 'error', title: tr('Не вдалося змінити посилання') })
    } finally {
      setBusy(false)
    }
  }

  async function askManage(action: 'rotate' | 'revoke') {
    const ok = await confirmDestructive({
      title: action === 'rotate' ? tr('Оновити посилання?') : tr('Відкликати доступ?'),
      message: action === 'rotate'
        ? tr('Старе посилання та QR-код перестануть працювати. Усі, з ким ви ділились, втратять доступ.')
        : tr('Посилання одразу стане неактивним. Ви зможете створити нове через «Оновити посилання».'),
      confirmLabel: action === 'rotate' ? tr('Оновити') : tr('Відкликати'),
      destructive: true,
    })
    if (ok) await runManage(action)
  }

  // Реактивація мертвого лінка пресетом терміну — тільки через підтвердження.
  // Ризик лишився рівно в ОДНОМУ з двох випадків, а клієнт їх не розрізняє:
  // посилання, що СПЛИВЛО за терміном, має той самий токен — оживлення
  // повертає доступ усім, хто його зберіг. Відкликане ж з 060 уже має НОВИЙ
  // токен (тобто нікому не відомий), а з 069 ще й без підписок — колишній
  // текст «включно з тими, у кого ви відкликали доступ» став неправдою.
  async function askRevive(action: 'set_expiry' | 'clear_expiry', days?: number) {
    const ok = await confirmDestructive({
      title: tr('Активувати старе посилання?'),
      message: tr('Воно знову запрацює для ВСІХ, хто його вже має. Відкликане посилання вже замінене новим, тож копії, роздані до відкликання, не оживуть. Щоб роздати доступ заново, скористайтесь «Оновити посилання».'),
      confirmLabel: tr('Активувати старе'),
      destructive: true,
    })
    if (ok) await runManage(action, days)
  }

  const url = token ? buildPublicUrl(kind, token) : ''
  const isExpired = !!expiresAt && new Date(expiresAt) <= new Date()
  // Selected expiry preset derived from remaining days (no extra state)
  const daysLeft = expiresAt ? Math.ceil((new Date(expiresAt).getTime() - Date.now()) / 86400000) : null

  async function handleCopy() {
    if (!url) return
    const ok = await copyLink(url)
    if (ok) showToast({ type: 'success', title: tr('Посилання скопійовано') })
    else showToast({ type: 'error', title: tr('Не вдалося скопіювати'), subtitle: tr('Виділіть і скопіюйте посилання вручну') })
  }

  return (
    <ActionSheet open={open} title={resolvedName ?? latchedName} subtitle={tr('Поділитися')} onClose={onClose}>
      {/* QR + link */}
      <div className="qr-hero glass-s" style={{ margin: '0 0 var(--g3)' }}>
        <div className="qr-wrap">
          {!loading && url ? (
            <>
              {/* level M: запас корекції для скану з екрана телефону (відблиски,
                  муар) — дефолтний L на 124px читається нестабільно */}
              <QRCode value={url} size={124} level="M" bgColor="#ffffff" fgColor="#000000" style={{ borderRadius: 6, display: 'block', opacity: isExpired ? .25 : 1 }} />
              {isExpired && (
                <div className="qr-dead-ov">
                  {/* літерал: бан лежить на БІЛІЙ QR-картці, --err-fg тюнений під темний фон */}
                  <IconBan size={40} color="#b91c1c" />
                </div>
              )}
            </>
          ) : loading ? (
            <div className="qr-empty"><div className="loader" /></div>
          ) : loadErr ? (
            /* Збій ЧИТАННЯ — повторити читання, а НЕ створювати новий токен:
               перше нічого не ламає, друге вбиває всі роздані посилання. */
            <button className="qr-empty qr-retry" onClick={() => setReloadKey((k) => k + 1)} disabled={busy}>
              {tr('Спробувати ще раз')}
            </button>
          ) : (
            /* Легасі-рядок без токена + фонове генерування не вдалося (офлайн,
               помилка RPC): без цієї кнопки тут висів би вічний спінер. */
            <button className="qr-empty qr-retry" onClick={() => runManage('rotate')} disabled={busy}>
              {tr('Створити посилання')}
            </button>
          )}
        </div>
        <div className="qr-meta">
          <div className="qr-name">{loadErr ? tr('Не вдалося завантажити') : isExpired ? tr('Посилання неактивне') : url ? tr('Посилання для перегляду') : tr('Посилання ще не створено')}</div>
          <div className="qr-link" style={{ wordBreak: 'break-all', textDecoration: isExpired ? 'line-through' : 'none', opacity: isExpired ? .6 : 1 }}>
            {loadErr ? tr('Перевірте зʼєднання — наявне посилання ЦІЛЕ, ми його просто не прочитали.') : url || '…'}
          </div>
          {isExpired && (
            <div className="qr-hint">{tr('Натисніть «Оновити посилання», щоб створити нове')}</div>
          )}
        </div>
      </div>

      {/* Copy + Telegram share — для мертвого посилання не даємо його ширити.
          Свідомо В ПОТОЦІ, а не в `actions`: пара належить своєму посиланню
          вгорі, а sticky-дно тут займали б кнопки шаринга над небезпечними
          рядками керування. Клас — з `modalBtnClass`, інакше «У Telegram»
          лишається без заливки (див. коментар до хелпера в ActionSheet). */}
      <div style={{ display: 'flex', gap: 'var(--g2)', marginBottom: 'var(--g3)' }}>
        <button className={`${modalBtnClass('secondary')} sm`} disabled={loading || !url || isExpired} onClick={handleCopy}>
          {tr('Скопіювати')}
        </button>
        <button className={`${modalBtnClass('primary')} sm`} disabled={loading || !url || isExpired} onClick={() => openTelegramShare(url, latchedShareText)}>
          {tr('У Telegram')}
        </button>
      </div>

      {/* Expiry */}
      <div className="sheet-group">
        <div className="sheet-row" style={{ cursor: 'default' }}>
          <span className="sheet-ic"><IconClock size={16} /></span>
          <span className="sheet-lbl">{tr('Термін дії')}</span>
          <span style={{ color: isExpired ? 'var(--err-fg)' : 'var(--t3)', fontSize: 'var(--fs-foot)', flexShrink: 0 }}>
            {isExpired ? tr('закінчився') : expiresAt ? tr('до {0}', formatLeaseDate(expiresAt)) : tr('безстрокове')}
          </span>
        </div>
        <div style={{ padding: 'var(--g2-5) 14px var(--g3)' }}>
          <div className="fr-seg">
            {([
              { label: tr('7 днів'),  action: 'set_expiry' as const,   days: 7,          on: daysLeft !== null && daysLeft > 0 && daysLeft <= 7 },
              { label: tr('30 днів'), action: 'set_expiry' as const,   days: 30,         on: daysLeft !== null && daysLeft > 7 && daysLeft <= 30 },
              { label: tr('Без обмежень'), action: 'clear_expiry' as const, days: undefined, on: !expiresAt },
            ]).map(({ label, action, days, on }) => (
              <button
                type="button"
                key={label}
                className={`fr-seg-b ${on ? 'on' : ''}`}
                // Справжній `disabled`, а не зняття обробника: `onClick={undefined}`
                // лишало cursor:pointer і :active, тож сегмент підсвічувався під
                // пальцем і не робив НІЧОГО, поки летів запит.
                disabled={busy}
                onClick={() => {
                  // Мертвий лінк (revoke/протухання) пресет ОЖИВЛЯЄ з тим самим
                  // токеном — це має бути свідоме рішення, не випадковий тап
                  if (isExpired) askRevive(action, days)
                  else runManage(action, days)
                }}
              >{label}</button>
            ))}
          </div>
        </div>
      </div>

      {/* Management */}
      <div className="sheet-group" style={{ marginBottom: 'var(--g4)' }}>
        <button type="button" className="sheet-row" disabled={busy} onClick={() => askManage('rotate')}>
          <span className="sheet-ic"><IconRefresh size={16} /></span>
          <span className="sheet-lbl">{tr('Оновити посилання')}</span>
          <IconChevronRight size={16} className="sheet-chev" />
        </button>
        <button type="button" className="sheet-row danger" disabled={busy} onClick={() => askManage('revoke')}>
          <span className="sheet-ic"><IconBan size={16} /></span>
          <span className="sheet-lbl">{tr('Відкликати доступ')}</span>
        </button>
      </div>

    </ActionSheet>
  )
}
