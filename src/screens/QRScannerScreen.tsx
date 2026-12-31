'use client'

import { useEffect, useState } from 'react'
import { z } from 'zod'
import { useAppStore, useAppSlice } from '@/store/appStore'
import { offlineGuard } from '@/lib/offline'
import { supabase, USER_COLUMNS } from '@/lib/supabase'
import { IconCamera } from '@/components/Icons'
import Header from '@/components/ui/Header'
import { hapticNotify } from '@/lib/telegram'
import type { User } from '@/types'
import { tr } from '@/lib/i18n'
import { useLeaveGuard } from '@/lib/leaveGuard'

const SubscribeSchema = z.array(z.object({
  db_id: z.guid().nullable(),
  db_name: z.string().nullable(),
  error: z.string().nullable(),
}))

// Parse db token from scanned QR content.
// Handles deep-link: https://t.me/<bot>?startapp=db_<token>
// public viewer:     https://<domain>/v/?db=<token>   ← what our QR codes encode
// and raw formats:   db_<token>  or  just <token>
/**
 * Експортовано заради юніт-тесту: приймає чотири різні форми того самого
 * посилання (deep link, публічна /v, сирий `db_…`, голий hex), і саме тут
 * найдешевше зловити регресію — сканер інакше перевіряється лише живою камерою.
 */
export function extractDbToken(raw: string): string | null {
  try {
    const url = new URL(raw)
    const startapp = url.searchParams.get('startapp') ?? url.searchParams.get('start') ?? ''
    if (startapp.startsWith('db_')) return startapp.slice(3)
    const dbParam = url.searchParams.get('db')
    if (dbParam) return dbParam
  } catch {
    // Not a URL — try raw token formats
  }
  const match = raw.match(/db_([a-f0-9]+)/i)
  if (match) return match[1]
  // Accept plain hex token (24 chars = share_token length)
  if (/^[a-f0-9]{24}$/i.test(raw.trim())) return raw.trim()
  return null
}

export default function QRScannerScreen() {
  const { user, navigate, showToast } = useAppSlice('user', 'navigate', 'showToast')
  const [scanning, setScanning] = useState(false)
  const [manualToken, setManualToken] = useState('')
  const [submitting, setSubmitting] = useState(false)
  useLeaveGuard({ token: manualToken.trim() })
  const canSubmit = !submitting && manualToken.trim().length > 0

  async function subscribeByToken(token: string) {
    if (!user) return
    if (offlineGuard(tr('Підключення до бази недоступне офлайн'))) return
    // Token-validated SECURITY DEFINER RPC: checks the token + expiry and
    // creates the subscription server-side (clients can no longer INSERT
    // subscriptions directly — see migration 036).
    const { data, error } = await supabase.rpc('subscribe_to_shared_db', { p_token: token })
    if (error) {
      showToast({ type: 'error', title: tr('Помилка підписки'), subtitle: tr('Спробуйте ще раз') })
      return
    }
    // safeParse: a malformed RPC response must surface the error toast, not
    // throw out of the scan callback and leave the screen stuck silently.
    const parsed = SubscribeSchema.safeParse(data ?? [])
    const row = parsed.success ? parsed.data[0] : undefined
    if (!row || row.error === 'not_found') {
      // 036 filters expired tokens server-side, so "not found" covers both cases
      showToast({ type: 'error', title: tr('Базу не знайдено'), subtitle: tr('Посилання невірне або застаріло') })
      return
    }
    if (row.error === 'own_db' && row.db_id) {
      showToast({ type: 'info', title: tr('Це ваша база'), subtitle: tr('QR-код для рієлторів — не для власника') })
      navigate('db-objects', { dbId: row.db_id })
      return
    }
    if (row.error || !row.db_id) {
      showToast({ type: 'error', title: tr('Помилка підписки'), subtitle: tr('Спробуйте ще раз') })
      return
    }
    // subscribe_to_shared_db may have normalised a default-owner (no databases
    // of their own) to 'realtor' server-side (037) — re-fetch so the store role
    // matches, same as useDeepLink. Best effort: never block navigation.
    try {
      const { data: freshUser } = await supabase
        .from('users')
        .select(USER_COLUMNS)
        .eq('id', user.id)
        .single()
      if (freshUser) useAppStore.getState().setUser(freshUser as User)
    } catch { /* role refresh is best-effort */ }
    hapticNotify('success')
    showToast({ type: 'success', title: tr('Базу підключено!') })
    navigate('realtor-database', { dbId: row.db_id })
  }

  useEffect(() => {
    if (typeof window !== 'undefined' && window.Telegram?.WebApp) {
      const tg = window.Telegram.WebApp as unknown as Record<string, unknown>
      if (typeof tg.showScanQrPopup === 'function') {
        setScanning(true)
        ;(tg.showScanQrPopup as (opts: { text: string }, cb: (r: string | null) => boolean | Promise<boolean>) => void)(
          { text: tr('Відскануй QR-код бази prostir') },
          async (result) => {
            if (!result) return false
            const token = extractDbToken(result)
            if (!token) {
              showToast({ type: 'error', title: tr('Невірний QR-код'), subtitle: tr('Відскануйте QR від prostir') })
              return true
            }
            await subscribeByToken(token)
            return true
          }
        )
      }
    }
  }, [user?.id]) // eslint-disable-line react-hooks/exhaustive-deps

  async function handleManualSubmit() {
    if (!manualToken.trim() || !user) return
    setSubmitting(true)
    try {
      // Accept full URL, db_ prefix, or raw token
      const token = extractDbToken(manualToken.trim()) ?? manualToken.trim()
      await subscribeByToken(token)
    } finally {
      setSubmitting(false)
    }
  }

  return (
    // Фон рієлторського флоу, як у дашборда, звідки сюди приходять. Був суцільний
    // #000 — єдиний екран поза картою фонів (камера тут не вбудована: сканує
    // нативний попап Telegram, тож «видошукача» під чорне тло немає).
    <div className="scr bg-cyan">
      <Header title={tr('Сканер QR')} backLabel={tr('Назад')} />

      {/* Звичайне прокрутне тіло, а не колонка з `flex:1`: рамка сканера, текст і поле разом вищі за те, що
          лишає клавіатура, і поле внизу опинялось під нею без жодного способу до нього дістатись. */}
      <div className="body qr-body">
        <div className="qr-col">
          {/* Scanner frame */}
          <div style={{ position: 'relative', width: 240, height: 240 }}>
            <div style={{
              width: '100%', height: '100%',
              borderRadius: 'var(--r-md)',
              background: 'var(--glass-2)',
              boxShadow: 'var(--shadow-rim)',
              display: 'flex', alignItems: 'center', justifyContent: 'center',
            }}>
              <IconCamera size={40} color="var(--t3)" />
            </div>
            {/* Corner brackets */}
            {(['tl', 'tr', 'bl', 'br'] as const).map((pos) => (
              <div
                key={pos}
                style={{
                  position: 'absolute',
                  width: 24, height: 24,
                  borderColor: 'var(--violet)',
                  borderStyle: 'solid',
                  borderWidth: 0,
                  ...(pos === 'tl' ? { top: -2, left: -2, borderTopWidth: 3, borderLeftWidth: 3, borderTopLeftRadius: 6 } : {}),
                  ...(pos === 'tr' ? { top: -2, right: -2, borderTopWidth: 3, borderRightWidth: 3, borderTopRightRadius: 6 } : {}),
                  ...(pos === 'bl' ? { bottom: -2, left: -2, borderBottomWidth: 3, borderLeftWidth: 3, borderBottomLeftRadius: 6 } : {}),
                  ...(pos === 'br' ? { bottom: -2, right: -2, borderBottomWidth: 3, borderRightWidth: 3, borderBottomRightRadius: 6 } : {}),
                }}
              />
            ))}
            {scanning && (
              <div style={{
                position: 'absolute',
                left: 4, right: 4,
                height: 2,
                background: 'linear-gradient(90deg, transparent, #a78bfa, transparent)',
                // Хід смужки задається від висоти рамки (нижче — 240px), бо
                // translateY(%) відмірював би відсоток від власних 2px. Сама
                // анімація рухає transform, а не top: інакше вона перераховувала
                // б лейаут кожен кадр, і то безкінечно, поки сканер відкритий.
                ['--scan-h' as string]: '240px',
                animation: 'scanLine 2s ease-in-out infinite',
                top: 0,
              } as React.CSSProperties} />
            )}
          </div>

          <div style={{ textAlign: 'center' }}>
            <div style={{ color: 'var(--t1)', fontWeight: 'var(--fw-semi)', fontSize: 'var(--fs-call)', marginBottom: 'var(--g1-5)' }}>
              {tr('Відскануйте QR-код')}
            </div>
            <div style={{ color: 'var(--t3)', fontSize: 'var(--fs-foot)' }}>
              {tr('Направте камеру на QR-код від власника бази')}
            </div>
          </div>

          {/* Manual input — accepts URL, db_ prefix, or raw token */}
          <div style={{ width: '100%', display: 'flex', flexDirection: 'column', gap: 'var(--g2-5)' }}>
            <div style={{ color: 'var(--t2)', fontSize: 'var(--fs-cap1)', textAlign: 'center' }}>{tr('або вставте посилання / токен')}</div>
            <div style={{ display: 'flex', gap: 'var(--g2)' }}>
              <input
                aria-label={tr('Код запрошення')}
                type="text"
                value={manualToken}
                onChange={(e) => setManualToken(e.target.value)}
                // Не `https://t.me/${TG_BOT}?startapp=…`: заміряно 191px потрібно
                // проти 180px доступних, тобто хвіст обрізався. Довжина того
                // плейсхолдера ще й залежала від ЮЗЕРНЕЙМА БОТА — змінної
                // оточення, — тож жоден гард не покрив би всі її значення.
                // Форму вводу і так називає підказка над рядком. «Посилання або
                // токен» — 167 з 173px локально, але 180 у 165px на раннері CI:
                // шрифти різних збірок і пристроїв різні, тож запас у кілька
                // пікселів — це дефект. Плейсхолдер лише каже, ЩО робити.
                placeholder={tr('Вставте сюди')}
                onKeyDown={(e) => { if (e.key === 'Enter') { e.preventDefault(); handleManualSubmit() } }}
                style={{
                  flex: 1,
                  // Флекс-елемент за замовчуванням має `min-width:auto`, тобто
                  // відмовляється стискатись нижче свого intrinsic-розміру — а в
                  // інпута він рахується від атрибута `size` (~20 символів), не
                  // від плейсхолдера. На 360px (Galaxy S8 і вся бюджетна
                  // Android-родина) рядок через це вилазив за екран на 3px.
                  minWidth: 0,
                  height: 44,
                  borderRadius: 12,
                  border: '1px solid transparent',
                  background: 'var(--glass-2)',
                  color: 'var(--t1)',
                  fontSize: 'var(--fs-call)',
                  padding: '0 14px',
                  outline: 'none',
                }}
              />
              <button
                onClick={handleManualSubmit}
                disabled={!canSubmit}
                style={{
                  height: 44,
                  paddingInline: 'var(--g4)',
                  borderRadius: 'var(--r-sm)',
                  // Неактивна (порожнє поле) мусить ВИГЛЯДАТИ неактивною — кольором,
                  // не opacity. Доти порожнє поле вимикало кнопку, а заливка й
                  // «рука» лишались ті самі: тап не робив нічого без жодного натяку.
                  background: canSubmit ? 'rgba(167,139,250,.85)' : 'var(--glass-off)',
                  border: 'none',
                  color: canSubmit ? 'var(--t1)' : 'var(--t4)',
                  fontWeight: 'var(--fw-semi)',
                  fontSize: 'var(--fs-note)',
                  cursor: canSubmit ? 'pointer' : 'default',
                  whiteSpace: 'nowrap',
                }}
              >
                {submitting ? '...' : tr('Додати')}
              </button>
            </div>
          </div>
        </div>
      </div>
    </div>
  )
}
