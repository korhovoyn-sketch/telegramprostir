'use client'

import { useEffect, useState } from 'react'
import { supabase } from '@/lib/supabase'
import { useAppSlice } from '@/store/appStore'
import { useAuth } from '@/hooks/useAuth'
import { DB_TYPE_LABELS, areaPair, rentUnitLabel, objectsWord, DB_COLORS, STATUS_BADGE_CLS, formatPrice } from '@/lib/utils'
import { IconBuilding, IconRuler, IconCurrencyDollar, IconX } from '@/components/Icons'
import { tr } from '@/lib/i18n'
import { lsSet } from '@/lib/localState'

// Public DB preview (realtor flow)
interface PreviewRow {
  db_id: string
  db_name: string
  db_type: string
  db_color: string
  share_expires_at: string | null
  property_id: string | null
  property_name: string | null
  property_status: string | null
  property_floor: string | null
  property_area_useful: number | null
  property_area_total: number | null
  property_rent_type: string | null
  property_rent_rate: number | null
  property_description: string | null
  /** Валюта ВЛАСНИКА (RPC віддає її з 040) — не глядача. */
  owner_currency: string | null
}

// Guest invite preview (guest flow)
interface GuestPreview {
  type: 'property' | 'database'
  status: 'pending' | 'active' | 'revoked'
  owner_first: string
  property?: {
    id: string
    name: string
    status: string
    floor: string | null
    area_useful: number | null
    area_total: number | null
    description: string | null
    db_name: string
    db_type: string
    db_color: string
  }
  database?: {
    id: string
    name: string
    type: string
    color: string
  }
  properties?: Array<{
    id: string
    name: string
    status: string
    floor: string | null
    area_useful: number | null
    area_total: number | null
  }>
}

const STATUS_LABELS = (): Record<string, string> => ({
  free: tr('Вільно'),
  occupied: tr('Зайнято'),
  for_sale: tr('Продаж'),
})


export default function GuestDatabaseScreen() {
  const { screenParams, back } = useAppSlice('screenParams', 'back')
  const { loginViaTelegram } = useAuth()
  const token = (screenParams.token as string | undefined) ?? ''
  const guestMode = !!(screenParams.guestMode as boolean | undefined)

  const [rows, setRows] = useState<PreviewRow[]>([])
  const [guestPreview, setGuestPreview] = useState<GuestPreview | null>(null)
  const [loading, setLoading] = useState(true)
  const [ctaLoading, setCtaLoading] = useState(false)
  const [errorMsg, setErrorMsg] = useState<string | null>(null)
  /** Повтор для ВІДНОВЛЮВАНОЇ гілки: екран казав «перевірте підключення» і не
   *  давав чим повторити — єдиною дією лишалось «Закрити», тобто вийти з
   *  запрошення і шукати лінк назад у чаті. */
  const [reloadKey, setReloadKey] = useState(0)

  useEffect(() => {
    if (!token) {
      setErrorMsg(tr('Недійсне посилання'))
      setLoading(false)
      return
    }

    async function load() {
      setLoading(true)
      setErrorMsg(null)
      try {
        if (guestMode) {
          // Guest invite preview
          const { data, error } = await supabase.rpc('get_guest_property_preview', { p_token: token })
          if (error) { setErrorMsg(tr('Не вдалося завантажити дані')); return }
          const preview = data as GuestPreview | null
          if (!preview) { setErrorMsg(tr('Запрошення не знайдено або відкликано')); return }
          if (preview.status === 'revoked') { setErrorMsg(tr('Це запрошення відкликано власником')); return }
          setGuestPreview(preview)
        } else {
          // Realtor public DB preview
          const { data, error } = await supabase.rpc('get_public_db_preview', { p_token: token })
          if (error) { setErrorMsg(tr('Не вдалося завантажити дані')); return }
          const result = (data ?? []) as PreviewRow[]
          if (result.length === 0) { setErrorMsg(tr('База не знайдена або посилання застаріло')); return }
          setRows(result)
        }
      } catch {
        // Кинутий виняток (мережа впала посеред запиту) — НЕ те саме, що
        // структурована {error}-відповідь вище. Без цього catch guestPreview/
        // rows лишались порожні, errorMsg — null, і компонент провалювався в
        // гілку «Realtor public DB preview» з порожнім dbInfo — гість бачив
        // тиху «базу» без назви й без жодного натяку на помилку чи ретрай,
        // на найпершому екрані, куди веде неавторизований deep link.
        setErrorMsg(tr('Не вдалося завантажити дані'))
      } finally {
        setLoading(false)
      }
    }

    load()
  }, [token, guestMode, reloadKey])

  function handleClose() {
    const tg = window.Telegram?.WebApp
    if (tg) tg.close()
    else back()
  }

  async function handleJoin() {
    const initData = window.Telegram?.WebApp?.initData
    if (!initData) return
    setCtaLoading(true)
    if (!guestMode) {
      // Realtor flow: save token to localStorage so useDeepLink picks it up after auth
      lsSet('ps_guest_join_token', `db_${token}`)
    }
    // Guest flow: start_param is still `guest_<token>` — useDeepLink handles it automatically
    await loginViaTelegram(initData)
    setCtaLoading(false)
  }

  const dbInfo = rows[0] ?? null
  const properties = rows.filter((r) => r.property_id !== null)

  if (loading) {
    return (
      <div className="scr bg-purple" style={{ alignItems: 'center', justifyContent: 'center' }}>
        <div className="loader" />
      </div>
    )
  }

  if (errorMsg) {
    const isLinkProblem = errorMsg.includes('не знайден') || errorMsg.includes('застаріло') || errorMsg.includes('Недійсне') || errorMsg.includes('відкликано')
    return (
      <div className="scr bg-purple">
        <div className="hdr">
          <button className="hdr-back" onClick={handleClose}><IconX size={18} /> {tr('Закрити')}</button>
          <div className="hdr-t">{guestMode ? tr('Запрошення') : tr('Перегляд бази')}</div>
        </div>
        <div className="empty-state" style={{ paddingTop: 60 }}>
          <div className="empty-ic">{isLinkProblem ? '🔗' : '⚠️'}</div>
          <div className="empty-h">{isLinkProblem ? tr('Посилання недійсне') : tr('Помилка завантаження')}</div>
          <div className="empty-s">
            {isLinkProblem
              ? tr('Посилання застаріло, видалено або відкликано. Зверніться до власника.')
              : tr('Не вдалося завантажити дані. Перевірте підключення.')}
          </div>
          <div style={{ display: 'flex', gap: 'var(--g2)', marginTop: 'var(--g5)' }}>
            {!isLinkProblem && (
              <button
                className="mbtn-flow mbtn"
                style={{ position: 'static', margin: 0 }}
                onClick={() => setReloadKey((k) => k + 1)}
              >
                {tr('Спробувати ще раз')}
              </button>
            )}
            <button
              style={{ padding: 'var(--g2-5) var(--g6)', borderRadius: 'var(--r-pill)', background: 'var(--glass-2)', border: 'var(--bd)', color: 'var(--t2)', fontSize: 'var(--fs-note)', cursor: 'pointer' }}
              onClick={handleClose}
            >
              {tr('Закрити')}
            </button>
          </div>
        </div>
      </div>
    )
  }

  // ── Guest invite preview ────────────────────────────────────────────────────
  if (guestMode && guestPreview) {
    const isProperty = guestPreview.type === 'property'
    const p = guestPreview.property
    const d = guestPreview.database
    const dbColor = isProperty ? p?.db_color : d?.color

    return (
      <div className="scr bg-teal">
        <div className="hdr">
          <button className="hdr-back" onClick={handleClose}><IconX size={18} /> {tr('Закрити')}</button>
          <div className="hdr-t">{tr('Запрошення')}</div>
        </div>

        <div className="body" style={{ paddingBottom: 96 }}>
          {/* Invite header */}
          <div className="glass" style={{ margin: 'var(--g3) var(--g3) var(--g2)', padding: 'var(--g4)' }}>
            <div style={{ fontSize: 'var(--fs-foot)', color: 'var(--t3)', marginBottom: 'var(--g1-5)' }}>
              {guestPreview.owner_first} {tr('надає вам доступ до:')}
            </div>
            <div style={{ display: 'flex', alignItems: 'center', gap: 'var(--g2-5)' }}>
              <div style={{
                width: 40, height: 40, borderRadius: 12, flexShrink: 0,
                background: dbColor
                  ? `linear-gradient(135deg, ${dbColor}, ${dbColor}99)`
                  : 'linear-gradient(135deg,#0e9c92,#0a7a72)',
              }} />
              <div>
                <div style={{ fontSize: 'var(--fs-call)', fontWeight: 'var(--fw-bold)', color: 'var(--t1)' }}>
                  {isProperty ? p?.name : d?.name}
                </div>
                <div style={{ fontSize: 'var(--fs-cap1)', color: 'var(--t3)', marginTop: 2 }}>
                  {isProperty
                    ? (p?.db_type ? (DB_TYPE_LABELS()[p.db_type] ?? p.db_type) : '')
                    : (d?.type ? (DB_TYPE_LABELS()[d.type] ?? d.type) : '')}
                </div>
              </div>
              <span style={{
                marginLeft: 'auto', fontSize: 'var(--fs-cap2)', fontWeight: 'var(--fw-semi)',
                color: '#0e9c92', background: 'rgba(14,156,146,.15)',
                borderRadius: 6, padding: '3px var(--g2)',
              }}>
                {tr('Гостьовий доступ')}
              </span>
            </div>

            {isProperty && p && (
              <div style={{ marginTop: 'var(--g3)', display: 'flex', gap: 'var(--g4)', flexWrap: 'wrap' }}>
                {p.floor && (
                  <div style={{ display: 'flex', alignItems: 'center', gap: 'var(--g1)', fontSize: 'var(--fs-foot)', color: 'var(--t2)' }}>
                    <IconBuilding size={14} color="var(--t3)" />{tr('{0} поверх', p.floor)}
                  </div>
                )}
                {areaPair(p.area_useful, p.area_total) && (
                  <div style={{ display: 'flex', alignItems: 'center', gap: 'var(--g1)', fontSize: 'var(--fs-foot)', color: 'var(--t2)' }}>
                    <IconRuler size={14} color="var(--t3)" />{areaPair(p.area_useful, p.area_total)} {tr('м²')}
                  </div>
                )}
                {p.status && (
                  <span className={`bdg ${STATUS_BADGE_CLS[p.status] ?? ''}`}>
                    {STATUS_LABELS()[p.status] ?? p.status}
                  </span>
                )}
              </div>
            )}
          </div>

          {/* What guest gets */}
          <div style={{ margin: '0 var(--g3) var(--g3)', padding: '14px var(--g4)', background: 'var(--glass-1)', borderRadius: 'var(--r-md)', border: 'var(--bd)' }}>
            <div style={{ fontSize: 'var(--fs-foot)', fontWeight: 'var(--fw-semi)', color: 'var(--t1)', marginBottom: 'var(--g2)' }}>{tr('Що ви отримаєте:')}</div>
            {[
              tr('Перегляд усієї інформації про обʼєкт'),
              tr('Доступ до документів та файлів'),
              tr('Нагадування про строки оплати'),
            ].map((item) => (
              <div key={item} style={{ fontSize: 'var(--fs-foot)', color: 'var(--t2)', marginBottom: 'var(--g1-5)' }}>{item}</div>
            ))}
          </div>

          {/* DB-level: list of properties */}
          {!isProperty && guestPreview.properties && guestPreview.properties.length > 0 && (
            <>
              <div style={{ padding: '0 var(--g4) var(--g2)', fontSize: 'var(--fs-cap1)', color: 'var(--t3)' }}>
                {guestPreview.properties.length} {tr('обʼєктів у базі')}
              </div>
              <div className="list cards">
                {guestPreview.properties.map((prop) => (
                  <div key={prop.id} className="obj-card glass-s">
                    <div className="obj-hd">
                      <div>
                        <div className="obj-t">{prop.name}</div>
                        {prop.floor && (
                          <div className="obj-s"><IconBuilding size={14} color="var(--t3)" />{tr('{0} поверх', prop.floor)}</div>
                        )}
                      </div>
                      <span className={`bdg ${STATUS_BADGE_CLS[prop.status] ?? ''}`}>
                        {STATUS_LABELS()[prop.status] ?? prop.status}
                      </span>
                    </div>
                    {areaPair(prop.area_useful, prop.area_total) && (
                      <div className="obj-met">
                        <div className="obj-mt">
                          <IconRuler size={14} color="var(--t3)" />
                          <span>{areaPair(prop.area_useful, prop.area_total)} {tr('м²')}</span>
                        </div>
                      </div>
                    )}
                  </div>
                ))}
              </div>
            </>
          )}
        </div>

        <button
          className="mbtn"
          onClick={handleJoin}
          disabled={ctaLoading}
          style={{ opacity: ctaLoading ? 0.7 : 1 }}
        >
          {ctaLoading ? tr('Підключення...') : tr('Прийняти запрошення')}
        </button>
      </div>
    )
  }

  // ── Realtor public DB preview ────────────────────────────────────────────────
  return (
    <div className="scr bg-purple">
      <div className="hdr">
        <button className="hdr-back" onClick={handleClose}><IconX size={18} /> {tr('Закрити')}</button>
        <div className="hdr-t">{dbInfo?.db_name ?? tr('База')}</div>
      </div>

      <div className="body" style={{ paddingBottom: 96 }}>
        <div className="glass" style={{ margin: 'var(--g3) var(--g3) var(--g2)', padding: '14px var(--g4)' }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 'var(--g2-5)' }}>
            <div style={{
              width: 36, height: 36, borderRadius: 'var(--r-xs)',
              // db_color is a named token — a raw `${color}99` interpolation is
              // invalid CSS and drops the whole background
              background: (dbInfo?.db_color && DB_COLORS[dbInfo.db_color]) || DB_COLORS.purple,
              flexShrink: 0,
            }} />
            <div>
              <div style={{ fontSize: 'var(--fs-sub)', fontWeight: 'var(--fw-bold)', color: 'var(--t1)' }}>{dbInfo?.db_name}</div>
              <div style={{ fontSize: 'var(--fs-cap1)', color: 'var(--t3)', marginTop: 2 }}>
                {dbInfo?.db_type ? (DB_TYPE_LABELS()[dbInfo.db_type] ?? dbInfo.db_type) : ''}
              </div>
            </div>
            <div style={{ marginLeft: 'auto' }}>
              <span style={{ fontSize: 'var(--fs-cap2)', fontWeight: 'var(--fw-semi)', color: 'var(--accent)', background: 'rgba(168,124,255,.15)', borderRadius: 6, padding: '3px var(--g2)' }}>
                {tr('Публічний перегляд')}
              </span>
            </div>
          </div>
        </div>

        <div style={{ padding: '0 var(--g4) var(--g2)', fontSize: 'var(--fs-cap1)', color: 'var(--t3)' }}>
          {properties.length === 0
            ? tr('Обʼєктів поки немає')
            : `${properties.length} ${objectsWord(properties.length)}`}
        </div>

        {properties.length > 0 && (
          <div className="list cards">
            {properties.map((p) => (
              <div key={p.property_id} className="obj-card glass-s">
                <div className="obj-hd">
                  <div>
                    <div className="obj-t">{p.property_name}</div>
                    {p.property_floor && (
                      <div className="obj-s"><IconBuilding size={14} color="var(--t3)" />{tr('{0} поверх', p.property_floor)}</div>
                    )}
                  </div>
                  {p.property_status && (
                    <span className={`bdg ${STATUS_BADGE_CLS[p.property_status] ?? ''}`}>
                      {STATUS_LABELS()[p.property_status] ?? p.property_status}
                    </span>
                  )}
                </div>
                <div className="obj-met">
                  {areaPair(p.property_area_useful, p.property_area_total) && (
                    <div className="obj-mt">
                      <IconRuler size={14} color="var(--t3)" />
                      <span>{areaPair(p.property_area_useful, p.property_area_total)} {tr('м²')}</span>
                    </div>
                  )}
                  {p.property_rent_rate != null && (
                    <div className="obj-mt">
                      <IconCurrencyDollar size={14} color="var(--t3)" />
                      {/* Символ валюти був відсутній ЗОВСІМ («18 /м²») — і це перша сума,
                          яку бачить запрошений гість. Валюта власника приходить у превʼю. */}
                      <span>{formatPrice(p.property_rent_rate, p.owner_currency ?? undefined)}{rentUnitLabel(p.property_rent_type)}</span>
                    </div>
                  )}
                </div>
              </div>
            ))}
          </div>
        )}
      </div>

      <button
        className="mbtn"
        onClick={handleJoin}
        disabled={ctaLoading}
        style={{ opacity: ctaLoading ? 0.7 : 1 }}
      >
        {ctaLoading ? tr('Завантаження...') : tr('Підключити базу та зареєструватись')}
      </button>
    </div>
  )
}
