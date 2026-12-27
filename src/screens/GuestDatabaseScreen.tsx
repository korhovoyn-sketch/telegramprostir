'use client'

import ObjCardBody from '@/components/ui/ObjCardBody'
import { Fragment, useEffect, useState } from 'react'
import { supabase } from '@/lib/supabase'
import { useAppSlice } from '@/store/appStore'
import { useAuth } from '@/hooks/useAuth'
import { DB_TYPE_LABELS, areaPair, rentUnitLabel, objectsWord } from '@/lib/utils'
import { StatusBadge } from '@/components/ui/Badge'
import type { PropertyStatus } from '@/types'
import { GlassDbIcon, IconLayers, IconRuler, IconX, IconAlertTriangle, IconLink } from '@/components/Icons'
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
  /** RPC віддає з 064; доти превʼю його ігнорувало, і обʼєкт на продаж стояв
   *  без ціни або зі старою ставкою оренди. */
  property_sale_price: number | null
  property_description: string | null
  /** Валюта ВЛАСНИКА (RPC віддає її з 040) — не глядача. */
  owner_currency: string | null
}

// Guest invite preview (guest flow)
const dbTypeLabel = (t?: string | null) => (t ? (DB_TYPE_LABELS()[t] ?? t) : '')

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



export default function GuestDatabaseScreen() {
  const { screenParams, back } = useAppSlice('screenParams', 'back')
  const { loginViaTelegram } = useAuth()
  const token = (screenParams.token as string | undefined) ?? ''
  const guestMode = !!(screenParams.guestMode as boolean | undefined)

  const [rows, setRows] = useState<PreviewRow[]>([])
  const [guestPreview, setGuestPreview] = useState<GuestPreview | null>(null)
  const [loading, setLoading] = useState(true)
  const [ctaLoading, setCtaLoading] = useState(false)
  /** ВИД помилки, а не її текст: класифікація за підрядком перекладеного
   *  повідомлення ламалась в англійській — мертвий лінк показував «перевірте
   *  підключення» з повтором, який не вдасться ніколи. */
  const [errorKind, setErrorKind] = useState<'link' | 'load' | null>(null)
  /** Повтор для ВІДНОВЛЮВАНОЇ гілки: екран казав «перевірте підключення» і не
   *  давав чим повторити — єдиною дією лишалось «Закрити», тобто вийти з
   *  запрошення і шукати лінк назад у чаті. */
  const [reloadKey, setReloadKey] = useState(0)

  useEffect(() => {
    if (!token) {
      setErrorKind('link')
      setLoading(false)
      return
    }

    async function load() {
      setLoading(true)
      setErrorKind(null)
      try {
        if (guestMode) {
          // Guest invite preview
          const { data, error } = await supabase.rpc('get_guest_property_preview', { p_token: token })
          if (error) { setErrorKind('load'); return }
          const preview = data as GuestPreview | null
          if (!preview) { setErrorKind('link'); return }
          if (preview.status === 'revoked') { setErrorKind('link'); return }
          setGuestPreview(preview)
        } else {
          // Realtor public DB preview
          const { data, error } = await supabase.rpc('get_public_db_preview', { p_token: token })
          if (error) { setErrorKind('load'); return }
          const result = (data ?? []) as PreviewRow[]
          if (result.length === 0) { setErrorKind('link'); return }
          setRows(result)
        }
      } catch {
        // Кинутий виняток (мережа впала посеред запиту) — НЕ те саме, що
        // структурована {error}-відповідь вище. Без цього catch guestPreview/
        // rows лишались порожні, помилка — null, і компонент провалювався в
        // гілку «Realtor public DB preview» з порожнім dbInfo — гість бачив
        // тиху «базу» без назви й без жодного натяку на помилку чи ретрай,
        // на найпершому екрані, куди веде неавторизований deep link.
        setErrorKind('load')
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

  if (errorKind) {
    const isLinkProblem = errorKind === 'link'
    return (
      <div className="scr bg-purple">
        <div className="hdr">
          <button className="hdr-back" onClick={handleClose}><IconX size={18} /> {tr('Закрити')}</button>
          <div className="hdr-t">{guestMode ? tr('Запрошення') : tr('Перегляд бази')}</div>
        </div>
        <div className="empty-state" style={{ paddingTop: 60 }}>
          <div className="empty-ic">{isLinkProblem ? <IconLink size={32} /> : <IconAlertTriangle size={32} />}</div>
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
          <div className="glass" style={{ margin: 'var(--g3) var(--g3) var(--g2)', padding: 'var(--g4)', borderRadius: 'var(--r-lg)' }}>
            <div style={{ fontSize: 'var(--fs-foot)', color: 'var(--t3)', marginBottom: 'var(--g1-5)' }}>
              {guestPreview.owner_first} {tr('надає вам доступ до:')}
            </div>
            <div style={{ display: 'flex', alignItems: 'center', gap: 'var(--g2-5)' }}>
              {/* Колір бази — КЛЮЧ ('pink'), а не hex: `${color}99` давав
                  невалідний градієнт, і з реальними даними квадрат ставав
                  прозорим. Сусідню гілку (превʼю для рієлтора) від цього вже
                  лікували, цю — ні. Тепер обидві беруть іконку «Моїх баз». */}
              <GlassDbIcon type={isProperty ? p?.db_type : d?.type} color={dbColor} size={40} />
              <div style={{ minWidth: 0 }}>
                <div style={{ fontSize: 'var(--fs-call)', fontWeight: 'var(--fw-bold)', color: 'var(--t1)', overflowWrap: 'anywhere' }}>
                  {isProperty ? p?.name : d?.name}
                </div>
                <div style={{ fontSize: 'var(--fs-cap1)', color: 'var(--t3)', marginTop: 2 }}>
                  {[isProperty ? p?.db_name : null, dbTypeLabel(isProperty ? p?.db_type : d?.type)].filter(Boolean).join(' · ')}
                </div>
              </div>
              <span className="bdg bdg-ok" style={{ marginLeft: 'auto', flexShrink: 0 }}>{tr('Гостьовий доступ')}</span>
            </div>

            {isProperty && p && (
              <div className="obj-s" style={{ marginTop: 'var(--g3)' }}>
                {[
                  p.status ? <StatusBadge key="st" status={p.status as PropertyStatus} /> : null,
                  p.floor ? <Fragment key="fl"><IconLayers size={14} color="var(--t3)" /><span>{tr('{0} поверх', p.floor)}</span></Fragment> : null,
                  areaPair(p.area_useful, p.area_total) ? <Fragment key="ar"><IconRuler size={14} color="var(--t3)" /><span>{areaPair(p.area_useful, p.area_total)} {tr('м²')}</span></Fragment> : null,
                ].filter(Boolean).map((node, i) => (
                  <Fragment key={i}>{i > 0 && <span className="obj-s-sep">·</span>}{node}</Fragment>
                ))}
              </div>
            )}
          </div>

          {/* What guest gets */}
          <div className="glass-s" style={{ margin: '0 var(--g3) var(--g3)', padding: 'var(--pad-card) var(--g4)', borderRadius: 'var(--r-lg)' }}>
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
                    {/* Та сама картка, що у власника й рієлтора (`ObjCardBody`):
                        тут була своя стара розмітка з бейджем статусу праворуч. */}
                    <ObjCardBody
                      status={prop.status as PropertyStatus}
                      name={prop.name}
                      showStatus
                      facts={{ floor: prop.floor, areaUseful: prop.area_useful, areaTotal: prop.area_total }}
                    />
                  </div>
                ))}
              </div>
            </>
          )}
        </div>

        {/* Прийняти — дія-згода, тож зелений тон, як «Створити» і «Зберегти»
            скрізь у застосунку; синя пігулка на бірюзовому екрані читалась
            чужою. Хід дії — спінер родини, а не підміна підпису. */}
        <button
          className={`mbtn success${ctaLoading ? ' is-loading' : ''}`}
          onClick={handleJoin}
          disabled={ctaLoading}
        >
          {tr('Прийняти запрошення')}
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
        <div className="glass" style={{ margin: 'var(--g3) var(--g3) var(--g2)', padding: 'var(--pad-card) var(--g4)', borderRadius: 'var(--r-lg)' }}>
          <div style={{ display: 'flex', alignItems: 'center', gap: 'var(--g2-5)' }}>
            <GlassDbIcon type={dbInfo?.db_type} color={dbInfo?.db_color} size={34} />
            <div style={{ minWidth: 0 }}>
              <div style={{ fontSize: 'var(--fs-sub)', fontWeight: 'var(--fw-bold)', color: 'var(--t1)', overflowWrap: 'anywhere' }}>{dbInfo?.db_name}</div>
              <div style={{ fontSize: 'var(--fs-cap1)', color: 'var(--t3)', marginTop: 2 }}>{dbTypeLabel(dbInfo?.db_type)}</div>
            </div>
            <span className="bdg bdg-info" style={{ marginLeft: 'auto', flexShrink: 0 }}>{tr('Публічний перегляд')}</span>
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
                {/* Превʼю бази для рієлтора — та сама картка (`ObjCardBody`).
                    Сума тут — СИРА ставка з одиницею («$18/м²»): превʼю площ для
                    розрахунку місячної не несе. Валюта власника — з превʼю. */}
                <ObjCardBody
                  status={(p.property_status ?? 'free') as PropertyStatus}
                  name={p.property_name ?? ''}
                  price={p.property_status === 'for_sale'
                    ? (p.property_sale_price != null ? { value: p.property_sale_price, unit: '', currency: p.owner_currency ?? undefined } : null)
                    : p.property_rent_rate != null
                      ? { value: p.property_rent_rate, unit: rentUnitLabel(p.property_rent_type), currency: p.owner_currency ?? undefined }
                      : null}
                  showStatus={!!p.property_status}
                  facts={{ floor: p.property_floor, areaUseful: p.property_area_useful, areaTotal: p.property_area_total }}
                />
              </div>
            ))}
          </div>
        )}
      </div>

      {/* Синя первинна, а не зелена: зелене скло на фіолетовому екрані
          читається оливковим (той самий ефект на рожевому — див. журнал). */}
      <button
        className={`mbtn${ctaLoading ? ' is-loading' : ''}`}
        onClick={handleJoin}
        disabled={ctaLoading}
      >
        {tr('Підключити базу та зареєструватись')}
      </button>
    </div>
  )
}
