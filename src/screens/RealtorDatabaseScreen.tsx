'use client'

import { useEffect, useState, useMemo } from 'react'
import { useAppSlice } from '@/store/appStore'
import { recordDbView } from '@/lib/viewTracking'
import RetryState from '@/components/ui/RetryState'
import { supabase } from '@/lib/supabase'
// Явні колонки, а не `*`: `properties.share_token` — це ПУБЛІЧНИЙ /v-лінк, і
// віддавати його підписаному рієлторові означає дати доступ, що переживе
// відписку (ротація токенів при відписці не робиться).
import { PROPERTY_WITH_PHOTOS, PROPERTY_WITH_PHOTOS_PRE043 } from '@/hooks/useProperties'
import { withOptionalColumns } from '@/lib/optionalColumns'
import Header from '@/components/ui/Header'
import SearchBar from '@/components/ui/SearchBar'
import { StatusBadge } from '@/components/ui/Badge'
import SkeletonLoader from '@/components/ui/SkeletonLoader'
import { IconShare, IconPhoto, IconMessage, IconBuilding, IconRuler, IconParking, IconCalendar, IconLock, IconSearch } from '@/components/Icons'
import { sharePublicUrl , hapticSelection } from '@/lib/telegram'
import { formatPrice, calcRentUtils, areaPair, rentUnitLabel, DB_TYPE_LABELS, getInitials, formatLeasePeriod, humanizeDbError, matchesQuery } from '@/lib/utils'
import type { Database, Property, PropertyStatus } from '@/types'

/** Те, що власник показує кожному з посиланням на базу — не рядок `users`. */
interface OwnerContact { first_name: string; last_name?: string; tg_username?: string; currency?: string }
import { tr } from '@/lib/i18n'

export default function RealtorDatabaseScreen() {
  const { screenParams, navigate, showToast, user } = useAppSlice('screenParams', 'navigate', 'showToast', 'user')
  const [db, setDb] = useState<Database | null>(null)
  const [owner, setOwner] = useState<OwnerContact | null>(null)
  const [properties, setProperties] = useState<Property[]>([])
  const [loading, setLoading] = useState(true)
  // Два РІЗНІ стани, і злиті вони давали тупик: `gone` — рядка бази RLS
  // більше не віддає (власник оновив чи відкликав посилання, 069 знімає
  // підписку), тож «Перевір підключення» й «Повторити» не допоможуть ніколи.
  const [error, setError] = useState<false | 'net' | 'gone'>(false)
  const [search, setSearch] = useState('')
  const [tab, setTab] = useState<'all' | PropertyStatus>('all')

  async function load() {
    if (!screenParams.dbId) return
    setLoading(true)
    setError(false)
    try {
      const [dbRes, propsRes] = await Promise.all([
        // idor-ok: рієлтор ПІДПИСАНИЙ на цю базу і ділиться нею далі — токен
        // потрібен саме тут (кнопка «Поділитись» нижче в цьому ж екрані).
        // Це свідоме рішення про рієлтора, НЕ про редактора команди.
        supabase.from('databases').select('id,owner_id,name,address,type,color,share_token,share_expires_at,created_at,updated_at').eq('id', screenParams.dbId).single(),
        // Ретрай без колонок, яких може ще не бути (043/064): без нього база
        // рієлтора на такому бекенді не відкривалась узагалі.
        withOptionalColumns((pre) => supabase.from('properties')
          .select(pre ? PROPERTY_WITH_PHOTOS_PRE043 : PROPERTY_WITH_PHOTOS)
          .eq('db_id', screenParams.dbId!).order('created_at', { ascending: false })),
      ])
      if (dbRes.error) {
        if (dbRes.error.code === 'PGRST116') { setError('gone'); return }
        throw dbRes.error
      }
      if (propsRes.error) throw propsRes.error
      const dbData = dbRes.data as Database
      setDb(dbData)
      setProperties((propsRes.data ?? []) as unknown as Property[])

      // Контакт власника — тим самим шляхом, що й публічна /v: превʼю за
      // share-токеном. Прямий запит у `users` не працював НІКОЛИ: єдина
      // політика таблиці — `users_own`, тож чужий рядок RLS не віддає, і картка
      // лишалась безіменним «Власник» без кнопки «Написати», а ціни йшли
      // валютою рієлтора. Превʼю віддає рівно те, що власник і так показує
      // кожному з цим посиланням (телефон — лише за його згодою, 061).
      if (dbData.share_token) {
        const { data: rows } = await supabase.rpc('get_public_db_preview', { p_token: dbData.share_token }).limit(1)
        const o = (Array.isArray(rows) ? rows[0] : null) as Record<string, unknown> | null
        const str = (v: unknown) => (typeof v === 'string' && v ? v : undefined)
        if (o && str(o.owner_first_name)) {
          setOwner({
            first_name: str(o.owner_first_name)!,
            last_name: str(o.owner_last_name),
            tg_username: str(o.owner_tg_username),
            currency: str(o.owner_currency),
          })
        }
      }
    } catch (e) {
      setError('net')
      showToast({ type: 'error', title: tr('Помилка завантаження'), subtitle: humanizeDbError(e) })
    } finally {
      setLoading(false)
    }
  }

  // eslint-disable-next-line react-hooks/exhaustive-deps
  useEffect(() => { load() }, [screenParams.dbId])

  // Слід перегляду БАЗИ: власник має бачити, хто з рієлторів реально працює
  // його базу, а не лише скільки анонімів відкрили публічний лінк.
  useEffect(() => {
    if (db) recordDbView(db.id, db.owner_id, user ?? null)
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [db?.id])

  const filtered = useMemo(() =>
    properties.filter((p) => {
      const matchSearch = matchesQuery(search, p.name, p.tenant_name, p.floor, p.address, p.description)
      const matchTab = tab === 'all' || p.status === tab
      return matchSearch && matchTab
    }),
  [properties, search, tab])

  const counts = useMemo(() => ({
    all: properties.length,
    free: properties.filter(p => p.status === 'free').length,
    occupied: properties.filter(p => p.status === 'occupied').length,
    for_sale: properties.filter(p => p.status === 'for_sale').length,
  }), [properties])

  if (!db) return (
    <div className="scr bg-cyan">
      <Header title={tr('База')} backLabel={tr('Бази')} />
      {error === 'gone' ? (
        // У `.body`, а не просто в `.scr`: на десктопі саме вона ставить
        // колонку читання, без неї текст лягав би від лівого краю рамки.
        <div className="body">
          <div className="empty-state" style={{ paddingTop: 48 }}>
            <div className="empty-ic"><IconLock size={32} /></div>
            <div className="empty-h">{tr('Доступу до бази більше немає')}</div>
            <div className="empty-s">{tr('Власник оновив або відкликав посилання. Попросіть у нього нове.')}</div>
          </div>
        </div>
      ) : error ? (
        <RetryState title={tr('Помилка завантаження')} subtitle={tr('Перевір підключення і спробуй ще раз')} onRetry={load} />
      ) : (
        <div className="loader-wrap"><div className="loader" /></div>
      )}
    </div>
  )

  return (
    <div className="scr bg-cyan">
      <Header title={db.name} subtitle={DB_TYPE_LABELS()[db.type]} backLabel={tr('Бази')} />

      <div className="body">
        {/* Owner card */}
        <div className="owner-c glass-s" style={{ margin: '0 var(--g3) var(--g3)' }}>
          <div className="owner-av av-grad-2">
            {owner ? getInitials(owner.first_name, owner.last_name ?? undefined) : tr('В')}
          </div>
          <div className="owner-mn">
            <div className="owner-n">
              {owner ? `${owner.first_name}${owner.last_name ? ' ' + owner.last_name : ''}` : tr('Власник')}
            </div>
            <div className="owner-s">
              {owner?.tg_username
                ? <span>@{owner.tg_username}</span>
                : <span>{tr('Власник бази')}</span>
              }
            </div>
          </div>
          {owner?.tg_username && (
            <button
              className="owner-act"
              aria-label={tr('Написати власнику')}
              onClick={() => window.Telegram?.WebApp?.openTelegramLink(`https://t.me/${owner.tg_username}`)}
            >
              <IconMessage size={16} />
            </button>
          )}
        </div>

        {/* Tabs */}
        <div className="seg">
          {([
            { id: 'all',      label: tr('Всі ({0})', counts.all) },
            { id: 'free',     label: tr('Вільно ({0})', counts.free) },
            { id: 'occupied', label: tr('Зайнято ({0})', counts.occupied) },
            { id: 'for_sale', label: tr('Продаж ({0})', counts.for_sale) },
          ] as { id: 'all' | 'free' | 'occupied' | 'for_sale'; label: string }[]).filter(t => t.id === 'all' || counts[t.id as keyof typeof counts] > 0).map((t) => (
            <div key={t.id} className={`seg-b ${tab === t.id ? 'on' : ''}`} onClick={() => { hapticSelection(); setTab(t.id) }}>
              {t.label}
            </div>
          ))}
        </div>

        <SearchBar value={search} onChange={setSearch} placeholder={tr('Пошук обʼєкту...')} />

        {loading ? (
          <SkeletonLoader rowHeight={200} />
        ) : filtered.length === 0 ? (
          <div className="empty-state" style={{ paddingTop: 'var(--g6)' }}>
            <div className="empty-ic"><IconSearch size={32} /></div>
            <div className="empty-h">{tr('Нічого не знайдено')}</div>
            <button
              style={{ marginTop: 'var(--g4)', padding: 'var(--g2) var(--g5)', borderRadius: 'var(--r-pill)', background: 'var(--glass-2)', border: 'var(--bd)', color: 'var(--t2)', fontSize: 'var(--fs-foot)', cursor: 'pointer' }}
              onClick={() => setSearch('')}
            >
              {tr('Очистити пошук')}
            </button>
          </div>
        ) : (
          <div className="list cards" style={{ marginBottom: 80 }}>
            {filtered.map((p) => {
              const { rent, total } = calcRentUtils(p.area_useful, p.area_total, p.rent_rate, p.rent_type, p.utilities_rate, p.area_basis, db?.type === 'parking')
              // A daily rate isn't a monthly total — show it as-is (/добу).
              const isDaily = p.rent_type === 'per_day'
              const dispVal = isDaily ? rent : total

              return (
                <div
                  key={p.id}
                  className="obj-card glass-s"
                  onClick={() => navigate('property-detail', { propertyId: p.id, dbId: db.id })}
                >
                  <div className="obj-hd">
                    <div>
                      <div className="obj-t">{p.name}</div>
                      {p.floor && <div className="obj-s" style={{ display: 'flex', alignItems: 'center', gap: 3 }}><IconBuilding size={12} color="var(--t3)" />{tr('{0} поверх', p.floor)}</div>}
                    </div>
                    <StatusBadge status={p.status} />
                  </div>
                  <div className="obj-met">
                    {areaPair(p.area_useful, p.area_total) && <div className="obj-mt"><IconRuler size={12} color="var(--t3)" /><span>{areaPair(p.area_useful, p.area_total)} {tr('м²')}</span></div>}
                    {p.has_parking && <div className="obj-mt"><IconParking size={12} color="var(--t3)" /><span>{p.parking_spaces} {tr('м.')}</span></div>}
                    {(p.photos?.length ?? 0) > 0 && <div className="obj-mt"><IconPhoto size={12} /> {p.photos!.length}</div>}
                    {p.status === 'occupied' && formatLeasePeriod(p.lease_start_date, p.lease_end_date) && (
                      <div className="obj-mt" style={{ gridColumn: '1 / -1', color: 'var(--t3)' }}>
                        <IconCalendar size={12} color="var(--t3)" />
                        <span>{formatLeasePeriod(p.lease_start_date, p.lease_end_date)}</span>
                      </div>
                    )}
                  </div>
                  {dispVal > 0 && (
                    <div className="obj-tot">
                      <div className="obj-tot-l">{isDaily ? tr('За добу') : tr('На місяць')}</div>
                      {/* Валюта ВЛАСНИКА, не глядача: рієлтор із ₴ бачив «₴2 000» там, де
                          власник, публічна /v і PDF кажуть «$2 000». `SharedCollectionScreen`
                          документує цей самий фікс у себе — тут його просто не застосували. */}
                      <div className="obj-tot-v">{formatPrice(dispVal, owner?.currency ?? user?.currency)}{isDaily ? rentUnitLabel(p.rent_type) : ''}</div>
                    </div>
                  )}
                </div>
              )
            })}
          </div>
        )}
      </div>

      {/* No UUID fallback: a link built from the raw id never resolves in /v.
          If the owner hasn't a token yet, hide the share action. */}
      {db.share_token && (
        <button className="mbtn" onClick={() => {
          sharePublicUrl('db', db.share_token!, tr('Перегляньте базу «{0}»', db.name))
        }}>
          <IconShare size={18} /> {tr('Поділитись базою')}
        </button>
      )}
    </div>
  )
}
