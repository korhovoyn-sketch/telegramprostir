'use client'

import { useEffect, useState } from 'react'
import { useAppSlice, useAppStore } from '@/store/appStore'
import { readInChunks, byKeys } from '@/lib/fetchAll'
import { supabase } from '@/lib/supabase'
import Header from '@/components/ui/Header'
import RetryState from '@/components/ui/RetryState'
import ShareSheet from '@/components/ui/ShareSheet'
import { IconShare, IconEye, IconChartLine } from '@/components/Icons'
import { formatDate, daysSince, humanizeDbError } from '@/lib/utils'
import type { PropertyView } from '@/types'
import { tr } from '@/lib/i18n'
import { viewerLabel } from '@/lib/viewTracking'

const WEEKDAY = () => ([tr('Нд'), tr('Пн'), tr('Вт'), tr('Ср'), tr('Чт'), tr('Пт'), tr('Сб')])

// Last 7 days labels, oldest first (index 0 = 6 days ago, index 6 = today)
function last7DayLabels(): string[] {
  const now = new Date()
  return Array.from({ length: 7 }, (_, i) => {
    const d = new Date(now)
    d.setDate(now.getDate() - (6 - i))
    return WEEKDAY()[d.getDay()]
  })
}

export default function SharingAnalyticsScreen() {
  const { screenParams } = useAppSlice('screenParams')
  const userId = useAppStore((s) => s.user?.id)
  const [views, setViews] = useState<PropertyView[]>([])
  const [loading, setLoading] = useState(true)
  const [reloadKey, setReloadKey] = useState(0)
  // Третій інстанс класу «збій видається за порожнечу» (після гостей і
  // команди): без власного стану помилка завантаження малювала «Немає
  // переглядів» — тобто ВПЕВНЕНУ відповідь про дані, яких екран не бачив.
  const [loadErr, setLoadErr] = useState<string | null>(null)
  const [chartData, setChartData] = useState<number[]>(Array(7).fill(0))
  const [showShare, setShowShare] = useState(false)

  useEffect(() => {
    // Cancellation guard: rapid navigation between two share targets must not
    // let the earlier (slower) request overwrite the newer screen's data.
    let cancelled = false
    async function load() {
      if (!userId || (!screenParams.propertyId && !screenParams.dbId && !screenParams.collectionId)) return
      setLoading(true)
      try {
        // Use a 30-day window for the viewer list; chart is last 7 days
        const thirtyDaysAgo = new Date(Date.now() - 30 * 86400000).toISOString()
        // Власні відкриття — не аудиторія: у проді їх було 799 із 809, і екран показував власникові його самого.
        const notMe = `viewer_id.is.null,viewer_id.neq.${userId}`
        let viewData: PropertyView[] = []

        if (screenParams.propertyId) {
          // Property-level: filter directly by property_id
          const { data, error } = await supabase
            .from('property_views')
            .select('id,property_id,viewer_id,viewer_name,action,created_at')
            .eq('property_id', screenParams.propertyId)
            .or(notMe)
            .gte('created_at', thirtyDaysAgo)
            .order('created_at', { ascending: false })
            .limit(200)
          if (error) throw error
          viewData = (data ?? []) as PropertyView[]
        } else if (screenParams.dbId) {
          // DB-level: resolve property IDs first, then filter views
          const { data: props, error: propsErr } = await supabase
            .from('properties')
            .select('id')
            .eq('db_id', screenParams.dbId)
          if (propsErr) throw propsErr
          const propIds = (props ?? []).map((p: { id: string }) => p.id)

          if (propIds.length > 0) {
            // Пачками: база на 200+ обʼєктів давала 414 на весь екран. Межа 200
            // — після злиття, по найсвіжіших, як і була.
            const merged = await readInChunks(propIds, async (chunk) => {
              const { data, error } = await supabase
                .from('property_views')
                .select('id,property_id,viewer_id,viewer_name,action,created_at,property:properties(name)')
                .in('property_id', chunk)
                .or(notMe)
                .gte('created_at', thirtyDaysAgo)
                .order('created_at', { ascending: false })
                .limit(200)
              if (error) throw error
              return (data ?? []) as unknown as PropertyView[]
            }, byKeys<PropertyView>(['created_at', 'desc'], ['id', 'asc']))
            viewData = merged.slice(0, 200)
          }

          // Public opens of the DB itself (/v?db=…) live in rows keyed by
          // db_id (migration 040). Best-effort: on an older backend the
          // column doesn't exist and the query errors — just skip it.
          const { data: dbOpens } = await supabase
            .from('property_views')
            .select('id,property_id,viewer_id,viewer_name,action,created_at')
            .eq('db_id', screenParams.dbId)
            .or(notMe)
            .gte('created_at', thirtyDaysAgo)
            .order('created_at', { ascending: false })
            .limit(200)
          if (dbOpens?.length) {
            viewData = [...viewData, ...(dbOpens as PropertyView[])]
              .sort((a, b) => b.created_at.localeCompare(a.created_at))
              .slice(0, 200)
          }
        } else if (screenParams.collectionId) {
          // Відкриття підбірки (/v?col=…) пишуться рядком із `collection_id`
          // (міграція 040), і рієлтор має на них SELECT-політику
          // `views_col_realtor_select`. Доти ці рядки НІХТО не читав: екран
          // відкривався лише з `propertyId` або `dbId`, тож дані збирались і
          // не показувались — рієлтор не міг дізнатись, чи клієнт відкрив
          // надіслану підбірку.
          const { data, error } = await supabase
            .from('property_views')
            .select('id,property_id,viewer_id,viewer_name,action,created_at')
            .eq('collection_id', screenParams.collectionId)
            .or(notMe)
            .gte('created_at', thirtyDaysAgo)
            .order('created_at', { ascending: false })
            .limit(200)
          if (error) throw error
          viewData = (data ?? []) as PropertyView[]
        }

        if (cancelled) return
        setViews(viewData)

        // Chart: count per day for the last 7 days only
        const dayData = Array(7).fill(0)
        viewData.forEach((v) => {
          const diff = daysSince(v.created_at)
          if (diff >= 0 && diff < 7) dayData[6 - diff]++
        })
        setChartData(dayData)
        setLoadErr(null)
      } catch (e) {
        if (!cancelled) setLoadErr(humanizeDbError(e))
      } finally {
        if (!cancelled) setLoading(false)
      }
    }
    load()
    return () => { cancelled = true }
  }, [userId, screenParams.propertyId, screenParams.dbId, screenParams.collectionId, reloadKey])

  const maxVal = Math.max(...chartData, 1)

  // Stats are based on the last 7 days only (matches chart label)
  const last7Views = views.filter((v) => daysSince(v.created_at) < 7)
  const todayViews = views.filter((v) => daysSince(v.created_at) === 0)

  const kind: 'prop' | 'db' | 'col' = screenParams.propertyId ? 'prop'
    : screenParams.collectionId ? 'col' : 'db'
  const shareTargetId = (screenParams.propertyId ?? screenParams.collectionId ?? screenParams.dbId) as string
  const COPY = {
    prop: { title: tr('Поділитись обʼєктом'), name: tr('Обʼєкт'), text: tr('Перегляньте цей обʼєкт нерухомості'),
            empty: tr('Поділись посиланням, щоб рієлтори побачили обʼєкти') },
    db:   { title: tr('Аналітика бази'), name: tr('База'), text: tr('Перегляньте базу нерухомості'),
            empty: tr('Поділись посиланням, щоб рієлтори побачили обʼєкти') },
    col:  { title: tr('Аналітика підбірки'), name: tr('Підбірка'), text: tr('Перегляньте підбірку обʼєктів'),
            empty: tr('Надішли підбірку клієнту — тут буде видно, коли він її відкрив') },
  }[kind]

  return (
    <div className="scr bg-pink">
      <Header title={COPY.title} backLabel={tr('Назад')} />

      <div className="body">
        {/* Views count */}
        <div className="stat-g">
          <div className="stat glass-s" style={{ gridColumn: 'span 2' }}>
            <div className="stat-n">{last7Views.length}</div>
            <div className="stat-l">{tr('Переглядів за 7 днів')}</div>
          </div>
          <div className="stat glass-s">
            <div className="stat-n">{todayViews.length}</div>
            <div className="stat-l">{tr('Сьогодні')}</div>
          </div>
        </div>

        {/* Chart */}
        <div className="chart-box glass-s" style={{ margin: '0 var(--g3) var(--g4)' }}>
          <div className="chart-h">
            <span className="chart-t">
              <IconChartLine size={14} color="var(--info-fg)" />
              {' '}{tr('Перегляди')}
            </span>
            <span className="chart-s">{tr('Останні 7 днів')}</span>
          </div>

          <svg width="100%" height="80" viewBox="0 0 280 80" style={{ display: 'block' }}>
            {[0, 1, 2, 3].map(i => (
              <line key={i} x1="0" y1={i * 20 + 10} x2="280" y2={i * 20 + 10} stroke="rgba(255,255,255,.06)" strokeWidth="1" />
            ))}
            <polyline
              fill="none"
              stroke="url(#chartGrad)"
              strokeWidth="2"
              strokeLinecap="round"
              strokeLinejoin="round"
              points={chartData.map((v, i) => {
                const x = (i / 6) * 260 + 10
                const y = 70 - (v / maxVal) * 55
                return `${x},${y}`
              }).join(' ')}
            />
            <polygon
              fill="url(#areaGrad)"
              points={[
                ...chartData.map((v, i) => {
                  const x = (i / 6) * 260 + 10
                  const y = 70 - (v / maxVal) * 55
                  return `${x},${y}`
                }),
                '270,70', '10,70'
              ].join(' ')}
            />
            {chartData.map((v, i) => {
              const x = (i / 6) * 260 + 10
              const y = 70 - (v / maxVal) * 55
              return v > 0 ? <circle key={i} cx={x} cy={y} r="3" fill="#7AB3FF" /> : null
            })}
            <defs>
              <linearGradient id="chartGrad" x1="0" y1="0" x2="280" y2="0" gradientUnits="userSpaceOnUse">
                <stop offset="0%" stopColor="#7AB3FF" />
                <stop offset="100%" stopColor="#A87CFF" />
              </linearGradient>
              <linearGradient id="areaGrad" x1="0" y1="0" x2="0" y2="80" gradientUnits="userSpaceOnUse">
                <stop offset="0%" stopColor="rgba(122,179,255,.22)" />
                <stop offset="100%" stopColor="rgba(122,179,255,.02)" />
              </linearGradient>
            </defs>
          </svg>

          <div className="dl-row">
            {last7DayLabels().map((d, i) => (
              <span key={i} className="dl-x">{d}</span>
            ))}
          </div>
        </div>

        {/* Recent viewers */}
        <div className="over">
          <span style={{ display: 'flex', alignItems: 'center', gap: 'var(--g1-5)' }}><IconEye size={14} color="var(--info)" />{tr('Останні перегляди')}</span>
          <span className="over-a">
            <IconEye size={12} /> {last7Views.length} {tr('за 7 днів')}
          </span>
        </div>

        {loading ? (
          <div className="loader-wrap" style={{ paddingTop: 'var(--g6)' }}>
            <div className="loader" />
          </div>
        ) : loadErr ? (
          <RetryState onRetry={() => setReloadKey((k) => k + 1)} subtitle={loadErr} />
        ) : views.length === 0 ? (
          <div className="empty-state" style={{ paddingTop: 'var(--g6)' }}>
            <div className="empty-ic"><IconEye size={32} /></div>
            <div className="empty-h">{tr('Немає переглядів')}</div>
            <div className="empty-s">{COPY.empty}</div>
          </div>
        ) : (
          <div className="view-l glass-s" style={{ margin: '0 var(--g3) var(--g4)' }}>
            {views.slice(0, 15).map((v) => (
              <div key={v.id} className="view-i">
                <div className="view-av av-grad-2">
                  {(v.viewer_name ? viewerLabel(v.viewer_name) : '?').charAt(0).toUpperCase()}
                </div>
                <div className="view-mn">
                  <div className="view-n">{viewerLabel(v.viewer_name)}</div>
                  <div className="view-a">
                    {v.action === 'photo' ? tr('переглянув фото') :
                     v.action === 'document' ? tr('завантажив документ') :
                     v.action === 'share' ? tr('поділився посиланням') :
                     v.action === 'favorite' ? tr('додав до обраних') :
                     // В аналітиці бази без назви незрозуміло, ЩО саме відкрили.
                     v.property?.name ?? (kind === 'db' ? tr('база') : tr('переглянув'))}
                  </div>
                </div>
                <div className="view-r">
                  <div
                    className="view-dot"
                    style={{
                      color: daysSince(v.created_at) === 0
                        ? 'var(--ok)' : 'var(--t4)'
                    }}
                  />
                  <span className="view-t">{formatDate(v.created_at)}</span>
                </div>
              </div>
            ))}
          </div>
        )}

        <div style={{ height: 80 }} />
      </div>

      <button className="mbtn" onClick={() => setShowShare(true)}>
        <IconShare size={18} />
        {tr('Поділитися')}
      </button>

      <ShareSheet
        open={showShare}
        kind={kind}
        id={shareTargetId}
        name={COPY.name}
        shareText={COPY.text}
        onClose={() => setShowShare(false)}
      />
    </div>
  )
}
