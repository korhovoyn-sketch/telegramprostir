'use client'

import { useCallback, useEffect, useState } from 'react'
import { useAppStore } from '@/store/appStore'
import { hapticImpact, hapticNotify } from '@/lib/telegram'
import { useNotifications } from '@/hooks/useNotifications'
import { useLeaseAlerts, type LeaseAlert } from '@/hooks/useLeaseAlerts'
import { useUpcomingPayments, type PaymentAlert } from '@/hooks/useUpcomingPayments'
import { useViewerActivity, type ViewedTarget, type ViewerActivity } from '@/hooks/useViewerActivity'
import TabBar from '@/components/ui/TabBar'
import RetryState from '@/components/ui/RetryState'
import ActionSheet from '@/components/ui/ActionSheet'
import { SkeletonList } from '@/components/ui/SkeletonLoader'
import { IconX, IconBell, IconEye, IconCurrencyDollar, IconAlertTriangle, IconClock, IconCalendar, IconKey, IconChevronRight, IconBuilding, IconTabBookmark, GlassDbIcon, IconWifiOff } from '@/components/Icons'
import Segmented from '@/components/ui/Segmented'
import { formatDate, daysSince, pluralUk, objectsWord, formatLeaseDate, formatPrice } from '@/lib/utils'
import { notificationText } from '@/lib/notificationText'
import type { Notification } from '@/types'
import { tr } from '@/lib/i18n'

// Вкладки описують ЛИШЕ те, що застосунок реально створює. Рядки в `notifications` пише виключно edge-функція
// `send-reminders` (клієнтський INSERT заборонений 035), і типів у неї два. Перегляди власної вкладки не мають:
// четверта на 375px обрізала підпис.
type NotifTab = 'all' | 'lease' | 'payments'
const TAB_TYPES: Record<NotifTab, string[] | null> = { all: null, lease: ['lease_reminder'], payments: ['rent_reminder'] }

/** Скільки чекаємо на ВСІ блоки, перш ніж показати ті, що є. */
const SETTLE_MS = 3000

const daysText = (d: number) => `${d} ${pluralUk(d, tr('день'), tr('дні'), tr('днів'))}`

function leaseText(a: LeaseAlert): string {
  if (a.days < 0) return tr('Договір закінчився {0} тому', daysText(-a.days))
  if (a.days === 0) return tr('Договір закінчується сьогодні')
  return tr('Залишилось {0}', daysText(a.days))
}

function payText(a: PaymentAlert): string {
  if (a.days < 0) return tr('Прострочено на {0}', daysText(-a.days))
  if (a.days === 0) return tr('Оплата сьогодні')
  return tr('Через {0}', daysText(a.days))
}

function viewsText(v: ViewerActivity): string {
  const n = (kind: ViewedTarget['kind']) => v.targets.filter((t) => t.kind === kind).length
  const props = n('property'), dbs = n('database'), cols = n('collection')
  return [
    props > 0 ? `${props} ${objectsWord(props)}` : null,
    dbs > 0 ? `${dbs} ${pluralUk(dbs, tr('база'), tr('бази'), tr('баз'))}` : null,
    cols > 0 ? `${cols} ${pluralUk(cols, tr('підбірка'), tr('підбірки'), tr('підбірок'))}` : null,
  ].filter(Boolean).join(' · ')
}

/** Про що нагадування: обʼєкт і дата. Без них кожен рядок сам по собі. */
function subjectOf(n: Notification): string {
  const d = (n.data ?? {}) as Record<string, string | undefined>
  const date = d.due_date ?? d.lease_end_date
  return d.property_id && date ? `${n.type}:${d.property_id}:${date}` : n.id
}

/** Рівень терміновості → іконка: одна на обидва закріплені блоки. */
function LevelIcon({ level, calm }: { level: LeaseAlert['level']; calm: React.ReactNode }) {
  if (level === 'overdue') return <IconAlertTriangle size={18} color="var(--err)" />
  if (level === 'critical') return <IconClock size={18} color="var(--warn)" />
  return <>{calm}</>
}

export default function NotificationsScreen() {
  const navigate = useAppStore((s) => s.navigate)
  const user = useAppStore((s) => s.user)
  const { notifications, error: loadError, hasMore, loadNotifications, loadMore, markSeen, dismiss, subscribeToNotifications } = useNotifications()
  const { items: leaseAlerts, settled: leaseSettled, failed: leaseFailed, load: loadLeases } = useLeaseAlerts()
  const { items: payAlerts, settled: paySettled, failed: payFailed, load: loadPayments } = useUpcomingPayments()
  const { items: viewers, settled: viewsSettled, failed: viewsFailed, load: loadViews } = useViewerActivity()
  const [tab, setTab] = useState<NotifTab>('all')
  // Чиї перегляди розкрито. Окремо від `open`: шит зʼїжджає ще 300 мс, і весь цей час його вміст мусить бути.
  const [viewer, setViewer] = useState<ViewerActivity | null>(null)
  const [viewerOpen, setViewerOpen] = useState(false)
  const [listLoaded, setListLoaded] = useState(false)
  const [waited, setWaited] = useState(false)
  const [busyMore, setBusyMore] = useState(false)
  // Що було новим на момент входу. Сервер дізнається про прочитання одразу, а ПОЗНАЧКА лишається до виходу з
  // екрана: доти вона гасла ще до того, як людина встигала побачити, що саме нове.
  const [fresh, setFresh] = useState<ReadonlySet<string>>(new Set())

  // `!== false`: на старому бекенді колонки може не бути, і тоді розділ увімкнений.
  const viewsOn = user?.notification_views !== false

  const loadAll = useCallback(() => {
    void loadNotifications().then(setListLoaded)
    void loadLeases()
    void loadPayments()
    if (viewsOn) void loadViews()
  }, [loadNotifications, loadLeases, loadPayments, loadViews, viewsOn])

  useEffect(() => { loadAll() }, [loadAll])
  useEffect(() => subscribeToNotifications(), [subscribeToNotifications])
  useEffect(() => {
    const t = setTimeout(() => setWaited(true), SETTLE_MS)
    return () => clearTimeout(t)
  }, [])

  // Лише ПІСЛЯ вдалого завантаження: інакше збій мережі позначав би прочитаним те, чого екран не показав.
  // Працює й для рядка, що приїхав, поки екран відкритий.
  useEffect(() => {
    if (!listLoaded) return
    const unread = notifications.filter((n) => !n.is_read).map((n) => n.id)
    if (unread.length === 0) return
    setFresh((prev) => new Set([...prev, ...unread]))
    void markSeen()
  }, [notifications, listLoaded, markSeen])

  const showLease = tab !== 'payments' && leaseAlerts.length > 0
  // Платежі й договори — СТАН, а не подія: тримаються, доки є причина, і самі зникають. Тому без хрестика.
  const showPay = tab !== 'lease' && payAlerts.length > 0
  const showViews = viewsOn && tab === 'all' && viewers.length > 0

  const types = TAB_TYPES[tab]
  const filtered = types ? notifications.filter((n) => types.includes(n.type)) : notifications
  // Про той самий строк бот нагадує кілька разів (за 30, 7 і 1 день). На екрані це один рядок — найсвіжіший;
  // решта їде з ним, щоб хрестик прибирав нагадування, а не відкривав під ним таке саме старіше.
  const bySubject = new Map<string, Notification[]>()
  for (const n of filtered) {
    const key = subjectOf(n)
    bySubject.set(key, [...(bySubject.get(key) ?? []), n])
  }
  const groups = new Map<string, Notification[][]>()
  for (const same of bySubject.values()) {
    const d = daysSince(same[0].created_at)
    const key = d <= 0 ? tr('Сьогодні') : d === 1 ? tr('Вчора') : d < 7 ? tr('Цього тижня') : tr('Раніше')
    groups.set(key, [...(groups.get(key) ?? []), same])
  }

  const anyBlock = filtered.length > 0 || showLease || showPay || showViews
  // Довше за `SETTLE_MS` не тримаємо — але лише коли Є що показати: «Немає сповіщень» до відповіді було б неправдою.
  const settled = (waited && anyBlock) || ((listLoaded || loadError !== null || notifications.length > 0)
    && leaseSettled && paySettled && (viewsSettled || !viewsOn))
  const failed = loadError !== null || leaseFailed || payFailed || (viewsOn && viewsFailed)

  // Ріелтору й гостю договорів не показуємо ніколи: вкладки, порожні назавжди, — тупик. Але роль лише вибирає
  // домашній екран: у ріелтора можуть бути й власні бази, тоді вкладки потрібні.
  const showTabs = user?.role === 'owner' || leaseAlerts.length > 0
    || notifications.some((n) => n.type === 'lease_reminder')

  const empty = tab === 'lease'
    ? { h: tr('Договори не закінчуються'), s: tr('Нагадаємо за 30, 7 і 1 день до кінця. Дату вкажіть, коли здаєте обʼєкт в оренду.') }
    : tab === 'payments'
      ? { h: tr('Найближчих платежів немає'), s: tr('Тут видно оплати на 14 днів наперед — за розкладом, який ви задали в обʼєкті.') }
      : {
          h: tr('Немає сповіщень'),
          s: user?.role === 'realtor' ? tr('Тут буде видно, коли клієнт відкриє вашу підбірку.')
            : user?.role === 'guest' ? tr('Тут зʼявляться нагадування про оплату оренди.')
            : tr('Тут зʼявляться платежі, терміни договорів і хто переглядав ваші обʼєкти.'),
        }

  function open(n: Notification) {
    const propertyId = (n.data as Record<string, string> | null)?.property_id
    if (!propertyId) return
    hapticImpact('light')
    // Про договір — на сам обʼєкт: продовжити чи звільнити вирішують там, а не в календарі платежів.
    if (n.type === 'rent_reminder') navigate('payment-calendar', { propertyId })
    else navigate('property-detail', { propertyId })
  }

  function openTarget(t: ViewedTarget) {
    setViewerOpen(false)
    hapticImpact('light')
    if (t.kind === 'property') navigate('property-detail', { propertyId: t.id, dbId: t.dbId })
    else if (t.kind === 'database') navigate('db-objects', { dbId: t.id })
    else navigate('sharing-analytics', { collectionId: t.id })
  }

  return (
    <div className="scr bg-teal">
      <div className="hdr">
        <div className="hdr-sp" />
        <div className="hdr-t">{tr('Сповіщення')}</div>
        {settled && filtered.length > 0 ? (
          // Без питання «точно?»: є «Скасувати» в тості, а платежі й договори, що ще чекають, лишаються на екрані.
          <button
            className="hdr-a txt"
            aria-label={tr('Очистити сповіщення')}
            onClick={() => { hapticNotify('warning'); void dismiss({ types }) }}
          >
            {tr('Очистити')}
          </button>
        ) : (
          <div className="hdr-sp" />
        )}
      </div>

      <div className="body">
        {showTabs && (
          <Segmented
            bar
            label={tr('Сповіщення')}
            value={tab}
            onChange={setTab}
            options={[
              { value: 'all', label: tr('Всі') },
              { value: 'lease', label: tr('Договори'), count: leaseAlerts.length || undefined },
              { value: 'payments', label: tr('Платежі'), count: payAlerts.length || undefined },
            ]}
          />
        )}

        {!settled ? (
          <SkeletonList count={5} />
        ) : !anyBlock && failed ? (
          <RetryState subtitle={loadError ?? undefined} onRetry={loadAll} />
        ) : !anyBlock ? (
          <div className="empty-state" style={{ paddingTop: 'var(--g8)' }}>
            <div className="empty-ic"><IconBell size={32} /></div>
            <div className="empty-h">{empty.h}</div>
            <div className="empty-s">{empty.s}</div>
          </div>
        ) : (
          <>
            {/* Частина джерел не відповіла: показане — правда, але не вся. */}
            {failed && (
              <div className="notif-l glass-s">
                <button type="button" className="notif-i" onClick={loadAll}>
                  <div className="notif-ic glass-s"><IconWifiOff size={18} color="var(--warn)" /></div>
                  <div className="notif-mn">
                    <div className="notif-n">{tr('Завантажилось не все')}</div>
                    <div className="notif-s">{tr('Натисніть, щоб спробувати ще раз')}</div>
                  </div>
                </button>
              </div>
            )}

            {showPay && (
              <>
                <div className="over">{tr('Найближчі платежі')}</div>
                <div className="notif-l glass-s">
                  {payAlerts.map((a) => (
                    <button
                      key={a.propertyId}
                      type="button"
                      className={`notif-i lvl-${a.level}`}
                      onClick={() => { hapticImpact('light'); navigate('payment-calendar', { propertyId: a.propertyId, dbId: a.dbId }) }}
                    >
                      <div className="notif-ic glass-s"><LevelIcon level={a.level} calm={<IconCurrencyDollar size={18} color="var(--ok-fg)" />} /></div>
                      <div className="notif-mn">
                        <div className="notif-hd">
                          <div className="notif-n">{a.name}</div>
                          {a.amount > 0 && <span className="notif-t sum">{formatPrice(a.amount, user?.currency)}</span>}
                        </div>
                        <div className="notif-s">
                          {payText(a)}{a.partial ? ` · ${tr('частково')}` : ''}{a.tenantName ? ` · ${a.tenantName}` : ''}
                        </div>
                      </div>
                    </button>
                  ))}
                </div>
              </>
            )}

            {showLease && (
              <>
                <div className="over">{tr('Терміни договорів')}</div>
                <div className="notif-l glass-s">
                  {leaseAlerts.map((a) => (
                    <button
                      key={a.propertyId}
                      type="button"
                      className={`notif-i lvl-${a.level}`}
                      onClick={() => { hapticImpact('light'); navigate('property-detail', { propertyId: a.propertyId, dbId: a.dbId }) }}
                    >
                      <div className="notif-ic glass-s"><LevelIcon level={a.level} calm={<IconCalendar size={18} color="var(--t3)" />} /></div>
                      <div className="notif-mn">
                        <div className="notif-hd">
                          <div className="notif-n">{a.name}</div>
                          <span className="notif-t">{formatLeaseDate(a.leaseEnd)}</span>
                        </div>
                        <div className="notif-s">{leaseText(a)}{a.tenantName ? ` · ${a.tenantName}` : ''}</div>
                      </div>
                    </button>
                  ))}
                </div>
              </>
            )}

            {showViews && (
              <>
                <div className="over">{tr('Хто переглядав')}</div>
                <div className="notif-l glass-s">
                  {viewers.map((v) => (
                    <button
                      key={v.viewerId ?? 'link'}
                      type="button"
                      className="notif-i"
                      onClick={() => { hapticImpact('light'); setViewer(v); setViewerOpen(true) }}
                    >
                      <div className="notif-ic glass-s"><IconEye size={18} color="var(--info-fg)" /></div>
                      <div className="notif-mn">
                        <div className="notif-hd">
                          <div className="notif-n">{v.viewerName}</div>
                          <span className="notif-t">{formatDate(v.lastAt)}</span>
                        </div>
                        <div className="notif-s">{viewsText(v)}</div>
                      </div>
                    </button>
                  ))}
                </div>
              </>
            )}

            {[...groups].map(([group, items]) => (
              <div key={group}>
                <div className="over">{group}</div>
                <div className="notif-l glass-s">
                  {items.map((same) => {
                    const n = same[0]
                    const text = notificationText(n)
                    const inner = (
                      <>
                        <div className="notif-ic glass-s">
                          {n.type === 'rent_reminder' ? <IconCurrencyDollar size={18} color="var(--ok-fg)" />
                            : n.type === 'lease_reminder' ? <IconKey size={18} color="var(--violet)" />
                            : <IconBell size={18} color="var(--t3)" />}
                        </div>
                        <div className="notif-mn">
                          <div className="notif-hd">
                            <div className="notif-n">{text.title}</div>
                            <span className="notif-t">{formatDate(n.created_at)}</span>
                          </div>
                          {text.body && <div className="notif-s">{text.body}</div>}
                        </div>
                      </>
                    )
                    return (
                      <div key={n.id} className={`notif-i split${same.some((x) => fresh.has(x.id)) ? ' fresh' : ''}`}>
                        {(n.data as Record<string, string> | null)?.property_id
                          ? <button type="button" className="notif-go" onClick={() => open(n)}>{inner}</button>
                          : <div className="notif-go">{inner}</div>}
                        <button
                          type="button"
                          className="notif-del"
                          aria-label={tr('Видалити сповіщення')}
                          onClick={() => { hapticNotify('warning'); void dismiss(same) }}
                        >
                          <IconX size={14} />
                        </button>
                      </div>
                    )
                  })}
                </div>
              </div>
            ))}

            {hasMore && notifications.length > 0 && (
              <div className="notif-more">
                <button
                  className="range-chip"
                  disabled={busyMore}
                  onClick={async () => { setBusyMore(true); await loadMore(); setBusyMore(false) }}
                >
                  {busyMore ? tr('Завантаження…') : tr('Показати ще')}
                </button>
              </div>
            )}
          </>
        )}

        <div style={{ height: 80 }} />
      </div>

      <ActionSheet
        open={viewerOpen}
        title={viewer?.viewerName ?? ''}
        subtitle={tr('Що переглядали за 7 днів')}
        onClose={() => setViewerOpen(false)}
        actions={[{ label: tr('Закрити'), variant: 'secondary', onClick: () => setViewerOpen(false) }]}
      >
        <div className="sheet-group">
          {viewer?.targets.map((t) => (
            <button key={`${t.kind}-${t.id}`} type="button" className="sheet-row" onClick={() => openTarget(t)}>
              {t.kind === 'database'
                ? <span className="sheet-ic bare"><GlassDbIcon type={t.dbType} color={t.dbColor} size={32} /></span>
                : <span className="sheet-ic">{t.kind === 'property' ? <IconBuilding size={16} /> : <IconTabBookmark size={16} />}</span>}
              <span className="sheet-lbl">
                {t.name}
                <small className="ap-sub">
                  {t.count} {pluralUk(t.count, tr('перегляд'), tr('перегляди'), tr('переглядів'))} · {formatDate(t.lastAt)}
                </small>
              </span>
              <IconChevronRight size={16} className="sheet-chev" />
            </button>
          ))}
        </div>
      </ActionSheet>

      <TabBar />
    </div>
  )
}
