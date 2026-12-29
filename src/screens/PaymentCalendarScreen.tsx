'use client'

import { useEffect, useState, useMemo, useCallback } from 'react'
import { useAppSlice } from '@/store/appStore'
import RetryState from '@/components/ui/RetryState'
import { confirmAction } from '@/lib/confirm'
import { offlineGuard } from '@/lib/offline'
import { supabase } from '@/lib/supabase'
import { assertAffected } from '@/lib/dbWrite'
import Header from '@/components/ui/Header'
import { SkeletonList } from '@/components/ui/SkeletonLoader'
import { IconAlertTriangle, IconCalendar, IconClock, IconPlus, IconTrash, IconFile, IconCheckCircle, IconArchive, IconLayers, IconCheck, IconX, IconEdit, IconFolder } from '@/components/Icons'
import { formatPrice, humanizeDbError, objectsWord, pluralUk } from '@/lib/utils'
import { RENT_PAYMENT_COLUMNS, RENT_TERMS_COLUMNS, ARREARS_MONTHS_MAX, TENANCY_SPAN_COLUMNS, dueDateFor, expectedRentAt, fmtDueDate, isOwedUnderLease, isPartialRecord, owedFrom, RENT_PAYMENT_RECORD_COLUMNS, RENT_PAYMENT_RECORD_COLUMNS_PRE, remainingFor, tenantOnDate, trackedFromOffset, type RentTermsRow, type TenancySpan } from '@/lib/rentPayments'
import { fetchAllRows, fetchAllRowsOptional, readInChunks, byKeys } from '@/lib/fetchAll'
import type { Property, RentPayment, RentPaymentRecord } from '@/types'
import { locale, tr } from '@/lib/i18n'
import { useOwnerCurrency } from '@/hooks/useOwnerCurrency'

function daysUntil(dateStr: string): number {
  const today = new Date()
  today.setHours(0, 0, 0, 0)
  const due = new Date(dateStr + 'T00:00:00')
  return Math.round((due.getTime() - today.getTime()) / 86400000)
}

interface PaymentItem {
  property: Property
  schedule: RentPayment
  dueDate: string
  record: RentPaymentRecord | null
  /** Очікувана сума ЗА ЦЕЙ період — за умовами, що діяли тоді (072). */
  expected: number
  daysUntilDue: number
  monthOffset: number
}

type MonthCount = 1 | 2 | 3 | 6

export default function PaymentCalendarScreen() {
  const { screenParams, user, showToast, navigate } = useAppSlice('screenParams', 'user', 'showToast', 'navigate')
  // УСІ обʼєкти області (бази чи одного обʼєкта), а не лише зайняті. Поточні
  // платежі рахуються по зайнятих, але АРХІВ — це історія, і обʼєкт, який
  // звільнили, у ній лишається: доти його платежі зникали з архіву й із
  // «Всього отримано за весь час», а без жодного зайнятого обʼєкта архів був
  // недосяжний узагалі.
  const [properties, setProperties]   = useState<Property[]>([])
  // Валюта власника: гість і редактор інакше бачили платежі у своїй (080).
  const cur = useOwnerCurrency((screenParams.dbId as string | undefined) ?? properties.find(p => p.id === screenParams.propertyId)?.db_id,
    properties.find(p => p.id === screenParams.propertyId)?.owner_id)
  const occupied = useMemo(() => properties.filter(p => p.status === 'occupied'), [properties])
  // Періоди оренд з архіву правовідносин (067). `null` — архіву немає або він
  // не відповів: тоді межі й підписи працюють як до нього, без вигаданих дат.
  const [spans, setSpans]             = useState<TenancySpan[] | null>(null)
  // Історія умов оренди (072). `null` — історії немає: очікувана сума
  // береться з поточних умов, як і доти.
  const [terms, setTerms]             = useState<RentTermsRow[] | null>(null)
  const [schedules, setSchedules]     = useState<RentPayment[]>([])
  const [records, setRecords]         = useState<RentPaymentRecord[]>([])
  const [loading, setLoading]         = useState(true)
  const [loadError, setLoadError]     = useState<string | null>(null)

  const [monthsAhead, setMonthsAhead] = useState<MonthCount>(2)
  const [activeTab, setActiveTab]     = useState<'current' | 'archive'>('current')

  const [archiveRecords, setArchiveRecords] = useState<RentPaymentRecord[]>([])
  const [archiveLoading, setArchiveLoading] = useState(false)
  // Збій архіву мусить відрізнятись від порожнього архіву: перше — «не знаємо»,
  // друге — «підтверджених платежів не було». Тост живе секунди, порожній стан
  // лишається на екрані як відповідь.
  const [archiveError, setArchiveError] = useState(false)
  const [archiveLoaded, setArchiveLoaded]   = useState(false)

  const [showOnlyUnpaid, setShowOnlyUnpaid]     = useState(false)

  const propertyId = screenParams.propertyId as string | undefined
  const dbId       = screenParams.dbId       as string | undefined

  // ── Initial load ────────────────────────────────────────────────────────────
  const userId = user?.id
  const loadCurrent = useCallback(async () => {
    if (!userId) return
    setLoading(true)
    setLoadError(null)
    try {
      let propsQuery = supabase
        .from('properties')
        .select('id, db_id, owner_id, name, floor, status, rent_type, rent_rate, utilities_rate, tenant_name, lease_start_date, lease_end_date, area_useful, area_total, area_basis, sort_order, has_parking, parking_spaces, created_at, updated_at')
      // Видимість обмежує RLS (власник / член команди / гість) — клієнтський
      // owner_id-фільтр ховав би бази команди від редактора.

      if (propertyId)      propsQuery = propsQuery.eq('id', propertyId)
      else if (dbId)       propsQuery = propsQuery.eq('db_id', dbId)
      else { setLoading(false); return }

      const { data: propsData, error: propsErr } = await propsQuery
      if (propsErr) throw propsErr
      const props = (propsData ?? []) as unknown as Property[]
      setProperties(props)
      setSpans(null)
      setTerms(null)
      if (props.length === 0) { setSchedules([]); setRecords([]); setLoading(false); return }

      const allIds = props.map(p => p.id)
      const occIds = props.filter(p => p.status === 'occupied').map(p => p.id)

      // Архів оренд — ДОДАТКОВЕ джерело: його збій чи відсутність (067 не
      // накочена) не сміє забирати календар, тож він іде паралельно і без throw.
      const spansP = readInChunks(allIds, (chunk) => fetchAllRows<TenancySpan>((from, to, first) => supabase
        .from('tenancies').select(TENANCY_SPAN_COLUMNS, first ? { count: 'exact' } : undefined)
        .in('property_id', chunk)
        .order('started_at', { ascending: true }).order('id', { ascending: true })
        .range(from, to)), byKeys<TenancySpan>(['started_at', 'asc'], ['id', 'asc'])).then((rows) => rows, () => null)
      // Так само додатково: без історії умов борг рахується з поточної ставки,
      // як до 072, — це гірше, але не привід ховати календар.
      const termsP = occIds.length === 0 ? Promise.resolve(null) : readInChunks(occIds, (chunk) => fetchAllRows<RentTermsRow>((from, to, first) => supabase
        .from('property_rent_terms').select(RENT_TERMS_COLUMNS, first ? { count: 'exact' } : undefined)
        .in('property_id', chunk)
        .order('valid_until', { ascending: true }).order('id', { ascending: true })
        .range(from, to)), byKeys<RentTermsRow>(['valid_until', 'asc'], ['id', 'asc'])).then((rows) => rows, () => null)

      if (occIds.length > 0) {
        const schedData = await readInChunks(occIds, async (chunk) => {
          const { data, error } = await supabase
            .from('rent_payments').select(RENT_PAYMENT_COLUMNS).in('property_id', chunk).eq('is_active', true)
          if (error) throw error
          return (data ?? []) as RentPayment[]
        })
        setSchedules(schedData)
        await loadRecordsForIds(occIds, monthsAhead)
      } else {
        setSchedules([])
        setRecords([])
      }
      setSpans(await spansP)
      setTerms(await termsP)
    } catch (e) {
      const msg = humanizeDbError(e)
      setLoadError(msg)
      showToast({ type: 'error', title: tr('Помилка завантаження'), subtitle: msg })
    } finally {
      setLoading(false)
    }
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [userId, propertyId, dbId, showToast])

  useEffect(() => {
    loadCurrent()
    setArchiveLoading(false)
    setArchiveLoaded(false)
    setArchiveRecords([])
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [propertyId, dbId, userId])

  async function loadRecordsForIds(ids: string[], ahead: number) {
    // Назад — на всю глибину заборгованості, інакше оплачений борг минулого
    // місяця малювався б несплаченим. Межі — ЛОКАЛЬНІ календарні дати, а не
    // `toISOString()`: той у додатному поясі вночі дає попередній день.
    const from = dueDateFor(-ARREARS_MONTHS_MAX, 1)
    const to   = dueDateFor(ahead, 1)
    // `error` НЕ відкидати: без записів кожен item лишається без `record`, тож
    // СПЛАЧЕНА оренда малюється як несплачена/прострочена, смуга місяця дає
    // 0/N, а плитка «Отримано» — нуль. Тобто збій запиту виглядав як «орендар
    // не заплатив» — найдорожча з можливих неправд на грошовому екрані.
    //
    // Усі сторінки, а не першу: сервер обрізає відповідь межею `max_rows`
    // МОВЧКИ, і на базі в сотню обʼєктів вікно в 14 місяців її перевищує —
    // тобто сплачені платежі за хвостом сторінки малювались би боргом.
    const rows = await readInChunks(ids, (chunk) => fetchAllRowsOptional<RentPaymentRecord>((pre, pFrom, pTo, first) => supabase
      .from('rent_payment_records').select(pre ? RENT_PAYMENT_RECORD_COLUMNS_PRE : RENT_PAYMENT_RECORD_COLUMNS, first ? { count: 'exact' } : undefined)
      .in('property_id', chunk)
      .gte('due_date', from)
      .lte('due_date', to)
      .order('due_date', { ascending: false }).order('id', { ascending: true })
      .range(pFrom, pTo)), byKeys<RentPaymentRecord>(['due_date', 'desc'], ['id', 'asc']))
    setRecords(rows)
  }

  // Reload records when horizon changes (properties already loaded)
  useEffect(() => {
    if (loading || occupied.length === 0) return
    // Тепер `loadRecordsForIds` КИДАЄ на помилці, тож плаваючий виклик мусить
    // її ловити — інакше зміна горизонту давала б необроблену відмову промісу.
    loadRecordsForIds(occupied.map(p => p.id), monthsAhead).catch((e) => {
      // Без записів нового горизонту кожен його платіж читався б несплаченим.
      setLoadError(humanizeDbError(e))
      showToast({ type: 'error', title: tr('Не вдалося оновити платежі'), subtitle: humanizeDbError(e) })
    })
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [monthsAhead])

  // Load archive lazily on tab switch — all paid records regardless of month
  useEffect(() => {
    // `archiveLoading` СВІДОМО не в гарді: запит, перерваний зміною залежностей
    // (повтор завантаження екрана), скасовується прибиранням, і наступний прогін
    // мусить почати новий — інакше прапорець «вантажиться» лишався б назавжди.
    if (activeTab !== 'archive' || archiveLoaded || loading) return
    // Обʼєктів немає зовсім — архів законно порожній, а не «ще вантажиться».
    if (properties.length === 0) { setArchiveRecords([]); setArchiveLoaded(true); return }
    let cancelled = false
    const ids = properties.map(p => p.id)
    setArchiveLoading(true)
    // Усі сторінки: «Всього отримано за весь час» — це сума ВСІЄЇ історії, а
    // сервер мовчки обрізає відповідь на 1000 рядках. Перша сторінка давала
    // впевнену, але неповну суму саме у власника з найбільшою історією.
    // Частково оплачені — теж: гроші, що вже прийшли, — це історія отриманого,
    // і без них «Всього отримано» недораховувало б саме незакриті періоди.
    readInChunks(ids, (chunk) => fetchAllRowsOptional<RentPaymentRecord>((pre, from, to, first) => supabase
      .from('rent_payment_records').select(pre ? RENT_PAYMENT_RECORD_COLUMNS_PRE : RENT_PAYMENT_RECORD_COLUMNS, first ? { count: 'exact' } : undefined)
      .in('property_id', chunk)
      .in('status', ['paid', 'partial'])
      .order('due_date', { ascending: false }).order('id', { ascending: true })
      .range(from, to)), byKeys<RentPaymentRecord>(['due_date', 'desc'], ['id', 'asc']))
      .then((rows) => {
        if (cancelled) return
        setArchiveRecords(rows)
        setArchiveLoaded(true)
        setArchiveLoading(false)
      }, () => {
        // Без цієї гілки збій малював «Архів порожній / Підтверджені платежі
        // зʼявляться тут» — впевнену заяву, що орендар не платив ЖОДНОГО разу.
        if (cancelled) return
        setArchiveLoading(false)
        // Без тосту: стан помилки з повтором стоїть на самій вкладці, і тост лише
        // тричі повторював ту саму фразу (тост, заголовок, підзаголовок).
        setArchiveError(true)
      })
    return () => { cancelled = true }
  }, [activeTab, archiveLoaded, properties, loading])

  // ── Computed ─────────────────────────────────────────────────────────────────
  const paymentItems = useMemo<PaymentItem[]>(() => {
    const items: PaymentItem[] = []
    // Заборгованість: місяці ДО поточного, за які розклад уже існував, а оплати
    // немає. Без цього борг зникав 1-го числа разом із місяцем (monthOffset < 0
    // — окрема секція, у місячні вона не потрапляє).
    for (const prop of occupied) {
      const sched = schedules.find(s => s.property_id === prop.id)
      if (!sched) continue
      const from = owedFrom(prop.lease_start_date, prop.id, spans)
      for (let m = trackedFromOffset(sched.created_at); m < 0; m++) {
        const dueDate = dueDateFor(m, sched.due_day)
        const record  = records.find(r => r.property_id === prop.id && r.due_date === dueDate) ?? null
        if (record?.status === 'paid' || !isOwedUnderLease(dueDate, from)) continue
        items.push({ property: prop, schedule: sched, dueDate, record, expected: expectedRentAt(prop, terms, dueDate), daysUntilDue: daysUntil(dueDate), monthOffset: m })
      }
    }
    for (let m = 0; m < monthsAhead; m++) {
      for (const prop of occupied) {
        const sched = schedules.find(s => s.property_id === prop.id)
        if (!sched) continue
        const dueDate = dueDateFor(m, sched.due_day)
        const record  = records.find(r => r.property_id === prop.id && r.due_date === dueDate) ?? null
        // Дата до початку оренди — не борг. Запис, якщо він є, лишається
        // видимим: це вже історія, а не тривога.
        if (!record && !isOwedUnderLease(dueDate, owedFrom(prop.lease_start_date, prop.id, spans))) continue
        items.push({ property: prop, schedule: sched, dueDate, record, expected: expectedRentAt(prop, terms, dueDate), daysUntilDue: daysUntil(dueDate), monthOffset: m })
      }
    }
    return items
  }, [occupied, spans, terms, schedules, records, monthsAhead])

  const monthSections = useMemo(() => {
    const today = new Date()
    return Array.from({ length: monthsAhead }, (_, i) => {
      const d = new Date(today.getFullYear(), today.getMonth() + i, 1)
      const allItems = paymentItems
        .filter(item => item.monthOffset === i)
        .sort((a, b) => {
          const aOk = a.record?.status === 'paid', bOk = b.record?.status === 'paid'
          if (aOk !== bOk) return aOk ? 1 : -1
          return a.daysUntilDue - b.daysUntilDue
        })
      const paidCount  = allItems.filter(it => it.record?.status === 'paid').length
      const totalCount = allItems.length
      const items = showOnlyUnpaid ? allItems.filter(it => it.record?.status !== 'paid') : allItems
      return { label: d.toLocaleDateString(locale(), { month: 'long', year: 'numeric' }), items, isFirst: i === 0, paidCount, totalCount }
    })
  }, [paymentItems, monthsAhead, showOnlyUnpaid])

  const propsWithoutSchedule = useMemo(
    () => occupied.filter(p => !schedules.find(s => s.property_id === p.id)),
    [occupied, schedules]
  )

  const arrears = useMemo(
    () => paymentItems.filter(i => i.monthOffset < 0).sort((a, b) => a.dueDate.localeCompare(b.dueDate)),
    [paymentItems],
  )

  const stats = useMemo(() => {
    const thisMonth = paymentItems.filter(i => i.monthOffset === 0)
    const paidItems = thisMonth.filter(i => i.record?.status === 'paid')
    return {
      // Борг минулих місяців — теж «Прострочено»: інакше лічильник обнулявся
      // 1-го числа, хоча гроші так і не надійшли.
      overdue:    thisMonth.filter(i => i.daysUntilDue < 0  && i.record?.status !== 'paid').length + arrears.length,
      upcoming:   thisMonth.filter(i => i.daysUntilDue >= 0 && i.record?.status !== 'paid').length,
      paid:       paidItems.length,
      // Сума — УСЕ, що прийшло цього місяця, включно з частковими: $1 000 із
      // $1 800 уже в кишені, і плитка «Отримано» без них брехала б. Лічильник
      // закритих (`paid`) — лише повні.
      paidAmount: thisMonth.reduce((s, i) => s + (i.record?.status === 'paid' || isPartialRecord(i.record) ? (i.record?.amount ?? 0) : 0), 0),
    }
  }, [paymentItems, arrears])

  const archiveByMonth = useMemo(() => {
    const groups = new Map<string, { label: string; records: RentPaymentRecord[]; total: number }>()
    for (const rec of archiveRecords) {
      const [yr, mo] = rec.due_date.split('-').map(Number)
      const key = `${yr}-${mo}`
      if (!groups.has(key)) {
        const d = new Date(yr, mo - 1, 1)
        groups.set(key, { label: d.toLocaleDateString(locale(), { month: 'long', year: 'numeric' }), records: [], total: 0 })
      }
      const g = groups.get(key)!
      g.records.push(rec)
      g.total += rec.amount ?? 0
    }
    return Array.from(groups.values())
  }, [archiveRecords])

  const archiveTotal = useMemo(
    () => archiveRecords.reduce((s, r) => s + (r.amount ?? 0), 0),
    [archiveRecords]
  )

  // ── Handlers ─────────────────────────────────────────────────────────────────
  const handleDeleteSchedule = useCallback(async (prop: Property) => {
    const ok = await confirmAction({
      title: tr('Видалити розклад?'),
      message: tr('Розклад платежів для «{0}» буде видалено.', prop.name),
      confirmLabel: tr('Видалити'),
      destructive: true,
    })
    if (!ok || offlineGuard()) return
    try {
      // Розклад — не похідні дані: відновити його можна лише руками, тож
      // «видалено» без доказу запису означало б втрату налаштування, про яку
      // власник дізнається наступного місяця.
      const { data, error } = await supabase
        .from('rent_payments').delete().eq('property_id', prop.id).select('id')
      if (error) throw error
      // ОЧІКУВАНЕ береться з ЗАПИТУ, а не з відповіді. `data?.length` тут
      // означало б `got !== got` — перевірка, що не може впасти НІКОЛИ. Один
      // рядок гарантує `UNIQUE(property_id)` у 021.
      assertAffected(data, 1, tr('видалення розкладу'))
      setSchedules(prev => prev.filter(s => s.property_id !== prop.id))
      showToast({ type: 'success', title: tr('Розклад видалено') })
    } catch (e) {
      showToast({ type: 'error', title: tr('Помилка'), subtitle: humanizeDbError(e) })
    }
  }, [showToast])

  const handleUnpay = useCallback(async (rec: RentPaymentRecord, propName: string) => {
    const ok = await confirmAction({
      title: tr('Скасувати платіж?'),
      message: `${propName} · ${fmtDueDate(rec.due_date)}`,
      confirmLabel: tr('Скасувати платіж'),
      destructive: true,
    })
    if (!ok || offlineGuard()) return
    try {
      // ГРОШОВИЙ запис. Мовчазна відмова тут — це «платіж скасовано» на
      // екрані при живому записі в базі, тобто розходження звітності.
      const { data, error } = await supabase
        .from('rent_payment_records').delete().eq('id', rec.id).select('id')
      if (error) throw error
      assertAffected(data, 1, tr('скасування платежу'))
      setRecords(prev => prev.filter(r => r.id !== rec.id))
      if (archiveLoaded) setArchiveRecords(prev => prev.filter(r => r.id !== rec.id))
      showToast({ type: 'success', title: tr('Платіж скасовано') })
    } catch (e) {
      showToast({ type: 'error', title: tr('Помилка'), subtitle: humanizeDbError(e) })
    }
  }, [archiveLoaded, showToast])

  // ── Helpers ──────────────────────────────────────────────────────────────────
  function getStatusColor(item: PaymentItem): string {
    if (item.record?.status === 'paid') return 'var(--ok)'
    if (item.daysUntilDue < 0)          return 'var(--err)'
    if (item.daysUntilDue <= 3)         return 'var(--warn)'
    return 'var(--t3)'
  }

  // Колір ПІДПИСУ статусу — `-fg`-тон, а не той, що на крапці. Насичений
  // `--err`/`--ok` читається як мітка, але текстом дає 4.05 і 4.18 над темною
  // карткою: «Прострочено 40д» — це відповідь екрана, а не капшен.
  function getStatusTextColor(item: PaymentItem): string {
    if (item.record?.status === 'paid') return 'var(--ok-fg)'
    if (item.daysUntilDue < 0)          return 'var(--err-fg)'
    if (item.daysUntilDue <= 3)         return 'var(--warn-fg)'
    return 'var(--t2)'
  }

  function getStatusLabel(item: PaymentItem): string {
    if (item.record?.status === 'paid') return tr('Отримано')
    if (item.daysUntilDue < 0)  return tr('Прострочено {0}д', Math.abs(item.daysUntilDue))
    if (item.daysUntilDue === 0) return tr('Сьогодні')
    if (item.daysUntilDue === 1) return tr('Завтра')
    return tr('Через {0} дн.', item.daysUntilDue)
  }

  const title = propertyId && properties[0] ? tr('Платежі — {0}', properties[0].name) : tr('Календар платежів')

  // ── Render ───────────────────────────────────────────────────────────────────
  return (
    <div className="scr bg-teal">
      <Header title={title} backLabel={tr('Назад')} />

      <div className="body">
        {/* Stats row */}
        <div className="stat-g">
          {/* cap3 на всіх трьох лейблах: «ПРОСТРОЧЕНО» на cap2 не влазить у
              третину 375px-екрана і обрізався б трикрапкою */}
          <div className="stat glass-s stat-pop-anim" style={{ animationDelay: '0s' }}>
            <div className="stat-n" style={{ color: 'var(--err)' }}>{loadError ? '—' : stats.overdue}</div>
            <div className="stat-l" style={{ fontSize: 'var(--fs-cap3)' }}>{tr('Прострочено')}</div>
          </div>
          <div className="stat glass-s stat-pop-anim" style={{ animationDelay: '.06s' }}>
            <div className="stat-n" style={{ color: 'var(--warn)' }}>{loadError ? '—' : stats.upcoming}</div>
            <div className="stat-l" style={{ fontSize: 'var(--fs-cap3)' }}>{tr('Очікується')}</div>
          </div>
          <div className="stat glass-s stat-pop-anim" style={{ animationDelay: '.12s' }}>
            <div className="stat-n" style={{ color: 'var(--ok)', fontSize: stats.paidAmount >= 100000 ? 'var(--fs-note)' : undefined }}>
              {!loadError && stats.paidAmount > 0 ? formatPrice(stats.paidAmount, cur) : !loadError && stats.paid > 0 ? stats.paid : '—'}
            </div>
            <div className="stat-l" style={{ fontSize: 'var(--fs-cap3)' }}>{tr('Отримано')}</div>
          </div>
        </div>

        {/* Пʼятий інстанс сегментного перемикача, написаний тут інлайном: свій
            радіус (12/10 при падінгу 3 — не концентрика, а майже-концентрика),
            свій розмір шрифту, свій `transition:all`. Тепер це та сама родина
            `.seg`/`.seg-b`, що й фільтр обʼєктів — включно з концентричним
            радіусом і компактною висотою. */}
        <div className="seg">
          {(['current', 'archive'] as const).map(tab => (
            <button
              key={tab}
              type="button"
              className={`seg-b${activeTab === tab ? ' on' : ''}`}
              onClick={() => setActiveTab(tab)}
            >
              {tab === 'current'
                ? <><IconCalendar size={14} />{tr('Поточні')}</>
                : <><IconArchive size={14} />{tr('Архів')}</>}
            </button>
          ))}
        </div>

        {loading ? (
          <SkeletonList count={3} />
        ) : loadError ? (
          // Повтор — на БУДЬ-ЯКИЙ збій, а не лише коли не прийшли обʼєкти.
          // Обʼєкти без розкладу малювались «Немає розкладу» з кнопкою
          // «Налаштувати», а лічильники — впевненим «0 прострочено»: збій
          // мережі видавав себе за відповідь про гроші.
          <RetryState subtitle={loadError} onRetry={loadCurrent} />
        ) : activeTab === 'current' && occupied.length === 0 ? (
          // Лише на вкладці «Поточні»: архів — історія, і він лишається
          // досяжним, навіть коли зараз не здано нічого.
          <div className="empty-state" style={{ paddingTop: 'var(--g8)' }}>
            <div className="empty-ic"><IconCalendar size={32} /></div>
            <div className="empty-h">{tr('Немає орендованих обʼєктів')}</div>
            <div className="empty-s">{tr('Встановіть орендарів для відстеження платежів')}</div>
          </div>

        ) : activeTab === 'current' ? (
          <div key="current" className="tab-content-anim">
            {/* Horizon selector + filter toggle */}
            <div style={{ margin: '0 var(--g3) var(--g2)', display: 'flex', alignItems: 'center', gap: 'var(--g1-5)', flexWrap: 'wrap' }}>
              <span style={{ fontSize: 'var(--fs-cap1)', color: 'var(--t3)', flexShrink: 0 }}>{tr('Показати:')}</span>
              {([1, 2, 3, 6] as MonthCount[]).map(n => (
                <button
                  key={n}
                  className="range-chip"
                  onClick={() => setMonthsAhead(n)}
                  style={{
                    padding: '9px var(--g2-5)', borderRadius: 8,
                    background: monthsAhead === n ? 'var(--info-bg)' : 'var(--glass-1)',
                    color:      monthsAhead === n ? 'var(--info)' : 'var(--t3)',
                    border:     monthsAhead === n ? '.5px solid rgba(122,179,255,.4)' : 'var(--bd)',
                    fontSize: 'var(--fs-cap1)', fontWeight: 'var(--fw-semi)', cursor: 'pointer',
                  }}
                >
                  {n} {tr('міс')}
                </button>
              ))}
              <button
                className="range-chip"
                onClick={() => setShowOnlyUnpaid(v => !v)}
                style={{
                  marginLeft: 'auto', padding: '9px var(--g2-5)', borderRadius: 8,
                  background: showOnlyUnpaid ? 'var(--err-bg)' : 'var(--glass-1)',
                  color:      showOnlyUnpaid ? 'var(--err)'              : 'var(--t3)',
                  border:     showOnlyUnpaid ? '.5px solid rgba(255,107,97,.4)' : 'var(--bd)',
                  fontSize: 'var(--fs-cap1)', fontWeight: 'var(--fw-semi)', cursor: 'pointer', whiteSpace: 'nowrap',
                }}
              >
                {showOnlyUnpaid
                  ? <><IconClock size={14} />{tr('Очікуються')}</>
                  : <><IconLayers size={14} />{tr('Всі')}</>}
              </button>
            </div>

            {/* Заборгованість — ПЕРШОЮ: це єдине на екрані, що вимагає дії вже. */}
            {arrears.length > 0 && (
              <div>
                <div className="over">
                  <span style={{ display: 'flex', alignItems: 'center', gap: 'var(--g1-5)' }}>
                    <IconAlertTriangle size={14} color="var(--err)" />
                    {tr('Заборгованість')}
                  </span>
                  <span style={{ fontSize: 'var(--fs-cap2)', color: 'var(--err)', fontWeight: 'var(--fw-semi)' }}>
                    {arrears.length}
                  </span>
                </div>
                <div className="list" style={{ marginBottom: 'var(--g3)' }}>
                  {arrears.map(item => (
                    <PaymentItemCard
                      key={`${item.property.id}-${item.dueDate}`}
                      item={item}
                      statusColor={getStatusColor(item)}
                      textColor={getStatusTextColor(item)}
                      label={getStatusLabel(item)}
                      onMarkPaid={() => navigate('payment-confirm', { propertyId: item.property.id, dbId: item.property.db_id, dueDate: item.dueDate })}
                      onEdit={() => navigate('payment-schedule', { propertyId: item.property.id, dbId: item.property.db_id })}
                      onDeleteSchedule={() => handleDeleteSchedule(item.property)}
                      onEditPaid={() => navigate('payment-confirm', { propertyId: item.property.id, dbId: item.property.db_id, dueDate: item.dueDate })}
                      onUnpay={() => item.record && handleUnpay(item.record, item.property.name)}
                      userCurrency={cur}
                    />
                  ))}
                </div>
              </div>
            )}

            {/* Month sections */}
            {monthSections.map(section => (
              (section.items.length > 0 || section.totalCount > 0) && (
                <div key={section.label}>
                  <div className="over">
                    <span style={{ display: 'flex', alignItems: 'center', gap: 'var(--g1-5)' }}>
                      {section.isFirst
                        ? <IconCalendar size={14} color="var(--info)" />
                        : <IconClock size={14} color="var(--t3)" />
                      }
                      {section.label}
                    </span>
                    {section.totalCount > 0 && (
                      <span className="pay-count">
                        <span style={{ color: section.paidCount === section.totalCount ? 'var(--ok-fg)' : 'var(--t1)' }}>
                          {section.paidCount}/{section.totalCount}
                        </span>
                        <span style={{ display: 'flex', gap: 2 }}>
                          {Array.from({ length: section.totalCount }, (_, k) => (
                            <span key={k} style={{ width: 14, height: 4, borderRadius: 'var(--r-pill)', background: k < section.paidCount ? 'var(--ok)' : 'var(--glass-3)', transition: 'background .35s ease' }} />
                          ))}
                        </span>
                      </span>
                    )}
                  </div>
                  <div className="list" style={{ marginBottom: 'var(--g3)' }}>
                    {section.items.map(item => (
                      <PaymentItemCard
                        key={`${item.property.id}-${item.dueDate}`}
                        item={item}
                        statusColor={getStatusColor(item)}
                        textColor={getStatusTextColor(item)}
                        label={getStatusLabel(item)}
                        onMarkPaid={() => navigate('payment-confirm', { propertyId: item.property.id, dbId: item.property.db_id, dueDate: item.dueDate })}
                        onEdit={() => navigate('payment-schedule', { propertyId: item.property.id, dbId: item.property.db_id })}
                        onDeleteSchedule={() => handleDeleteSchedule(item.property)}
                        onEditPaid={() => navigate('payment-confirm', { propertyId: item.property.id, dbId: item.property.db_id, dueDate: item.dueDate })}
                        onUnpay={() => item.record && handleUnpay(item.record, item.property.name)}
                        userCurrency={cur}
                      />
                    ))}
                    {section.items.length === 0 && section.paidCount === section.totalCount && section.totalCount > 0 && (
                      <div className="pay-card" style={{ padding: 'var(--g3) 14px', textAlign: 'center', fontSize: 'var(--fs-foot)', color: 'var(--ok-fg)', fontWeight: 'var(--fw-semi)' }}>
                        <IconCheck size={14} /> {tr('Всі платежі за цей місяць підтверджено')}
                      </div>
                    )}
                  </div>
                </div>
              )
            ))}

            {/* Обʼєкти БЕЗ розкладу — ПІСЛЯ календаря, і це не косметика.
                Екран називається «Календар платежів», тож першим має йти те, що
                в ньому вже є: найближчі платежі. Блок «немає розкладу» — це
                список СПРАВ, а не платежів; угорі він відсував календар за фолд
                і на пристрої читався як «платежів немає взагалі». */}
            {propsWithoutSchedule.length > 0 && (
              <>
                <div className="over">
                  <span style={{ display: 'flex', alignItems: 'center', gap: 'var(--g1-5)' }}><IconFile size={14} color="#fb923c" />{tr('Немає розкладу')}</span>
                  <span className="over-a">{propsWithoutSchedule.length} {objectsWord(propsWithoutSchedule.length)}</span>
                </div>
                <div className="list" style={{ marginBottom: 'var(--g3)' }}>
                  {propsWithoutSchedule.map(prop => (
                    <div key={prop.id} className="glass-s" style={{ borderRadius: 'var(--r-md)', padding: 'var(--g3) 14px', display: 'flex', alignItems: 'center', gap: 'var(--g2-5)' }}>
                      <div style={{ flex: 1, minWidth: 0 }}>
                        <div style={{ fontSize: 'var(--fs-note)', fontWeight: 'var(--fw-semi)', color: 'var(--t1)', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>{prop.name}</div>
                        {prop.tenant_name && <div style={{ fontSize: 'var(--fs-cap1)', color: 'var(--t3)', marginTop: 2 }}>{prop.tenant_name}</div>}
                      </div>
                      <button
                        className="tap-v"
                        onClick={() => navigate('payment-schedule', { propertyId: prop.id, dbId: prop.db_id })}
                        /* Ґрунт ТЕМНИЙ, а не тонований: підпис міряв 2.21:1 —
                           і це ДІЯ, що починає платіжний розклад, а не капшен.
                           Альфою тут нічого не взяти (`--info` уже світлий над
                           градієнтом, що світлішає донизу); лікує щільніша
                           темна підкладка — той самий рецепт, що підняв
                           `.obj-tot-*` і первинну кнопку. */
                        style={{ flexShrink: 0, display: 'flex', alignItems: 'center', gap: 5, padding: 'var(--g1-5) var(--g3)', borderRadius: 'var(--r-pill)', background: 'var(--glass-off)', border: '.5px solid transparent', color: 'var(--info-fg)', fontSize: 'var(--fs-cap1)', fontWeight: 'var(--fw-semi)', cursor: 'pointer', whiteSpace: 'nowrap' }}
                      >
                        <IconPlus size={12} /> {tr('Налаштувати')}
                      </button>
                    </div>
                  ))}
                </div>
              </>
            )}

            {monthSections.every(s => s.items.length === 0 && s.totalCount === 0) && propsWithoutSchedule.length === 0 && (
              <div className="empty-state" style={{ paddingTop: 'var(--g6)' }}>
                <div className="empty-ic"><IconCalendar size={32} /></div>
                <div className="empty-h">{tr('Платежів немає')}</div>
                <div className="empty-s">{tr('Всі розклади налаштовано — тут зʼявляться майбутні платежі')}</div>
              </div>
            )}
          </div>

        ) : (
          /* ── Archive tab ── */
          <div key="archive" className="tab-content-anim">
            {archiveLoading ? (
              <SkeletonList count={3} />
            ) : archiveError ? (
              <RetryState
                title={tr('Не вдалося завантажити архів')}
                subtitle={tr('Перевірте зʼєднання та спробуйте ще раз.')}
                onRetry={() => { setArchiveError(false); setArchiveLoaded(false) }}
              />
            ) : archiveRecords.length === 0 ? (
              <div className="empty-state" style={{ paddingTop: 'var(--g8)' }}>
                <div className="empty-ic"><IconFolder size={32} /></div>
                <div className="empty-h">{tr('Архів порожній')}</div>
                <div className="empty-s">{tr('Підтверджені платежі зʼявляться тут')}</div>
              </div>
            ) : (
              <>
                {/* Archive total card */}
                {archiveTotal > 0 && (
                  <div style={{ margin: '0 var(--g3) var(--g1)', padding: '14px var(--g4)', borderRadius: 'var(--r-md)', background: 'var(--ok-bg)', border: '.5px solid transparent' }}>
                    <div style={{ fontSize: 'var(--fs-cap1)', color: 'var(--t3)', marginBottom: 'var(--g1)' }}>{tr('Всього отримано за весь час')}</div>
                    <div style={{ fontSize: 'var(--fs-t2)', fontWeight: 'var(--fw-bold)', color: 'var(--ok-fg)' }}>
                      {formatPrice(archiveTotal, cur)}
                    </div>
                    <div style={{ fontSize: 'var(--fs-cap1)', color: 'var(--t3)', marginTop: 3 }}>
                      {archiveRecords.length} {pluralUk(archiveRecords.length, tr('платіж'), tr('платежі'), tr('платежів'))} · {archiveByMonth.length} {tr('міс.')}
                    </div>
                  </div>
                )}

                {/* Groups by month */}
                {archiveByMonth.map(group => (
                  <div key={group.label}>
                    <div className="over">
                      <span style={{ display: 'flex', alignItems: 'center', gap: 'var(--g1-5)' }}><IconCalendar size={14} color="var(--info)" />{group.label}</span>
                      {group.total > 0 && (
                        <span className="pay-count" style={{ fontSize: 'var(--fs-cap1)', fontWeight: 'var(--fw-bold)', color: 'var(--ok-fg)' }}>
                          {formatPrice(group.total, cur)}
                        </span>
                      )}
                    </div>
                    <div className="list" style={{ marginBottom: 'var(--g3)' }}>
                      {group.records.map(rec => {
                        const prop = properties.find(p => p.id === rec.property_id)
                        const payer = tenantOnDate(rec.property_id, rec.due_date, spans, prop)
                        const partial = isPartialRecord(rec)
                        const dot = partial ? 'var(--warn)' : 'var(--ok)'
                        return (
                          <div key={rec.id} className="pay-card">
                            <div style={{ padding: 'var(--g3) 14px' }}>
                            <div style={{ display: 'flex', alignItems: 'flex-start', gap: 'var(--g2-5)' }}>
                              <div style={{ width: 8, height: 8, borderRadius: '50%', background: dot, marginTop: 5, flexShrink: 0, boxShadow: `0 0 6px ${dot}` }} />
                              <div style={{ flex: 1, minWidth: 0 }}>
                                <div style={{ fontSize: 'var(--fs-note)', fontWeight: 'var(--fw-semi)', color: 'var(--t1)', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                                  {prop?.name ?? '—'}
                                </div>
                                {payer && (
                                  <div style={{ fontSize: 'var(--fs-cap1)', color: 'var(--t3)', marginTop: 1 }}>{payer}</div>
                                )}
                                <div style={{ display: 'flex', alignItems: 'center', gap: 'var(--g2)', marginTop: 5, flexWrap: 'wrap' }}>
                                  <span style={{ fontSize: 'var(--fs-cap1)', color: 'var(--t3)' }}>{tr('за')}{' '}{fmtDueDate(rec.due_date)}</span>
                                  {rec.paid_at && (
                                    <span style={{ fontSize: 'var(--fs-cap2)', color: 'var(--t4)' }}>
                                      {tr('· отримано')}{' '}{new Date(rec.paid_at).toLocaleDateString(locale(), { day: 'numeric', month: 'short' })}
                                    </span>
                                  )}
                                </div>
                                {partial && (
                                  <div style={{ fontSize: 'var(--fs-cap1)', color: 'var(--warn-fg)', fontWeight: 'var(--fw-semi)', marginTop: 3 }}>
                                    {tr('Частково · залишок {0}', formatPrice(remainingFor(rec, prop ? expectedRentAt(prop, terms, rec.due_date) : 0), cur))}
                                  </div>
                                )}
                                {rec.notes && (
                                  <div style={{ fontSize: 'var(--fs-cap2)', color: 'var(--t3)', marginTop: 3, fontStyle: 'italic' }}>{rec.notes}</div>
                                )}
                              </div>
                              {rec.amount != null && rec.amount > 0 && (
                                <div style={{ flexShrink: 0, fontSize: 'var(--fs-sub)', fontWeight: 'var(--fw-bold)', color: 'var(--ok-fg)' }}>
                                  {formatPrice(rec.amount, cur)}
                                </div>
                              )}
                            </div>

                            {/* ДІЇ В АРХІВІ — інакше це тупик.
                                Ті самі `onEditPaid`/`onUnpay` доступні на вкладці
                                «Поточні», але зникали, щойно платіж випадав із
                                горизонту 2-3 місяці — а випадає він САМ, із
                                переходом місяця. Запис при цьому не ставав
                                незмінним: UI просто переставав пропонувати дії,
                                тож помилкову суму можна було виправити лише до
                                кінця місяця. `handleUnpay` уже вміє оновлювати
                                `archiveRecords`, тобто його писали з розрахунку
                                на виклик звідси.

                                Дії гейтяться наявністю `prop`: обʼєкт міг бути
                                видалений, і тоді «Редагувати» вело б в екран без
                                даних. */}
                            </div>
                            {prop && (
                              <div className="pay-acts">
                                <button
                                  type="button"
                                  className="pay-act"
                                  onClick={() => navigate('payment-confirm', { propertyId: prop.id, dbId: prop.db_id, dueDate: rec.due_date })}
                                >
                                  <IconEdit size={14} /> {tr('Редагувати')}
                                </button>
                                <button
                                  type="button"
                                  className="pay-act danger"
                                  onClick={() => handleUnpay(rec, prop.name)}
                                >
                                  <IconX size={12} /> {tr('Скасувати платіж')}
                                </button>
                              </div>
                            )}
                          </div>
                        )
                      })}
                    </div>
                  </div>
                ))}
              </>
            )}
          </div>
        )}

        <div style={{ height: 80 }} />
      </div>

    </div>
  )
}

// ── PaymentItemCard ───────────────────────────────────────────────────────────

interface PaymentItemCardProps {
  item: PaymentItem
  statusColor: string
  textColor: string
  label: string
  onMarkPaid: () => void
  onEdit: () => void
  onDeleteSchedule: () => void
  onEditPaid?: () => void
  onUnpay?: () => void
  userCurrency?: string
}

function PaymentItemCard({ item, statusColor, textColor, label, onMarkPaid, onEdit, onDeleteSchedule, onEditPaid, onUnpay, userCurrency }: PaymentItemCardProps) {
  const isPaid     = item.record?.status === 'paid'
  const isPartial  = isPartialRecord(item.record)
  // rent_rate — сира ставка ($/м² чи $/добу для per_m2/per_day), не сума до
  // сплати. `item.expected` нормалізована до місяця (`expectedRentAt`) — той
  // самий шлях, що дає дефолт у формі підтвердження платежу. Без цього картка
  // «Офіс, $18» показувала ставку замість реальних $1 800.
  // Частково оплачений — показуємо ЗАЛИШОК: саме його ще чекають, а повна
  // сума поруч з «отримано $1 000» читалась би як борг у $1 800. Очікувана —
  // за умовами СВОГО періоду, а якщо суму періоду задали руками (072:
  // неповний місяць, знижка) — саме вона: `remainingFor` бере `amount_due`.
  const displayAmt = isPaid
    ? (item.record?.amount ?? null)
    : remainingFor(item.record, item.expected) || null

  return (
    <div className="pay-card">
      <div style={{ padding: 'var(--g3) 14px', display: 'flex', alignItems: 'flex-start', gap: 'var(--g2-5)' }}>
        <div style={{ width: 8, height: 8, borderRadius: '50%', background: statusColor, marginTop: 5, flexShrink: 0, boxShadow: `0 0 6px ${statusColor}` }} />

        <div style={{ flex: 1, minWidth: 0 }}>
          <div style={{ fontSize: 'var(--fs-note)', fontWeight: 'var(--fw-semi)', color: 'var(--t1)', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
            {item.property.name}
          </div>
          {item.property.tenant_name && (
            <div style={{ fontSize: 'var(--fs-cap1)', color: 'var(--t3)', marginTop: 1 }}>{item.property.tenant_name}</div>
          )}
          <div style={{ display: 'flex', alignItems: 'center', gap: 'var(--g2)', marginTop: 5, flexWrap: 'wrap' }}>
            <span style={{ fontSize: 'var(--fs-cap1)', fontWeight: 'var(--fw-semi)', color: textColor }}>{label}</span>
            <span style={{ fontSize: 'var(--fs-cap1)', color: 'var(--t3)' }}>{fmtDueDate(item.dueDate)}</span>
            {displayAmt != null && displayAmt > 0 && (
              <span style={{ fontSize: 'var(--fs-cap1)', fontWeight: isPaid ? 700 : 400, color: isPaid ? 'var(--ok-fg)' : 'var(--t2)' }}>
                {formatPrice(displayAmt, userCurrency)}
              </span>
            )}
          </div>
          {isPartial && (
            <div style={{ fontSize: 'var(--fs-cap1)', color: 'var(--warn-fg)', fontWeight: 'var(--fw-semi)', marginTop: 3 }}>
              {tr('Отримано {0} з {1}', formatPrice(item.record?.amount ?? 0, userCurrency), formatPrice(item.record?.amount_due ?? item.expected, userCurrency))}
            </div>
          )}
          {isPaid && item.record?.notes && (
            <div style={{ fontSize: 'var(--fs-cap2)', color: 'var(--t3)', marginTop: 3, fontStyle: 'italic' }}>{item.record.notes}</div>
          )}
        </div>

        {!isPaid ? (
          <button type="button" className="pay-pill" onClick={onMarkPaid}>
            {isPartial
              ? <><IconPlus size={12} /> {tr('Доплата')}</>
              : <><IconCheckCircle size={12} /> {tr('Отримано')}</>}
          </button>
        ) : (
          <div style={{ flexShrink: 0, display: 'flex', alignItems: 'center', gap: 'var(--g1)' }}>
            <button type="button" className="pay-pill" onClick={onEditPaid}>
              <IconCheck size={14} /> {tr('Сплачено')}
            </button>
            <button
              type="button"
              className="pay-x"
              onClick={onUnpay}
              title={tr('Скасувати платіж')}
              // Явна назва, а не лише `title`: після переходу з «×» на іконку
              // текстового вузла в кнопки немає, тож імʼя бралося б із `title`
              // і збігалося б із підписом кнопки ПІДТВЕРДЖЕННЯ того самого
              // рішення — дві різні дії з однаковим імʼям для читалки.
              aria-label={tr('Скасувати цей платіж')}
            >
              <span><IconX size={14} /></span>
            </button>
          </div>
        )}
      </div>

      {/* Bottom action row */}
      <div className="pay-acts">
        <button type="button" className="pay-act" onClick={onEdit}>
          <IconEdit size={14} /> {tr('Редагувати розклад')}
        </button>
        <button type="button" className="pay-act danger" onClick={onDeleteSchedule}>
          <IconTrash size={12} /> {tr('Видалити розклад')}
        </button>
      </div>
    </div>
  )
}
