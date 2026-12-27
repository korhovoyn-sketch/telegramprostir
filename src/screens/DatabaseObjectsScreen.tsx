'use client'

import { Fragment, useEffect, useState, useMemo, useRef } from 'react'
import { useAppStore, useAppSlice } from '@/store/appStore'
import { recordDbView } from '@/lib/viewTracking'
import RetryState from '@/components/ui/RetryState'
import { hapticSelection } from '@/lib/telegram'
import { offlineGuard } from '@/lib/offline'
import { confirmAction } from '@/lib/confirm'
import { useDatabases } from '@/hooks/useDatabases'
import { useProperties } from '@/hooks/useProperties'
import { useFolders } from '@/hooks/useFolders'
import { useMemberAccess } from '@/hooks/useMemberAccess'
import Header from '@/components/ui/Header'
import TabBar from '@/components/ui/TabBar'
import SearchBar from '@/components/ui/SearchBar'
import { StatusBadge } from '@/components/ui/Badge'
import SkeletonLoader from '@/components/ui/SkeletonLoader'
import ActionSheet from '@/components/ui/ActionSheet'
import { useLatch } from '@/lib/useLatch'
import Collapsible from '@/components/ui/Collapsible'
import LeaseTrack from '@/components/ui/LeaseTrack'
import { IconCheck, IconPlus, IconDots, IconPhoto, IconChevronUp, IconChevronDown, IconBuilding, IconRuler, IconParking, IconCalendar, IconActivity, IconCurrencyDollar, IconEdit, IconCopy, IconUsers, IconFile, IconLayers, IconLayoutGrid, IconChartBar, IconKey, IconFileExport, IconCircleCheck, IconAdjustments, IconTrash, IconChevronRight, IconFolder, IconInbox, IconArchive, IconClock, IconSearch } from '@/components/Icons'
import DatabaseStatsPanel from '@/components/ui/DatabaseStatsPanel'
import FloatingButton from '@/components/ui/FloatingButton'
import { overridesLandlord, pluralUk, formatPrice, monthlyRent, calcRentUtils, basisArea, areaPair, hasArea, listedArea, floorSortKey, computedRentUnit, rentUnitLabel, objectsWord, DB_TYPE_LABELS, STATUS_COLORS, STATUS_LABELS, matchesQuery } from '@/lib/utils'
import { supabase } from '@/lib/supabase'
import type { Database, Property, PropertyStatus } from '@/types'
import CoachMark from '@/components/ui/CoachMark'
import { useOnboarding } from '@/hooks/useOnboarding'
import { useHideOnScrollDown } from '@/hooks/useHideOnScrollDown'
import { tr } from '@/lib/i18n'
import { lsGet } from '@/lib/localState'

/**
 * Порція рендера списку. На модульному рівні, а не в тілі компонента: значення
 * стале, і в тілі воно лише перестворювалось би щорендера.
 */
const PAGE = 40

export default function DatabaseObjectsScreen() {
  const fabHidden = useHideOnScrollDown()
  const { screenParams, navigate, databases, user } = useAppSlice('screenParams', 'navigate', 'databases', 'user')
  const { deleteDatabase } = useDatabases()
  const { properties, loading, error, loadProperties, reorderProperty, batchDeleteProperties, batchUpdateStatus } = useProperties(screenParams.dbId)
  const { folders, unavailable: foldersUnavailable, loadFolders } = useFolders(screenParams.dbId)

  // Дії обʼєкта переїхали з рядка на картці в шит: рядок займав 56px, тобто
  // 25-32% КОЖНОЇ картки (заміряно), а його кнопки були 34px — під 44px HIG,
  // і підняти їх було неможливо, бо над ними лежить тіло картки, яке відкриває
  // обʼєкт. У шиті кожна дія дістає повні 44px і підпис.
  const [actionsFor, setActionsFor] = useState<Property | null>(null)
  // Дані нулюються РАЗОМ із закриттям, тож без латча шит домалював би кадр
  // вихідної анімації з порожнім заголовком (урок фази 1).
  const sheetProp = useLatch(actionsFor)
  // «Меню бази» веде до трьох речей, що зʼявляються НА ТОМУ Ж екрані, поки
  // ActionSheet ще дограє власну анімацію закриття (~250-320мс): режим
  // виділення, режим порядку, «Папки» і підтвердження видалення (через
  // confirmAction → ConfirmHost). Без цього гейту два `role="dialog"` коротко
  // співіснують — реальна плутанина фокуса/Escape, не лише крихкість тестів.
  // Навігаційні пункти меню («Аналітика», «Календар» тощо) цього не потребують:
  // вони перемикають ЕКРАН, і ActionSheet демонтується разом з усім деревом.
  const confirmOpen = useAppStore(st => !!st.confirmRequest)

  const [search, setSearch] = useState('')
  const [tab, setTab] = useState<'all' | PropertyStatus>('all')
  const [sortBy, setSortBy] = useState<'default' | 'floor' | 'area' | 'rent'>('default')
  const [showMenu, setShowMenu] = useState(false)
  const [reorderMode, setReorderMode] = useState(false)
  const [selectMode, setSelectMode] = useState(false)
  const [selectedIds, setSelectedIds] = useState<Set<string>>(new Set())
  // Згорнуті папки — ключі папок ('__none__' для «Без папки»), персист per user+db.
  const collapseKey = user && screenParams.dbId ? `ps:foldCollapse:${user.id}:${screenParams.dbId}` : ''
  const [collapsed, setCollapsed] = useState<Set<string>>(() => {
    try {
      const raw = collapseKey && localStorage.getItem(collapseKey)
      return raw ? new Set<string>(JSON.parse(raw)) : new Set<string>()
    } catch { return new Set<string>() }
  })

  // Під час пошуку секції розгорнуті примусово, щоб знахідки не ховались у
  // згорнутій папці. Доти тап по заголовку там був МЕРТВИМ (стрілка стояла,
  // секція лишалась відкритою) і при цьому тихо переписував ЗБЕРЕЖЕНИЙ вибір:
  // папка, згорнута до пошуку, після нього поверталась розгорнутою. Тому тап
  // під час пошуку — окремий стан ЦЬОГО запиту: новий запит — нові знахідки,
  // усе знову відкрите; збережене не чіпається.
  const searchQ = search.trim()
  const forceExpand = searchQ !== ''
  const [searchFold, setSearchFold] = useState<{ q: string; keys: Set<string> }>(() => ({ q: '', keys: new Set() }))
  const searchCollapsed = searchFold.q === searchQ ? searchFold.keys : null

  function toggleFolder(key: string) {
    hapticSelection()
    if (forceExpand) {
      setSearchFold(prev => {
        const keys = new Set(prev.q === searchQ ? prev.keys : [])
        if (keys.has(key)) keys.delete(key)
        else keys.add(key)
        return { q: searchQ, keys }
      })
      return
    }
    setCollapsed(prev => {
      const next = new Set(prev)
      if (next.has(key)) next.delete(key)
      else next.add(key)
      try { if (collapseKey) localStorage.setItem(collapseKey, JSON.stringify([...next])) } catch { /* private mode */ }
      return next
    })
  }

  // Пакетне переміщення виконують САМІ пікери (`folder-picker` / `db-picker`).
  // Тут лишається тільки перехід: `selectedIds` живуть у стані цього екрана й
  // зникають при навігації, тож передаємо їх уперед через screenParams, а
  // повернення перемонтовує екран уже з готовим результатом.
  function openFolderPicker() {
    navigate('folder-picker', { dbId: screenParams.dbId, propertyIds: [...selectedIds] })
  }

  function openDbPicker() {
    navigate('db-picker', { dbId: screenParams.dbId, propertyIds: [...selectedIds] })
  }
  // Одне вподобання «компактно» на обидві статусні вкладки (зайняті + вільні).
  // Ключ лишається історичним 'ps:occCompact', щоб не скидати вибір користувачам.
  const [statusCompact, setStatusCompact] = useState(() => lsGet('ps:occCompact') === '1')

  function toggleStatusCompact(next: boolean) {
    hapticSelection()
    setStatusCompact(next)
    try { localStorage.setItem('ps:occCompact', next ? '1' : '0') } catch { /* private mode blocks storage */ }
  }

  function enterReorderMode() {
    setShowMenu(false)
    setSearch('')
    setTab('all')
    // Сортування теж мусить впасти в 'default'. Список малюється з `filtered`
    // (враховує sortBy), а `reorderProperty` міняє місцями сусідів у
    // НЕсортованому масиві — при активному сортуванні стрілки переставляли не
    // ту пару, ніж бачив користувач. Пошук і таб скидались саме з цієї причини,
    // а сортування просто забули.
    setSortBy('default')
    setSelectMode(false)
    setSelectedIds(new Set())
    setReorderMode(true)
  }

  function enterSelectMode() {
    setShowMenu(false)
    setReorderMode(false)
    setSelectMode(true)
  }

  function exitSelectMode() {
    setSelectMode(false)
    setSelectedIds(new Set())
  }

  function toggleSelect(id: string) {
    hapticSelection()
    setSelectedIds(prev => {
      const next = new Set(prev)
      if (next.has(id)) next.delete(id)
      else next.add(id)
      return next
    })
  }

  async function handleBatchDelete() {
    const n = selectedIds.size
    const ok = await confirmAction({
      title: tr('Видалити {0} {1}?', n, objectsWord(n)),
      message: tr('Всі вибрані обʼєкти і їхні фото будуть видалені. Це незворотно.'),
      confirmLabel: tr('Видалити ({0})', n),
      destructive: true,
    })
    if (!ok) return
    if (offlineGuard()) return
    await batchDeleteProperties([...selectedIds])
    exitSelectMode()
  }

  async function handleDeleteDatabase() {
    if (!db) return
    const ok = await confirmAction({
      title: tr('Видалити базу?'),
      // Число узгоджується з дієсловом, а не приклеюється до сталого «будуть»:
      // «і всі 1 обʼєкт будуть видалені» — саме те, що показував кадр
      // підтвердження НАЙДЕСТРУКТИВНІШОЇ дії застосунку. Лапки — «ялинки», як
      // у решті текстів.
      message: tr('Базу «{0}» і {1}. Це незворотно.', db.name, properties.length === 1
        ? tr('1 обʼєкт буде видалено')
        : tr('всі {0} {1} буде видалено', properties.length, objectsWord(properties.length))),
      confirmLabel: tr('Видалити'),
      destructive: true,
    })
    if (!ok || offlineGuard()) return
    await deleteDatabase(db.id)
  }

  async function handleBatchStatus(status: PropertyStatus) {
    if (offlineGuard()) return
    await batchUpdateStatus([...selectedIds], status)
    exitSelectMode()
  }

  const fabRef = useRef<HTMLButtonElement>(null)
  const { isDone: fabSeen, markDone: markFabSeen } = useOnboarding('obj-fab')

  const db = databases.find((d) => d.id === screenParams.dbId)

  // Права дає ВЛАСНІСТЬ рядка або членство в команді — НЕ роль акаунта.
  // `user.role === 'owner'` істинне для будь-якого власника незалежно від того,
  // ЧИЯ база відкрита: акаунт із роллю owner, що прийшов у чужу базу гостьовим
  // лінком, отримував FAB «Додати обʼєкт», «Редагувати» й «Дублювати». Кнопки
  // виглядали живими, а запис блокував лише RLS — тобто користувач бив у стіну
  // вже після тапу. Поки `db` не завантажилась, поверхні немає — і це
  // правильний бік помилки.
  // Членство визначає сам екран: на нього входять і повз домашній, що
  // наповнює `memberDbIds` (deep link `team_`, гість-редактор) — див. хук.
  const isMember = useMemberAccess(screenParams.dbId, db?.owner_id)
  const isOwner = (!!db && db.owner_id === user?.id) || isMember

  useEffect(() => {
    if (screenParams.dbId) loadProperties(screenParams.dbId)
  }, [screenParams.dbId, loadProperties])

  useEffect(() => {
    if (screenParams.dbId) loadFolders(screenParams.dbId)
  }, [screenParams.dbId, loadFolders])

  // Той самий слід для РЕДАКТОРА команди: він заходить сюди, а не на екран
  // рієлтора. Власні відкриття `recordDbView` відсіює сам (див. модуль).
  useEffect(() => {
    if (db) recordDbView(db.id, db.owner_id, user ?? null)
  // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [db?.id])

  // Deep link (own_db / team_ / db-гість) веде сюди повз db-list на холодному
  // старті — стор порожній, і без власного довантаження екран висів би на
  // вічному спінері (!db нижче). Тягнемо одну базу за id: RLS сам вирішує
  // видимість для будь-якої ролі (owner/editor/guest/realtor), на відміну від
  // loadDatabases, що фільтрує по owner_id + membership.
  const dbMissing = !db
  // Розрізняє «ще вантажиться» від «справді не існує/немає доступу» — без
  // цього прапорця запит, що резолвиться `data: null` (видалена база,
  // застарілий deep link, чужий share), лишав екран на вічному спінері:
  // нема куди повернутись і нема сигналу, що ще чекати нічого.
  const [dbFetchDone, setDbFetchDone] = useState(false)
  const [dbRetryKey, setDbRetryKey] = useState(0)
  useEffect(() => {
    if (!dbMissing || !screenParams.dbId) return
    let stale = false
    setDbFetchDone(false)
    supabase
      .from('databases')
      // БЕЗ `share_token`: екран його не читає жодного разу, а на цю гілку
      // потрапляє і РЕДАКТОР member-бази — тобто токен власника їхав людині,
      // якій шаринг не дозволений за задумом, і переживав би відкликання її
      // membership. Шит поширення тягне токен сам, і лише для власника.
      .select('id,owner_id,name,address,type,color,created_at,updated_at')
      .eq('id', screenParams.dbId)
      .maybeSingle()
      .then(({ data }) => {
        if (stale) return
        if (data) {
          const cur = useAppStore.getState().databases
          if (!cur.some((d) => d.id === (data as Database).id)) {
            useAppStore.getState().setDatabases([...cur, data as Database])
          }
        }
        setDbFetchDone(true)
      })
    return () => { stale = true }
  }, [dbMissing, screenParams.dbId, dbRetryKey])

  const filtered = useMemo(() => {
    const base = properties.filter((p) => {
      const matchSearch = matchesQuery(search, p.name, p.tenant_name, p.floor, p.address, p.description)
      const matchTab = tab === 'all' || p.status === tab
      return matchSearch && matchTab
    })
    switch (sortBy) {
      // Ascending by floor, ground up. Floors are free-text ("1", "-1", "B-1",
      // "МП") — sort by the leading signed number, non-numeric floors last.
      case 'floor':  return [...base].sort((a, b) => {
        const fa = floorSortKey(a.floor), fb = floorSortKey(b.floor)
        return fa !== fb ? fa - fb : (a.floor ?? '').localeCompare(b.floor ?? '', 'uk')
      })
      case 'area':   return [...base].sort((a, b) => listedArea(b.area_useful, b.area_total) - listedArea(a.area_useful, a.area_total))
      // Порівнюються МІСЯЧНІ суми, а не сирі ставки: `calcRent` для per_day
      // віддає ДОБОВУ ставку, тож місце за $30/добу ($900/міс) ставало нижче
      // за оренду $500/міс — у базі паркінга, де змішані обидва типи.
      case 'rent':   return [...base].sort((a, b) => {
        const aR = monthlyRent(basisArea(a.area_useful, a.area_total, a.area_basis), a.rent_rate ?? 0, a.rent_type ?? 'per_m2')
        const bR = monthlyRent(basisArea(b.area_useful, b.area_total, b.area_basis), b.rent_rate ?? 0, b.rent_type ?? 'per_m2')
        return bR - aR
      })
      default: return base
    }
  }, [properties, search, tab, sortBy])

  // ── ВІКНО РЕНДЕРА ───────────────────────────────────────────────────────────
  // Заміряно (`_perf`): 25 обʼєктів ≈ 870мс, 200 ≈ 1750мс, 8200 вузлів DOM і
  // 200 шарів `backdrop-filter`. `content-visibility:auto` пробували — виграшу
  // не дав, бо вузьке місце НЕ в палітрі, а в тому, що React створює всі 200
  // компонентів.
  //
  // Тому обмежується саме СТВОРЕННЯ: рендериться перша порція, решта
  // додається, коли sentinel унизу входить у вʼюпорт. Повну віконну
  // віртуалізацію (абсолютне позиціонування) сюди брати НЕ можна — картки
  // живуть усередині `Collapsible`, що анімує ВИСОТУ піддерева, і в
  // reorder/select-режимах список має бути цілим.
  //
  // Ліміт стосується ЛИШЕ рендера. Усі операції над списком («Вибрати все»,
  // порядок, пакетні дії) і далі беруть `filtered` — інакше «Вибрати все»
  // вибирало б тільки видиме, тобто мовчки робило б не те, що каже.
  const [limit, setLimit] = useState(PAGE)

  // Розкладка суми з експлуатаційними — одна на екран, сама ховається.
  const [priceTip, setPriceTip] = useState<string | null>(null)
  const priceTipTimer = useRef(0)
  const togglePriceTip = (id: string) => {
    clearTimeout(priceTipTimer.current)
    setPriceTip((cur) => (cur === id ? null : id))
    priceTipTimer.current = window.setTimeout(() => setPriceTip(null), 3000)
  }
  useEffect(() => () => clearTimeout(priceTipTimer.current), [])

  // Хвиля світла від точки дотику. Не одразу на pointerdown: кожне гортання
  // списку ПОЧИНАЄТЬСЯ з pointerdown на якійсь картці, і хвиля спалахувала б на
  // кожному свайпі. Чекаємо ~90мс: почався скрол — браузер шле pointercancel і
  // хвилю скасовано; короткий тап — pointerup запускає її негайно, ще до
  // переходу на екран обʼєкта (він стається на click).
  const ripple = useRef<{ el: HTMLDivElement; t: number } | null>(null)
  const fireRipple = () => {
    const r = ripple.current
    if (!r) return
    clearTimeout(r.t)
    ripple.current = null
    r.el.classList.remove('tapping')
    void r.el.offsetWidth
    r.el.classList.add('tapping')
  }
  const cancelRipple = () => {
    if (ripple.current) clearTimeout(ripple.current.t)
    ripple.current = null
  }
  const tapRipple = (e: React.PointerEvent<HTMLDivElement>) => {
    cancelRipple()
    const el = e.currentTarget
    const b = el.getBoundingClientRect()
    el.style.setProperty('--rx', `${e.clientX - b.left}px`)
    el.style.setProperty('--ry', `${e.clientY - b.top}px`)
    ripple.current = { el, t: window.setTimeout(fireRipple, 90) }
  }
  useEffect(() => cancelRipple, [])

  const sentinelRef = useRef<HTMLDivElement>(null)

  // Скидання на КОЖНУ зміну вибірки: інакше після пошуку, що звузив список до
  // трьох, ліміт лишався б розкритим на 200 з попереднього перегляду.
  useEffect(() => { setLimit(PAGE) }, [search, tab, sortBy, screenParams.dbId])

  const counts = useMemo(() => ({
    all: properties.length,
    free: properties.filter(p => p.status === 'free').length,
    occupied: properties.filter(p => p.status === 'occupied').length,
    for_sale: properties.filter(p => p.status === 'for_sale').length,
  }), [properties])

  // Скільки з `filtered` реально малюємо. У reorder-режимі — усе: там ходять
  // стрілками вгору-вниз по глобальному `sort_order`, і сусід, якого немає в
  // DOM, зробив би перестановку наосліп.
  const visible = useMemo(
    () => (reorderMode ? filtered : filtered.slice(0, limit)),
    [filtered, limit, reorderMode],
  )
  const hasMore = visible.length < filtered.length

  useEffect(() => {
    if (!hasMore) return
    const el = sentinelRef.current
    if (!el) return
    const io = new IntersectionObserver((entries) => {
      if (entries.some((e) => e.isIntersecting)) setLimit((n) => n + PAGE)
    }, { rootMargin: '400px' })
    io.observe(el)
    return () => io.disconnect()
  }, [hasMore, visible.length])

  const compactView = statusCompact && !reorderMode && !selectMode

  const foldersById = useMemo(() => new Map(folders.map(f => [f.id, f])), [folders])
  const foldersEnabled = !foldersUnavailable && folders.length > 0

  // Групування filtered-списку в акордеон-секції. Порожні папки ховаємо під час
  // фільтрації (пошук/вкладка), але показуємо в нейтральному вигляді, щоб було
  // куди складати. Reorder-режим — завжди плаский список (глобальний sort_order).
  const sections = useMemo(() => {
    if (!foldersEnabled || reorderMode) return null
    const byFolder = new Map<string, Property[]>()
    const none: Property[] = []
    // Групується ВИДИМЕ (вікно рендера), а не весь `filtered` — інакше ліміт
    // не діяв би там, де карток найбільше. Лічильник у хедері секції окремо
    // рахує ПОВНУ кількість: «3» на папці, у якій видно 3 з 40, — це неправда
    // про дані, а не про рендер.
    //
    // Прийнятий наслідок: папка, чиї обʼєкти цілком лежать у хвості `filtered`,
    // покаже свій лічильник і ПОРОЖНЄ тіло, доки прокрутка не дотягне порцію.
    // Лікувати це квотою на секцію не варто — вікно перестало б бути вікном, а
    // sentinel і так стоїть нижче за всі секції, тобто досяжний одразу.
    const total = new Map<string, number>()
    for (const p of filtered) {
      const key = p.folder_id && foldersById.has(p.folder_id) ? p.folder_id : '__none__'
      total.set(key, (total.get(key) ?? 0) + 1)
    }
    for (const p of visible) {
      if (p.folder_id && foldersById.has(p.folder_id)) {
        const arr = byFolder.get(p.folder_id) ?? []
        arr.push(p)
        byFolder.set(p.folder_id, arr)
      } else none.push(p)
    }
    const isFiltering = search.trim() !== '' || tab !== 'all'
    const out: { key: string; id: string | null; name: string; items: Property[]; count: number }[] = []
    for (const f of folders) {
      const items = byFolder.get(f.id) ?? []
      const count = total.get(f.id) ?? 0
      if (count === 0 && isFiltering) continue
      out.push({ key: f.id, id: f.id, name: f.name, items, count })
    }
    const noneCount = total.get('__none__') ?? 0
    if (noneCount > 0) out.push({ key: '__none__', id: null, name: tr('Без папки'), items: none, count: noneCount })
    return out
  }, [foldersEnabled, reorderMode, filtered, visible, folders, foldersById, search, tab])

  if (!db && dbFetchDone) return (
    <div className="scr bg-blue">
      <Header title={tr('База')} backLabel={tr('Назад')} />
      <RetryState
        icon={<IconArchive size={32} />}
        title={tr('Базу не знайдено')}
        subtitle={tr('Можливо, її видалили, або в тебе більше немає до неї доступу.')}
        onRetry={() => { setDbFetchDone(false); setDbRetryKey(k => k + 1) }}
      />
    </div>
  )

  if (!db) return (
    <div className="scr bg-blue">
      <div className="loader-wrap" style={{ paddingTop: 80 }}><div className="loader" /></div>
    </div>
  )

  // idx матеріальний лише в reorder-режимі (межі ↑/↓); у групованому/плоскому
  // списку передаємо 0 — там кнопок реордера немає.
  const renderCard = (p: Property, idx: number) => {
    const { rent, utils, total } = calcRentUtils(p.area_useful, p.area_total, p.rent_rate, p.rent_type, p.utilities_rate, p.area_basis, db?.type === 'parking')
    const ownLandlord = overridesLandlord(p.landlord_name, db?.landlord_name) ? p.landlord_name!.trim() : null
    // A daily rate can't be summed with monthly utilities — show the raw
    // daily rate (/добу); everything else shows the monthly total (/міс).
    const isDaily = p.rent_type === 'per_day'
    const dispVal = isDaily ? rent : total
    const dispUnit = computedRentUnit(p.rent_type)
    const withUtils = !isDaily && rent > 0 && utils > 0
    const hasTenantBlock = p.status === 'occupied' && !!(p.tenant_name?.trim() || p.lease_start_date || p.lease_end_date)

    if (compactView) {
      const title = p.tenant_name?.trim() || p.name
      // Права колонка за статусом: вільний — це оголошення, СИРА
      // ставка (rentUnitLabel, «$18/м²»); продаж — ціна продажу без
      // суфікса; зайнятий — фактичний порахований дохід «/міс».
      const compVal = p.status === 'free' ? (p.rent_rate ?? 0)
        : p.status === 'for_sale' ? (p.sale_price ?? 0)
        : dispVal
      const compUnit = p.status === 'free' ? rentUnitLabel(p.rent_type)
        : p.status === 'for_sale' ? ''
        : dispUnit
      return (
        <div
          key={p.id}
          className="row glass-s"
          onClick={() => navigate('property-detail', { propertyId: p.id, dbId: db.id })}
        >
          <div className="row-mn">
            <div className="row-t" style={{ display: 'flex', alignItems: 'center', gap: 'var(--g1-5)' }}>
              {/* На змішаній вкладці «Всі» рядки без статусної крапки нерозрізненні */}
              {tab === 'all' && <span className="fdot" style={{ background: STATUS_COLORS[p.status].color, flexShrink: 0 }} />}
              {/* minWidth:0 обовʼязковий: інлайновий `display:flex` вище перебиває
                  `text-overflow` з `.row-t`, а флекс-елемент за замовчуванням має
                  `min-width:auto` — тобто відмовляється стискатись нижче
                  max-content. Назва без пробілів (посилання, кадастровий номер)
                  через це вилазила за екран на 37px, і ellipsis не спрацьовував
                  НІКОЛИ. */}
              <span style={{ minWidth: 0, overflow: 'hidden', textOverflow: 'ellipsis' }}>{title}</span>
            </div>
            <div className="row-s">
              {p.tenant_name?.trim() && <><IconBuilding size={14} color="var(--t3)" /><span>{p.name}</span></>}
              {p.floor && <><IconLayers size={14} color="var(--t3)" /><span>{tr('{0} пов.', p.floor)}</span></>}
              {areaPair(p.area_useful, p.area_total) && <><IconRuler size={14} color="var(--t3)" /><span>{hasArea(p.area_useful) ? p.area_useful : areaPair(p.area_useful, p.area_total)} {tr('м²')}</span></>}
            </div>
          </div>
          <div className="row-r">
            <span className="row-tot">{compVal > 0 ? formatPrice(compVal, user?.currency) : '—'}</span>
            {compVal > 0 && compUnit && <span className="row-tot-u">{compUnit}</span>}
          </div>
        </div>
      )
    }

    return (
      <div
        key={p.id}
        className="obj-card glass-s obj-own"
        onPointerDown={!selectMode && !reorderMode ? tapRipple : undefined}
        onPointerUp={!selectMode && !reorderMode ? fireRipple : undefined}
        onPointerCancel={cancelRipple}
        style={reorderMode ? {
          display: 'flex', alignItems: 'stretch', overflow: 'hidden', cursor: 'default',
        } : selectMode ? {
          display: 'flex', alignItems: 'stretch', overflow: 'hidden',
          // inset-ring замість outline: outline малюється ЗА межами border-box,
          // і contain:paint на картці обрізав його по боках
          boxShadow: selectedIds.has(p.id) ? 'inset 0 0 0 2px var(--accent)' : undefined,
        } : undefined}
        onClick={
          selectMode ? () => toggleSelect(p.id) :
          !reorderMode ? () => navigate('property-detail', { propertyId: p.id, dbId: db.id }) :
          undefined
        }
      >
        {/* Select checkbox */}
        {selectMode && (
          <div style={{
            width: 48, flexShrink: 0,
            display: 'flex', alignItems: 'center', justifyContent: 'center',
            borderRight: 'var(--bd)',
          }}>
            <div style={{
              width: 22, height: 22, borderRadius: 11,
              border: `2px solid ${selectedIds.has(p.id) ? 'var(--accent)' : 'var(--t4)'}`,
              background: selectedIds.has(p.id) ? 'var(--accent)' : 'transparent',
              display: 'flex', alignItems: 'center', justifyContent: 'center',
              transition: 'background .15s, border-color .15s',
              flexShrink: 0,
            }}>
              {selectedIds.has(p.id) && (
                <IconCheck size={12} color="var(--t1)" />
              )}
            </div>
          </div>
        )}

        {/* Reorder controls */}
        {reorderMode && (
          <div style={{
            width: 44, flexShrink: 0,
            display: 'flex', flexDirection: 'column',
            borderRight: '.5px solid rgba(255,255,255,.10)',
            background: 'var(--glass-1)',
          }}>
            <button
              onClick={(e) => { e.stopPropagation(); hapticSelection(); reorderProperty(p.id, 'up') }}
              disabled={idx === 0}
              aria-label={tr('Вгору')}
              style={{
                flex: 1, background: 'none', border: 'none', minHeight: 26,
                color: idx === 0 ? 'rgba(255,255,255,.18)' : 'var(--t2)',
                cursor: idx === 0 ? 'default' : 'pointer',
                display: 'flex', alignItems: 'center', justifyContent: 'center',
                borderBottom: '.5px solid rgba(255,255,255,.08)',
                transition: 'color .15s',
              }}
            >
              <IconChevronUp size={14} />
            </button>
            <button
              onClick={(e) => { e.stopPropagation(); hapticSelection(); reorderProperty(p.id, 'down') }}
              disabled={idx === filtered.length - 1}
              aria-label={tr('Вниз')}
              style={{
                flex: 1, background: 'none', border: 'none', minHeight: 26,
                color: idx === filtered.length - 1 ? 'rgba(255,255,255,.18)' : 'var(--t2)',
                cursor: idx === filtered.length - 1 ? 'default' : 'pointer',
                display: 'flex', alignItems: 'center', justifyContent: 'center',
                transition: 'color .15s',
              }}
            >
              <IconChevronDown size={14} />
            </button>
          </div>
        )}

        {/* Card content */}
        {reorderMode ? (
          /* Simplified row in reorder mode */
          <div style={{ flex: 1, minWidth: 0, display: 'flex', alignItems: 'center', padding: '0 var(--g3)', gap: 'var(--g2)', height: 52 }}>
            <div style={{ flex: 1, minWidth: 0 }}>
              <div style={{ fontSize: 'var(--fs-note)', fontWeight: 'var(--fw-semi)', color: 'var(--t1)', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap', lineHeight: 1.2 }}>
                {p.name}
              </div>
              {p.floor && (
                <div style={{ fontSize: 'var(--fs-cap2)', color: 'var(--t3)', marginTop: 2, overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap', display: 'flex', alignItems: 'center', gap: 3 }}>
                  <IconBuilding size={14} color="var(--t3)" />{tr('{0} поверх', p.floor)}
                </div>
              )}
            </div>
            <div style={{ flexShrink: 0 }}>
              <StatusBadge status={p.status} />
            </div>
          </div>
        ) : (
          <div className="obj-body" style={selectMode ? { flex: 1, minWidth: 0 } : undefined}>
            <div className="obj-hd">
              {/* Статус — кольорова крапка біля назви; словом — лише там, де
                  нижче немає блоку орендаря, що й так каже «зайнято». */}
              <span className={`obj-dot ${p.status}`} role="img" aria-label={STATUS_LABELS()[p.status]} />
              <div className="obj-t" title={p.name}>{p.name}</div>
              {p.status === 'for_sale' && (p.sale_price ?? 0) > 0 ? (
                <div className="obj-price"><span className="obj-tot-v">{formatPrice(p.sale_price!, user?.currency)}</span></div>
              ) : dispVal > 0 && (
                withUtils ? (
                  // Сума з експлуатаційними — бірюзова, і тап розкладає її. Колір
                  // замінив підпис «з експлуатаційними»: той займав цілий рядок.
                  <button
                    className="obj-price u"
                    aria-label={tr('Оренда {0}, експлуатаційні {1}', formatPrice(rent, user?.currency), formatPrice(utils, user?.currency))}
                    aria-expanded={priceTip === p.id}
                    onClick={(e) => { e.stopPropagation(); hapticSelection(); togglePriceTip(p.id) }}
                  >
                    <span className="obj-tot-v">{formatPrice(dispVal, user?.currency)}</span>
                    <span className="obj-unit">{dispUnit}</span>
                  </button>
                ) : (
                  <div className="obj-price">
                    <span className="obj-tot-v">{formatPrice(dispVal, user?.currency)}</span>
                    <span className="obj-unit">{dispUnit}</span>
                  </div>
                )
              )}
              {!selectMode && !reorderMode && (
                <button
                  className="obj-more"
                  aria-label={tr('Дії з обʼєктом «{0}»', p.name)}
                  onClick={(e) => { e.stopPropagation(); hapticSelection(); setActionsFor(p) }}
                >
                  <IconDots size={18} />
                </button>
              )}
            </div>
            {/* Факти збираються СПИСКОМ і розділяються лише між собою: умовні
                «·» перед кожним давали «Вільно · · Орендодавець» без площі,
                висячу крапку в кінці і порожній рядок з відступом. */}
            {(() => {
              const area = areaPair(p.area_useful, p.area_total)
              const facts: { k: string; node: React.ReactNode }[] = []
              if (p.status !== 'occupied' || !hasTenantBlock) facts.push({ k: 'st', node: <span className={`obj-st ${p.status}`}>{STATUS_LABELS()[p.status]}</span> })
              if (p.floor) facts.push({ k: 'fl', node: <><IconLayers size={14} color="var(--t3)" /><span>{tr('{0} поверх', p.floor)}</span></> })
              if (area) facts.push({ k: 'ar', node: <><IconRuler size={14} color="var(--t3)" /><span>{area} {tr('м²')}</span></> })
              if (ownLandlord) facts.push({ k: 'll', node: <><IconKey size={14} color="var(--t3)" /><span className="obj-ell">{ownLandlord}</span></> })
              if (p.has_parking) facts.push({ k: 'pk', node: <><IconParking size={14} color="var(--t3)" /><span>{p.parking_spaces} {pluralUk(p.parking_spaces, tr('місце'), tr('місця'), tr('місць'))}</span></> })
              if ((p.photos?.length ?? 0) > 0) facts.push({ k: 'ph', node: <><IconPhoto size={14} color="var(--t3)" /><span>{p.photos!.length}</span></> })
              if (facts.length === 0) return null
              return (
                <div className="obj-s">
                  {facts.map(({ k, node }, i) => (
                    <Fragment key={k}>{i > 0 && <span className="obj-s-sep">·</span>}{node}</Fragment>
                  ))}
                </div>
              )
            })()}
            {priceTip === p.id && withUtils && (
              <div className="obj-tip">
                <span>{tr('Оренда')} <b>{formatPrice(rent, user?.currency)}</b></span>
                <span>{tr('Експлуатаційні')} <b>{formatPrice(utils, user?.currency)}</b></span>
              </div>
            )}
            {hasTenantBlock && (
              <LeaseTrack tenant={p.tenant_name?.trim() || null} start={p.lease_start_date} end={p.lease_end_date} />
            )}
          </div>
        )}
      </div>
    )
  }

  return (
    <div className="scr bg-blue">
      <Header
        title={db.name}
        subtitle={DB_TYPE_LABELS()[db.type]}
        backLabel={tr('Бази')}
        right={
          reorderMode ? (
            <button className="hdr-a" onClick={() => setReorderMode(false)} style={{ background: 'var(--ok-bg)', border: 'none', color: 'var(--ok-fg)', fontWeight: 'var(--fw-semi)', fontSize: 'var(--fs-foot)' }}>
              {tr('Готово')}
            </button>
          ) : selectMode ? (
            <button className="hdr-a" onClick={exitSelectMode} style={{ fontSize: 'var(--fs-foot)' }}>
              {tr('Скасувати')}
            </button>
          ) : isOwner ? (
            <button className="hdr-a" aria-label={tr('Меню бази')} onClick={() => setShowMenu(true)} >
              <IconDots size={16} />
            </button>
          ) : <div className="hdr-sp" />
        }
      />

      <div className={`body has-fab${selectMode ? ' has-batchbar' : ''}`}>
        {/* No summary card here — the header already names the DB, the segment
            tabs carry the counts, and share lives in the «⋯» menu. Dropping it
            lifts real content above the fold. */}

        {/* Segment tabs — hidden while reordering */}
        {!reorderMode && (
          <div className="seg">
            {([
              { id: 'all', label: tr('Всі ({0})', counts.all) },
              { id: 'free', label: tr('Вільно ({0})', counts.free) },
              { id: 'occupied', label: tr('Зайнято ({0})', counts.occupied) },
              { id: 'for_sale', label: tr('Продаж ({0})', counts.for_sale) },
            ] as const).map((t) => (
              <div
                key={t.id}
                className={`seg-b ${tab === t.id ? 'on' : ''}`}
                onClick={() => { hapticSelection(); setTab(t.id) }}
              >
                {t.label}
              </div>
            ))}
          </div>
        )}

        {/* Search — hidden while reordering */}
        {!reorderMode && (
          <SearchBar value={search} onChange={setSearch} placeholder={tr('Пошук обʼєкту...')} />
        )}

        {/* Sort + view toggle — one row: chips scroll left, toggle pinned right */}
        {!reorderMode && !selectMode && filtered.length > 0 && (
          <div style={{ margin: '0 var(--g3) var(--g2)', display: 'flex', alignItems: 'center', gap: 'var(--g2)' }}>
            {properties.length > 1 ? (
              <div className="sort-scroll" style={{ flex: 1, minWidth: 0, display: 'flex', alignItems: 'center', gap: 'var(--g1-5)', overflowX: 'auto', paddingBottom: 2 }}>
                <span style={{ display: 'flex', flexShrink: 0 }}><IconActivity size={12} color="var(--t4)" /></span>
                {([
                  { id: 'default', label: tr('За порядком') },
                  { id: 'floor',   label: tr('За поверхом') },
                  { id: 'rent',    label: tr('За орендою')  },
                  { id: 'area',    label: tr('За площею')   },
                ] as const).map(opt => (
                  <button
                    key={opt.id}
                    className="sort-chip"
                    onClick={() => setSortBy(opt.id)}
                    style={{
                      flexShrink: 0,
                      padding: 'var(--g1) var(--g2-5)', borderRadius: 8,
                      background: sortBy === opt.id ? 'var(--info-bg)' : 'var(--glass-1)',
                      color:      sortBy === opt.id ? 'var(--info)' : 'var(--t3)',
                      border:     sortBy === opt.id ? '.5px solid rgba(122,179,255,.4)' : 'var(--bd)',
                      fontSize: 'var(--fs-cap2)', fontWeight: 'var(--fw-semi)', cursor: 'pointer', whiteSpace: 'nowrap',
                    }}
                  >
                    {opt.label}
                  </button>
                ))}
              </div>
            ) : <div style={{ flex: 1 }} />}
            {/* Icon-only view switch — compact, no labels */}
            <div className="view-seg">
              <button className={`view-seg-b ${!statusCompact ? 'on' : ''}`} aria-label={tr('Картки')} onClick={() => toggleStatusCompact(false)}>
                <IconLayoutGrid size={16} />
              </button>
              <button className={`view-seg-b ${statusCompact ? 'on' : ''}`} aria-label={tr('Компактно')} onClick={() => toggleStatusCompact(true)}>
                <IconLayers size={16} />
              </button>
            </div>
          </div>
        )}

        {/* Stats dashboard — у компакті ховаємо: користувач попросив щільності,
            а панель зʼїдала пів першого екрана списку */}
        {!reorderMode && !selectMode && !compactView && (
          <DatabaseStatsPanel properties={properties} currency={user?.currency} dbType={db?.type} />
        )}

        {/* Mode hints */}
        {reorderMode && (
          <div style={{ padding: 'var(--g2) var(--g4)', fontSize: 'var(--fs-cap1)', color: 'var(--t3)', textAlign: 'center' }}>
            {tr('Натисніть ↑ або ↓ щоб змінити позицію обʼєкта')}
          </div>
        )}
        {selectMode && (
          <div style={{ padding: 'var(--g1-5) var(--g4)', fontSize: 'var(--fs-cap1)', color: 'var(--t3)', textAlign: 'center', display: 'flex', justifyContent: 'center', gap: 'var(--g3)' }}>
            <span>{tr('Оберіть обʼєкти для дії')}</span>
            {filtered.length > 0 && (
              <button
                onClick={() => {
                  const allSelected = filtered.every(p => selectedIds.has(p.id))
                  if (allSelected) setSelectedIds(new Set())
                  else setSelectedIds(new Set(filtered.map(p => p.id)))
                }}
                style={{ background: 'none', border: 'none', color: 'var(--accent)', fontSize: 'var(--fs-cap1)', cursor: 'pointer', padding: 0 }}
              >
                {filtered.every(p => selectedIds.has(p.id)) ? tr('Зняти все') : tr('Вибрати все')}
              </button>
            )}
          </div>
        )}

        {/* Property cards */}
        {loading ? (
          <SkeletonLoader rowHeight={compactView ? 69 : 112} />
        ) : error && properties.length === 0 ? (
          <RetryState subtitle={error} onRetry={() => loadProperties(screenParams.dbId)} />
        ) : filtered.length === 0 && properties.length === 0 ? (
          <div className="empty-state" style={{ paddingTop: 'var(--g6)' }}>
            <div className="empty-ic"><IconBuilding size={32} /></div>
            <div className="empty-h">{tr('Немає обʼєктів')}</div>
            <div className="empty-s">{isOwner ? tr('Додай перший обʼєкт, щоб почати облік') : tr('У цій базі поки немає обʼєктів')}</div>
            {isOwner && (
              <button
                className="mbtn success mbtn-flow cta-pulse"
                onClick={() => navigate('property-form', { dbId: screenParams.dbId })}
              >
                {tr('Додати перший обʼєкт')}
              </button>
            )}
          </div>
        ) : filtered.length === 0 && search ? (
          <div className="empty-state" style={{ paddingTop: 'var(--g6)' }}>
            <div className="empty-ic"><IconSearch size={32} /></div>
            <div className="empty-h">{tr('Нічого не знайдено')}</div>
            <div className="empty-s">{tr('Немає результатів для "{0}"', search)}</div>
            <button
              style={{ marginTop: 'var(--g4)', padding: 'var(--g2) var(--g5)', borderRadius: 'var(--r-pill)', background: 'var(--glass-2)', border: 'var(--bd)', color: 'var(--t2)', fontSize: 'var(--fs-foot)', cursor: 'pointer' }}
              onClick={() => setSearch('')}
            >
              {tr('Очистити пошук')}
            </button>
          </div>
        ) : filtered.length === 0 ? (
          // Empty because of the status tab, not search — a status-specific
          // message + a way back to all, instead of the misleading "no results".
          <div className="empty-state" style={{ paddingTop: 'var(--g6)' }}>
            <div className="empty-ic">{tab === 'free' ? <IconCircleCheck size={32} /> : tab === 'occupied' ? <IconKey size={32} /> : <IconCurrencyDollar size={32} />}</div>
            <div className="empty-h">
              {tab === 'free' ? tr('Немає вільних обʼєктів') : tab === 'occupied' ? tr('Немає зайнятих обʼєктів') : tr('Немає обʼєктів на продаж')}
            </div>
            <div className="empty-s">{tr('Усього в базі —')}{' '}{properties.length} {objectsWord(properties.length)}</div>
            <button
              style={{ marginTop: 'var(--g4)', padding: 'var(--g2) var(--g5)', borderRadius: 'var(--r-pill)', background: 'var(--glass-2)', border: 'var(--bd)', color: 'var(--t2)', fontSize: 'var(--fs-foot)', cursor: 'pointer' }}
              onClick={() => { hapticSelection(); setTab('all') }}
            >
              {tr('Показати всі')}
            </button>
          </div>
        ) : sections ? (
          // Секція = хедер + Collapsible (JS-анімація висоти). Картки лишаються
          // змонтованими, щоб плавно анімувалась висота, а не миготів mount.
          // Папки — завжди в одну колонку: грид тут поставив би поруч САМІ
          // СЕКЦІЇ, а не картки в них. Гридяться картки всередині
          // (`.fold-wrap-inner` у globals.css).
          // `fold-list` каже «секції стосом», `cards` — «вміст секцій гридом».
          // Обидва потрібні: без першого грид поставив би поруч САМІ СЕКЦІЇ, а
          // без другого компактні РЯДКИ всередині папки ставали б у три
          // колонки. Тому `cards` тут за тією ж умовою, що й у пласкому списку.
          <div className={`list fold-list ${reorderMode || compactView ? '' : 'cards'}`}>
            {sections.map((sec) => {
              const open = forceExpand ? !searchCollapsed?.has(sec.key) : !collapsed.has(sec.key)
              return (
                <div key={sec.key} className="fold-sec">
                  {/* Заголовок — `<button>`, а не `<div>`: це ЄДИНИЙ орган
                      керування акордеоном, тож із `<div>` він недосяжний з
                      клавіатури і читалка не оголошує ні його роль, ні стан.
                      Те саме правило, що вже застосоване до `.sheet-row`. */}
                  <button
                    type="button"
                    className={`fold-hd ${open ? 'open' : ''}`}
                    aria-expanded={open}
                    aria-controls={`fold-body-${sec.key}`}
                    onClick={() => toggleFolder(sec.key)}
                  >
                    <span className={`fold-hd-chev ${open ? 'open' : ''}`}><IconChevronRight size={16} /></span>
                    <span className="fold-hd-ic">{sec.id ? <IconFolder size={16} /> : <IconInbox size={16} />}</span>
                    <span className="fold-hd-name">{sec.name}</span>
                    <span className="fold-hd-cnt">{sec.count}</span>
                  </button>
                  <Collapsible open={open} id={`fold-body-${sec.key}`} className="fold-wrap-inner">
                    {/* Порожня папка розгорталась у смужку 10px — заголовок
                        перемикав ніщо. `count`, а не `items`: папка, чиї обʼєкти
                        ще у хвості вікна рендера, НЕ порожня. */}
                    {sec.count === 0 ? (
                      <div className="fold-empty">
                        {isOwner
                          ? tr('Порожня папка. Щоб додати обʼєкти: меню бази → «Виділити обʼєкти» → «У папку».')
                          : tr('Порожня папка.')}
                      </div>
                    ) : sec.items.map((p) => renderCard(p, 0))}
                  </Collapsible>
                </div>
              )
            })}
          </div>
        ) : (
          // `cards` — опт-ин у десктопний грид, і його СВІДОМО немає в двох
          // режимах, бо там грид ламає СЕНС ДІЇ, а не лише вигляд: у режимі
          // порядку стрілки ↑/↓ переставляють сусіда по `sort_order`, і в
          // гриді «вгору» перестало б означати те, що показує око; компактний
          // рядок за побудовою широкий — дві колонки рядків читались би як
          // таблиця, якою вони не є.
          <div className={`list ${reorderMode || compactView ? '' : 'cards'}`}>
            {visible.map((p, idx) => renderCard(p, idx))}
          </div>
        )}
        {/* Sentinel довантаження. `rootMargin` 400px — щоб порція приїжджала до
            того, як користувач дійде до краю, і прокрутка не спотикалась. */}
        {hasMore && <div ref={sentinelRef} style={{ height: 1 }} aria-hidden />}
      </div>

      {/* FAB — owner only, hidden while reordering or selecting */}
      {isOwner && !reorderMode && !selectMode && (
        <FloatingButton
          ref={fabRef}
          variant="create"
        tone="blue"
          compact
          raised
          // Порожня база вже має свою дію в потоці — друга така сама кнопка
          // під нею лише сіяла сумнів «а це те саме?» (як було на db-list).
          hidden={fabHidden || (!loading && !error && properties.length === 0)}
          icon={<IconPlus size={14} />}
          label={tr('Додати обʼєкт')}
          onClick={() => navigate('property-form', { dbId: db.id })}
        />
      )}

      {isOwner && !fabSeen && !reorderMode && !selectMode && !loading && (
        <CoachMark
          title={tr('Додайте перший обʼєкт')}
          body={tr('Натисніть +, щоб внести квартиру, офіс або приміщення з площею, статусом та орендою.')}
          targetRef={fabRef}
          placement="above"
          onDone={markFabSeen}
        />
      )}

      {/* Batch action bar — owner only */}
      {isOwner && selectMode && selectedIds.size > 0 && (
        <div className="batchbar-scrim" aria-hidden />
      )}
      {isOwner && selectMode && selectedIds.size > 0 && (
        <div className="batchbar">
          <span className="batchbar-n">{selectedIds.size} {tr('обрано')}</span>
          <div className="batch-scroll">
            {!foldersUnavailable && (
              <button className="batch-pill" onClick={openFolderPicker}>
                <IconFolder size={14} /> {tr('У папку')}
              </button>
            )}
            <button className="batch-pill" onClick={openDbPicker}>
              <IconBuilding size={14} /> {tr('В базу')}
            </button>
            <button className="batch-pill ok" onClick={() => handleBatchStatus('free')}>{tr('Вільно')}</button>
            <button className="batch-pill warn" onClick={() => handleBatchStatus('occupied')}>{tr('Зайнято')}</button>
            <button className="batch-pill info" onClick={() => handleBatchStatus('for_sale')}>{tr('Продаж')}</button>
          </div>
          <button
            className="batch-pill err"
            aria-label={tr('Видалити {0} {1}', selectedIds.size, objectsWord(selectedIds.size))}
            onClick={handleBatchDelete}
          >
            <IconTrash size={16} />
          </button>
        </div>
      )}

      <TabBar />

      {/* DB menu modal — nav items in children (scrollable), destructive in actions.
          Демонтована ВІДРАЗУ (без анімації), щойно пункт меню відкриває щось
          на цьому ж екрані — див. коментар при `confirmOpen` вище. Полiтою
          анімацію лишає для бекдропу/Escape/свайпу й «Скасувати» в actions. */}
      {!selectMode && !reorderMode && !confirmOpen && (
        <ActionSheet
          open={showMenu}
          title={db.name}
          subtitle={tr('Дії з базою')}
          onClose={() => setShowMenu(false)}
          actions={[{ label: tr('Скасувати'), variant: 'secondary', onClick: () => setShowMenu(false) }]}
        >
          <div className="sheet-group">
            {[
              // …але шаринг/гості/команда — тільки для справжнього власника
              ...(db.owner_id === user?.id ? [
                { Icon: IconChartBar,  label: tr('Аналітика і поширення'), nav: true,  danger: false, action: () => { setShowMenu(false); navigate('sharing-analytics', { dbId: db.id }) } },
              ] : []),
              { Icon: IconCalendar,    label: tr('Календар платежів'),     nav: true,  danger: false, action: () => { setShowMenu(false); navigate('payment-calendar', { dbId: db.id }) } },
              // НЕ owner-only: RLS архіву (067) покриває і власника, і редактора
              // команди — він створює ті самі оренди, тож ховати від нього
              // історію було б брехнею про те, хто що зробив.
              { Icon: IconArchive,     label: tr('Архів оренд'),           nav: true,  danger: false, action: () => { setShowMenu(false); navigate('tenancy-archive', { dbId: db.id }) } },
              // Так само не owner-only (073): журнал і є відповіддю власнику на
              // «хто це зробив», а редактору — що зробили інші в тій самій базі.
              { Icon: IconClock,       label: tr('Журнал змін'),           nav: true,  danger: false, action: () => { setShowMenu(false); navigate('db-activity', { dbId: db.id }) } },
              ...(db.owner_id === user?.id ? [
                { Icon: IconKey,       label: tr('Управління гостями'),    nav: true,  danger: false, action: () => { setShowMenu(false); navigate('manage-guests', { dbId: db.id }) } },
                { Icon: IconUsers,     label: tr('Команда'),               nav: true,  danger: false, action: () => { setShowMenu(false); navigate('team', { dbId: db.id }) } },
              ] : []),
              { Icon: IconFileExport,  label: tr('Експорт'),               nav: true,  danger: false, action: () => { setShowMenu(false); navigate('export', { dbId: db.id }) } },
              { Icon: IconFileExport,  label: tr('Імпорт із CSV'),         nav: true,  danger: false, action: () => { setShowMenu(false); navigate('import-objects', { dbId: db.id }) } },
              ...(!foldersUnavailable ? [
                { Icon: IconFolder,    label: tr('Папки'),                 nav: false, danger: false, action: () => { setShowMenu(false); navigate('folder-manage', { dbId: screenParams.dbId }) } },
              ] : []),
              { Icon: IconCircleCheck, label: tr('Виділити обʼєкти'),      nav: false, danger: false, action: enterSelectMode },
              { Icon: IconAdjustments, label: tr('Змінити порядок'),       nav: false, danger: false, action: enterReorderMode },
              // Редагування й видалення САМОЇ бази — теж owner-only (як шаринг/гості/команда
              // вище): редактор команди має лише CRUD обʼєктів/фото/файлів/платежів
              // (041), а не право стерти чи перейменувати чужу базу. Без цього гейту
              // RLS мовчки блокує сам DELETE рядка databases (0 рядків, без помилки),
              // але storage-політика редактора ВСЕ ОДНО дозволяє видалити всі фото
              // бази — тож клієнт репортував би фальшивий успіх, стерши лише фотографії.
              ...(db.owner_id === user?.id ? [
                { Icon: IconEdit,      label: tr('Редагувати базу'),       nav: true,  danger: false, action: () => { setShowMenu(false); navigate('edit-db', { dbId: db.id }) } },
                { Icon: IconTrash,     label: tr('Видалити базу'),         nav: false, danger: true,  action: () => { setShowMenu(false); void handleDeleteDatabase() } },
              ] : []),
            ].map(({ Icon, label, nav, danger, action }) => (
              <button key={label} type="button" className={`sheet-row${danger ? ' danger' : ''}`} onClick={action}>
                <span className="sheet-ic"><Icon size={16} /></span>
                <span className="sheet-lbl">{label}</span>
                {nav && <IconChevronRight size={16} className="sheet-chev" />}
              </button>
            ))}
          </div>
        </ActionSheet>
      )}

      {/* Дії обʼєкта. Демонтується разом із режимами виділення/порядку — у них
          картка має інший контракт тапу. */}
      {!selectMode && !reorderMode && (
        <ActionSheet
          open={!!actionsFor}
          title={sheetProp?.name ?? ''}
          subtitle={tr('Дії з обʼєктом')}
          onClose={() => setActionsFor(null)}
          actions={[{ label: tr('Скасувати'), variant: 'secondary', onClick: () => setActionsFor(null) }]}
        >
          <div className="sheet-group">
            {sheetProp && [
              ...(isOwner ? [
                { Icon: IconEdit,   label: tr('Редагувати'), action: () => { setActionsFor(null); navigate('property-form', { propertyId: sheetProp.id, dbId: screenParams.dbId }) } },
                { Icon: IconCopy,   label: tr('Дублювати'),  action: () => { setActionsFor(null); navigate('property-form', { dbId: screenParams.dbId, duplicateId: sheetProp.id }) } },
              ] : []),
              ...(sheetProp.status === 'occupied' ? [
                { Icon: IconCalendar, label: tr('Платежі'),  action: () => { setActionsFor(null); navigate('payment-calendar', { propertyId: sheetProp.id, dbId: screenParams.dbId }) } },
              ] : []),
              { Icon: IconFile,     label: tr('Файли'),      action: () => { setActionsFor(null); navigate('property-detail', { propertyId: sheetProp.id, dbId: screenParams.dbId, scrollTo: 'files' }) } },
            ].map(({ Icon, label, action }) => (
              <button key={label} type="button" className="sheet-row" onClick={action}>
                <span className="sheet-ic"><Icon size={16} /></span>
                <span className="sheet-lbl">{label}</span>
                <IconChevronRight size={16} className="sheet-chev" />
              </button>
            ))}
          </div>
        </ActionSheet>
      )}

      
      
      
    </div>
  )
}
