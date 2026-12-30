'use client'

import { StatusBadge } from '@/components/ui/Badge'
import { useEffect, useState, useMemo, useRef } from 'react'
import { useAppSlice, useAppStore } from '@/store/appStore'
import RetryState from '@/components/ui/RetryState'
import { hapticImpact } from '@/lib/telegram'
import { useDatabases } from '@/hooks/useDatabases'
import { useSlowLoadingToast } from '@/hooks/useSlowLoadingToast'
import { supabase } from '@/lib/supabase'
import TabBar from '@/components/ui/TabBar'
import OtherAccess from '@/components/OtherAccess'
import AccessPeople from '@/components/AccessPeople'
import CountUp from '@/components/ui/CountUp'
import SearchBar from '@/components/ui/SearchBar'
import SkeletonLoader from '@/components/ui/SkeletonLoader'
import CoachMark from '@/components/ui/CoachMark'
import FloatingButton from '@/components/ui/FloatingButton'
import { useOnboarding } from '@/hooks/useOnboarding'
import { useHideOnScrollDown } from '@/hooks/useHideOnScrollDown'
import { IconChevronRight, IconPlus, IconDatabase, IconBuilding, IconCircleCheck, IconKey, GlassDbIcon, IconSearch } from '@/components/Icons'
import { DB_TYPE_LABELS, formatPrice, greeting, matchesQuery, searchPattern, pluralUk, objectsWord } from '@/lib/utils'
import type { PropertyStatus } from '@/types'
import { tr } from '@/lib/i18n'
import { lsGet, lsSet } from '@/lib/localState'
import OwnerMoney from '@/components/ui/OwnerMoney'
import { onActivateKey } from '@/lib/pressable'

interface PropSearchResult {
  id: string
  name: string
  status: PropertyStatus
  db_id: string
  dbName: string
  floor?: string | null
}

export default function DatabaseListScreen() {
  const fabHidden = useHideOnScrollDown()
  const { user, navigate } = useAppSlice('user', 'navigate')
  const { databases, loading, error, loadDatabases } = useDatabases()
  useSlowLoadingToast(loading)
  // Саме перехід true→false, а не «зараз не вантажимо»: на першому кадрі
  // `loading` ще false, тож проста перевірка спрацювала б ДО запиту.
  const sawLoading = useRef(false)
  const [loadedOnce, setLoadedOnce] = useState(false)
  useEffect(() => {
    if (loading) sawLoading.current = true
    else if (sawLoading.current) setLoadedOnce(true)
  }, [loading])
  /** Порожній стан має ВЛАСНУ первинну дію («Створити першу базу»), тож
      плаваюча ховається: дві кнопки того самого призначення на екрані, де
      прокручувати нема чого, лише сперечаються за увагу.
      `loadedOnce` обовʼязковий: `useDatabases` стартує з `loading:false`, тож
      на ПЕРШОМУ кадрі список порожній ще до запиту — без цієї умови FAB
      встигав блимнути схованим і поїхати назад. Спіймав це не огляд, а
      `design-system-runtime`: він заміряв кнопку в `fab-off`, тобто 43px
      (46 × scale .94) замість 46. */
  const showEmptyCta = loadedOnce && !loading && !error && databases.length === 0
  const [search, setSearch] = useState('')

  // Cross-database property search
  const [propResults, setPropResults]     = useState<PropSearchResult[]>([])
  const [propSearching, setPropSearching] = useState(false)
  const [propError, setPropError] = useState(false)

  // Звʼязок повернувся — тихо доганяємо сервер (кеш уже на екрані, скелетона не буде).
  const resyncTick = useAppStore((s) => s.resyncTick)
  useEffect(() => { loadDatabases() }, [loadDatabases, resyncTick])

  // Debounced cross-db property search when query ≥ 3 chars
  const userId = user?.id
  useEffect(() => {
    const pattern = searchPattern(search)
    if (pattern.length < 3 || !userId) { setPropResults([]); return }
    setPropSearching(true)
    const timer = setTimeout(async () => {
      try {
        // Вибірку звужуємо НАЙДОВШИМ токеном по всіх полях, за якими люди
        // шукають (не лише назва — орендар, адреса, поверх), а повний
        // багатослівний збіг доганяємо matchesQuery уже тут: порядок слів у
        // запиті не мусить впливати на результат.
        //
        // owner_id НЕ фільтруємо: у члена команди обʼєкти належать власнику
        // бази, тож звуження «свій owner_id» віддавало йому порожньо. Видимість
        // вирішує RLS — вона знає і власника, і membership.
        const like = `%${pattern}%`
        const { data, error } = await supabase
          .from('properties')
          .select('id, name, status, db_id, floor, tenant_name, address')
          .or([
            `name.ilike.${like}`,
            `tenant_name.ilike.${like}`,
            `address.ilike.${like}`,
            `floor.ilike.${like}`,
          ].join(','))
          .limit(40)
        // Без цієї гілки збій пошуку малював «0 знайдено / Нічого не знайдено»
        // — впевнену заяву, що такого обʼєкта в базах НЕМАЄ.
        if (error) { setPropError(true); setPropResults([]); return }
        setPropError(false)
        setPropResults(
          (data ?? [])
            .filter(p => matchesQuery(search, p.name, p.tenant_name, p.floor, p.address))
            .slice(0, 20)
            .map(p => ({
              id:     p.id,
              name:   p.name,
              status: p.status as PropertyStatus,
              db_id:  p.db_id,
              floor:  p.floor,
              dbName: databases.find(d => d.id === p.db_id)?.name ?? '—',
            }))
        )
      } catch {
        setPropError(true)
        setPropResults([])
      } finally {
        setPropSearching(false)
      }
    }, 320)
    return () => clearTimeout(timer)
  }, [search, userId, databases])

  const filtered = useMemo(() =>
    databases.filter(db => matchesQuery(search, db.name, db.address)),
  [databases, search])

  const fabRef = useRef<HTMLButtonElement>(null)
  const { isDone: fabSeen, markDone: markFabSeen } = useOnboarding('owner-fab')

  // Дохід — лише з баз, якими користувач ВОЛОДІЄ. База команди — чужі гроші
  // (і, можливо, в чужій валюті): додавати їх до свого доходу означало
  // показувати суму, якої в людини немає, змішуючи долари з гривнями.
  const totals = useMemo(() => {
    const owned = databases.filter(d => !d._member)
    return {
      dbs:      databases.length,
      props:    databases.reduce((s, d) => s + (d._property_count  ?? 0), 0),
      free:     databases.reduce((s, d) => s + (d._free_count      ?? 0), 0),
      occupied: databases.reduce((s, d) => s + (d._occupied_count  ?? 0), 0),
      income:   owned.reduce((s, d) => s + (d._monthly_income  ?? 0), 0),
      // Знімок SWR зі старою формою поля не має — половина експлуатаційних
      // просто не малюється, як і при нулі. Окремої міграції кешу не треба.
      utils:    owned.reduce((s, d) => s + (d._monthly_utils   ?? 0), 0),
    }
  }, [databases])

  // Люди з доступом — лише по базах, якими користувач ВОЛОДІЄ: членство в
  // чужій базі не дає права бачити її команду й гостей.
  const ownedDbs = useMemo(() => databases.filter(d => d.owner_id === user?.id).map(d => ({ id: d.id, name: d.name })), [databases, user?.id])
  // null — відповіді ще немає; число — скільки людей має доступ.
  const [peopleCount, setPeopleCount] = useState<number | null>(null)
  const access = ownedDbs.length > 0 ? <AccessPeople dbs={ownedDbs} ownerId={user?.id} onCount={setPeopleCount} /> : null

  // ФОРМА зведення, запамʼятована з минулого входу. На холодному старті (кешу
  // немає або він старший за добу) даних ще нема, і картка малювалась без
  // рядка суми й з нулями — а коли дані приходили, сума розсувала її на 61px
  // і все нижче стрибало (заміряно Layout Instability API). Підказка живе без
  // терміну: вона не дані, а лише «який вигляд матиме картка».
  const pending = !loadedOnce && databases.length === 0
  const shapeKey = user?.id ? `ps_dl_shape:${user.id}` : null
  const [shape] = useState(() => {
    const raw = shapeKey ? lsGet(shapeKey) : null
    return { income: raw?.includes('i') ?? false, utils: raw?.includes('u') ?? false, people: raw?.includes('p') ?? false }
  })
  useEffect(() => {
    if (!shapeKey || pending) return
    const people = peopleCount === null ? shape.people : peopleCount > 0
    lsSet(shapeKey, `${totals.income > 0 ? 'i' : ''}${totals.utils > 0 ? 'u' : ''}${people ? 'p' : ''}-`)
  }, [shapeKey, pending, totals.income, totals.utils, peopleCount, shape.people])
  // Місце під аватарки людей із доступом резервується ДО їхнього запиту, але
  // лише якщо вони є (або були минулого разу): блок вищий за колонку суми (64
  // проти 49px) і, зʼявляючись, штовхав факти, пошук і список на 15px — і на
  // теплому старті теж. Резерв «про всяк випадок» лишав би 15px порожнечі під
  // сумою в кожного власника без команди й гостей.
  const reserveAccess = peopleCount === null ? shape.people : peopleCount > 0
  const greet = greeting()
  const showPropResults = search.length >= 3

  return (
    <div className="scr bg-purple">
      {/* Header */}
      <div className="hdr">
        <div className="hdr-av hdr-av-owner">
          {(user?.first_name ?? 'U').charAt(0).toUpperCase()}
        </div>
        <div className="hdr-t">
          <div style={{ fontSize: 'var(--fs-call)', fontWeight: 'var(--fw-bold)' }}>prostir</div>
        </div>
        {/* Notifications live in the tab bar (with unread badge) — a header
            bell here duplicated that tab and confused users. */}
        <div className="hdr-sp" />
      </div>

      <div className="body has-fab">
        <div className="greet">{greet}, {user?.first_name}</div>
        <div className="display">{tr('Мої бази')}</div>

        {/* Зведення — одна «паряща» картка, як на екрані обʼєкта: головна
            сума зверху, лічильники рядком під нею. Було чотири тоновані
            плитки з контуром — «блоки на блоках». Клас stat-g лишено: його
            позицію й кількість міряє loading-states. */}
        <div className="stat-g dl-sum">
          <div className="glass-s ps-card dl-card">
            {totals.income > 0 ? (
              <div>
                <div className={`dl-top${reserveAccess ? ' has-access' : ''}`}>
                  <div>
                    <div className="ps-cap">{tr('Оренда на місяць')}</div>
                    <div className="ps-price"><CountUp value={totals.income} format={(n) => formatPrice(n, user?.currency)} /></div>
                  </div>
                  {access}
                </div>
                {/* Під орендою — лише те, що до неї додається; «зайнято» — у
                    лічильниках поруч із «вільно», де ці два числа й порівнюють. */}
                {totals.utils > 0 && (
                  <div className="dl-sub"><b>+{formatPrice(totals.utils, user?.currency)}</b> {tr('експлуатаційні')}</div>
                )}
              </div>
            ) : pending && shape.income ? (
              <div aria-hidden="true">
                <div className={`dl-top${reserveAccess ? ' has-access' : ''}`}>
                  <div>
                    <div className="ps-cap">{tr('Оренда на місяць')}</div>
                    <div className="ps-price"><span className="skel dl-price-skel" />&nbsp;</div>
                  </div>
                </div>
                {shape.utils && <div className="dl-sub"><span className="skel dl-price-skel" />&nbsp;</div>}
              </div>
            ) : null}
            <div className="ps-facts dl-facts">
              <div className="ps-fact">
                <b>{pending ? '—' : totals.dbs}</b>
                <span><IconDatabase size={12} />{pluralUk(totals.dbs, tr('база'), tr('бази'), tr('баз'))}</span>
              </div>
              <div className="ps-fact">
                <b>{pending ? '—' : totals.props}</b>
                <span><IconBuilding size={12} />{objectsWord(totals.props)}</span>
              </div>
              <div className="ps-fact">
                <b>{pending ? '—' : totals.occupied}</b>
                <span><IconKey size={12} />{tr('зайнято')}</span>
              </div>
              <div className="ps-fact">
                <b style={{ color: 'var(--ok-fg)' }}>{pending ? '—' : totals.free}</b>
                <span><IconCircleCheck size={12} color="var(--ok-fg)" />{tr('вільно')}</span>
              </div>
            </div>
          </div>
        </div>

        {/* Search */}
        <SearchBar value={search} onChange={setSearch} placeholder={tr('Пошук бази або обʼєкта...')} />

        {/* Cross-database property search results */}
        {showPropResults && (
          <div style={{ marginBottom: 'var(--g2)' }}>
            <div className="over">
              <span>{tr('Обʼєкти по всіх базах')}</span>
              {propSearching
                ? <span className="over-a">…</span>
                : propError
                ? <span className="over-a">{tr('збій')}</span>
                : <span className="over-a">{propResults.length} {tr('знайдено')}</span>
              }
            </div>
            {propSearching ? (
              <div style={{ padding: 'var(--g2) var(--g4)' }}>
                <div className="skel" style={{ height: 44, borderRadius: 'var(--r-xs)' }} />
              </div>
            ) : propError ? (
              <div style={{ padding: 'var(--g2) var(--g4)', fontSize: 'var(--fs-foot)', color: 'var(--t3)' }}>
                {tr('Пошук не вдався — перевірте зʼєднання. Це НЕ означає, що обʼєкта немає.')}
              </div>
            ) : propResults.length === 0 ? (
              <div style={{ padding: 'var(--g2) var(--g4)', fontSize: 'var(--fs-foot)', color: 'var(--t3)' }}>{tr('Нічого не знайдено')}</div>
            ) : (
              <div className="list">
                {propResults.map(p => {
                  return (
                    <div
                      key={p.id}
                      className="row glass-s"
                      role="button"
                      tabIndex={0}
                      onClick={() => { hapticImpact('light'); navigate('property-detail', { propertyId: p.id, dbId: p.db_id }) }}
                      onKeyDown={onActivateKey(() => navigate('property-detail', { propertyId: p.id, dbId: p.db_id }))}
                    >
                      <div className="row-mn">
                        <div className="row-t">{p.name}</div>
                        <div className="row-s">
                          <span style={{ color: 'var(--t3)' }}>{p.dbName}</span>
                          {p.floor && <><span>·</span><span>{tr('{0} пов.', p.floor)}</span></>}
                        </div>
                      </div>
                      <div className="row-r">
                        <StatusBadge status={p.status} />
                      </div>
                      <IconChevronRight size={14} color="var(--t4)" />
                    </div>
                  )
                })}
              </div>
            )}
            {/* Divider before DB results */}
            {filtered.length > 0 && (
              <div className="over" style={{ marginTop: 'var(--g1)' }}><span>{tr('Бази')}</span></div>
            )}
          </div>
        )}

        {/* Databases list */}
        {loading ? (
          <SkeletonLoader rowHeight={66} />
        ) : error && databases.length === 0 ? (
          <RetryState subtitle={error} onRetry={loadDatabases} />
        ) : !showPropResults && filtered.length === 0 && search ? (
          <div className="empty-state" style={{ paddingTop: 'var(--g8)' }}>
            <div className="empty-ic"><IconSearch size={32} /></div>
            <div className="empty-h">{tr('Нічого не знайдено')}</div>
            <div className="empty-s">{tr('Немає баз за запитом «{0}»', search)}</div>
          </div>
        ) : filtered.length === 0 && !showPropResults ? (
          <div className="empty-state" style={{ paddingTop: 'var(--g8)' }}>
            <div className="empty-ic"><IconBuilding size={32} /></div>
            <div className="empty-h">{tr('Немає баз')}</div>
            <div className="empty-s">{tr('Створи першу базу обʼєктів')}</div>
            <button
              className="mbtn success mbtn-flow cta-pulse"
              onClick={() => { hapticImpact('light'); navigate('create-db') }}
            >
              {tr('Створити першу базу')}
            </button>
          </div>
        ) : filtered.length > 0 ? (
          <div className="list">
            {filtered.map(db => (
              <div
                key={db.id}
                className="row glass-s dl-row"
                role="button"
                tabIndex={0}
                onClick={() => { hapticImpact('light'); navigate('db-objects', { dbId: db.id }) }}
                onKeyDown={onActivateKey(() => navigate('db-objects', { dbId: db.id }))}
              >
                <GlassDbIcon type={db.type} color={db.color} size={32} />
                <div className="row-mn">
                  <div className="row-t">{db.name}</div>
                  <div className="row-s">
                    {db._member && <span className="bdg bdg-info">{tr('Команда')}</span>}
                    <span>{DB_TYPE_LABELS()[db.type]}</span>
                    {db.address && <><span>·</span><span>{db.address}</span></>}
                  </div>
                </div>
                <div className="dl-r">
                  {(db._monthly_income ?? 0) > 0 && (
                    <b><OwnerMoney dbId={db.id} ownerId={db.owner_id} value={db._monthly_income!} /><small>{tr('/міс')}</small></b>
                  )}
                  <span>
                    {db._property_count ?? 0} {tr('об.')}
                    {(db._free_count ?? 0) > 0 && <> · <em>{db._free_count} {tr('вільно')}</em></>}
                  </span>
                </div>
                <IconChevronRight size={14} color="var(--t4)" />
              </div>
            ))}
          </div>
        ) : null}

        {/* Підписки й гостьові запрошення власника: ця вкладка сама їх не
            показує, а інших шляхів до них немає (див. OtherAccess). */}
        <OtherAccess show={['subscriptions', 'guest']} hidden={loading || !!search} />
      </div>

      <FloatingButton
        ref={fabRef}
        variant="create"
        tone="purple"
        compact
        raised
        hidden={fabHidden || showEmptyCta}
        icon={<IconPlus size={14} />}
        label={tr('Створити базу')}
        onClick={() => { hapticImpact('light'); navigate('create-db') }}
      />

      {!fabSeen && !loading && (
        <CoachMark
          title={tr('Створіть першу базу')}
          body={tr('Натисніть +, щоб додати базу нерухомості — офісний центр, житловий комплекс або склад.')}
          targetRef={fabRef}
          placement="above"
          onDone={markFabSeen}
        />
      )}

      <TabBar />
    </div>
  )
}
