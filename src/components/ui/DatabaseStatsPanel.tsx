'use client'

import { useEffect, useRef, useState, useMemo, type CSSProperties } from 'react'
import { monthlyRent, calcRentUtils, basisArea, formatPrice } from '@/lib/utils'
import { prefersReducedMotion } from '@/lib/motion'
import type { Property } from '@/types'
import { locale, tr } from '@/lib/i18n'

interface Props {
  properties: Property[]
  currency?: string
  /**
   * Тип бази — ОБОВʼЯЗКОВИЙ, бо `utilities_rate` несе ДВІ РІЗНІ ОДИНИЦІ:
   * для паркінга це пласка СУМА, для решти — ставка $/м². Панель раніше
   * приймала лише `properties` і вирішувала це по НАЯВНОСТІ ПЛОЩІ — тобто
   * структурно не могла бути правою: паркомісце 15 м² з пласкими $30
   * рахувалось як 15 × 30 = $450, і плитка «Експлуатаційні / міс» на
   * `db-objects` розходилась із `db-list`, карткою обʼєкта, PDF і XLSX у
   * 15 разів. Прокидається пропом, а не вгадується.
   */
  dbType?: string | null
}

/** Тон шкали плитки: пара «глибокий → світлий» живе в CSS (`.dash-card.t-*`),
 *  бо кольори — це токени дизайну, а не дані компонента. */
type Tone = 'blue' | 'green' | 'amber' | 'purple' | 'teal' | 'pink'

interface CardData {
  tone: Tone
  label: string
  value: string
  sub?: string
  /** Частка 0…1, яку показує сегментна шкала. */
  part: number
}

const SEGMENTS = 18

function useCountUp(target: number, duration = 620): number {
  // З вимкненим рухом стартуємо ВІДРАЗУ з цілі, а не з нуля: інакше лишався б
  // кадр «$0» до першого ефекту — і саме він робив кадр бейслайна лотереєю.
  const [val, setVal] = useState(() => (prefersReducedMotion() ? target : 0))
  const rafRef = useRef(0)
  const fromRef = useRef(prefersReducedMotion() ? target : 0)

  useEffect(() => {
    cancelAnimationFrame(rafRef.current)
    // Лічильник крутить rAF, тож CSS-блок reduced-motion його не спиняє —
    // виходимо в кінцеве значення СИНХРОННО. Це не лише a11y: кадр бейслайна
    // інакше ловить довільну мить відліку, і `db-objects` двічі поспіль дав
    // «$4 660» проти «$4 657» на тих самих фікстурах і замороженому годиннику.
    if (prefersReducedMotion()) {
      fromRef.current = target
      setVal(target)
      return
    }
    const from = fromRef.current
    let startTs = 0
    const tick = (ts: number) => {
      if (!startTs) startTs = ts
      const p = Math.min((ts - startTs) / duration, 1)
      const ease = 1 - Math.pow(1 - p, 3)
      const next = Math.round(from + (target - from) * ease)
      fromRef.current = next
      setVal(next)
      if (p < 1) rafRef.current = requestAnimationFrame(tick)
    }
    rafRef.current = requestAnimationFrame(tick)
    return () => cancelAnimationFrame(rafRef.current)
  }, [target, duration])

  return val
}

/**
 * Сегментна шкала замість іконки: колір несе сама шкала, тож шість плиток
 * розрізняються без шести гліфів. Тон іде від глибокого до світлого вздовж
 * засвічених сегментів, кінчик світиться, а після заповнення по них раз на
 * кілька секунд пробігає світліша хвиля (лише `opacity` псевдоелемента —
 * композитор, без перемальовування).
 */
function SegBar({ part, label, delay }: { part: number; label: string; delay: number }) {
  const pct = Math.round(Math.min(1, Math.max(0, part)) * 100)
  const on = pct > 0 ? Math.max(1, Math.round((pct / 100) * SEGMENTS)) : 0
  return (
    <div className="dash-seg" role="img" aria-label={tr('{0}: {1}%', label, pct)} style={{ '--d': `${delay}ms` } as CSSProperties}>
      {Array.from({ length: SEGMENTS }, (_, k) => (
        <i
          key={k}
          className={k < on ? (k === on - 1 ? 'on tip' : 'on') : undefined}
          style={k < on ? { '--k': k, '--m': on > 1 ? Math.round((k / (on - 1)) * 100) : 100 } as CSSProperties : undefined}
        />
      ))}
    </div>
  )
}

function StatCard({ tone, label, value, sub, part, delay }: CardData & { delay: number }) {
  // Інлайновий transition CSS-блок reduced-motion не глушить, тож зі зменшеним
  // рухом плитка стоїть на місці одразу, без затримки й виїзду.
  const [on, setOn] = useState(() => prefersReducedMotion())

  useEffect(() => {
    if (on) return
    const t = setTimeout(() => setOn(true), delay)
    return () => clearTimeout(t)
  }, [delay, on])

  const pct = Math.round(Math.min(1, Math.max(0, part)) * 100)
  return (
    <div
      className={`dash-card t-${tone}`}
      style={{
        opacity: on ? 1 : 0,
        transform: on ? 'translateY(0) scale(1)' : 'translateY(12px) scale(0.96)',
        transition: 'opacity .38s ease, transform .42s cubic-bezier(.16,1,.3,1)',
      }}
    >
      <div className="dash-l">{label}</div>
      <div className="dash-n">{value}</div>
      <SegBar part={part} label={label} delay={delay} />
      <div className="dash-ft">
        <span className="dash-sub">{sub}</span>
        <span className="dash-pct">{pct}%</span>
      </div>
    </div>
  )
}

export default function DatabaseStatsPanel({ properties, currency = 'USD', dbType }: Props) {
  const flatUtils = dbType === 'parking'
  const stats = useMemo(() => {
    const occupied = properties.filter(p => p.status === 'occupied')
    const forSale = properties.filter(p => p.status === 'for_sale')
    const free = properties.filter(p => p.status === 'free')

    const totalRent = occupied.reduce((sum, p) =>
      sum + (p.rent_rate ? monthlyRent(basisArea(p.area_useful, p.area_total, p.area_basis), p.rent_rate, p.rent_type) : 0), 0)

    // ЄДИНЕ джерело правди по грошах — `calcRentUtils`. Власний рахунок тут
    // саме тому й розійшовся: він гейтив одиницю по наявності площі замість
    // типу бази (див. `dbType` у Props).
    const totalUtils = occupied.reduce((sum, p) =>
      sum + calcRentUtils(
        p.area_useful, p.area_total, p.rent_rate, p.rent_type,
        p.utilities_rate, p.area_basis, flatUtils,
      ).utils, 0)

    const occupiedUseful = occupied.reduce((sum, p) => sum + (p.area_useful ?? 0), 0)
    const totalUseful = properties.reduce((sum, p) => sum + (p.area_useful ?? 0), 0)
    const totalArea = properties.reduce((sum, p) => sum + (p.area_total ?? 0), 0)
    const freeUseful = free.reduce((sum, p) => sum + (p.area_useful ?? 0), 0)

    return {
      occupiedCount: occupied.length,
      forSaleCount: forSale.length,
      freeCount: free.length,
      total: properties.length,
      totalRent,
      totalUtils,
      occupiedUseful: Math.round(occupiedUseful),
      totalUseful: Math.round(totalUseful),
      totalArea: Math.round(totalArea),
      freeUseful: Math.round(freeUseful),
      ratio: properties.length > 0 ? occupied.length / properties.length : 0,
    }
  }, [properties, flatUtils])

  const animRent = useCountUp(stats.totalRent)
  const animUtils = useCountUp(stats.totalUtils)
  const animOccupiedUseful = useCountUp(stats.occupiedUseful)
  const animTotalUseful = useCountUp(stats.totalUseful)
  const animFree = useCountUp(stats.freeUseful)

  if (properties.length === 0) return null

  const income = stats.totalRent + stats.totalUtils
  const cards: CardData[] = [
    {
      tone: 'blue',
      label: tr('Зайнятість'),
      value: `${stats.occupiedCount} / ${stats.total}`,
      sub: stats.forSaleCount > 0
        ? tr('{0} на продаж', stats.forSaleCount)
        : tr('{0} вільних', stats.freeCount),
      part: stats.ratio,
    },
    ...(stats.totalRent > 0 ? [{
      tone: 'green',
      label: tr('Оренда / міс'),
      value: formatPrice(animRent, currency),
      // Відсоток праворуч мусить казати, ВІД ЧОГО він: «84%» поруч із «1 обʼєкт»
      // читалось як частка обʼєктів. Кількість зайнятих і так у плитці зайнятості.
      sub: tr('від доходу'),
      part: income > 0 ? stats.totalRent / income : 0,
    } satisfies CardData] : []),
    ...(stats.totalUtils > 0 ? [{
      tone: 'amber',
      label: tr('Експлуатаційні / міс'),
      value: formatPrice(animUtils, currency),
      sub: tr('від доходу'),
      part: income > 0 ? stats.totalUtils / income : 0,
    } satisfies CardData] : []),
    ...(stats.occupiedUseful > 0 ? [{
      tone: 'purple',
      label: tr('Площа зайнятих'),
      value: tr('{0} м²', animOccupiedUseful.toLocaleString(locale())),
      sub: tr('з {0} м²', stats.totalUseful.toLocaleString(locale())),
      part: stats.totalUseful > 0 ? stats.occupiedUseful / stats.totalUseful : 0,
    } satisfies CardData] : []),
    ...(stats.totalUseful > 0 ? [{
      tone: 'teal',
      label: tr('Вся корисна площа'),
      value: tr('{0} м²', animTotalUseful.toLocaleString(locale())),
      sub: stats.totalArea > 0 ? tr('з {0} м² заг.', stats.totalArea.toLocaleString(locale())) : tr('від загальної'),
      part: stats.totalArea > 0 ? Math.min(1, stats.totalUseful / stats.totalArea) : 1,
    } satisfies CardData] : []),
    ...(stats.freeUseful > 0 ? [{
      tone: 'pink',
      label: tr('Вільна площа'),
      value: tr('{0} м²', animFree.toLocaleString(locale())),
      sub: tr('з {0} м²', stats.totalUseful.toLocaleString(locale())),
      part: stats.totalUseful > 0 ? stats.freeUseful / stats.totalUseful : 0,
    } satisfies CardData] : []),
  ]

  return (
    <div className="dash-panel">
      {cards.map((card, i) => (
        <StatCard key={card.label} {...card} delay={i * 70} />
      ))}
    </div>
  )
}
