'use client'

import { Fragment, useEffect, useRef, useState, type CSSProperties, type ReactNode } from 'react'
import { IconKey, IconLayers, IconParking, IconPhoto, IconRuler } from '@/components/Icons'
import { areaPair, formatPrice, pluralUk, STATUS_LABELS } from '@/lib/utils'
import { hapticSelection } from '@/lib/telegram'
import { tr } from '@/lib/i18n'
import type { PropertyStatus } from '@/types'

export interface ObjCardPrice {
  value: number
  /** Суфікс одиниці (`/міс`, `/добу`, `/м²`), порожній для ціни продажу. */
  unit: string
  currency?: string
  /** Сума з експлуатаційними: бірюзова, і тап розкладає її на дві частини. */
  split?: { rent: number; utils: number }
}

export interface ObjCardFacts {
  floor?: string | null
  areaUseful?: number | null
  areaTotal?: number | null
  /** Орендодавець — лише коли обʼєкт перевизначає спільного на базу. */
  landlord?: string | null
  parkingSpaces?: number | null
  photos?: number
}

/**
 * Верх картки обʼєкта — ОДИН на всі ролі: крапка статусу, назва, сума, рядок
 * фактів, розкладка суми й нижній блок (`children`, зазвичай `LeaseTrack`).
 * Доти власник, рієлтор, гостьове запрошення і превʼю бази мали ЧОТИРИ різні
 * розмітки: у власника нова картка, у решти — бейдж статусу праворуч і «НА
 * МІСЯЦЬ» знизу (аудит станів, 12/2026). Різниця між ролями — лише в тому, ЩО
 * передано: без `price` суми немає, без `more` немає «⋯».
 *
 * Статус словом стоїть першим фактом лише коли нижче немає блоку орендаря
 * (`showStatus`) — той і так каже «зайнято».
 */
export default function ObjCardBody({ status, name, price, more, facts, showStatus, children, style }: {
  status: PropertyStatus
  name: string
  price?: ObjCardPrice | null
  more?: ReactNode
  facts: ObjCardFacts
  showStatus: boolean
  children?: ReactNode
  style?: CSSProperties
}) {
  const [tip, setTip] = useState(false)
  const timer = useRef(0)
  useEffect(() => () => clearTimeout(timer.current), [])

  const split = price?.split && price.split.rent > 0 && price.split.utils > 0 ? price.split : null
  const fmt = (v: number) => formatPrice(v, price?.currency)

  const area = areaPair(facts.areaUseful, facts.areaTotal)
  const list: { k: string; node: ReactNode }[] = []
  if (showStatus) list.push({ k: 'st', node: <span className={`obj-st ${status}`}>{STATUS_LABELS()[status]}</span> })
  if (facts.floor) list.push({ k: 'fl', node: <><IconLayers size={14} color="var(--t3)" /><span>{tr('{0} поверх', facts.floor)}</span></> })
  if (area) list.push({ k: 'ar', node: <><IconRuler size={14} color="var(--t3)" /><span>{area} {tr('м²')}</span></> })
  if (facts.landlord) list.push({ k: 'll', node: <><IconKey size={14} color="var(--t3)" /><span className="obj-ell">{facts.landlord}</span></> })
  if (facts.parkingSpaces) list.push({ k: 'pk', node: <><IconParking size={14} color="var(--t3)" /><span>{facts.parkingSpaces} {pluralUk(facts.parkingSpaces, tr('місце'), tr('місця'), tr('місць'))}</span></> })
  if ((facts.photos ?? 0) > 0) list.push({ k: 'ph', node: <><IconPhoto size={14} color="var(--t3)" /><span>{facts.photos}</span></> })

  const priceBody = price && price.value > 0 && (
    <>
      <span className="obj-tot-v">{fmt(price.value)}</span>
      {price.unit && <span className="obj-unit">{price.unit}</span>}
    </>
  )

  return (
    <div className="obj-body" style={style}>
      <div className="obj-hd">
        <span className={`obj-dot ${status}`} role="img" aria-label={STATUS_LABELS()[status]} />
        <div className="obj-t" title={name}>{name}</div>
        {priceBody && (split ? (
          <button
            className="obj-price u"
            aria-label={tr('Оренда {0}, експлуатаційні {1}', fmt(split.rent), fmt(split.utils))}
            aria-expanded={tip}
            onClick={(e) => {
              e.stopPropagation()
              hapticSelection()
              clearTimeout(timer.current)
              setTip((v) => !v)
              timer.current = window.setTimeout(() => setTip(false), 3000)
            }}
          >
            {priceBody}
          </button>
        ) : (
          <div className="obj-price">{priceBody}</div>
        ))}
        {more}
      </div>
      {/* Факти — СПИСОК, розділювач лише між ними: умовні «·» перед кожним
          давали «Вільно · · 2 місця» і висячу крапку без поверху й площі. */}
      {list.length > 0 && (
        <div className="obj-s">
          {list.map(({ k, node }, i) => (
            <Fragment key={k}>{i > 0 && <span className="obj-s-sep">·</span>}{node}</Fragment>
          ))}
        </div>
      )}
      {tip && split && (
        <div className="obj-tip">
          <span>{tr('Оренда')} <b>{fmt(split.rent)}</b></span>
          <span>{tr('Експлуатаційні')} <b>{fmt(split.utils)}</b></span>
        </div>
      )}
      {children}
    </div>
  )
}
