'use client'

import { STATUS_LABELS } from '@/lib/utils'
import type { PropertyStatus } from '@/types'

interface StatusBadgeProps {
  status: PropertyStatus
}

/**
 * Статус обʼєкта в рядку — крапка й слово, як на картці (`ObjCardBody`).
 * Була тонована пігулка `.bdg`: поруч із новою карткою власника рядки
 * підбірок, гостьового дому, пошуку й публічної підбірки говорили іншою
 * мовою (аудит станів, 12/2026). `.bdg` лишається для МІТОК (роль,
 * «Команда», «Чернетка», «Скоро»), не для статусу.
 */
export function StatusBadge({ status }: StatusBadgeProps) {
  return (
    <span className="st-tag">
      <span className={`obj-dot ${status}`} aria-hidden="true" />
      <span className={`obj-st ${status}`}>{STATUS_LABELS()[status]}</span>
    </span>
  )
}
