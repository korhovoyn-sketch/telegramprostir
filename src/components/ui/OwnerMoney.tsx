'use client'

import { useOwnerCurrency } from '@/hooks/useOwnerCurrency'
import { formatPrice } from '@/lib/utils'

/**
 * Сума у валюті ВЛАСНИКА її бази — для списків, де поруч стоять рядки різних
 * власників (база команди серед своїх, обʼєкти різних власників у підбірці
 * рієлтора). Хук — на рядок, бо валюта — на базу; кеш у хуку не дає піти
 * запитом на кожен рядок однієї бази.
 */
export default function OwnerMoney({ dbId, ownerId, value, suffix = '' }: {
  dbId?: string | null
  ownerId?: string | null
  value: number
  suffix?: string
}) {
  const cur = useOwnerCurrency(dbId, ownerId)
  return <>{formatPrice(value, cur)}{suffix}</>
}
