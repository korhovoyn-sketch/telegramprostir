'use client'

import { IconCalendar } from '@/components/Icons'
import { daysUntil, formatLeaseDate, formatLeasePeriod } from '@/lib/utils'
import { tr } from '@/lib/i18n'

const DAY = 86_400_000

function remaining(days: number): string {
  if (days < 0) return tr('закінчився')
  if (days === 0) return tr('Договір закінчується сьогодні')
  if (days <= 45) return tr('ще {0} дн.', days)
  return tr('ще {0} міс.', Math.round(days / 30.44))
}

/** Строк договору на картці: шкала «скільки минуло» з обома датами по краях.
 *  Без однієї з дат шкалу не побудувати — тоді лише рядок періоду, щоб дата,
 *  яка Є, не губилась. */
export default function LeaseTrack({ start, end }: { start?: string | null; end?: string | null }) {
  if (!start && !end) return null
  const days = end ? daysUntil(end) : null
  // Рівень терміновості той самий, що в блоці «Терміни договорів» (30 днів).
  const lvl = days === null ? '' : days < 0 ? ' lvl-over' : days <= 30 ? ' lvl-soon' : ''

  if (!start || !end) {
    return (
      <div className={`obj-lease-line${lvl}`}>
        <IconCalendar size={14} color="var(--t3)" />
        <span>{formatLeasePeriod(start, end)}</span>
        {days !== null && <><span className="obj-s-sep">·</span><b>{remaining(days)}</b></>}
      </div>
    )
  }

  const a = new Date(start + 'T00:00:00').getTime()
  const b = new Date(end + 'T00:00:00').getTime()
  const span = b - a
  const done = span > 0 ? Math.min(1, Math.max(0, (Date.now() - a) / span)) : 1
  const total = Math.max(1, Math.round(span / DAY))

  return (
    <div className={`obj-lease${lvl}`}>
      <div
        className="obj-lease-bar"
        role="progressbar"
        aria-label={tr('Строк договору')}
        aria-valuemin={0}
        aria-valuemax={total}
        aria-valuenow={Math.round(done * total)}
      >
        <i style={{ transform: `scaleX(${done})` }} />
      </div>
      {/* Дата початку лишається на екрані обʼєкта: три числа в рядку картки
          читались як шум (скріншот власника). На картці — лише «до коли» і
          скільки лишилось, а пройдену частину показує сама шкала. */}
      <div className="obj-lease-d">
        <span>{tr('до {0}', formatLeaseDate(end))}</span>
        <b>{days !== null ? remaining(days) : ''}</b>
      </div>
    </div>
  )
}
