'use client'

import { IconCalendar, IconUser } from '@/components/Icons'
import { daysUntil, formatLeaseDate } from '@/lib/utils'
import { getLang, tr } from '@/lib/i18n'

/** Залишок договору — ОДИН текст на картці й на екрані обʼєкта (картка казала
 *  «ще 27 міс.», екран — «ще 820 дн.»). */
export function leaseRemaining(days: number): string {
  if (days < 0) return tr('закінчився')
  // Коротко: рядок стоїть поруч з імʼям орендаря і не переноситься — повне
  // «Договір закінчується сьогодні» на 360px стискало імʼя до кількох літер.
  if (days === 0) return tr('сьогодні')
  if (days <= 45) return tr('ще {0} дн.', days)
  return tr('ще {0} міс.', Math.round(days / 30.44))
}

/** Місяць і рік: на картці день не потрібен, а «01.01.2029» поруч із площею
 *  й поверхом читалось як третє число в рядку. Англійською — ISO, як і повна
 *  дата (`formatLeaseDate`), щоб не плутати mm/yyyy з dd/mm. */
function monthYear(d: string): string {
  const full = formatLeaseDate(d)
  if (full === '—') return full
  return getLang() === 'en' ? full.slice(0, 7) : full.slice(3)
}

/**
 * Нижній блок картки зайнятого обʼєкта: ХТО орендує і ДО КОЛИ. Дата початку
 * й повні дати лишаються на екрані обʼєкта — на картці три числа в рядку
 * читались як шум (скріншот власника). Пройдену частину строку показує шкала.
 */
/** Рівень терміновості — той самий поріг (30 днів), що в «Терміни договорів». */
export function leaseLevel(days: number | null): '' | 'soon' | 'over' {
  if (days === null) return ''
  return days < 0 ? 'over' : days <= 30 ? 'soon' : ''
}

export default function LeaseTrack({ tenant, start, end }: { tenant: string | null; start?: string | null; end?: string | null }) {
  const days = end ? daysUntil(end) : null
  // Рівень терміновості той самий, що в блоці «Терміни договорів» (30 днів).
  const level = leaseLevel(days)
  const lvl = level ? ` lvl-${level}` : ''

  let done: number | null = null
  if (start && end) {
    const a = new Date(start + 'T00:00:00').getTime()
    const b = new Date(end + 'T00:00:00').getTime()
    done = b > a ? Math.min(1, Math.max(0, (Date.now() - a) / (b - a))) : 1
  }

  const when = end
    ? `${tr('до {0}', monthYear(end))}${days !== null ? ` · ${leaseRemaining(days)}` : ''}`
    : start ? tr('від {0}', monthYear(start)) : null

  return (
    <div className={`obj-lease${lvl}`}>
      <div className="obj-lease-row">
        {tenant ? (
          <span className="obj-ten-name"><IconUser size={14} color="var(--accent)" /><span className="obj-ell">{tenant}</span></span>
        ) : <span />}
        {when && <span className="obj-lease-when"><IconCalendar size={14} /><span>{when}</span></span>}
      </div>
      {done !== null && (
        <div
          className="obj-lease-bar"
          role="progressbar"
          aria-label={tr('Строк договору')}
          aria-valuemin={0}
          aria-valuemax={100}
          aria-valuenow={Math.round(done * 100)}
        >
          <i style={{ transform: `scaleX(${done})` }} />
        </div>
      )}
    </div>
  )
}
