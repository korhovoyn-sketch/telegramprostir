import { daysUntil, formatLeaseDate } from '@/lib/utils'
import { tr } from '@/lib/i18n'
import type { Notification } from '@/types'

/**
 * Текст нагадування — з ДАНИХ рядка, а не з готового `title`/`body`: їх пише сервер у момент розсилки, тож
 * перемикач мови їх не перекладав, а «закінчується завтра» через тиждень було вже неправдою. Рядки без назви
 * обʼєкта (до 086) показуємо як записані.
 */
export function notificationText(n: Notification): { title: string; body: string } {
  const d = (n.data ?? {}) as Record<string, unknown>
  const str = (k: string) => (typeof d[k] === 'string' && d[k] !== '' ? d[k] as string : null)
  const name = str('property_name')
  const tenant = str('tenant_name')
  const due = str('due_date')
  const end = str('lease_end_date')
  const join = (...parts: (string | null)[]) => parts.filter(Boolean).join(' · ')

  if (name && n.type === 'rent_reminder' && due) {
    return { title: tr('Платіж за {0}', name), body: join(tr('Оплата {0}', formatLeaseDate(due)), tenant) }
  }
  if (name && n.type === 'lease_reminder' && end) {
    return { title: tr('Договір: {0}', name), body: join(daysUntil(end) < 0 ? tr('Закінчився {0}', formatLeaseDate(end)) : tr('Закінчується {0}', formatLeaseDate(end)), tenant) }
  }
  return { title: n.title, body: n.body ?? '' }
}
