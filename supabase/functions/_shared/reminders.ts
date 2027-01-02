// Нагадування: з рядків RPC — у повідомлення й рядки застосунку. Чистий модуль
// без імпортів, тож його перевіряє `tests/unit/edge-reminders.test.ts` (сама
// функція живе на Deno й звідти недоступна).

export type Lang = 'uk' | 'en'

interface Recipient {
  tg_id: number
  property_id: string
  property_name: string
  /** З 086. Немає поля — стара база: тоді шлемо, як і доти. */
  push?: boolean | null
  lang?: string | null
}
export interface RentRow extends Recipient { owner_id: string; tenant_name: string | null; due_date: string }
export interface GuestRow extends Recipient { guest_id: string; due_date: string }
export interface LeaseRow extends Recipient { owner_id: string; tenant_name: string | null; lease_end_date: string; days_left: number }

export interface NotificationInsert {
  user_id: string
  type: 'rent_reminder' | 'lease_reminder'
  title: string
  body: string
  is_read: false
  data: Record<string, string | number | null>
}

export interface Batch {
  userId: string
  tgId: number
  push: boolean
  lang: Lang
  rows: NotificationInsert[]
  /** Рядки повідомлення, вже екрановані. */
  rent: string[]
  lease: string[]
}

/** Англійською — лише тим, хто її обрав; решта мов бачить українську, як і застосунок. */
export const langOf = (code: string | null | undefined): Lang => (/^en\b/i.test(code ?? '') ? 'en' : 'uk')

export function escapeHtml(s: string): string {
  return s.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
}

/** Дата — компонентами рядка: `new Date('YYYY-MM-DD')` — це північ UTC, а не день договору. */
export function dateText(iso: string, lang: Lang): string {
  const [y, m, d] = iso.split('-')
  return lang === 'en' ? iso : `${d}.${m}.${y}`
}

function whenText(days: number, lang: Lang): string {
  if (lang === 'en') return days === 0 ? 'today' : days === 1 ? 'tomorrow' : `in ${days} days`
  return days === 0 ? 'сьогодні' : days === 1 ? 'завтра' : `через ${days} ${days >= 5 ? 'днів' : 'дні'}`
}

/**
 * Одна людина — одне повідомлення. Доти йшло по повідомленню на обʼєкт: шість
 * договорів, що закінчуються одного дня, — шість повідомлень поспіль, щодня.
 */
export function toBatches(rent: RentRow[], guests: GuestRow[], leases: LeaseRow[]): Batch[] {
  const byUser = new Map<string, Batch>()
  const batch = (userId: string, r: Recipient): Batch => {
    let b = byUser.get(userId)
    if (!b) {
      b = { userId, tgId: r.tg_id, push: r.push !== false, lang: langOf(r.lang), rows: [], rent: [], lease: [] }
      byUser.set(userId, b)
    }
    return b
  }

  const addRent = (userId: string, r: RentRow | GuestRow, tenant: string | null) => {
    const b = batch(userId, r)
    const date = dateText(r.due_date, b.lang)
    b.rent.push(`🏢 <b>${escapeHtml(r.property_name)}</b>${tenant ? ` · ${escapeHtml(tenant)}` : ''} — ${date}`)
    b.rows.push({
      user_id: userId,
      type: 'rent_reminder',
      title: b.lang === 'en' ? `Payment for ${r.property_name}` : `Платіж за ${r.property_name}`,
      body: [b.lang === 'en' ? `Due ${date}` : `Оплата ${date}`, tenant].filter(Boolean).join(' · '),
      is_read: false,
      data: { property_id: r.property_id, due_date: r.due_date, property_name: r.property_name, tenant_name: tenant },
    })
  }

  for (const r of rent) addRent(r.owner_id, r, r.tenant_name)
  for (const r of guests) addRent(r.guest_id, r, null)
  for (const r of leases) {
    const b = batch(r.owner_id, r)
    const date = dateText(r.lease_end_date, b.lang)
    b.lease.push(`🏢 <b>${escapeHtml(r.property_name)}</b>${r.tenant_name ? ` · ${escapeHtml(r.tenant_name)}` : ''} — ${whenText(r.days_left, b.lang)}, ${date}`)
    b.rows.push({
      user_id: r.owner_id,
      type: 'lease_reminder',
      title: b.lang === 'en' ? `Lease: ${r.property_name}` : `Договір: ${r.property_name}`,
      // Дата, а не «завтра»: рядок читають і за тиждень, коли «завтра» вже неправда.
      body: [b.lang === 'en' ? `Ends ${date}` : `Закінчується ${date}`, r.tenant_name].filter(Boolean).join(' · '),
      is_read: false,
      data: {
        property_id: r.property_id, lease_end_date: r.lease_end_date, days_left: r.days_left,
        property_name: r.property_name, tenant_name: r.tenant_name,
      },
    })
  }
  return [...byUser.values()]
}

/** Telegram приймає до 4096 символів; решта обʼєктів є в застосунку. */
const MAX_LINES = 15
const clip = (lines: string[], lang: Lang): string[] => lines.length <= MAX_LINES
  ? lines
  : [...lines.slice(0, MAX_LINES), lang === 'en' ? `…and ${lines.length - MAX_LINES} more` : `…і ще ${lines.length - MAX_LINES}`]

export function messageText(b: Batch): string {
  const en = b.lang === 'en'
  const blocks: string[] = []
  if (b.rent.length) blocks.push([en ? '💸 <b>Rent payments</b>' : '💸 <b>Оплата оренди</b>', ...clip(b.rent, b.lang)].join('\n'))
  if (b.lease.length) blocks.push([en ? '📄 <b>Leases ending</b>' : '📄 <b>Договори закінчуються</b>', ...clip(b.lease, b.lang)].join('\n'))
  return blocks.join('\n\n')
}

export const buttonText = (lang: Lang): string => (lang === 'en' ? 'Open prostir' : 'Відкрити prostir')

/**
 * Чи марно повторювати. 403 — бота заблоковано або йому ще не дозволили писати,
 * 400 — такого чату немає. Тоді рядок у застосунку ставимо однаково: доти він
 * залежав від Telegram, і така людина не дізнавалась про платіж НІДЕ. Решта
 * (429, 5xx, обрив) — тимчасова: рядка не ставимо, і наступний прогін повторить.
 */
export const isPermanentRefusal = (status: number): boolean => status === 400 || status === 403
