import { describe, it, expect } from 'vitest'
import { toBatches, messageText, buttonText, isPermanentRefusal, langOf, type LeaseRow, type RentRow } from '../../supabase/functions/_shared/reminders'
import { appLink } from '../../supabase/functions/_shared/appLink'
import { isDeepLinkStartParam } from '@/lib/telegram'

const lease = (n: number, over: Partial<LeaseRow> = {}): LeaseRow => ({
  owner_id: 'o1', tg_id: 1, property_id: `p${n}`, property_name: `Офіс ${n}`, tenant_name: 'Орендар',
  lease_end_date: '2026-09-30', days_left: 1, push: true, lang: 'uk', ...over })
const rent = (over: Partial<RentRow> = {}): RentRow => ({
  owner_id: 'o1', tg_id: 1, property_id: 'p9', property_name: 'Склад', tenant_name: null, due_date: '2026-09-05', push: true, lang: 'uk', ...over })

describe('нагадування: одна людина — одне повідомлення', () => {
  it('шість договорів і платіж — один лист і сім рядків у застосунку', () => {
    const b = toBatches([rent()], [], [1, 2, 3, 4, 5, 6].map((n) => lease(n)))
    expect(b).toHaveLength(1)
    expect(b[0].rows).toHaveLength(7)
    const text = messageText(b[0])
    expect(text.match(/🏢/g)).toHaveLength(7)
    expect(text).toContain('Оплата оренди')
    expect(text).toContain('завтра, 30.09.2026')
  })

  it('різні люди не змішуються: гість не бачить орендаря й чужих договорів', () => {
    const b = toBatches([rent()], [{ guest_id: 'g1', tg_id: 2, property_id: 'p9', property_name: 'Склад', due_date: '2026-09-05' }], [lease(1)])
    expect(b.map((x) => [x.userId, x.tgId])).toEqual([['o1', 1], ['g1', 2]])
    expect(messageText(b[1])).not.toContain('Договори')
  })

  it('кожен рядок несе дату й назву: за ними дедуп на сервері і текст мовою застосунку', () => {
    const [b] = toBatches([rent()], [], [lease(1)])
    expect(b.rows[0].data).toMatchObject({ property_id: 'p9', due_date: '2026-09-05', property_name: 'Склад', tenant_name: null })
    expect(b.rows[1].data).toMatchObject({ property_id: 'p1', lease_end_date: '2026-09-30', days_left: 1, tenant_name: 'Орендар' })
    // Рядок читають і за тиждень: відносних днів у ньому немає.
    expect(b.rows[1].body).not.toMatch(/завтра|через/)
  })

  it('довгий список обрізано, але сказано, скільки лишилось', () => {
    const text = messageText(toBatches([], [], Array.from({ length: 40 }, (_, i) => lease(i, { property_name: 'Х'.repeat(120) })))[0])
    expect(text).toContain('…і ще 25')
    expect(text.length).toBeLessThan(4096)
  })

  it('назва з розміткою не ламає повідомлення', () => {
    expect(messageText(toBatches([rent({ property_name: '<b>A&B' })], [], [])[0])).toContain('&lt;b&gt;A&amp;B')
  })
})

describe('вимикач, мова, відмова Telegram', () => {
  it('вимкнено — push=false; поля немає (стара база) — шлемо', () => {
    expect(toBatches([rent({ push: false })], [], [])[0].push).toBe(false)
    expect(toBatches([rent({ push: undefined })], [], [])[0].push).toBe(true)
  })

  it('англійська — лише обрана', () => {
    expect([langOf('en'), langOf('en-US'), langOf('uk'), langOf('de'), langOf(null)]).toEqual(['en', 'en', 'uk', 'uk', 'uk'])
    const [b] = toBatches([rent({ lang: 'en' })], [], [lease(1, { lang: 'en' })])
    expect(messageText(b) + buttonText(b.lang)).not.toMatch(/Оплата|Договор|завтра|Відкрити/)
  })

  it('403/400 повторювати марно; 429, 5xx — варто', () => {
    expect([400, 403, 429, 500, 502].map(isPermanentRefusal)).toEqual([true, true, false, false, false])
  })

  it('кнопка веде на параметр, який застосунок знає, і не здвоює посилання', () => {
    const link = appLink('@prostir_bot', 'https://t.me/prostir_bot/prostir', 'notif_open')
    expect(link).toBe('https://t.me/prostir_bot/prostir?startapp=notif_open')
    expect(isDeepLinkStartParam(new URL(link).searchParams.get('startapp') ?? '')).toBe(true)
  })
})
