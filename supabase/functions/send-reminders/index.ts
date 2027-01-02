// deno-lint-ignore-file no-explicit-any
import { createClient } from 'https://esm.sh/@supabase/supabase-js@2.45.0'
import { appLink, tgHandle } from '../_shared/appLink.ts'
import {
  buttonText, isPermanentRefusal, messageText, toBatches,
  type Batch, type GuestRow, type LeaseRow, type RentRow,
} from '../_shared/reminders.ts'

const SUPABASE_URL = Deno.env.get('SUPABASE_URL') ?? ''
const SERVICE_KEY = Deno.env.get('SUPABASE_SERVICE_ROLE_KEY') ?? ''
const BOT_TOKEN = Deno.env.get('TELEGRAM_BOT_TOKEN') ?? ''
const BOT_USERNAME = Deno.env.get('TELEGRAM_BOT_USERNAME')
const APP_NAME = Deno.env.get('TELEGRAM_APP_NAME')
// Власний секрет планувальника. ЧОМУ ВІН ПОТРІБЕН, хоч SERVICE_KEY уже є:
// SERVICE_KEY інжектить сама платформа Supabase, задати його ми не можемо —
// отже копія в GitHub Secrets мусить підтримуватись ВРУЧНУ, і ніщо не стежить,
// щоб вона збігалась. Вона й розійшлась: щоденний виклик віддавав 401 у 31
// прогоні поспіль, а `notifications` наповнює ВИКЛЮЧНО ця функція — тобто
// сповіщень у проді не існувало взагалі. CRON_SECRET натомість задається з
// ОДНОГО місця (`set-supabase-secrets.yml` кладе його в Supabase, той самий
// рядок лежить у GitHub Secrets), тож розійтись йому нема з чим.
const CRON_SECRET = Deno.env.get('CRON_SECRET') ?? ''

// Telegram sendMessage can hang on a stalled connection; without a bound one
// slow/dead socket would block the whole reminder run (and eventually the
// function's wall-clock budget), silently dropping every later reminder.
const TG_TIMEOUT_MS = 10_000

// Constant-time compare for the caller's bearer token — a plain !== leaks the
// SERVICE_KEY prefix/length via response timing. Matches the constant-time
// discipline in telegram-auth's HMAC check and telegram-bot's webhook secret.
function timingSafeEqual(a: string, b: string): boolean {
  const enc = new TextEncoder()
  const ab = enc.encode(a)
  const bb = enc.encode(b)
  if (ab.length !== bb.length) return false
  let mismatch = 0
  for (let i = 0; i < ab.length; i++) mismatch |= ab[i] ^ bb[i]
  return mismatch === 0
}

async function sendTelegramMessage(chatId: number, text: string, button: string): Promise<Response | null> {
  const controller = new AbortController()
  const timer = setTimeout(() => controller.abort(), TG_TIMEOUT_MS)
  try {
    return await fetch(`https://api.telegram.org/bot${BOT_TOKEN}/sendMessage`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        chat_id: chatId, text, parse_mode: 'HTML',
        // Без кнопки «відкрийте prostir» було тупиком: шукати застосунок людина мусила сама.
        ...(tgHandle(BOT_USERNAME)
          ? { reply_markup: { inline_keyboard: [[{ text: button, url: appLink(BOT_USERNAME, APP_NAME, 'notif_open') }]] } }
          : {}),
      }),
      signal: controller.signal,
    })
  } catch (err) {
    // Timeout (abort) or network error — treat as a failed send for this row,
    // don't let it bubble up and kill the remaining reminders.
    console.error('[send-reminders] TG fetch failed', err instanceof Error ? err.message : String(err))
    return null
  } finally {
    clearTimeout(timer)
  }
}

// Приймаємо АБО власний секрет планувальника, АБО службовий ключ — щоб
// увімкнення CRON_SECRET не вимагало міняти обидва боки одночасно.
// FAIL-CLOSED: порожній секрет кандидатом НЕ стає, інакше порожній
// `Authorization` збігся б із порожнім значенням і пустив би будь-кого.
// Обидва порівняння виконуються ЗАВЖДИ (без короткого замикання), тож за
// часом відповіді не видно навіть того, який саме секрет підійшов.
function authorized(auth: string): boolean {
  const byCron = CRON_SECRET.length > 0 && timingSafeEqual(auth, `Bearer ${CRON_SECRET}`)
  const byKey = SERVICE_KEY.length > 0 && timingSafeEqual(auth, `Bearer ${SERVICE_KEY}`)
  return byCron || byKey
}

Deno.serve(async (req) => {
  const auth = req.headers.get('Authorization') ?? ''
  if (!authorized(auth)) {
    return new Response('Unauthorized', { status: 401 })
  }
  if (!SUPABASE_URL || !SERVICE_KEY) {
    return new Response('Missing env vars', { status: 500 })
  }
  if (!BOT_TOKEN) {
    return new Response('TELEGRAM_BOT_TOKEN not set', { status: 500 })
  }

  const admin = createClient(SUPABASE_URL, SERVICE_KEY, {
    auth: { persistSession: false },
  })

  const errors: string[] = []

  // Три джерела незалежні: збій однієї RPC не гасить решту, а потрапляє у `failed` —
  // за цим ключем `send-reminders.yml` ставить попередження на прогоні.
  async function due<T>(name: string, rpc: string): Promise<T[]> {
    const { data, error } = await admin.rpc(rpc)
    if (!error) return (data ?? []) as T[]
    console.error(`[send-reminders] ${rpc} failed`, error.message)
    errors.push(name)
    return []
  }
  const [rent, guests, leases] = await Promise.all([
    due<RentRow>('owner', 'get_due_reminders_today'),
    due<GuestRow>('guest', 'get_due_guest_reminders'),
    due<LeaseRow>('lease', 'get_due_lease_reminders'),
  ])

  let sent = 0
  let inAppOnly = 0
  let retryLater = 0

  // Рядок — і сповіщення в застосунку, і маркер дедупу для наступного прогону.
  async function writeRows(b: Batch): Promise<void> {
    const { error } = await admin.from('notifications').insert(b.rows)
    if (!error) return
    console.error('[send-reminders] notification insert failed', error.message)
    errors.push('insert')
  }

  for (const b of toBatches(rent, guests, leases)) {
    try {
      // Вимикач у Профілі: у Telegram не пишемо, у застосунку нагадування є.
      if (!b.push) {
        await writeRows(b)
        inAppOnly++
        continue
      }
      const res = await sendTelegramMessage(b.tgId, messageText(b), buttonText(b.lang))
      if (res?.ok) {
        await writeRows(b)
        sent++
      } else if (res && isPermanentRefusal(res.status)) {
        console.warn('[send-reminders] TG refused', res.status, await res.text())
        await writeRows(b)
        inAppOnly++
      } else {
        if (res) console.error('[send-reminders] TG error', res.status, await res.text())
        retryLater++
      }
    } catch (err) {
      console.error('[send-reminders] batch failed', err instanceof Error ? err.message : String(err))
      errors.push('batch')
    }
  }

  // Сховані людиною рядки потрібні лише як маркер дедупу; через місяць — ні.
  const { error: purgeError } = await admin.rpc('purge_hidden_notifications')
  if (purgeError) console.error('[send-reminders] purge failed', purgeError.message)

  return new Response(JSON.stringify({ ok: errors.length === 0, sent, inAppOnly, retryLater, failed: errors }), {
    headers: { 'Content-Type': 'application/json' },
  })
})
