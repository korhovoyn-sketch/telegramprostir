import { z } from 'https://esm.sh/zod@3.23.8'

// ── Telegram bot webhook ──────────────────────────────────────────────────────
// Handles /start (and /start <deep_link_param>), /help and /privacy so users who land in the bot
// chat always get an inline button that launches the Mini App — with the
// shared object's start_param preserved. Free text in a private chat is stored
// as feedback (`app_events`, migration 083) and acknowledged.
//
// One-time setup:
//   curl "https://api.telegram.org/bot<TOKEN>/setWebhook?url=https://<project>.supabase.co/functions/v1/telegram-bot&secret_token=<TELEGRAM_WEBHOOK_SECRET>"
//
// Required env (Supabase → Edge Functions → Secrets):
//   TELEGRAM_BOT_TOKEN       — bot API token (already set for telegram-auth)
//   TELEGRAM_WEBHOOK_SECRET  — random string; Telegram echoes it in a header
//   TELEGRAM_BOT_USERNAME    — bot username without @ (e.g. prostirapplbot)
//   TELEGRAM_APP_NAME        — Mini App short name from BotFather /newapp

const UpdateSchema = z.object({
  message: z.object({
    chat: z.object({ id: z.number() }),
    text: z.string().max(512).optional(),
  }).optional(),
})

// Deep-link params our Mini App understands (see src/hooks/useDeepLink.ts).
// Tokens are url-safe — anything else is ignored, never echoed back.
// МУСИТЬ покривати ВСІ префікси useDeepLink: guest_/team_ тут колись бракувало,
// і бот губив параметр запрошень, відповідаючи голим лінком на застосунок.
const START_PARAM_RE = /^(db|prop|col|guest|team)_[A-Za-z0-9_-]{1,128}$/

// Reduce a human-entered env value to a bare handle/short-name. TELEGRAM_APP_NAME
// has been mis-entered as a full t.me URL instead of the bare short name, which
// makes buildAppLink emit a doubled, unresolvable link — same trap as the
// frontend's tgHandle in src/lib/telegram.ts. Drop scheme/host/query/@, keep the
// last path segment (short names never contain '/').
function tgHandle(v: string | undefined): string {
  return (v ?? '').trim().replace(/^@/, '').split(/[?#]/)[0].split('/').filter(Boolean).pop() ?? ''
}

function buildAppLink(startParam?: string): string {
  const bot = tgHandle(Deno.env.get('TELEGRAM_BOT_USERNAME'))
  const app = tgHandle(Deno.env.get('TELEGRAM_APP_NAME'))
  const base = app ? `https://t.me/${bot}/${app}` : `https://t.me/${bot}`
  return startParam ? `${base}?startapp=${encodeURIComponent(startParam)}` : base
}

// Публічна адреса застосунку — та сама, на яку пінить CORS (`ALLOWED_ORIGIN`).
// Лише https-origin без шляху: будь-що інше дало б кнопку в нікуди.
function legalUrl(path: 'privacy' | 'terms'): string | null {
  const origin = (Deno.env.get('ALLOWED_ORIGIN') ?? '').trim()
  return /^https:\/\/[^/\s?#]+$/.test(origin) ? `${origin}/${path}/` : null
}

const HELP_TEXT =
  'prostir — облік нерухомості в Telegram: бази обʼєктів, оренда, платежі, ' +
  'поширення для рієлторів і команди.\n\n' +
  '/start — відкрити застосунок\n' +
  '/help — ця довідка\n' +
  '/privacy — політика конфіденційності\n\n' +
  'Видалити акаунт і всі дані можна в застосунку: Профіль → «Видалити акаунт».'

async function sendMessage(chatId: number, text: string, buttonLabel: string, buttonUrl: string): Promise<void> {
  const token = Deno.env.get('TELEGRAM_BOT_TOKEN')
  if (!token) {
    console.error('[telegram-bot] TELEGRAM_BOT_TOKEN is not set')
    return
  }
  const res = await fetch(`https://api.telegram.org/bot${token}/sendMessage`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      chat_id: chatId,
      text,
      reply_markup: {
        inline_keyboard: [[{ text: buttonLabel, url: buttonUrl }]],
      },
    }),
  })
  if (!res.ok) {
    console.error(`[telegram-bot] sendMessage failed: ${res.status}`)
  }
}

// Constant-time string compare — avoids leaking the webhook secret via timing,
// matching the constant-time discipline in telegram-auth's HMAC check.
// Звернення з чату бота → `app_events` (083) службовим ключем. Автор — за
// tg_id (в особистому чаті chat.id = id користувача Telegram); незнайомий
// користувач теж може написати — тоді user_id NULL, а chat_id лишається в
// контексті, щоб було куди відповісти. Ліміт — 10 за годину на чат: бот
// публічний, і без нього чат перетворився б на кран для сміття в базі.
async function saveFeedback(chatId: number, text: string): Promise<boolean> {
  const url = Deno.env.get('SUPABASE_URL')
  const key = Deno.env.get('SUPABASE_SERVICE_ROLE_KEY')
  if (!url || !key) return false
  const headers = { apikey: key, Authorization: `Bearer ${key}`, 'Content-Type': 'application/json' }
  try {
    const since = new Date(Date.now() - 3600_000).toISOString()
    const recent = await fetch(
      `${url}/rest/v1/app_events?select=id&kind=eq.feedback&context->>chat_id=eq.${chatId}&created_at=gt.${since}&limit=11`,
      { headers },
    )
    if (!recent.ok) return false
    if (((await recent.json()) as unknown[]).length >= 10) return false

    const who = await fetch(`${url}/rest/v1/users?select=id&tg_id=eq.${chatId}&limit=1`, { headers })
    const rows = who.ok ? ((await who.json()) as { id: string }[]) : []
    const res = await fetch(`${url}/rest/v1/app_events`, {
      method: 'POST',
      headers: { ...headers, Prefer: 'return=minimal' },
      body: JSON.stringify({
        user_id: rows[0]?.id ?? null,
        kind: 'feedback',
        name: 'bot',
        message: text.slice(0, 2000),
        context: { chat_id: chatId },
      }),
    })
    if (!res.ok) console.error(`[telegram-bot] feedback insert failed: ${res.status}`)
    return res.ok
  } catch (e) {
    console.error('[telegram-bot] feedback failed:', (e as Error).message)
    return false
  }
}

function timingSafeEqual(a: string, b: string): boolean {
  const enc = new TextEncoder()
  const ab = enc.encode(a)
  const bb = enc.encode(b)
  if (ab.length !== bb.length) return false
  let mismatch = 0
  for (let i = 0; i < ab.length; i++) mismatch |= ab[i] ^ bb[i]
  return mismatch === 0
}

Deno.serve(async (req) => {
  // Telegram echoes the secret_token registered via setWebhook in this header.
  // Reject anything else — the function is public (--no-verify-jwt).
  const secret = Deno.env.get('TELEGRAM_WEBHOOK_SECRET')
  const provided = req.headers.get('x-telegram-bot-api-secret-token') ?? ''
  if (!secret || !timingSafeEqual(provided, secret)) {
    return new Response('unauthorized', { status: 401 })
  }

  if (req.method !== 'POST') {
    return new Response('ok', { status: 200 })
  }

  try {
    const parsed = UpdateSchema.safeParse(await req.json())
    const text = parsed.success ? parsed.data.message?.text : undefined
    const chatId = parsed.success ? parsed.data.message?.chat.id : undefined

    // Команда може прийти з адресою бота (`/help@prostirbot`) — у групах так завжди.
    const command = text?.startsWith('/') ? text.split(/\s/)[0].split('@')[0] : undefined

    if (chatId && text && command === '/start') {
      const rawParam = text.slice(text.split(/\s/)[0].length).trim()
      const param = START_PARAM_RE.test(rawParam) ? rawParam : undefined

      if (param) {
        const noun = param.startsWith('db_') ? 'базою нерухомості'
          : param.startsWith('prop_') ? "об'єктом нерухомості"
          : param.startsWith('guest_') ? 'запрошенням гостя'
          : param.startsWith('team_') ? 'запрошенням до команди'
          : 'підбіркою'
        await sendMessage(
          chatId,
          `З вами поділилися ${noun} у prostir. Натисніть кнопку нижче, щоб переглянути 👇`,
          '🏠 Відкрити в prostir',
          buildAppLink(param),
        )
      } else {
        await sendMessage(
          chatId,
          'Вітаємо у prostir! 🏠\n\nКеруйте нерухомістю, базами об\'єктів та платежами прямо в Telegram. Натисніть кнопку нижче, щоб почати.',
          '🚀 Відкрити prostir',
          buildAppLink(),
        )
      }
    } else if (chatId && command === '/privacy') {
      // Telegram вимагає, щоб бот, який обробляє дані, мав політику
      // конфіденційності і віддавав її на /privacy.
      const url = legalUrl('privacy')
      if (url) {
        await sendMessage(chatId, 'Політика конфіденційності prostir: які дані ми обробляємо, навіщо і як їх видалити.', '🔒 Політика конфіденційності', url)
      } else {
        await sendMessage(chatId, 'Політика конфіденційності доступна в застосунку: Профіль → «Конфіденційність».', '🚀 Відкрити prostir', buildAppLink())
      }
    } else if (chatId && text && !command && chatId > 0) {
      // Вільний текст в особистому чаті — це звернення до нас: «Написати нам»
      // роками вела сюди, а бот відповідав довідкою й не зберігав НІЧОГО.
      // Тепер — у ту саму таблицю, що й форма в застосунку (083).
      const saved = await saveFeedback(chatId, text)
      await sendMessage(
        chatId,
        saved
          ? 'Дякуємо! Повідомлення отримали — відповімо тут, якщо знадобиться уточнення. 🙌'
          : HELP_TEXT,
        '🚀 Відкрити prostir',
        buildAppLink(),
      )
    } else if (chatId && text) {
      // /help, невідома команда чи група: бот, що мовчить, читається як
      // зламаний, а людина в чаті бота зазвичай шукає, як відкрити застосунок.
      await sendMessage(chatId, HELP_TEXT, '🚀 Відкрити prostir', buildAppLink())
    }
  } catch (e) {
    // Log server-side only; always return 200 so Telegram doesn't retry-storm.
    console.error('[telegram-bot] update processing failed:', (e as Error).message)
  }

  return new Response('ok', { status: 200 })
})
