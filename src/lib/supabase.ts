import { createClient, type SupabaseClient as SBClient } from '@supabase/supabase-js'
import { waitForSessionGate } from './sessionGate'

// Single source of truth for the full public.users column list. Every profile
// read must use this so the shape can't drift between call sites (one omission
// of updated_at previously slipped in across several reads).
export const USER_COLUMNS = 'id,tg_id,tg_username,first_name,last_name,email,phone,role,language_code,currency,plan,notification_push,notification_weekly,notification_views,created_at,updated_at'

let _rawGetSession: SBClient['auth']['getSession'] | undefined

function createSupabaseClient(): SBClient {
  const url = process.env.NEXT_PUBLIC_SUPABASE_URL
  const key = process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY
  if (!url || !key) {
    const missing = !url ? 'NEXT_PUBLIC_SUPABASE_URL' : 'NEXT_PUBLIC_SUPABASE_ANON_KEY'
    throw new Error(`[prostir] Missing environment variable: ${missing}. Set it in Vercel project settings.`)
  }
  const client = createClient(url, key, {
    global: { fetch: timedFetch },
    auth: {
      autoRefreshToken: true,
      persistSession: true,
      detectSessionInUrl: false,
    },
  })

  // Every PostgREST/Storage/Realtime request resolves its access token via
  // client.auth.getSession() (see _getAccessToken in supabase-js) before the
  // request is sent. Wrapping it here — rather than the `global.fetch` option —
  // is the only point that can actually delay token resolution: by the time a
  // custom fetch runs, the Authorization header has already been computed from
  // whatever getSession() returned synchronously at call time.
  _rawGetSession = client.auth.getSession.bind(client.auth)
  const rawGetSession = _rawGetSession
  client.auth.getSession = (async () => {
    await waitForSessionGate()
    return rawGetSession()
  }) as typeof client.auth.getSession

  return client
}

// Запит до бази без відповіді — це не рідкість, а звичайна втрата сигналу:
// TCP-зʼєднання «висить», і браузер чекає хвилину й довше (WKWebView — 60 с,
// Android WebView буває й більше). Увесь цей час кнопка крутить спінер, а форма
// заблокована, хоч тост «Зʼєднання втрачено» вже давно показано. Межа повертає
// звичайну помилку зʼєднання з усім введеним на місці. PostgREST — фіксовані
// 30 с; завантаження у сховище — бюджет за розміром (`uploadBudgetMs`), бо
// великий файл на повільному звʼязку законно довший; auth і edge — без межі тут.
// Гарди — `network-drop.spec.ts`, `upload-interrupt.spec.ts`.
export const REST_TIMEOUT_MS = 30_000

/**
 * Завантаження фото у сховище — той самий бюджет, що в документів
 * (`usePropertyFiles`): 15 с + секунда на кожні 50 КБ. Свідомо ПОВІЛЬНА межа:
 * вбиває мертве зʼєднання, а не повільне. Без неї завислий аплоуд крутив «0%»
 * без кінця — заміряно 45 с, жодної помилки й жодного виходу, крім «Назад».
 */
function uploadBudgetMs(body: BodyInit): number {
  let bytes = 0
  if (typeof Blob !== 'undefined' && body instanceof Blob) bytes = body.size
  else if (typeof FormData !== 'undefined' && body instanceof FormData) {
    body.forEach((v) => { if (typeof v !== 'string') bytes += v.size })
  }
  return 15_000 + Math.ceil(bytes / (50 * 1024)) * 1000
}

// Час останнього запиту до PostgREST — за ним `lib/keepWarm.ts` вирішує, чи зʼєднання вже охололи.
let lastRestAt = 0
export function msSinceRest(): number { return lastRestAt ? Date.now() - lastRestAt : Infinity }

async function timedFetch(input: RequestInfo | URL, init?: RequestInit): Promise<Response> {
  const href = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url
  if (href.includes('/rest/v1/')) lastRestAt = Date.now()
  const AS = typeof AbortSignal !== 'undefined' ? AbortSignal as typeof AbortSignal & {
    timeout?: (ms: number) => AbortSignal
    any?: (signals: AbortSignal[]) => AbortSignal
  } : undefined
  if (!AS?.timeout) return fetch(input, init)
  let ms: number
  if (href.includes('/rest/v1/')) ms = REST_TIMEOUT_MS
  else if (href.includes('/storage/v1/object/') && init?.body) ms = uploadBudgetMs(init.body)
  else return fetch(input, init)
  const limit = AS.timeout(ms)
  const signal = init?.signal ? (AS.any ? AS.any([init.signal, limit]) : init.signal) : limit
  const res = await fetch(input, { ...init, signal })
  if (res.status !== 401 || !reauthHandler || !href.includes('/rest/v1/')) return res
  // Прострочений JWT посеред роботи: тихо входимо знову і повторюємо РІВНО раз
  // з новим токеном. Без цього запит падав «Спробуйте ще раз» безкінечно —
  // повторювати не було сенсу, токен лишався той самий.
  const body = await res.clone().text().catch(() => '')
  if (!/PGRST30[13]|JWT expired|jwt expired|invalid JWT/i.test(body)) return res
  const token = await reauthHandler()
  if (!token) return res
  const headers = new Headers(init?.headers)
  headers.set('Authorization', `Bearer ${token}`)
  return fetch(input, { ...init, headers, signal: AS.timeout(ms) })
}

let reauthHandler: (() => Promise<string | null>) | null = null
/** Реєструє тихий повторний вхід (useAuth). Окремо, бо useAuth імпортує цей модуль. */
export function setReauthHandler(fn: () => Promise<string | null>): void { reauthHandler = fn }

let _supabase: SBClient | undefined

export function getSupabase(): SBClient {
  return (_supabase ??= createSupabaseClient())
}

// Bypasses the session gate above — for use only by the session-restore code
// itself (useAuth.ts), which would otherwise deadlock waiting on the gate it
// is responsible for closing.
export function getSessionUngated(): ReturnType<SBClient['auth']['getSession']> {
  getSupabase()
  return _rawGetSession!()
}

export const supabase = new Proxy({} as SBClient, {
  get(_target, prop) {
    return (getSupabase() as unknown as Record<string | symbol, unknown>)[prop]
  },
})

export type SupabaseClient = SBClient
