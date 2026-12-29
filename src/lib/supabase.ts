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
// звичайну помилку зʼєднання з усім введеним на місці. Лише PostgREST: файли й
// фото у сховище на повільному звʼязку законно вантажаться довше, а вхід
// (auth, edge) має власні таймаути. Гард — `network-drop.spec.ts`.
export const REST_TIMEOUT_MS = 30_000

function timedFetch(input: RequestInfo | URL, init?: RequestInit): Promise<Response> {
  const href = typeof input === 'string' ? input : input instanceof URL ? input.href : input.url
  const AS = typeof AbortSignal !== 'undefined' ? AbortSignal as typeof AbortSignal & {
    timeout?: (ms: number) => AbortSignal
    any?: (signals: AbortSignal[]) => AbortSignal
  } : undefined
  if (!href.includes('/rest/v1/') || !AS?.timeout) return fetch(input, init)
  const limit = AS.timeout(REST_TIMEOUT_MS)
  const signal = init?.signal ? (AS.any ? AS.any([init.signal, limit]) : init.signal) : limit
  return fetch(input, { ...init, signal })
}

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
