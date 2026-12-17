import { createClient } from 'https://esm.sh/@supabase/supabase-js@2.45.0'
import { z } from 'https://esm.sh/zod@3.23.8'
import { allowedOrigin, corsHeadersFor, serializeError } from '../_shared/cors.ts'
import { atomicDecision, rateDecision } from '../_shared/rateLimit.ts'
import { isAlreadyRegistered, isInvalidCredentials, isUniqueViolation } from '../_shared/authErrors.ts'

// This function's allowed methods (shared corsHeadersFor takes it as a param).
const CORS_METHODS = 'POST, OPTIONS, GET'

// Schema for request body — rejects malformed payloads before any processing
const RequestSchema = z.object({
  initData: z.string().min(10).max(4096),
})

// ── Safe error codes (exposed to client — no internal detail) ────────────────
// These let the client show an actionable Ukrainian message without leaking
// stack traces, SQL, or secret names.
type ErrCode =
  | 'INVALID_REQUEST'
  | 'INIT_DATA_INVALID'
  | 'INIT_DATA_EXPIRED'
  | 'RATE_LIMIT'
  | 'DB_SETUP'          // tables not created (run migration)
  | 'TRIGGER_CONFLICT'  // handle_new_user trigger blocks new user creation
  | 'AUTH_CONFLICT'     // auth.users issue not caused by known triggers
  | 'CONFIG_ERROR'      // missing env var
  | 'INTERNAL'

function errResponse(cors: Record<string, string>, status: number, message: string, code: ErrCode) {
  return new Response(
    JSON.stringify({ error: message, code }),
    { status, headers: { ...cors, 'Content-Type': 'application/json' } },
  )
}

// DB-backed rate limiter — survives cold starts unlike an in-memory Map.
// Fails CLOSED: if the DB is unreachable we reject the request (see the catch
// below) so an outage can't be used to bypass the brute-force cap.
// Keyed by tg:<userId> so it can't be forged and each user gets their own cap.
async function checkRateLimit(
  // deno-lint-ignore no-explicit-any
  adminClient: any,
  key: string,
  maxRequests = 20,
  windowMs = 60_000,
): Promise<boolean> {
  try {
    // 077: ОДИН атомарний запит — INSERT … ON CONFLICT DO UPDATE … RETURNING під
    // блокуванням рядка, тож паралельні запити бачать лічильник один одного.
    // Старий шлях нижче лишається запасним ЛИШЕ на час між деплоєм функції і
    // накатом міграції (див. `atomicDecision`); будь-яка інша помилка — відмова.
    const { data: hit, error: hitErr } = await adminClient.rpc('rate_limit_hit', {
      p_key: key,
      p_max: maxRequests,
      p_window_ms: windowMs,
    })
    const atomic = atomicDecision(hit, hitErr)
    if (atomic !== 'fallback') return atomic === 'allow'

    // `error` МУСИТЬ читатись: supabase-js РЕЗОЛВИТЬ збій запиту як
    // `{data: null, error}` і не кидає, тож catch нижче для нього не спрацює.
    // Без цієї гілки будь-яка невдача (немає таблиці, зміна RLS, 5xx,
    // вичерпаний пул) давала `!data` → upsert → `return true`, тобто ПРОПУСК —
    // рівно навпаки до того, що стверджує коментар у шапці файлу.
    const { data, error } = await adminClient
      .from('rate_limits')
      .select('count, reset_at')
      .eq('ip', key)
      .maybeSingle()

    // Саме РІШЕННЯ живе в `_shared/rateLimit.ts` — чистій функції без
    // імпортів, яку перевіряє `tests/unit/edge-rate-limit.test.ts`. Тримати
    // його тут означало б лишити логіку ідентичності без жодного тесту, як і
    // було. Гілка `failed` обовʼязкова: supabase-js резолвить збій запиту як
    // `{data:null,error}` і НЕ кидає, тож catch нижче для нього не спрацює.
    const decision = rateDecision(data, !!error, Date.now(), maxRequests)
    if (!decision.allow) return false

    if (decision.action === 'reset') {
      await adminClient.from('rate_limits').upsert({
        ip: key,
        count: 1,
        reset_at: new Date(Date.now() + windowMs).toISOString(),
      })
      return true
    }

    // Запасний шлях НЕ атомарний: N паралельних запитів читають однаковий
    // `count`, тож стеля обходиться паралелізмом. Тому він живе лише до накату
    // 077; після нього сюди не доходить жоден запит. Вплив і тут обмежений:
    // HMAC валідується ДО лімітера, тож виграє лише власник валідного initData.
    await adminClient
      .from('rate_limits')
      .update({ count: data!.count + 1 })
      .eq('ip', key)
    return true
  } catch (err) {
    // Fail closed on database errors: if we can't verify rate limits,
    // reject the request rather than allowing potential brute-force attacks
    // during outages. The user can't complete auth anyway if the DB is down.
    console.error('[telegram-auth] Rate limit check failed:', serializeError(err))
    return false
  }
}

// Результат проб діагностики (`getMe` у Telegram і запит у БД службовим
// ключем) кешується на хвилину в памʼяті інстансу. GET діагностики публічний і
// без лімітера, тож без кешу будь-хто перетворював би кожен свій запит на
// запит до Bot API від імені НАШОГО бота — і міг би довести його до флуд-
// ліміту Telegram, тобто зупинити нагадування. Хвилинна давнина для
// діагностики конфігурації несуттєва.
const PROBE_TTL_MS = 60_000
let probeCache: { at: number; botTokenValid: boolean | null; db: boolean } | null = null

// Returns { ok, data } on success or { ok: false, code } on failure.
// Splitting HMAC vs expiry lets us return different 401 codes to the client.
async function validateInitData(
  initData: string,
  botToken: string,
): Promise<
  | { ok: true; data: Record<string, string> }
  | { ok: false; code: 'INIT_DATA_INVALID' | 'INIT_DATA_EXPIRED' }
> {
  const params = new URLSearchParams(initData)
  const hash = params.get('hash')
  if (!hash) return { ok: false, code: 'INIT_DATA_INVALID' }

  params.delete('hash')
  const dataCheckString = [...params.entries()]
    .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0))
    .map(([k, v]) => `${k}=${v}`)
    .join('\n')

  const encoder = new TextEncoder()
  const keyData = encoder.encode('WebAppData')
  const secretKey = await crypto.subtle.importKey(
    'raw', keyData, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign'],
  )
  const secretKeyBytes = await crypto.subtle.sign('HMAC', secretKey, encoder.encode(botToken))
  const hmacKey = await crypto.subtle.importKey(
    'raw', secretKeyBytes, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign'],
  )
  const signature = await crypto.subtle.sign('HMAC', hmacKey, encoder.encode(dataCheckString))
  const expectedHash = Array.from(new Uint8Array(signature))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('')

  // Constant-time comparison to prevent timing side-channel attacks
  const expectedBytes = encoder.encode(expectedHash)
  const actualBytes   = encoder.encode(hash)
  if (expectedBytes.length !== actualBytes.length) return { ok: false, code: 'INIT_DATA_INVALID' }
  let mismatch = 0
  for (let i = 0; i < expectedBytes.length; i++) mismatch |= expectedBytes[i] ^ actualBytes[i]
  if (mismatch !== 0) return { ok: false, code: 'INIT_DATA_INVALID' }

  const authDate = parseInt(params.get('auth_date') ?? '')
  const age = Date.now() / 1000 - authDate
  // Telegram caches and reuses initData across app restarts; a tight window
  // rejects legitimate returning users on re-open.
  // 24h window + 60s future-drift tolerance for client/server clock skew.
  if (!authDate || age < -60 || age > 86400) {
    console.warn(`[telegram-auth] auth_date rejected: authDate=${authDate} age=${Math.round(age)}s`)
    return { ok: false, code: 'INIT_DATA_EXPIRED' }
  }

  return { ok: true, data: Object.fromEntries(params.entries()) }
}

// Derive a deterministic password from SERVICE_KEY + email.
// Never exposed to users — only used internally for JWT generation.
async function derivePassword(serviceKey: string, email: string): Promise<string> {
  const encoder = new TextEncoder()
  const key = await crypto.subtle.importKey(
    'raw', encoder.encode(serviceKey), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign'],
  )
  const sig = await crypto.subtle.sign('HMAC', key, encoder.encode(email))
  return Array.from(new Uint8Array(sig)).map((b) => b.toString(16).padStart(2, '0')).join('')
}

// Classify a caught error message into a safe ErrCode for the client.
// None of the raw messages are returned to the client — only the code.
function classifyError(msg: string): ErrCode {
  const m = msg.toLowerCase()
  if (m.includes('not configured') || m.includes('missing supabase env')) return 'CONFIG_ERROR'
  if (m.includes('relation') && m.includes('does not exist')) return 'DB_SETUP'
  if (m.includes('database error creating new user') || m.includes('handle_new_user')) return 'TRIGGER_CONFLICT'
  if (m.includes('user insert failed') || m.includes('user update failed')) return 'DB_SETUP'
  if (m.includes('auth user creation failed') || m.includes('auth account recreation failed')) {
    return m.includes('database error') ? 'TRIGGER_CONFLICT' : 'AUTH_CONFLICT'
  }
  if (m.includes('sign in failed') || m.includes('no session')) return 'AUTH_CONFLICT'
  if (m.includes('auth lookup failed')) return 'DB_SETUP'
  if (m.includes('auth metadata update failed')) return 'AUTH_CONFLICT'
  return 'INTERNAL'
}

Deno.serve(async (req) => {
  const reqOrigin = req.headers.get('Origin')
  const cors = corsHeadersFor(reqOrigin, CORS_METHODS)

  // Preflight МУСИТЬ відповідати тим самим ACAO, що й сама відповідь, інакше
  // браузер ріже запит ще ДО неї. Саме тут провалилась перша редакція
  // діагностики: `diagCors` жив у гілці GET, а клієнт шле не-safelisted
  // заголовки, тобто preflight обовʼязковий — і він пінився на ХИБНИЙ
  // ALLOWED_ORIGIN, тож до GET браузер не доходив НІКОЛИ. Відбиття тут
  // дозволене лише для preflight САМОЇ діагностики (`GET`): для POST воно
  // означало б, що вхід виконується з будь-якого origin — читати відповідь
  // атакувальник не зміг би, але побічні ефекти сталися б.
  if (req.method === 'OPTIONS') {
    const wants = req.headers.get('Access-Control-Request-Method')
    const headers = wants === 'GET'
      ? { ...cors, 'Access-Control-Allow-Origin': reqOrigin ?? '*', 'Vary': 'Origin' }
      : cors
    return new Response('ok', { headers })
  }

  // ── GET ?warm: ПРОГРІВ зі сплешу — БЕЗ жодної проби ─────────────────────
  // Сплеш будить функцію на КОЖНОМУ запуску застосунку, щоб вхід не чекав
  // холодного старту. Доки він ходив у діагностику нижче, кожен запуск
  // кожного користувача робив запит до Telegram `getMe` і запит у БД
  // службовим ключем — заради відповіді, яку ніхто не читає. Щоб розбудити
  // функцію, досить того, що запит до неї дійшов.
  if (req.method === 'GET' && new URL(req.url).searchParams.has('warm')) {
    return new Response(null, { status: 204 })
  }

  // ── GET: lightweight health / config check ──────────────────────────────
  // Returns which env vars are configured (not their values).
  // Useful for diagnosing why auth is broken without exposing secrets.
  //
  // ДОСЯЖНІСТЬ ЦІЄЇ ВІДПОВІДІ — ЧАСТИНА ЇЇ СЕНСУ, і спільний `cors` її ламав.
  // Він пінить `Access-Control-Allow-Origin` на ALLOWED_ORIGIN, тож коли та
  // задана ХИБНО, браузер блокує саме ту відповідь, яка мала б це пояснити:
  // клієнт отримує голу мережеву помилку і показує «Edge Function
  // недоступна — перевірте, що функцію задеплоєно», тобто відсилає шукати
  // зламане не туди. Попередній коментар тут стверджував «always reachable»,
  // і це було правдою лише для ВІДСУТНЬОЇ змінної, не для хибної.
  //
  // Відбиття Origin тут нічого не відкриває: тіло — самі булеві прапорці
  // конфігурації, без токенів і даних користувача, і воно й так доступне
  // будь-кому з публічним anon-ключем (curl взагалі не шле Origin). Суворе
  // пінування лишається на POST, тобто там, де у відповіді є сесія.
  if (req.method === 'GET') {
    const diagCors = { ...cors, 'Access-Control-Allow-Origin': reqOrigin ?? '*', 'Vary': 'Origin' }
    const checks = {
      allowed_origin: !!allowedOrigin,
      bot_token:   !!Deno.env.get('TELEGRAM_BOT_TOKEN'),
      supabase_url: !!Deno.env.get('SUPABASE_URL'),
      service_key:  !!Deno.env.get('SUPABASE_SERVICE_ROLE_KEY'),
      anon_key:     !!Deno.env.get('SUPABASE_ANON_KEY'),
    }
    const allOk = Object.values(checks).every(Boolean)

    // `!!allowedOrigin` каже лише «щось задано» — рівно та сама сліпота, через
    // яку `-z` у воркфлоу планувальника не побачив розійдений секрет: ловить
    // ПОРОЖНЄ, не ХИБНЕ. Питання, на яке треба відповісти, інше: чи пустить
    // CORS саме цей застосунок. `null` — коли Origin не надіслали (curl), і
    // тоді порівнювати нема з чим, тож у `ok` це не входить.
    const originMatch = reqOrigin ? allowedOrigin === reqOrigin : null

    // ПРОБА ТОКЕНА БОТА — та сама причина, що й db-проба нижче: `!!` каже
    // лише «задано». Хибний токен провалює HMAC-перевірку, тобто вхід мертвий,
    // а діагностика показувала `bot_token: true` — і тост прямо відсилав
    // користувача «перевірити правильність TELEGRAM_BOT_TOKEN» ВРУЧНУ, тобто
    // продукт знав про цю дірку і перекладав роботу на людину. `getMe` —
    // найдешевший спосіб спитати сам Telegram. Best-effort; біжить, коли
    // токен непорожній — порівнювати нема з чим, поки його немає взагалі.
    // Повертається САМЕ булеве: тіло `getMe` містить юзернейм бота, і хоч він
    // публічний, діагностиці він не потрібен.
    const cached = probeCache && Date.now() - probeCache.at < PROBE_TTL_MS ? probeCache : null
    let botTokenValid: boolean | null = cached ? cached.botTokenValid : null
    if (!cached && checks.bot_token) {
      const ctl = new AbortController()
      const t = setTimeout(() => ctl.abort(), 5000)
      try {
        const r = await fetch(
          `https://api.telegram.org/bot${Deno.env.get('TELEGRAM_BOT_TOKEN')}/getMe`,
          { signal: ctl.signal },
        )
        // `r.ok` тут НЕ годиться: воно звело б «Telegram каже, що токен
        // недійсний» і «Telegram зараз відмовляє» в одне `false`. Ціна
        // помилки несиметрична — побачивши «токен хибний», оператор іде
        // РОТУВАТИ робочий токен, тобто ламає вхід за хибним діагнозом.
        // 429/5xx — це «не знаю», і воно лишається `null`, як мережевий збій.
        if (r.status === 401 || r.status === 404) botTokenValid = false
        else if (r.ok) botTokenValid = true
      } catch { /* мережа/таймаут — не знаємо, лишаємо null (не «зламано») */ }
      finally { clearTimeout(t) }
    }

    // Optionally probe DB connectivity when config looks good
    let db = cached ? cached.db : false
    if (!cached && allOk) {
      try {
        const admin = createClient(
          Deno.env.get('SUPABASE_URL')!,
          Deno.env.get('SUPABASE_SERVICE_ROLE_KEY')!,
        )
        const { error } = await admin.from('users').select('id').limit(1)
        db = !error
      } catch { /* ignore — db check is best-effort */ }
    }

    if (!cached) probeCache = { at: Date.now(), botTokenValid, db }

    return new Response(
      JSON.stringify({
        ok: allOk && db && originMatch !== false && botTokenValid !== false,
        checks: {
          ...checks,
          db,
          ...(originMatch === null ? {} : { origin_match: originMatch }),
          ...(botTokenValid === null ? {} : { bot_token_valid: botTokenValid }),
        },
        // НЕ секрет: це публічна адреса застосунку, і вона й так стоїть у
        // заголовку `Access-Control-Allow-Origin` кожної відповіді. Без неї
        // клієнт може сказати лише «не збігається», не назвавши з ЧИМ.
        allowed_origin_value: allowedOrigin,
        request_origin: reqOrigin,
      }),
      { headers: { ...diagCors, 'Content-Type': 'application/json' } },
    )
  }

  // Misconfigured deploy: refuse to process real logins (never fall back to
  // '*' for the token-bearing success response), but return a response the
  // browser can actually read so the client shows an actionable message
  // instead of a bare "check your internet" failure.
  if (!allowedOrigin) {
    return errResponse(cors, 500, 'ALLOWED_ORIGIN not configured', 'CONFIG_ERROR')
  }

  // ── POST: auth ───────────────────────────────────────────────────────────
  try {
    const rawBody = await req.json().catch(() => null)
    const parsed = RequestSchema.safeParse(rawBody)
    if (!parsed.success) {
      return errResponse(cors, 400, 'Invalid request body', 'INVALID_REQUEST')
    }
    const body = parsed.data

    const botToken = Deno.env.get('TELEGRAM_BOT_TOKEN')
    if (!botToken) throw new Error('TELEGRAM_BOT_TOKEN not configured')

    const SUPABASE_URL  = Deno.env.get('SUPABASE_URL') ?? ''
    const SERVICE_KEY   = Deno.env.get('SUPABASE_SERVICE_ROLE_KEY') ?? ''
    const ANON_KEY      = Deno.env.get('SUPABASE_ANON_KEY') ?? ''
    if (!SUPABASE_URL || !SERVICE_KEY || !ANON_KEY) {
      throw new Error('Missing Supabase env vars')
    }

    const adminClient = createClient(SUPABASE_URL, SERVICE_KEY)

    // ── Validate Telegram initData (HMAC-SHA256) ─────────────────────────
    const validation = await validateInitData(body.initData, botToken)
    if (!validation.ok) {
      return errResponse(
        cors,
        401,
        validation.code === 'INIT_DATA_EXPIRED' ? 'Session expired' : 'Invalid initData',
        validation.code,
      )
    }
    const validated = validation.data

    let tgUser: Record<string, string>
    try {
      tgUser = JSON.parse(validated.user ?? '{}')
    } catch {
      return errResponse(cors, 400, 'Invalid user data', 'INVALID_REQUEST')
    }
    if (!tgUser.id) {
      return errResponse(cors, 400, 'Missing user id', 'INVALID_REQUEST')
    }

    const tgId = parseInt(tgUser.id, 10)
    if (isNaN(tgId)) throw new Error('Invalid Telegram user id')

    // ── Rate limiting (DB-backed, per Telegram user) ──────────────────────
    const allowed = await checkRateLimit(adminClient, `tg:${tgId}`)
    if (!allowed) {
      return errResponse(cors, 429, 'Rate limit exceeded', 'RATE_LIMIT')
    }

    // ── Upsert user in public.users ───────────────────────────────────────
    const { data: existing, error: selectErr } = await adminClient
      .from('users')
      .select('id, role')
      .eq('tg_id', tgId)
      .maybeSingle()

    if (selectErr && selectErr.code === '42P01') {
      // "undefined table" — migrations have not been applied yet
      throw new Error(`relation "users" does not exist`)
    }

    const userPayload = {
      tg_id:         tgId,
      tg_username:   tgUser.username ?? null,
      first_name:    tgUser.first_name ?? 'User',
      last_name:     tgUser.last_name ?? null,
      language_code: tgUser.language_code ?? 'uk',
      updated_at:    new Date().toISOString(),
    }

    let userId: string
    if (existing) {
      const { error: updateErr } = await adminClient
        .from('users').update(userPayload).eq('tg_id', tgId)
      if (updateErr) throw new Error(`User update failed: ${updateErr.message}`)
      userId = existing.id
    } else {
      const { data: newUser, error: insertErr } = await adminClient
        .from('users')
        .insert({ ...userPayload, role: 'owner' })
        .select('id')
        .single()
      if (insertErr && isUniqueViolation(insertErr)) {
        // Паралельний перший вхід уже вставив цей tg_id (клієнт повторює 5xx,
        // а сервер доробляє перерваний запит). Це не «таблиці не створені» —
        // рядок є, беремо його.
        const { data: raced, error: racedErr } = await adminClient
          .from('users').select('id').eq('tg_id', tgId).maybeSingle()
        if (racedErr || !raced) throw new Error(`User insert failed: ${insertErr.message}`)
        userId = raced.id
      } else {
        if (insertErr) throw new Error(`User insert failed: ${insertErr.message}`)
        if (!newUser) throw new Error('User insert returned no data')
        userId = newUser.id
      }
    }

    // ── Create Supabase auth session ──────────────────────────────────────
    // ОСОБУ ЗАСВІДЧУЄ `app_metadata.tg_id` (міграція 076), а не email. Email
    // `{tg}@telegram.propspace.app` може отримати й не ця функція: самореєстрація
    // в Auth з публічним ключем, зміна email власного (зокрема анонімного)
    // акаунта. `app_metadata` пише ЛИШЕ службовий ключ, тобто тільки тут.
    //
    // Наш запис від чужого відрізняє ПАРОЛЬ: він виводиться з SERVICE_KEY, і
    // знати його не може ніхто, крім цієї функції. Тож:
    //   1. вхід нашим паролем вдався → запис наш; бракує засвідчення — ставимо;
    //   2. не вдався, а запис із цим email є → він НЕ наш (самозванець, що
    //      зайняв email наперед, або запис після ротації ключа) → видаляємо
    //      і створюємо справжній. Самозванець при цьому втрачає і токени;
    //   3. запису немає → створюємо.
    // Раніше п.2 «лагодився» зміною пароля ЧУЖОГО запису — тобто справжній
    // користувач успадковував акаунт самозванця разом із його сесіями.
    const email    = `${tgUser.id}@telegram.propspace.app`
    const password = await derivePassword(SERVICE_KEY, email)
    const appMeta  = { tg_id: String(tgId) }

    const anonClient = createClient(SUPABASE_URL, ANON_KEY)
    let signInResult = await anonClient.auth.signInWithPassword({ email, password })

    // ЛИШЕ «невірні облікові дані» доводять, що запис не наш (або його немає).
    // 429 від GoTrue (усі входи йдуть з IP edge-функції, тож ліміт спільний),
    // 5xx чи мережевий збій раніше теж вели в гілку видалення — тобто
    // справжній користувач втрачав акаунт і сесії на всіх пристроях через
    // завантажену хвилину. Будь-яка інша помилка — це 500, клієнт повторить.
    if (signInResult.error && !isInvalidCredentials(signInResult.error)) {
      throw new Error(`Sign in failed: ${signInResult.error.message}`)
    }

    if (signInResult.error) {
      // Пошук запису за email — службовою функцією (076): схема `auth` через
      // REST не публікується, тож попередній прямий запит у цю схему тут не працював.
      const { data: foreignId, error: lookupErr } = await adminClient
        .rpc('auth_user_id_by_email', { p_email: email })
      if (lookupErr) throw new Error(`Auth lookup failed: ${lookupErr.message}`)
      if (foreignId) {
        // Паралельний запит того ж користувача (клієнт повторює 5xx, а сервер
        // доробляє перерваний) міг створити запис між нашим входом і пошуком.
        // Тоді він НАШ — і вхід нашим паролем це доводить. Без цієї спроби ми
        // видаляли щойно створений сусідом запис і валили обидва запити.
        const retry = await anonClient.auth.signInWithPassword({ email, password })
        if (!retry.error) {
          signInResult = retry
        } else {
          console.warn('[telegram-auth] email occupied by a record we did not create — replacing it')
          const { error: delErr } = await adminClient.auth.admin.deleteUser(foreignId as string)
          if (delErr) throw new Error(`Auth account recreation failed: ${delErr.message}`)
        }
      }
      if (signInResult.error) {
        const { error: createErr } = await adminClient.auth.admin.createUser({
          email,
          password,
          email_confirm: true,
          app_metadata: appMeta,
        })
        // «Вже зареєстрований» = паралельний запит встиг створити наш запис:
        // не помилка, вхід нижче його підхопить.
        if (createErr && !isAlreadyRegistered(createErr)) {
          throw new Error(`Auth user creation failed: ${createErr.message}`)
        }
        signInResult = await anonClient.auth.signInWithPassword({ email, password })
      }
    } else if (signInResult.data?.user?.app_metadata?.tg_id !== appMeta.tg_id) {
      // Наш запис, створений до 076: засвідчуємо. Перевірка в БД читає
      // app_metadata з таблиці, тож доступ зʼявляється одразу, без нового входу.
      const u = signInResult.data.user
      const { error: metaErr } = await adminClient.auth.admin.updateUserById(u.id, {
        app_metadata: { ...(u.app_metadata ?? {}), ...appMeta },
      })
      if (metaErr) throw new Error(`Auth metadata update failed: ${metaErr.message}`)
    }

    if (signInResult.error) throw new Error(`Sign in failed: ${signInResult.error.message}`)
    if (!signInResult.data?.session) throw new Error('Sign in returned no session')

    const { access_token, refresh_token } = signInResult.data.session
    if (!access_token || access_token.split('.').length !== 3) {
      // Без шматка токена: логи не мають містити облікових даних (A09).
      throw new Error(`Invalid JWT: ${access_token ? access_token.split('.').length : 0} segments`)
    }

    // ── Return ────────────────────────────────────────────────────────────
    const { data: fullUser } = await adminClient
      .from('users').select('id,tg_id,tg_username,first_name,last_name,email,phone,role,language_code,currency,plan,notification_push,notification_weekly,notification_views,created_at,updated_at').eq('id', userId).single()
    if (!fullUser) throw new Error('User not found after session creation')

    return new Response(
      JSON.stringify({ access_token, refresh_token, user: fullUser, is_new: !existing }),
      { headers: { ...cors, 'Content-Type': 'application/json' } },
    )
  } catch (err) {
    const msg = serializeError(err)
    console.error('[telegram-auth] error:', msg)
    const code = classifyError(msg)
    return errResponse(cors, 500, 'Internal error', code)
  }
})
