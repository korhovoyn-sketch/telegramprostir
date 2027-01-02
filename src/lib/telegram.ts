/**
 * Reduce a human-entered env value to a bare Telegram handle/short-name.
 * These vars are typed into the Vercel dashboard by hand and have been
 * mis-entered as a full URL before — NEXT_PUBLIC_TELEGRAM_APP_NAME set to
 * "https://t.me/prostirapplbot/prostir" instead of the bare short name
 * "prostir" made buildDeepLink emit a doubled, unresolvable link
 * (t.me/bot/https://t.me/bot/app?startapp=…), so shares silently 404'd in
 * Telegram. Normalise: drop scheme/host/query/@, keep the last path segment.
 * Mini App short names and bot usernames never contain '/' so this is lossless.
 */
function tgHandle(v: string | undefined): string {
  return (v ?? '').trim().replace(/^@/, '').split(/[?#]/)[0].split('/').filter(Boolean).pop() ?? ''
}

export const TG_BOT = tgHandle(process.env.NEXT_PUBLIC_TELEGRAM_BOT_USERNAME)

/** Mini App short name from BotFather (/newapp). Enables direct-link format. */
const TG_APP = tgHandle(process.env.NEXT_PUBLIC_TELEGRAM_APP_NAME)

// ── Клавіатура ───────────────────────────────────────────────────────────────

/**
 * Виконати, щойно зʼявиться SDK Telegram, — одразу або згодом.
 *
 * Скрипт SDK іде з telegram.org окремо (`defer`), а наші чанки — `async`: на повільному звʼязку застосунок
 * монтується РАНІШЕ. Ефект «немає Telegram — виходимо» у такому сеансі не повторювався ніколи: без висоти,
 * без клавіатури, без кнопки «Назад». Поза Telegram SDK не прийде — припиняємо чекати за пів хвилини.
 */
export function onTelegram(run: (tg: NonNullable<Window['Telegram']>['WebApp']) => void | (() => void)): () => void {
  let cleanup: void | (() => void)
  let timer: ReturnType<typeof setInterval> | undefined
  const attempt = () => {
    const tg = window.Telegram?.WebApp
    if (!tg) return false
    cleanup = run(tg)
    return true
  }
  if (!attempt()) {
    const until = Date.now() + 30_000
    timer = setInterval(() => { if (attempt() || Date.now() > until) clearInterval(timer) }, 50)
  }
  return () => { clearInterval(timer); cleanup?.() }
}

/**
 * Врізи, які застосунок мусить обійти знизу і зверху, у px.
 *
 * НАВІЩО, якщо є `env(safe-area-inset-*)`: про власні контроли Telegram (шапка у
 * fullscreen) ці CSS-змінні не знають, а в його webview на iOS наповнюються лише
 * з чинним `viewport-fit=cover` (пор. issue Telegram-iOS #1377).
 * Bot API 8.0 дає обидва врізи сам: `safeAreaInset` і `contentSafeAreaInset`.
 * У нас на цих значеннях висить УВЕСЬ хром: таббар, плаваюча CTA, панель
 * обраних, тост, кнопки шита. Якщо вріз читається як 0, кнопка сідає під
 * home-індикатор — і в Chromium цього не видно, бо там env() працює.
 *
 * Складаємо ДВА врізи, бо вони про різне:
 *  • safeAreaInset — фізичний виріз пристрою (нотч, home-індикатор);
 *  • contentSafeAreaInset — власні контроли Telegram (у fullscreen шапка
 *    накриває контент).
 * Обійти треба обидва, тож беремо суму, а не максимум.
 */
export function telegramSafeArea(): { top: number; bottom: number; left: number; right: number } {
  if (typeof window === 'undefined') return { top: 0, bottom: 0, left: 0, right: 0 }
  // eslint-disable-next-line @typescript-eslint/no-explicit-any
  const tg = window.Telegram?.WebApp as any
  const px = (v: unknown): number => (typeof v === 'number' && v > 0 ? Math.round(v) : 0)
  const dev = tg?.safeAreaInset ?? {}
  const content = tg?.contentSafeAreaInset ?? {}
  return {
    top: px(dev.top) + px(content.top),
    bottom: px(dev.bottom) + px(content.bottom),
    // Бокові врізи — це телефон в АЛЬБОМНІЙ орієнтації: виріз камери і
    // скруглення стоять збоку, і кругла кнопка «створити» в куті лягала під них.
    left: px(dev.left) + px(content.left),
    right: px(dev.right) + px(content.right),
  }
}

// ── Haptics ──────────────────────────────────────────────────────────────────
// Read window.Telegram directly (optional-chained) so these work from event
// handlers, hooks, and plain modules alike — no hook/tg-state wiring, no throw
// when opened outside Telegram. Replaces the inline
// window.Telegram?.WebApp?.HapticFeedback?.… calls scattered across the app.

/** Light selection tick — segment/toggle/tab changes. */
export function hapticSelection(): void {
  window.Telegram?.WebApp?.HapticFeedback?.selectionChanged()
}

/** Physical impact — taps that commit or open something. */
export function hapticImpact(style: 'light' | 'medium' | 'heavy' = 'light'): void {
  window.Telegram?.WebApp?.HapticFeedback?.impactOccurred(style)
}

/** Outcome feedback — success / error / warning. */
export function hapticNotify(type: 'success' | 'error' | 'warning'): void {
  window.Telegram?.WebApp?.HapticFeedback?.notificationOccurred(type)
}

/**
 * Build a Telegram Mini App deep-link.
 * Direct-link format (t.me/bot/app?startapp=) launches the Mini App
 * immediately with start_param; bare t.me/bot?startapp= only auto-opens
 * when a Main Mini App is configured in BotFather and otherwise drops
 * the param, leaving the user in an empty bot chat.
 * Returns '#' if the bot username env var is not configured (safe fallback
 * for /v/ page renders in build or preview environments).
 */
export function buildDeepLink(startParam: string): string {
  if (!TG_BOT) return '#'
  const base = TG_APP ? `https://t.me/${TG_BOT}/${TG_APP}` : `https://t.me/${TG_BOT}`
  return `${base}?startapp=${encodeURIComponent(startParam)}`
}

/**
 * Build the public web viewer URL for an object, database, or collection.
 * Recipients open this in any browser — no Telegram required.
 * Format: https://<origin>/v/?prop=<share_token>
 */
/** start_param-префікси, які обробляє useDeepLink. Splash/Welcome/useAuth не
 *  мають навігувати додому, коли такий параметр присутній — інакше екран
 *  блимає домашнім перед лендингом diп-лінка. Єдине джерело правди: три
 *  інлайн-копії списку вже якось розійшлися (team_ був пропущений скрізь). */
const DEEP_LINK_PREFIXES = ['db_', 'prop_', 'col_', 'guest_', 'team_', 'notif_'] as const
export function isDeepLinkStartParam(p: string | null | undefined): boolean {
  return !!p && DEEP_LINK_PREFIXES.some((x) => p.startsWith(x))
}

/** Deep-link kind = the prefix without its trailing underscore. */
export type DeepLinkKind = 'db' | 'prop' | 'col' | 'guest' | 'team' | 'notif'

/**
 * Parse a start_param into its kind + token. Single source for the
 * prefix→token split — previously the `.slice(3|4|5|6)` offsets lived inline
 * (with magic numbers) in useDeepLink's dispatcher AND Splash's no-session
 * branch, which is exactly how a prefix once drifted out of sync. Returns null
 * for anything that isn't a known deep link.
 */
export function parseStartParam(p: string | null | undefined): { kind: DeepLinkKind; token: string } | null {
  if (!p) return null
  for (const prefix of DEEP_LINK_PREFIXES) {
    if (p.startsWith(prefix)) {
      return { kind: prefix.slice(0, -1) as DeepLinkKind, token: p.slice(prefix.length) }
    }
  }
  return null
}

export function buildPublicUrl(type: 'prop' | 'db' | 'col', token: string): string {
  const origin = typeof window !== 'undefined' ? window.location.origin : ''
  return `${origin}/v/?${type}=${encodeURIComponent(token)}`
}

/** Відкрити t.me-посилання: нативно в Telegram, поза ним — у новій вкладці.
 *  Поза Telegram (веб-превʼю, десктоп-браузер) кнопка з голим `?.` мовчки не
 *  робила б нічого — той самий клас, що вже ловили на «У Telegram». */
export function openTgUrl(url: string): void {
  const tg = window.Telegram?.WebApp
  if (tg?.openTelegramLink) {
    tg.openTelegramLink(url)
    return
  }
  window.open(url, '_blank', 'noopener')
}

/** Open Telegram's native share sheet for any URL. Single home for the
 *  t.me/share/url construction — do not rebuild it inline in screens. */
export function openTelegramShare(url: string, text?: string): void {
  openTgUrl(text
    ? `https://t.me/share/url?url=${encodeURIComponent(url)}&text=${encodeURIComponent(text)}`
    : `https://t.me/share/url?url=${encodeURIComponent(url)}`)
}

/**
 * Open Telegram's native share sheet with the public viewer URL.
 * The recipient sees the beautiful /v page in any browser; the page
 * has an "Відкрити в Telegram" button that deep-links back to the Mini App.
 */
export function sharePublicUrl(type: 'prop' | 'db' | 'col', token: string, text?: string): void {
  openTelegramShare(buildPublicUrl(type, token), text)
}

interface TgDownload {
  isVersionAtLeast?: (v: string) => boolean
  downloadFile?: (p: { url: string; file_name: string }, cb?: (ok: boolean) => void) => void
  openLink?: (url: string) => void
}

/** Завантажити файл: нативно (Bot API 8.0+), інакше відкрити посилання.
 *  Єдине місце для цього: галерея перевіряла версію 7.10, а `downloadFile`
 *  зʼявився лише у 8.0 — на клієнтах 7.10–7.x `downloadFile?.()` мовчки не
 *  робив нічого. Тому вирішує НАЯВНІСТЬ методу, а не лише номер версії; відмову
 *  чи збій нативного завантаження доганяє `openLink`. */
export function downloadViaTelegram(url: string, fileName: string): void {
  const tg = (typeof window !== 'undefined' ? window.Telegram?.WebApp : undefined) as TgDownload | undefined
  const openFallback = () => {
    if (tg?.openLink) tg.openLink(url)
    // noopener: без нього нова вкладка отримує window.opener (reverse tabnabbing)
    else window.open(url, '_blank', 'noopener')
  }
  try {
    if (typeof tg?.downloadFile === 'function' && tg.isVersionAtLeast?.('8.0')) {
      tg.downloadFile({ url, file_name: fileName }, (ok) => { if (!ok) openFallback() })
      return
    }
  } catch { /* старий клієнт кидає на невідомому методі — нижче запасний шлях */ }
  openFallback()
}

// ── Дозвіл боту писати ───────────────────────────────────────────────────────

/**
 * Чи може бот написати людині; якщо ні — спитати нативним вікном Telegram.
 *
 * Хто зайшов за посиланням, а не через /start, тому бот писати НЕ може (403), і
 * нагадування про оплату не доходили мовчки. Клієнт без цього методу чи поза
 * Telegram — `true`: спитати нічим, а відмовляти людині нема за що. Якщо дозвіл
 * уже є, Telegram відповідає одразу, без вікна.
 */
export function ensureWriteAccess(): Promise<boolean> {
  const tg = window.Telegram?.WebApp
  const ask = tg?.requestWriteAccess
  if (!tg || !ask) return Promise.resolve(true)
  return new Promise((resolve) => {
    try {
      ask.call(tg, (allowed) => resolve(allowed))
    } catch {
      // SDK кидає на клієнтах до 6.9 і коли вікно вже відкрите.
      resolve(true)
    }
  })
}
