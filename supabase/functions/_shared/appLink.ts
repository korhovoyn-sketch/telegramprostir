// Посилання, що відкриває застосунок. Спільне для бота й нагадувань: дві копії
// вже розходились на фронтенді (повний URL замість короткого імені давав
// здвоєний лінк, і всі шери 404-или). Чистий модуль — без Deno.env усередині,
// тож його перевіряє vitest.

// Reduce a human-entered env value to a bare handle/short-name. TELEGRAM_APP_NAME
// has been mis-entered as a full t.me URL instead of the bare short name, which
// makes the link doubled and unresolvable — same trap as the frontend's
// tgHandle in src/lib/telegram.ts. Drop scheme/host/query/@, keep the last path
// segment (short names never contain '/').
export function tgHandle(v: string | undefined): string {
  return (v ?? '').trim().replace(/^@/, '').split(/[?#]/)[0].split('/').filter(Boolean).pop() ?? ''
}

export function appLink(botEnv: string | undefined, appEnv: string | undefined, startParam?: string): string {
  const bot = tgHandle(botEnv)
  const app = tgHandle(appEnv)
  const base = app ? `https://t.me/${bot}/${app}` : `https://t.me/${bot}`
  return startParam ? `${base}?startapp=${encodeURIComponent(startParam)}` : base
}
