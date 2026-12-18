// Розпізнавання помилок GoTrue для входу. Чистий модуль без імпортів, тож його
// перевіряє `tests/unit/edge-auth-errors.test.ts` (Deno й esm.sh звідти недоступні).
//
// Помилка входу НЕ однорідна, і плутати її класи небезпечно: гілка «запис не
// наш» ВИДАЛЯЄ запис. Тому туди веде лише доведене «невірні облікові дані», а
// 429/5xx/мережа — ні: це стан сервера, а не ознака самозванця.

export interface AuthErrLike {
  status?: number
  code?: string
  message?: string
  name?: string
}

export function isInvalidCredentials(err: AuthErrLike | null | undefined): boolean {
  if (!err) return false
  if (err.code === 'invalid_credentials') return true
  // Старші GoTrue не мають `code`; тоді — статус 400 разом із текстом, бо 400
  // сам по собі дає й інше (наприклад, «email not confirmed»).
  return err.status === 400 && /invalid login credentials/i.test(err.message ?? '')
}

export function isAlreadyRegistered(err: AuthErrLike | null | undefined): boolean {
  if (!err) return false
  if (err.code === 'email_exists' || err.code === 'user_already_exists') return true
  return /already (been )?registered|already exists/i.test(err.message ?? '')
}

// Postgres unique_violation, як його віддає PostgREST.
export function isUniqueViolation(err: { code?: string } | null | undefined): boolean {
  return err?.code === '23505'
}
