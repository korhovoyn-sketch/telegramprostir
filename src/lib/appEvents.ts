'use client'

import { supabase } from '@/lib/supabase'

/**
 * Події застосунку у ВЛАСНІЙ базі (083): збої, зворотний звʼязок, щоденне
 * відкриття. Сторонніх сервісів немає — дані користувачів не виходять за межі
 * проєкту. Таблицю клієнт не читає, лише пише через `log_app_event`, яка сама
 * ставить автора й тримає ліміти; без входу сервер відповідає `false`.
 *
 * Звіт не сміє валити застосунок і не сміє лякати користувача: усі збої тут
 * ковтаються, а повтор однакового збою за сесію не надсилається.
 */

export type AppEventKind = 'error' | 'feedback' | 'open'

const VERSION = (process.env.NEXT_PUBLIC_BUILD_SHA ?? '').slice(0, 12) || 'dev'
const MAX_ERRORS_PER_SESSION = 10
const sentErrors = new Set<string>()

export async function logAppEvent(
  kind: AppEventKind,
  name?: string,
  message?: string,
  context?: Record<string, unknown>,
): Promise<boolean> {
  try {
    const { data, error } = await supabase.rpc('log_app_event', {
      p_kind: kind,
      p_name: name ?? null,
      p_message: message ?? null,
      p_context: context ?? null,
      p_version: VERSION,
    })
    return !error && data === true
  } catch {
    return false
  }
}

/** Збій — у базу. Текст і стек уже мусять бути вичищені (`scrubText`). */
export function logClientError(name: string, message: string, stack?: string): void {
  const key = `${name}|${message}`
  if (sentErrors.has(key) || sentErrors.size >= MAX_ERRORS_PER_SESSION) return
  sentErrors.add(key)
  void logAppEvent('error', name, message.slice(0, 2000), stack ? { stack: stack.slice(0, 1500) } : undefined)
}

const OPEN_KEY = 'ps_open_day'

/**
 * Одне «відкриття» на добу — для DAU/WAU. Сервер і так дедуплікує, але зайвий
 * запит на кожному старті нікому не потрібен, тож день памʼятає й пристрій.
 */
export function logDailyOpen(userId: string): void {
  const day = new Date().toISOString().slice(0, 10)
  const mark = `${userId}:${day}`
  try { if (localStorage.getItem(OPEN_KEY) === mark) return } catch { /* без сховища — сервер дедуплікує */ }
  void logAppEvent('open').then((ok) => {
    if (ok) { try { localStorage.setItem(OPEN_KEY, mark) } catch { /* див. вище */ } }
  })
}
