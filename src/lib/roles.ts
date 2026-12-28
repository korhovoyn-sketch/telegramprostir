import type { ScreenName, UserRole } from '@/types'

/** Домашній екран ролі. Роль вибирає лише ЕКРАН і вкладки — права дає власність рядка. */
export function homeScreenFor(role: UserRole | null | undefined): ScreenName {
  if (role === 'realtor') return 'realtor-dashboard'
  if (role === 'guest') return 'guest-home'
  return 'db-list'
}
