import { describe, it, expect, beforeEach, vi } from 'vitest'
import { renderHook, act } from '@testing-library/react'
import { AuthRetryableFetchError } from '@supabase/supabase-js'
import { installTelegramMock } from '../mocks/telegram'
import { makeUser } from '../mocks/fixtures'

// Антивакуумна пара до useAuth.restore-session-lost: МЕРЕЖЕВИЙ збій
// відновлення не доводить, що сесію втрачено, — офлайн користувача не
// викидаємо на Welcome. Окремий файл: restoreSession() — модульний одиночка.
const setSession = vi.fn()
vi.mock('@/lib/supabase', () => ({
  USER_COLUMNS: 'id,tg_id,tg_username,first_name,last_name,email,phone,role,language_code,currency,plan,notification_push,notification_weekly,notification_views,created_at,updated_at',
  supabase: {
    auth: {
      getSession: vi.fn().mockResolvedValue({ data: { session: null } }),
      setSession: (...a: unknown[]) => setSession(...a),
    },
    from: () => ({
      select: () => ({ eq: () => ({ single: () => Promise.resolve({ data: null, error: null }) }) }),
    }),
  },
  getSessionUngated: vi.fn().mockResolvedValue({ data: { session: null } }),
}))

import { useAuth } from '@/hooks/useAuth'
import { useAppStore } from '@/store/appStore'

const TG_ID = 777888999

describe('Fast Path 0: мережевий збій відновлення', () => {
  beforeEach(() => {
    localStorage.clear()
    useAppStore.setState({ user: null, screen: 'splash', history: [] })
  })

  it('лишає кешований профіль і НЕ веде на Welcome', async () => {
    setSession.mockResolvedValue({ data: { session: null }, error: new AuthRetryableFetchError('Failed to fetch', 0) })
    localStorage.setItem('ps_user', JSON.stringify(makeUser({ tg_id: TG_ID, first_name: 'Cached', role: 'owner' })))
    installTelegramMock({
      user: { id: TG_ID, first_name: 'Test', username: 'tester' },
      cloudStorageSeed: { ps_session: JSON.stringify({ access_token: 'a.b.c', refresh_token: 'r' }) },
    })
    const { result } = renderHook(() => useAuth())
    await act(async () => { await result.current.restoreSession() })
    // Дати фоновому відновленню (з ретраями) завершитись.
    await act(async () => { await new Promise((r) => setTimeout(r, 4000)) })
    expect(setSession).toHaveBeenCalled()
    expect(useAppStore.getState().screen).not.toBe('welcome')
    expect(useAppStore.getState().user?.tg_id).toBe(TG_ID)
  }, 15000)
})
