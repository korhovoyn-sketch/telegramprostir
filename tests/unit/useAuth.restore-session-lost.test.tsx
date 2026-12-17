import { describe, it, expect, beforeEach, vi } from 'vitest'
import { renderHook, act, waitFor } from '@testing-library/react'
import { AuthApiError } from '@supabase/supabase-js'
import { installTelegramMock } from '../mocks/telegram'
import { makeUser } from '../mocks/fixtures'

// Окремий файл: restoreSession() — модульний одиночка (Vitest ізолює per file).
//
// Fast Path 0 довіряє кешованому профілю ОДРАЗУ і відновлює сесію у фоні. Якщо
// збережений refresh-токен сервер ВІДКИНУВ (протух; або відкликаний повторним
// використанням — CloudStorage Telegram спільна для пристроїв користувача),
// людина лишалась на кешованому профілі з анонімними запитами: RLS віддає
// порожнє, кожен екран «пустий», шляху назад немає. Мусить піти на Welcome
// (той перелогінює через initData). Мережевий збій — НЕ привід: офлайн
// користувача не викидаємо.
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

const TG_ID = 444555666

function seed() {
  const cached = makeUser({ tg_id: TG_ID, first_name: 'Cached', role: 'owner' })
  localStorage.setItem('ps_user', JSON.stringify(cached))
  installTelegramMock({
    user: { id: TG_ID, first_name: 'Test', username: 'tester' },
    cloudStorageSeed: { ps_session: JSON.stringify({ access_token: 'a.b.c', refresh_token: 'r' }) },
  })
}

describe('Fast Path 0: збережену сесію відкинуто', () => {
  beforeEach(() => {
    localStorage.clear()
    setSession.mockReset()
    useAppStore.setState({ user: null, screen: 'splash', history: [] })
  })

  it('сервер відкинув токен → Welcome без кешованого профілю', async () => {
    setSession.mockResolvedValue({
      data: { session: null },
      error: new AuthApiError('Invalid Refresh Token: Already Used', 400, 'refresh_token_already_used'),
    })
    seed()
    const { result } = renderHook(() => useAuth())
    await act(async () => { await result.current.restoreSession() })
    await waitFor(() => expect(useAppStore.getState().screen).toBe('welcome'))
    expect(useAppStore.getState().user).toBeNull()
  })
})
