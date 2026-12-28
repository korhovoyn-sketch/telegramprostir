import { describe, it, expect, beforeEach, vi } from 'vitest'
import { renderHook, act } from '@testing-library/react'
import { makeUser } from '../mocks/fixtures'

// Mutable hooks shared with the mocked supabase module.
const h = vi.hoisted(() => ({
  getUser: vi.fn(),
  updatePayload: vi.fn(),
  singleResult: { data: null as unknown, error: null as unknown },
}))

vi.mock('@/lib/supabase', () => ({
  USER_COLUMNS: 'id,tg_id,tg_username,first_name,last_name,email,phone,role,language_code,currency,plan,notification_push,notification_weekly,notification_views,created_at,updated_at',
  supabase: {
    auth: {
      getUser: h.getUser,
      getSession: vi.fn().mockResolvedValue({ data: { session: null } }),
      setSession: vi.fn(),
    },
    from: () => ({
      update: (payload: Record<string, unknown>) => {
        h.updatePayload(payload)
        return { eq: () => ({ select: () => ({ single: () => Promise.resolve(h.singleResult) }) }) }
      },
      select: () => ({ eq: () => ({ single: () => Promise.resolve(h.singleResult) }) }),
    }),
  },
}))

import { useAuth } from '@/hooks/useAuth'
import { useAppStore } from '@/store/appStore'

describe('useAuth.updateProfile', () => {
  beforeEach(() => {
    h.getUser.mockResolvedValue({ data: { user: { email: '111222333@telegram.propspace.app' } } })
    h.updatePayload.mockClear()
    h.singleResult = { data: makeUser({ role: 'realtor' }), error: null }
    useAppStore.setState({ user: null, toast: null })
  })

  it('strips plan/id/tg_id before writing to the DB (A04 self-escalation guard)', async () => {
    const { result } = renderHook(() => useAuth())
    await act(async () => {
      await result.current.updateProfile({
        role: 'realtor', plan: 'pro', id: 'attacker', tg_id: 999, email: 'a@b.co',
      } as never)
    })
    const payload = h.updatePayload.mock.calls[0][0]
    expect(payload).not.toHaveProperty('plan')
    expect(payload).not.toHaveProperty('id')
    expect(payload).not.toHaveProperty('tg_id')
    expect(payload).toHaveProperty('role', 'realtor')
    expect(payload).toHaveProperty('email', 'a@b.co')
    expect(payload).toHaveProperty('updated_at')
  })

  it('НЕ дає змінити роль, коли вона вже є (A04 — саме це і є самопідвищення)', async () => {
    // Тест вище ставить user: null, тобто перевіряє ОНБОРДИНГ, де роль ще не
    // обрано і пройти вона мусить. Справжня атака — у користувача роль уже є, і
    // він пробує підмінити її запитом. Роль з 085 перемикається вільно, але
    // ЛИШЕ явним `switchRole`: побічна зміна разом із профілем — помилка.
    useAppStore.setState({ user: makeUser({ role: 'realtor' }) })
    const { result } = renderHook(() => useAuth())
    await act(async () => {
      await result.current.updateProfile({ role: 'owner', first_name: 'Микола' } as never)
    })
    const payload = h.updatePayload.mock.calls[0][0]
    expect(payload, 'роль не має їхати в запит').not.toHaveProperty('role')
    expect(payload, 'решта полів зберігається').toHaveProperty('first_name', 'Микола')
  })

  it('returns true and shows a success toast on success (silent=false)', async () => {
    const { result } = renderHook(() => useAuth())
    let ret: boolean | undefined
    await act(async () => { ret = await result.current.updateProfile({ email: 'x@y.co' }) })
    expect(ret).toBe(true)
    expect(useAppStore.getState().toast?.type).toBe('success')
  })

  it('returns true WITHOUT a toast when silent=true (onboarding)', async () => {
    const { result } = renderHook(() => useAuth())
    let ret: boolean | undefined
    await act(async () => { ret = await result.current.updateProfile({ role: 'owner' }, true) })
    expect(ret).toBe(true)
    expect(useAppStore.getState().toast).toBeNull()
  })

  it('returns false and shows an error toast when the DB errors', async () => {
    h.singleResult = { data: null, error: { message: 'db down' } }
    const { result } = renderHook(() => useAuth())
    let ret: boolean | undefined
    await act(async () => { ret = await result.current.updateProfile({ email: 'x@y.co' }) })
    expect(ret).toBe(false)
    expect(useAppStore.getState().toast?.type).toBe('error')
  })

  it('returns false when there is no authenticated session', async () => {
    h.getUser.mockResolvedValue({ data: { user: null } })
    const { result } = renderHook(() => useAuth())
    let ret: boolean | undefined
    await act(async () => { ret = await result.current.updateProfile({ email: 'x@y.co' }) })
    expect(ret).toBe(false)
  })
})

describe('useAuth.switchRole (085)', () => {
  beforeEach(() => {
    h.updatePayload.mockClear()
    useAppStore.setState({ user: makeUser({ role: 'realtor' }), toast: null })
  })

  it('рієлтор повертається до власника: у запиті ЛИШЕ роль, стор і профіль оновлено', async () => {
    h.singleResult = { data: makeUser({ role: 'owner' }), error: null }
    const { result } = renderHook(() => useAuth())
    let ok: boolean | undefined
    await act(async () => { ok = await result.current.switchRole('owner') })
    expect(ok).toBe(true)
    const payload = h.updatePayload.mock.calls[0][0]
    expect(Object.keys(payload).sort()).toEqual(['role', 'updated_at'])
    expect(payload.role).toBe('owner')
    expect(useAppStore.getState().user?.role).toBe('owner')
  })

  it('та сама роль — без запиту', async () => {
    const { result } = renderHook(() => useAuth())
    await act(async () => { await result.current.switchRole('realtor') })
    expect(h.updatePayload).not.toHaveBeenCalled()
  })

  it('сервер повернув стару роль (старий тригер без 085) — це відмова, а не успіх', async () => {
    h.singleResult = { data: makeUser({ role: 'realtor' }), error: null }
    const { result } = renderHook(() => useAuth())
    let ok: boolean | undefined
    await act(async () => { ok = await result.current.switchRole('owner') })
    expect(ok).toBe(false)
    expect(useAppStore.getState().user?.role).toBe('realtor')
    expect(useAppStore.getState().toast?.type).toBe('error')
  })

  it('помилка бази — роль у сторі не міняється', async () => {
    h.singleResult = { data: null, error: { message: 'role_escalation_blocked: realtor→owner not allowed' } }
    const { result } = renderHook(() => useAuth())
    let ok: boolean | undefined
    await act(async () => { ok = await result.current.switchRole('owner') })
    expect(ok).toBe(false)
    expect(useAppStore.getState().user?.role).toBe('realtor')
  })
})
