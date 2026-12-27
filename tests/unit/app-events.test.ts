import { describe, it, expect, vi, beforeEach } from 'vitest'

/**
 * Збій мусить доходити до ВЛАСНОЇ бази (083) і без Sentry: доти без
 * NEXT_PUBLIC_SENTRY_DSN `reportError` був no-op, тобто прод — сліпий. І те, що
 * доходить, мусить бути вичищене від share-токенів так само, як для Sentry.
 */
const rpc = vi.fn()
vi.mock('@/lib/supabase', () => ({ supabase: { rpc: (...a: unknown[]) => rpc(...a) } }))

beforeEach(() => {
  rpc.mockReset()
  rpc.mockResolvedValue({ data: true, error: null })
  vi.resetModules()
})

// Ледачий імпорт `appEvents` усередині `reportError` на холодному раннері CI
// трансформується довше за будь-яку фіксовану паузу, тож чекаємо за УМОВОЮ.
const settle = () => new Promise((r) => setTimeout(r, 50))

describe('збої — у власну базу, без креденшлів', () => {
  it('reportError без DSN шле подію error з назвою екрана й очищеним текстом', async () => {
    const { reportError } = await import('@/lib/errorReporting')
    const e = new Error('fetch https://x.supabase.co/rest/v1/p?id=eq.SECRET123 failed for db_SECRET456')
    reportError(e, { tags: { screen: 'db-objects' } })
    await vi.waitFor(() => expect(rpc).toHaveBeenCalledTimes(1), { timeout: 5000 })
    const [fn, args] = rpc.mock.calls[0] as [string, Record<string, unknown>]
    expect(fn).toBe('log_app_event')
    expect(args.p_kind).toBe('error')
    expect(args.p_name).toBe('db-objects')
    expect(JSON.stringify(args)).not.toContain('SECRET123')
    expect(JSON.stringify(args)).not.toContain('SECRET456')
    // Антивакуум: суть збою лишилась.
    expect(String(args.p_message)).toContain('failed')
  })

  it('однаковий збій за сесію не надсилається вдруге, і їх не більше 10', async () => {
    const { logClientError } = await import('@/lib/appEvents')
    logClientError('x', 'same'); logClientError('x', 'same')
    for (let i = 0; i < 20; i++) logClientError('x', 'boom ' + i)
    await vi.waitFor(() => expect(rpc).toHaveBeenCalledTimes(10), { timeout: 5000 })
    await settle()
    expect(rpc).toHaveBeenCalledTimes(10)
  })

  it('збій самого звіту не вилітає назовні', async () => {
    rpc.mockRejectedValue(new Error('network'))
    const { logAppEvent } = await import('@/lib/appEvents')
    await expect(logAppEvent('feedback', 'profile', 'hi')).resolves.toBe(false)
  })

  it('відповідь false від сервера (без входу, ліміт) — не успіх', async () => {
    rpc.mockResolvedValue({ data: false, error: null })
    const { logAppEvent } = await import('@/lib/appEvents')
    await expect(logAppEvent('feedback', 'profile', 'hi')).resolves.toBe(false)
  })
})
