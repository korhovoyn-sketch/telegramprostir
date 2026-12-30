import { describe, it, expect, vi, beforeEach, afterEach } from 'vitest'

// Зʼєднання PostgREST охолоджуються за ~30 с, а нове на проді коштує 2–3 с (логи Supabase,
// 30.12.2026) — `installKeepWarm` гріє їх, коли запитів не було 20 с. Тест тримає три межі:
// гріє лише в тиші, лише на екрані й ПАРАЛЕЛЬНО кількома запитами (один запит — одне зʼєднання).
const calls: string[] = []
let since = 0
vi.mock('@/lib/supabase', () => {
  const chain = (table: string) => {
    const q = {
      select: () => q,
      eq: () => q,
      limit: () => q,
      then: (res: (v: unknown) => void) => { calls.push(table); res({ data: null, error: null }) },
    }
    return q
  }
  return {
    supabase: { from: (t: string) => chain(t) },
    msSinceRest: () => since,
  }
})

import { installKeepWarm } from '@/lib/keepWarm'

describe('keepWarm', () => {
  let stop: () => void
  beforeEach(() => {
    vi.useFakeTimers()
    calls.length = 0
    Object.defineProperty(document, 'visibilityState', { configurable: true, get: () => 'visible' })
    Object.defineProperty(navigator, 'onLine', { configurable: true, get: () => true })
  })
  afterEach(() => { stop?.(); vi.useRealTimers() })

  it('у робочій сесії мовчить', async () => {
    since = 3_000
    stop = installKeepWarm('u1')
    await vi.advanceTimersByTimeAsync(30_000)
    expect(calls).toEqual([])
  })

  it('після 20 с тиші гріє кількома запитами одночасно — і не дублює, поки ті летять', async () => {
    since = 25_000
    stop = installKeepWarm('u1')
    await vi.advanceTimersByTimeAsync(5_000)
    expect(calls.length).toBe(4)
    expect(new Set(calls).size).toBe(4)
  })

  it('згорнутий застосунок не гріє', async () => {
    since = 60_000
    Object.defineProperty(document, 'visibilityState', { configurable: true, get: () => 'hidden' })
    stop = installKeepWarm('u1')
    await vi.advanceTimersByTimeAsync(30_000)
    expect(calls).toEqual([])
  })

  it('без мережі не гріє', async () => {
    since = 60_000
    Object.defineProperty(navigator, 'onLine', { configurable: true, get: () => false })
    stop = installKeepWarm('u1')
    await vi.advanceTimersByTimeAsync(30_000)
    expect(calls).toEqual([])
  })
})
