import { describe, it, expect, vi } from 'vitest'
import { chunked, inChunks, IN_CHUNK } from '@/lib/dbWrite'

/**
 * `.in(колонка, ids)` іде в РЯДОК ЗАПИТУ навіть для UPDATE/DELETE, а шлюз
 * ріже його близько 8 КБ (~200 UUID). Без пачок «Вибрати все» на 300
 * обʼєктах і видалення великої бази падали з 414 щоразу.
 */
const uuid = (i: number) => `00000000-0000-0000-0000-${String(i).padStart(12, '0')}`

describe('chunked', () => {
  it('ділить без втрат і дублікатів', () => {
    const ids = Array.from({ length: 250 }, (_, i) => uuid(i))
    const parts = chunked(ids)
    expect(parts.map((p) => p.length)).toEqual([100, 100, 50])
    expect(parts.flat()).toEqual(ids)
  })

  it('пачка влазить у рядок запиту', () => {
    // Закодований `in.(...)`: UUID + кома (%2C) — з запасом під решту URL.
    const encoded = encodeURIComponent(Array.from({ length: IN_CHUNK }, (_, i) => uuid(i)).join(','))
    expect(encoded.length).toBeLessThan(6000)
  })

  it('порожній вхід — нуль пачок', () => {
    expect(chunked([])).toEqual([])
  })
})

describe('inChunks', () => {
  it('зводить рядки всіх пачок', async () => {
    const ids = Array.from({ length: 230 }, (_, i) => uuid(i))
    const run = vi.fn(async (c: string[]) => ({ data: c.map((id) => ({ id })), error: null }))
    const res = await inChunks(ids, run)
    expect(run).toHaveBeenCalledTimes(3)
    expect(res.error).toBeNull()
    expect(res.data.map((r) => r.id)).toEqual(ids)
  })

  it('зупиняється на першій помилці і повертає її', async () => {
    const ids = Array.from({ length: 300 }, (_, i) => uuid(i))
    const err = { message: 'boom' }
    const run = vi.fn()
      .mockResolvedValueOnce({ data: [{ id: 'a' }], error: null })
      .mockResolvedValueOnce({ data: null, error: err })
    const res = await inChunks(ids, run)
    expect(run).toHaveBeenCalledTimes(2)
    expect(res.error).toBe(err)
  })
})
