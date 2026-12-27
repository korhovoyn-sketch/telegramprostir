import { describe, it, expect, vi } from 'vitest'
import { chunked, inChunks, IN_CHUNK } from '@/lib/dbWrite'
import { readInChunks, byKeys } from '@/lib/fetchAll'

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

describe('readInChunks — читання пачками', () => {
  it('пачки йдуть паралельно, рядки зводяться без втрат', async () => {
    const ids = Array.from({ length: 250 }, (_, i) => uuid(i))
    const run = vi.fn(async (c: string[]) => c.map((id) => ({ id })))
    const out = await readInChunks(ids, run)
    expect(run).toHaveBeenCalledTimes(3)
    expect(out.map((r) => r.id).sort()).toEqual([...ids].sort())
  })

  it('порожній список — без жодного запиту', async () => {
    const run = vi.fn(async () => [] as { id: string }[])
    expect(await readInChunks([], run)).toEqual([])
    expect(run).not.toHaveBeenCalled()
  })

  it('серверний порядок діє лише всередині пачки — злите перевпорядковується', async () => {
    // Друга пачка має НОВІШІ дати, ніж перша: без пересортування «найновіші
    // вгорі» ставало б «найновіші вгорі кожної сотні».
    const ids = Array.from({ length: 150 }, (_, i) => uuid(i))
    const run = async (c: string[]) => c.map((id, k) => ({
      id, due_date: c[0] === ids[0] ? `2026-01-${String(1 + (k % 28)).padStart(2, '0')}` : `2026-0${2 + (k % 5)}-01`,
    })).sort((a, b) => (a.due_date < b.due_date ? 1 : -1))
    const out = await readInChunks(ids, run, byKeys<{ id: string; due_date: string }>(['due_date', 'desc'], ['id', 'asc']))
    for (let i = 1; i < out.length; i++) expect(out[i - 1].due_date >= out[i].due_date).toBe(true)
  })

  it('помилка будь-якої пачки — помилка всього читання', async () => {
    const ids = Array.from({ length: 250 }, (_, i) => uuid(i))
    let n = 0
    const run = async (c: string[]) => { if (++n === 2) throw new Error('414'); return c.map((id) => ({ id })) }
    await expect(readInChunks(ids, run)).rejects.toThrow('414')
  })
})

describe('byKeys', () => {
  it('кілька ключів, напрям, null у кінці', () => {
    const rows = [
      { a: '2026-02-01', b: 'z' }, { a: null, b: 'a' }, { a: '2026-03-01', b: 'b' }, { a: '2026-02-01', b: 'c' },
    ] as { a: string | null; b: string }[]
    rows.sort(byKeys<{ a: string | null; b: string }>(['a', 'desc'], ['b', 'asc']))
    expect(rows.map((r) => r.b)).toEqual(['b', 'c', 'z', 'a'])
  })
})

/**
 * Джерельний гард класу: читання по ВСІХ обʼєктах власника одним
 * `.in('property_id', <масив>)` падає з 414 від ~200 обʼєктів. Дозволено лише
 * пачку (`chunk`/`c`) — тобто виклик усередині `readInChunks`/`inChunks`.
 */
describe('читання по property_id — лише пачками', () => {
  it('жодного .in(\'property_id\', <увесь список>) у src', async () => {
    const { readFileSync, readdirSync, statSync } = await import('node:fs')
    const { join } = await import('node:path')
    const files: string[] = []
    const walk = (d: string) => {
      for (const f of readdirSync(d)) {
        const p = join(d, f)
        if (statSync(p).isDirectory()) walk(p)
        else if (/\.(ts|tsx)$/.test(f)) files.push(p)
      }
    }
    walk('src')
    const bad: string[] = []
    let scanned = 0
    for (const f of files) {
      const src = readFileSync(f, 'utf8')
      for (const m of src.matchAll(/\.in\(\s*'property_id'\s*,\s*([A-Za-z_][\w.]*)/g)) {
        scanned++
        if (!['chunk', 'c'].includes(m[1])) bad.push(`${f}: .in('property_id', ${m[1]})`)
      }
    }
    // Антивакуум: календар, платежі, архів і аналітика справді читають пачками.
    expect(scanned).toBeGreaterThanOrEqual(8)
    expect(bad).toEqual([])
  })
})
